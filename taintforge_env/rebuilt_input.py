"""Import a completed unpack run as the executable for environment synthesis."""
from contextlib import ExitStack, contextmanager
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

from unpacker.mvp.ct_elf import MAX_BYTES
from unpacker import arm_image
from unpacker.unpack import ARM_PACKED_LAYOUT_STATUS, ARM_STATUS, FORK_STATUS, MAX_INPUT_ELF, STATUS, private_fork_transition
from unpacker.unpack_process import check_expected, compare_results, validate_cases

from .elf_runtime import ElfImage
from .elf_target import inspect_elf_target
from .phase1_runtime import iter_phase1_events


_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_CAPTURE_DIR = {"parent": "capture", "child": "capture/child"}


def _exists(directory_fd, name):
    try:
        os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


@contextmanager
def _artifact_directory(parent_fd, name, *, create=False):
    if create:
        try:
            os.mkdir(name, dir_fd=parent_fd)
        except FileExistsError:
            pass
    directory_fd = os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
    try:
        yield directory_fd
    finally:
        os.close(directory_fd)


@contextmanager
def _artifact(root_fd, relative, limit, *, allow_empty=False):
    """Open known archive paths relative to pinned directories, including after a rename."""
    with ExitStack() as stack:
        parent = root_fd
        parts = Path(relative).parts
        for part in parts[:-1]:
            parent = stack.enter_context(_artifact_directory(parent, part))
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
        stack.callback(os.close, fd)
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_size > limit
                or (not allow_empty and before.st_size == 0)):
            raise ValueError(f"expected a bounded regular file: {relative}")
        stream = stack.enter_context(os.fdopen(fd, "rb", closefd=False))
        yield stream, before.st_size
        after = os.fstat(fd)
        if (before.st_size, before.st_ctime_ns) != (after.st_size, after.st_ctime_ns):
            raise ValueError(f"unpack artifact changed during import: {relative}")


def _unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate field in unpack receipt")
    return result


def _invalid_constant(value):
    raise ValueError(f"non-finite number in unpack receipt: {value}")


def _json(root_fd, relative, *, digests=None, limit=32 * 1024**2):
    with _artifact(root_fd, relative, limit) as (stream, size):
        data = stream.read(size + 1)
        if len(data) != size:
            raise ValueError(f"unpack artifact length changed: {relative}")
    if digests is not None:
        digests[Path(relative).stem] = hashlib.sha256(data).hexdigest()
    return json.loads(data, object_pairs_hook=_unique_fields, parse_constant=_invalid_constant)


def _chunks(stream, size):
    while size:
        chunk = stream.read(min(size, 1024**2))
        if not chunk:
            raise ValueError("unpack artifact was truncated during import")
        size -= len(chunk)
        yield chunk


def _digest(root_fd, relative, limit, *, expected_size=None):
    value = hashlib.sha256()
    with _artifact(root_fd, relative, limit, allow_empty=expected_size == 0) as (stream, size):
        if expected_size is not None and size != expected_size:
            raise ValueError(f"incorrect unpack artifact length: {relative}")
        for chunk in _chunks(stream, size):
            value.update(chunk)
    return value.hexdigest()


def _fork_events(root_fd, name, identity, process, family, rebuild):
    """Match the declared fork to both native streams and their committed manifests."""
    location = _CAPTURE_DIR[name]
    manifest = _json(root_fd, location + "/capture_manifest.json")
    if (not isinstance(manifest, dict) or manifest.get("storage_status") != "ok"
            or manifest.get("capture_status") != process["capture_status"]
            or any(manifest.get(k) != v for k, v in identity.items())
            or not isinstance(manifest.get("artifacts"), dict)):
        raise ValueError(f"{name} capture manifest differs from the process receipt")
    artifacts = manifest["artifacts"]
    seen = {"process_fork": [], "process_fork_child": [], "process_exit_requested": [], "fork_entry_stores": []}
    digest = hashlib.sha256()
    count = 0
    with _artifact(root_fd, location + "/events.jsonl", 256 * 1024**2) as (stream, size):
        def lines():
            remaining = size
            while remaining:
                raw = stream.readline(min(32769, remaining))
                if not raw or len(raw) > 32768:
                    raise ValueError(f"invalid {name} capture event length")
                remaining -= len(raw)
                digest.update(raw)
                yield raw.decode("utf-8")

        for event in iter_phase1_events(lines(), identity):
            count += 1
            kind, data = event.get("event_type"), event.get("data")
            if not isinstance(kind, str) or kind in ("data_loss", "profile_lost"):
                raise ValueError(f"incomplete {name} native capture")
            if kind == "analysis_started" and (not isinstance(data, dict)
                    or data.get("profile") != "linux-i386-one-fork-v1" or data.get("build_id") != process["build_id"]):
                raise ValueError(f"foreign {name} capture runtime")
            if kind == "analysis_finished" and (not isinstance(data, dict) or data.get("capture_status") != process["capture_status"]):
                raise ValueError(f"incomplete {name} terminal capture event")
            if kind in seen:
                seen[kind].append((event.get("trace_seq"), data))
    events = artifacts.get("events")
    if (not isinstance(events, dict) or events.get("sha256") != digest.hexdigest()
            or count != process.get("event_count") or count != manifest.get("event_count")):
        raise ValueError(f"{name} event stream differs from its manifest")
    fork = family["fork"]
    recorded = [(fork["fork_trace_seq"], fork)] if fork is not None else []
    if (seen["process_fork"] != (recorded if name == "parent" else [])
            or seen["process_fork_child"] != (recorded if name == "child" else [])):
        raise ValueError("native parent and child fork records disagree")
    exits = [data for _, data in seen["process_exit_requested"]]
    if (len(exits) != 1 or not isinstance(exits[0], dict) or exits[0].get("pid") != process["pid"]
            or exits[0].get("status") != process.get("requested_exit_status")):
        raise ValueError(f"{name} process exit differs from the capture")
    if name == family["selected_role"]:
        dump = artifacts.get("dump")
        if not isinstance(dump, dict) or dump.get("sha256") != rebuild.get("dump_sha256"):
            raise ValueError("selected dump differs from the reconstruction receipt")
        if name == "child" and (not isinstance(family.get("entry_stores"), dict)
                or (rebuild.get("capture_trace_seq"), family["entry_stores"]) not in seen["fork_entry_stores"]):
            raise ValueError("selected child entry differs from its capture event")
    return artifacts.get("report")


def _fork_capture(root_fd, summary, rebuild, digests):
    family = _json(root_fd, "process-capture.json", digests=digests)
    if not isinstance(family, dict) or family != summary.get("process_capture"):
        raise ValueError("process-capture.json and unpack summary disagree")
    if "artifact_sha256" in family and family["artifact_sha256"] != {
        "packed": summary["packed_sha256"], "rebuilt": summary["rebuilt_sha256"],
        "report": rebuild.get("report_sha256"), "dump": rebuild.get("dump_sha256"),
        "comparisons": digests["comparisons"], "cases": digests["cases"],
    }:
        raise ValueError("process capture and unpack artifact hashes disagree")
    role = family.get("selected_role")
    fork = family.get("fork")
    processes = family.get("processes")
    roles = {"parent"} if fork is None else {"parent", "child"}
    if ("fork" not in family or not isinstance(role, str) or role not in roles
            or family.get("selected_directory") != _CAPTURE_DIR[role]
            or not isinstance(processes, dict) or set(processes) != roles
            or not all(isinstance(item, dict) for item in processes.values())):
        raise ValueError("invalid process capture roles or directory")

    verification = _json(root_fd, "capture-verification.json", digests=digests)
    capture = _json(root_fd, "capture-process.json", digests=digests)
    parent = processes["parent"]
    selected = processes[role]
    if (not compare_results([capture]) or type(capture.get("root_pid")) is not int
            or parent.get("pid") != capture["root_pid"]
            or parent.get("requested_exit_status") != capture["returncode"]
            or not isinstance(verification, dict) or verification != {
                key: value for key, value in selected.items() if key not in ("pid", "requested_exit_status")}
            or family.get("selected_instance") != selected.get("analysis_instance_id")):
        raise ValueError("capture process or selected analysis identity differs from verification")

    if fork is None:
        with _artifact_directory(root_fd, "capture") as capture_fd:
            if _exists(capture_fd, "child"):
                raise ValueError("unexpected child directory in a parent-only capture")
    else:
        if (not isinstance(fork, dict) or not private_fork_transition(fork) or type(fork.get("parent_pid")) is not int
                or type(fork.get("child_pid")) is not int or fork.get("parent_pid") != parent.get("pid")
                or fork.get("child_pid") != processes["child"].get("pid")
                or fork.get("parent_pid") == fork.get("child_pid")
                or type(fork.get("fork_trace_seq")) is not int or fork["fork_trace_seq"] <= 0):
            raise ValueError("fork and recorded process identities disagree")

    parent_instance = parent.get("analysis_instance_id")
    if not isinstance(parent_instance, str) or not parent_instance:
        raise ValueError("missing parent analysis identity")
    selected_report = None
    for name, process in processes.items():
        expected = "success" if name == role else "not_available"
        instance = parent_instance + "-child" if name == "child" else parent_instance
        hashes = {}
        report = _json(root_fd, _CAPTURE_DIR[name] + "/unpacked.json", limit=4 * 1024**2, digests=hashes)
        if (not isinstance(report, dict) or report.get("capture_status") != expected
                or process.get("capture_status") != expected or process.get("runtime_observed") is not True
                or process.get("artifact_integrity") != "verified" or type(process.get("pid")) is not int
                or process["pid"] <= 0 or process.get("analysis_instance_id") != instance
                or report.get("analysis_instance_id") != instance):
            raise ValueError(f"missing, ambiguous or foreign {name} capture")
        for key in ("session_id", "attempt_id"):
            value = parent.get(key)
            if not isinstance(value, str) or not value or process.get(key) != value or report.get(key) != value:
                raise ValueError(f"{name} capture has a foreign {key}")
        for key in ("build_id", "plugin_sha256", "runtime_manifest_sha256"):
            value = process.get(key)
            if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value) or value != parent.get(key):
                raise ValueError(f"{name} capture has a foreign runtime identity")
        identity = {key: process[key] for key in ("session_id", "attempt_id", "analysis_instance_id")}
        committed = _fork_events(root_fd, name, identity, process, family, rebuild)
        if not isinstance(committed, dict) or committed.get("sha256") != hashes["unpacked"]:
            raise ValueError(f"{name} report differs from the capture manifest")
        if name == role:
            if hashes["unpacked"] != rebuild.get("report_sha256"):
                raise ValueError("selected report differs from the reconstruction receipt")
            selected_report = report
    for key, claimed in (("capture_pc", summary.get("entry")),
                         ("capture_candidate_id", summary.get("selected_candidate_id")),
                         ("capture_trace_seq", summary.get("capture_trace_seq"))):
        if type(claimed) is not int or claimed <= 0 or type(selected_report.get(key)) is not int or selected_report[key] != claimed:
            raise ValueError(f"selected capture differs from the unpack summary: {key}")
    if rebuild.get("capture_trace_seq") != selected_report["capture_trace_seq"]:
        raise ValueError("selected capture differs from the reconstruction")
    return {"selected_role": role, "selected_directory": _CAPTURE_DIR[role],
            "artifact_hashes_recorded": "artifact_sha256" in family,
            "selected_instance": selected["analysis_instance_id"], "session_id": selected["session_id"],
            "attempt_id": selected["attempt_id"], "fork_observed": fork is not None}


def _verify_fork_replays(root_fd, index, runs, selection):
    for name, group in runs.items():
        role = selection["selected_role"] if name == "packed" else "parent"
        if not compare_results(group, same_process_tree=True):
            raise ValueError("incomplete or inconsistent repeated process exits")
        for repeat, row in enumerate(group):
            if row.get("payload_role") != role:
                raise ValueError(f"unexpected replay payload role for {name}")
            exits = row["process_exits"]
            if index == 0 and name == "packed" and ("child" in exits) != selection["fork_observed"]:
                raise ValueError("packed replay topology differs from the capture case")
            if name == "rebuilt" and set(exits) != {"parent"}:
                raise ValueError("cold rebuilt replay requires one root process")
            case = f"runs/case-{index:03d}/{name}/{repeat}"
            _verify_saved_run(root_fd, case, row)


def _verify_saved_run(root_fd, case, row):
    if row != _json(root_fd, case + "/result.json"):
        raise ValueError(f"comparison differs from the saved replay: {case}")
    for channel in ("stdout", "stderr"):
        size = row[channel + "_bytes"]
        if _digest(root_fd, f"{case}/{channel}", size, expected_size=size) != row[channel + "_sha256"]:
            raise ValueError(f"{case} replay {channel} differs from its saved bytes")


def _verify_case_replays(root_fd, index, runs, case, argv0):
    stdin = base64.b64decode(case["stdin_base64"], validate=True)
    for name, group in runs.items():
        for repeat, row in enumerate(group):
            directory = f"runs/case-{index:03d}/{name}/{repeat}"
            _verify_saved_run(root_fd, directory, row)
            command = _json(root_fd, directory + "/command.json", limit=16 * 1024**2)
            args = command.get("argv") if isinstance(command, dict) else None
            if (not isinstance(args, list) or len(args) != 4 + len(case["argv"])
                    or not isinstance(args[3], str) or args[1] != "-0" or not isinstance(args[2], str) or not args[2]
                    or "\0" in args[2] or len(os.fsencode(args[2])) > 4096
                    or Path(args[3]).name != name + ".elf" or args[4:] != case["argv"]
                    or command.get("case") != case or (argv0 is not None and args[2] != argv0)):
                raise ValueError("replay command differs from its input case")
            argv0 = args[2]
            if _digest(root_fd, directory + "/stdin.bin", len(stdin), expected_size=len(stdin)) != hashlib.sha256(stdin).hexdigest():
                raise ValueError("replay stdin differs from its input case")
            if set(row["output_files"]) != set(case["output_files"]):
                raise ValueError("replay output file set differs from its input case")
            for filename, item in row["output_files"].items():
                if item["present"]:
                    if _digest(root_fd, directory + "/" + filename, item["bytes"], expected_size=item["bytes"]) != item["sha256"]:
                        raise ValueError("replay output file differs from its saved bytes")
                elif _exists(root_fd, directory + "/" + filename):
                    raise ValueError("unexpected file in saved replay")
            check_expected(case, row, name)
    return argv0


def _check_arm_image(root_fd, binary, summary, rebuild, report, verification):
    budget = summary.get("capture_budget_bytes")
    if type(budget) is not int or not 1 <= budget <= 64 * 1024**2:
        raise ValueError("invalid ARM capture budget")
    image = ElfImage(binary)
    def input_copy(name):
        snapshot = binary.with_name(name + ".elf")
        with _artifact(root_fd, f"inputs/{name}.elf", MAX_INPUT_ELF) as (source, size), snapshot.open("xb") as out:
            for chunk in _chunks(source, size):
                out.write(chunk)
        if inspect_elf_target(snapshot).sha256 != summary[name + "_sha256"]:
            raise ValueError(f"{name} input changed during ARM import")
        return snapshot

    packed = input_copy("packed")
    verified, metadata = arm_image.capture_metadata(report, image, packed, budget)
    has_original = "original" in summary["compared_artifacts"]
    if (summary.get("optional_original_compared") is not has_original
            or summary.get("original_program_headers_recovered") is not (True if has_original else None)):
        raise ValueError("ARM reference claim differs from the compared inputs")
    if has_original:
        original = input_copy("original")
        arm_image.check_reference(report, original)
        arm_image.check_image(binary, original, report)
    packed_layout = report.get("backing") == "initial_elf_write_span"
    if (verified != verification or metadata != rebuild or report.get("image_status") != "rebuilt"
            or (summary["status"] == ARM_PACKED_LAYOUT_STATUS) != packed_layout
            or summary.get("layout_source") != metadata.get("layout_source")
            or summary.get("runtime_pc") != int(report["runtime_pc"], 16)
            or summary.get("capture_trace_seq") != report["exec_seq"]
            or summary.get("observed_capture_bytes") != metadata["observed_bytes"]
            or summary.get("isa") != report["isa"] or summary.get("architecture") != "arm"):
        raise ValueError("ARM capture, reconstructed layout or ISA differs from its receipts")
    return image.target


def _install_image(root_fd, destination, summary, rebuild, *, arm_capture=None):
    destination = destination.absolute()
    with ExitStack() as stack:
        output_fd = stack.enter_context(_artifact_directory(None, destination.anchor))
        for part in destination.parent.parts[1:]:
            output_fd = stack.enter_context(_artifact_directory(output_fd, part, create=True))
        # Keep the temporary file on the destination filesystem. Link only after
        # validation so a competing import or a failed write cannot publish part of an ELF.
        with tempfile.TemporaryDirectory(dir=f"/proc/self/fd/{output_fd}", prefix=".tf-rebuilt-") as tmp:
            binary = Path(tmp) / "rebuilt.elf"
            limit = 64 * 1024**2 if arm_capture is not None else MAX_BYTES
            with _artifact(root_fd, "rebuilt.elf", limit) as (source, size), binary.open("xb") as snapshot:
                for chunk in _chunks(source, size):
                    snapshot.write(chunk)
            if arm_capture is not None:
                try:
                    target = _check_arm_image(root_fd, binary, summary, rebuild, *arm_capture)
                except (KeyError, IndexError, TypeError, OverflowError) as exc:
                    raise ValueError("malformed ARM capture metadata") from exc
            else:
                target = inspect_elf_target(binary)
                if (target.arch != "i386" or target.elf_class != 32 or target.endianness != "little"
                        or not target.static or target.file_type_id != 2 or rebuild.get("entry") != hex(target.entry_point)
                        or rebuild.get("elf_bytes") != size):
                    raise ValueError("rebuilt ELF differs from the static i386 profile")
            if (target.sha256 != summary["rebuilt_sha256"] or summary.get("entry") != target.entry_point
                    or summary.get("reconstructed_elf_bytes") != size):
                raise ValueError("rebuilt ELF identity, entry or size differs from the receipts")
            binary.chmod(0o555)
            # Removing the temporary hard link changes the published inode's ctime.
            # Hold the directory lock through TemporaryDirectory cleanup so a concurrent
            # import can verify the existing file with the same strict change checks.
            fcntl.flock(output_fd, fcntl.LOCK_EX)
            try:
                os.link(binary, destination.name, dst_dir_fd=output_fd)
            except FileExistsError:
                if _digest(output_fd, destination.name, MAX_BYTES) != target.sha256:
                    raise ValueError(f"different file already present at destination: {destination}")
    return target


def import_rebuilt(directory: Path, destination: Path, *, case_id=None) -> dict:
    with _artifact_directory(None, directory.expanduser().resolve(strict=True)) as root_fd:
        return _import_rebuilt(root_fd, destination, case_id)


def _import_rebuilt(root_fd, destination, case_id):
    digests = {}
    summary, rebuild, comparisons = (
        _json(root_fd, name + ".json", digests=digests) for name in ("summary", "rebuild", "comparisons"))
    if (not isinstance(summary, dict) or type(summary.get("schema_version")) is not int
            or summary["schema_version"] != 1 or summary.get("status") not in (STATUS, FORK_STATUS, ARM_STATUS, ARM_PACKED_LAYOUT_STATUS) or summary.get("all_selected_cases_match") is not True):
        raise ValueError("a completed unpack run with matching selected cases is required")
    arm = summary["status"] in (ARM_STATUS, ARM_PACKED_LAYOUT_STATUS)
    if case_id is not None and summary["status"] == FORK_STATUS:
        raise ValueError("use --fork-case for process-scoped i386 runs")
    replay = arm or case_id is not None
    if not arm and summary.get("architecture", "i386") != "i386":
        raise ValueError("inconsistent i386 architecture")
    if not isinstance(rebuild, dict) or (not arm and rebuild.get("status") != "REBUILT_IMAGE"):
        raise ValueError("missing successful reconstruction receipt")
    rebuilt_hash = summary.get("rebuilt_sha256")
    if not isinstance(rebuilt_hash, str) or re.fullmatch(r"[0-9a-f]{64}", rebuilt_hash) is None or rebuild.get("elf_sha256") != rebuilt_hash:
        raise ValueError("unpack summary and reconstruction disagree on rebuilt ELF identity")
    packed_hash = summary.get("packed_sha256")
    if _digest(root_fd, "inputs/packed.elf", MAX_INPUT_ELF) != packed_hash:
        raise ValueError("packed input identity differs from the unpack summary")

    selection = None
    cases = validate_cases(_json(root_fd, "cases.json", digests=digests)) if replay or summary["status"] == FORK_STATUS else None
    if summary["status"] == FORK_STATUS:
        selection = _fork_capture(root_fd, summary, rebuild, digests)
    elif "process_capture" in summary or _exists(root_fd, "process-capture.json"):
        raise ValueError("ordinary unpack status conflicts with a process capture")

    artifacts = summary.get("compared_artifacts")
    if (artifacts not in (["packed", "rebuilt"], ["packed", "rebuilt", "original"])
            or any(type(summary.get(k)) is not int for k in ("repetitions_per_artifact", "cases", "guest_executions"))
            or summary.get("repetitions_per_artifact") != 2 or not isinstance(comparisons, list)
            or not 1 <= len(comparisons) <= 64 or summary.get("cases") != len(comparisons)
            or summary.get("guest_executions") != len(comparisons) * len(artifacts) * 2):
        raise ValueError("incomplete unpack comparisons")
    if cases is not None and len(cases) != len(comparisons):
        raise ValueError("unpack case list and comparison count disagree")
    if (selection or replay) and "original" in artifacts:
        if _digest(root_fd, "inputs/original.elf", MAX_INPUT_ELF) != summary.get("original_sha256"):
            raise ValueError("original comparison ELF differs from the unpack summary")
    case_ids = set()
    argv0 = summary.get("guest_argv0")
    selected_case = None
    for index, row in enumerate(comparisons):
        if not isinstance(row, dict) or row.get("matched") is not True or not isinstance(row.get("id"), str) or row["id"] in case_ids:
            raise ValueError("invalid or duplicated comparison case")
        case_ids.add(row["id"])
        runs = row.get("executions")
        if (not isinstance(runs, dict) or set(runs) != set(artifacts)
                or any(not isinstance(group, list) or len(group) != 2 for group in runs.values())
                or not compare_results([item for group in runs.values() for item in group])):
            raise ValueError("cold execution results differ or are incomplete")
        if cases is not None:
            if row["id"] != cases[index]["id"] or (index == 0 and row["id"] != summary.get("capture_case_id")):
                raise ValueError("comparison differs from the recorded case")
        if selection:
            _verify_fork_replays(root_fd, index, runs, selection)
        elif any("process_exits" in item for group in runs.values() for item in group):
            raise ValueError("ordinary unpack status conflicts with process-aware replays")

        if replay:
            argv0 = _verify_case_replays(root_fd, index, runs, cases[index], argv0)
            if (case_id is None and index == 0) or row["id"] == case_id:
                observed = runs["rebuilt"][0]
                selected_case = {"case": cases[index], "argv0": argv0, "expected": {
                    key: observed[key] for key in ("returncode", "stdout_sha256", "stderr_sha256", "output_files")}}

    if replay and selected_case is None:
        label = "ARM " if arm else ""
        raise ValueError(f"unknown {label}replay case: {case_id}")
    if arm:
        report = _json(root_fd, "capture/arm-oep.json", digests=digests, limit=65536)
        verification = _json(root_fd, "capture-verification.json", digests=digests, limit=65536)
        if not isinstance(report, dict) or not isinstance(verification, dict):
            raise ValueError("invalid ARM capture evidence")
        target = _install_image(root_fd, destination, summary, rebuild, arm_capture=(report, verification))
        return {"source": "rebuilt_elf", "architecture": "arm", "packed_sha256": packed_hash,
                "rebuilt_sha256": rebuilt_hash, "entry": target.entry_point, "isa": report["isa"],
                "unpack_status": summary["status"], "cases": len(cases), "receipt_sha256": digests,
                "capture_backing": report.get("backing"),
                "layout_source": rebuild.get("layout_source") or (
                    "packed_section_table" if report.get("backing") == "initial_elf_text" else "observed_program_headers"),
                "original_program_headers_verified": "original" in artifacts,
                "replay": selected_case}
    capture_dir = selection["selected_directory"] if selection else "capture"
    if not selection and _digest(root_fd, "capture/unpacked.json", 4 * 1024**2) != rebuild.get("report_sha256"):
        raise ValueError("unpack capture changed: unpacked.json")
    if _digest(root_fd, capture_dir + "/unpacked.bin", MAX_BYTES) != rebuild.get("dump_sha256"):
        raise ValueError("unpack capture changed: unpacked.bin")
    target = _install_image(root_fd, destination, summary, rebuild)
    result = {"source": "rebuilt_elf", "packed_sha256": packed_hash, "rebuilt_sha256": rebuilt_hash,
              "entry": target.entry_point, "cases": len(case_ids), "receipt_sha256": digests,
              "report_sha256": rebuild["report_sha256"], "dump_sha256": rebuild["dump_sha256"]}
    if selected_case is not None:
        result.update(architecture="i386", unpack_status=summary["status"], replay=selected_case)
    if selection:
        result["process_capture"] = selection
    return result
