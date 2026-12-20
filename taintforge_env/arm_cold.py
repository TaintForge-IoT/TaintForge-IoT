"""Fresh ARM32 or i386 execution of a case verified by the unpacker, inside Phase 2."""
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shlex
import shutil
import stat
import subprocess

from unpacker.unpack_process import validate_cases

from .elf_runtime import canonical_hash, guest_path, provision_guest
from .elf_target import canonical_arch, inspect_elf_target
from .unified_runtime import GUEST_TOOL_DIR, verified_inventory, write_json


KIND = "arm32-cold-qemu"
QEMU = "bin/qemu-arm"
GUEST_ENV = ("PATH=/usr/bin:/bin", "HOME=/", "LANG=C", "LC_ALL=C")
THREAD_UNWINDER = "libgcc_s.so.1"
KINDS = {"arm": KIND, "i386": "i386-cold-qemu"}
TARGET = {"schema_version": 1, "goal_id": "cold_replay", "description": "Reproduce the verified unpack case",
          "mode": "all", "rules": [{"id": "matched", "type": "json_field_equals", "source": "execution",
                                    "field": "cold_replay.matched", "equals": True}]}


def build_bundle(directory, selected, *, arch="arm", flow_plugin=None):
    if arch not in KINDS:
        raise ValueError("unsupported cold replay target")
    name = "qemu-" + arch
    if selected is None:
        selected = shutil.which(name) or shutil.which(name + "-static")
    if not selected:
        raise ValueError(f"select {name} or {name}-static with --qemu")
    qemu = Path(shutil.which(str(selected)) or selected).expanduser().resolve(strict=True)
    if qemu.name not in (name, name + "-static") or not os.access(qemu, os.X_OK):
        raise ValueError(f"cold replay requires an executable {name} or {name}-static")
    relative = "bin/" + name
    directory.mkdir(parents=True)
    host = canonical_arch(platform.machine())
    target = inspect_elf_target(qemu)
    if target.arch != host:
        raise ValueError("QEMU must be an executable for the analysis host")
    try:
        help_result = subprocess.run([qemu, "-help"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
    except subprocess.TimeoutExpired as exc:
        raise ValueError("timed out identifying QEMU") from exc
    if help_result.returncode or f"Linux CPU emulator (compiled for {arch} emulation)".encode() not in help_result.stdout.splitlines():
        raise ValueError("selected QEMU does not identify itself as the requested Linux user emulator")
    # glibc can dlopen the host unwinder on QEMU's first pthread_exit.
    # This applies to plain ARM replay as well as per-thread tracing.
    extra = (THREAD_UNWINDER,) if arch == "arm" and target.interpreter else ()
    runtime = provision_guest(qemu, directory, sysroot=Path("/"), binary_guest_path="/" + relative,
                              extra_libraries=extra)
    if runtime["target"]["sha256"] != target.sha256:
        raise ValueError("QEMU changed during preparation")
    loader = runtime["target"]["interpreter"]
    if loader and "ld-linux" not in PurePosixPath(loader).name:
        raise ValueError("dynamic QEMU requires a glibc host loader")
    files = []
    for row in runtime["files"]:
        path = row["guest_path"].lstrip("/")
        files.append({"path": path, "sha256": row["sha256"], "size": (directory / path).stat().st_size})
    manifest = {"schema_version": 1, "kind": KINDS[arch], "host_arch": host, "target_arch": arch,
                "qemu": relative, "loader": loader, "library_path": runtime["library_path"],
                "files": sorted(files, key=lambda row: row["path"])}
    if flow_plugin is not None:
        from .flow_bundle import add_plugin
        add_plugin(directory, manifest, flow_plugin)
    manifest["bundle_sha256"] = canonical_hash(manifest)
    write_json(directory / "bundle.json", manifest)
    return verify_bundle(directory, manifest["bundle_sha256"], arch=arch)


def verify_bundle(directory, expected, *, arch="arm", threads=False):
    if arch not in KINDS:
        raise ValueError("unsupported cold replay target")
    manifest, names = verified_inventory(directory, expected, KINDS[arch])
    relative = "bin/qemu-" + arch
    loader = manifest.get("loader")
    if (manifest.get("qemu") != relative or relative not in names or manifest.get("target_arch") != arch
            or loader != inspect_elf_target(directory / relative).interpreter
            or (loader and guest_path(loader).lstrip("/") not in names)):
        raise ValueError("invalid QEMU bundle")
    libraries = manifest.get("library_path")
    if not isinstance(libraries, list) or any(":" in path or guest_path(path) != path for path in libraries):
        raise ValueError("invalid QEMU library search path")
    if "flow_plugin" in manifest:
        from .flow_bundle import verify_plugin
        verify_plugin(directory, manifest, names)
    if threads and loader and not any(
            (PurePosixPath(path) / THREAD_UNWINDER).relative_to("/").as_posix() in names
            for path in libraries):
        raise ValueError("prepare a fresh ARM thread session with libgcc_s.so.1 in the QEMU bundle")
    return manifest


def seed_files(rootfs, case):
    for name in set(case["files"]) | set(case["output_files"]):
        if (rootfs / name).exists() or (rootfs / name).is_symlink():
            raise ValueError(f"cold replay filename collides with the prepared rootfs: {name}")
    for name, encoded in case["files"].items():
        with (rootfs / name).open("xb") as stream:
            stream.write(base64.b64decode(encoded, validate=True))


def sandbox_fragments(context, temporary):
    config = temporary / "config"
    plan = context.execution_plan
    arch = plan.target.arch
    bundle = config / (arch + "_runtime")
    shutil.copytree(plan.analyzer_bundle_path, bundle, symlinks=True)
    manifest = verify_bundle(bundle, plan.analyzer_bundle_sha256, arch=arch, threads=plan.arm_coverage_threads)
    runtime = json.loads(context.template_runtime_path.read_bytes())
    replay = (runtime.get("flow_input") or runtime["rebuilt_input"])["replay"]
    binding = runtime[arch + "_cold"]
    case = validate_cases([replay["case"]])[0]
    (config / f"{arch}-stdin.bin").write_bytes(base64.b64decode(case["stdin_base64"], validate=True))
    mount = shlex.quote(str(context.execution_rootfs / GUEST_TOOL_DIR.lstrip("/")))
    run = context.run_dir
    source = shlex.quote(str(run / "config" / bundle.name))
    setup = f'mkdir -m 0700 {mount}\nmount --bind {source} {mount}\nmount -o remount,bind,ro,nosuid,nodev {mount}'
    cleanup = f'umount -l {mount} >/dev/null 2>&1 || true\nrmdir {mount} >/dev/null 2>&1 || true'
    command = []
    if manifest["loader"]:
        libraries = ":".join(GUEST_TOOL_DIR + path for path in manifest["library_path"])
        command.extend([GUEST_TOOL_DIR + manifest["loader"], "--inhibit-cache", "--library-path", libraries])
    command.append(GUEST_TOOL_DIR + "/" + manifest["qemu"])
    flow_redirect = ""
    if "tf_flow" in binding:
        from .flow_pipeline import FlowSpec, LOG, plugin_argument
        plugin = manifest["flow_plugin"]
        if plugin["sha256"] != binding["plugin_sha256"]:
            raise ValueError("tf-flow bundle changed")
        command.extend(["-plugin", plugin_argument(GUEST_TOOL_DIR + "/" + plugin["path"],
                                                   FlowSpec(**binding["tf_flow"]))])
        flow_redirect = " 4> " + shlex.quote(str(run / LOG))
    thread_export = ""
    if plan.arm_coverage_threads:
        from .arm_thread_coverage import sandbox_logs
        prepare_logs, remove_logs, thread_export, destination = sandbox_logs(run)
        setup += "\n" + prepare_logs
        cleanup = remove_logs + "\n" + cleanup
        command.extend(["-d", "exec,nochain,tid"])
    else:
        destination = "/proc/self/fd/3"
        if plan.arm_coverage:
            command.extend(["-d", "exec,nochain"])
    command.extend(["-strace", "-D", destination,
                    "-0", replay["argv0"], context.guest_binary, *case["argv"]])
    stdin = shlex.quote(str(run / f"config/{arch}-stdin.bin"))
    trace = shlex.quote(str(run / "logs" / ("arm-trace.fifo" if plan.arm_coverage else "qemu_strace.log")))
    log_redirect = "" if plan.arm_coverage_threads else f" 3> {trace}"
    stdout = shlex.quote(str(run / f"logs/{arch}-stdout"))
    stderr = shlex.quote(str(run / f"logs/{arch}-stderr"))
    # Keep timeout diagnostics outside guest stderr. Exit 124 is also a valid
    # guest exit code, including on an otherwise silent input.
    monitor = shlex.quote(str(run / f"logs/{arch}-timeout"))
    redirect = shlex.quote('exec "$@" 2>"$0"')
    execution = (f'timeout --verbose --signal=TERM --kill-after=2s "$TIMEOUT_SECONDS" bash -c {redirect} {stderr} '
                 f'env -i {shlex.join(GUEST_ENV)} '
                 f'"$CHROOT" "$ROOTFS" {shlex.join(command)} < {stdin} > {stdout} 2> {monitor}{log_redirect}{flow_redirect}')
    execution += f'\nguest_status=$?\n{thread_export}cat {stdout}\ncat {stderr} >&2\ncat {monitor} >&2\n(exit "$guest_status")'
    return setup, cleanup, execution


def _observed_file(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except FileNotFoundError:
        return {"present": False, "bytes": 0, "sha256": None}
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 1024**2:
            raise ValueError("invalid or oversized cold replay output: " + path.name)
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"present": True, "bytes": info.st_size, "sha256": digest}


def snapshot_outputs(path, rootfs, names):
    if not names:
        return {}
    snapshot = json.loads(path.read_bytes())
    options = snapshot["options"]
    if (snapshot["observation_phase"] != "after_runtime" or snapshot["rootfs"] != str(rootfs.resolve())
            or not options["strict"] or not options["hash_regular_files"] or snapshot["errors"]):
        raise ValueError("incomplete post-run snapshot for cold replay outputs")
    skipped = {row["path"] for row in snapshot["skipped"]}
    files = {}
    for name in names:
        guest = "/" + name
        if guest in skipped:
            raise ValueError("cold replay output skipped by the snapshot: " + name)
        entry = snapshot["entries"].get(guest)
        if entry is None:
            files[name] = {"present": False, "bytes": 0, "sha256": None}
        else:
            if (entry["type"] != "file" or not 0 <= entry["size"] <= 1024**2
                    or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"] or "")):
                raise ValueError("invalid or oversized cold replay output: " + name)
            files[name] = {"present": True, "bytes": entry["size"], "sha256": entry["sha256"]}
    return files


def replay_result(rebuilt, observed, *, qemu_sha256, stdin_sha256, timed_out,
                  profile, completed):
    """Report one fresh execution without conflating plain and isolated runs."""
    replay = rebuilt["replay"]
    case = validate_cases([replay["case"]])[0]
    arch = rebuilt.get("architecture", "arm")
    if arch not in KINDS or profile not in ("plain_qemu", "isolated_qemu"):
        raise ValueError("unknown replay profile")
    identity = "binary_sha256" if rebuilt.get("source") == "original_elf" else "rebuilt_sha256"
    if any(not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value)
           for value in (qemu_sha256, stdin_sha256, rebuilt[identity])):
        raise ValueError("invalid replay identity")
    expected = replay["expected"]
    fields = {"returncode", "stdout_sha256", "stderr_sha256", "output_files"}
    if set(expected) != fields or set(observed) != fields:
        raise ValueError("incomplete replay observation")
    expected_stdin = hashlib.sha256(base64.b64decode(case["stdin_base64"], validate=True)).hexdigest()
    matched = (completed is True and timed_out is False and stdin_sha256 == expected_stdin
               and type(observed["returncode"]) is int and observed == expected)
    return {"schema_version": 1, "profile": profile, "architecture": arch, "argv0": replay.get("argv0"),
            "case_sha256": canonical_hash({"case": case, "argv0": replay.get("argv0")}),
            "matched": matched, "timed_out": timed_out, "case_id": case["id"], "observed": observed,
            "expected": expected, identity: rebuilt[identity],
            "qemu_sha256": qemu_sha256, "stdin_sha256": stdin_sha256}


def _coverage_context(binary, argv0, case, result):
    """Identify the guest launch and measurement window independently of the observed sets."""
    argv = [argv0, *case["argv"]]
    files = {path: hashlib.sha256(base64.b64decode(value, validate=True)).hexdigest()
             for path, value in case["files"].items()}
    coverage = result["coverage"]
    launch = {
        "schema_version": 1,
        "guest_binary": binary,
        "argv_bytes": [len(arg.encode("utf-8")) for arg in argv],
        "argv_sha256": canonical_hash({"argv": argv}),
        "environment": list(GUEST_ENV),
        "files_sha256": canonical_hash(files),
    }
    if "thread_policy" in coverage:
        launch["thread_policy"] = coverage["thread_policy"]
    launch["sha256"] = canonical_hash({
        **launch, "qemu_sha256": result["qemu_sha256"], "rebuilt_sha256": result["rebuilt_sha256"],
        "stdin_sha256": result["stdin_sha256"], "scope": coverage["scope"],
        "input_file": coverage.get("input_file"),
    })
    return launch


def observe(context, rebuilt, returncode):
    arch = rebuilt.get("architecture", "arm")
    if arch not in KINDS:
        raise ValueError("unsupported replay architecture")
    replay = rebuilt["replay"]
    case = validate_cases([replay["case"]])[0]
    observed = {"returncode": returncode}
    for channel in ("stdout", "stderr"):
        item = _observed_file(context.run_dir / "logs" / (arch + "-" + channel))
        if not item["present"]:
            raise ValueError("missing guest output: " + channel)
        observed[channel + "_sha256"] = item["sha256"]
    observed["output_files"] = snapshot_outputs(context.run_dir / "config/rootfs_after.json",
                                                context.execution_rootfs, case["output_files"])
    stdin_hash = _observed_file(context.run_dir / f"config/{arch}-stdin.bin")["sha256"]
    monitor = _observed_file(context.run_dir / f"logs/{arch}-timeout")
    if not monitor["present"]:
        raise ValueError("missing guest timeout monitor output")
    trace = (context.run_dir / "logs/qemu_strace.log").lstat()
    if not stat.S_ISREG(trace.st_mode) or (not trace.st_size and not context.execution_plan.arm_coverage):
        raise ValueError("missing guest syscall trace")
    timed_out = returncode in (124, 137) and bool(monitor["bytes"])
    result = replay_result(rebuilt, observed, qemu_sha256=context.execution_plan.qemu_host_sha256,
                           stdin_sha256=stdin_hash, timed_out=timed_out, profile="isolated_qemu",
                           completed=bool(trace.st_size) and not monitor["bytes"])
    result["syscall_trace_bytes"] = trace.st_size
    if context.execution_plan.arm_coverage:
        coverage = json.loads((context.run_dir / "config/arm_coverage.json").read_bytes())
        if timed_out or (coverage["status"] == "complete" and coverage["exit_code"] != returncode):
            selection = {key: coverage[key] for key in ("scope", "input_file", "thread_policy") if key in coverage}
            coverage = {**selection, "status": "incomplete", "reason": "timeout" if timed_out else "exit_mismatch"}
        result["coverage"] = coverage
        result["coverage_context"] = _coverage_context(context.guest_binary, replay["argv0"], case, result)
        if coverage["status"] == "complete":
            result["coverage_sets_sha256"] = canonical_hash({"blocks": coverage["blocks"], "edges": coverage["edges"]})
    return result
