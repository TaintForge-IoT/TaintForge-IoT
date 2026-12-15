"""Fresh ARM32 execution of a case verified by the unpacker, inside Phase 2."""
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
TARGET = {"schema_version": 1, "goal_id": "arm_cold_replay", "description": "Reproduce the verified ARM unpack case",
          "mode": "all", "rules": [{"id": "matched", "type": "json_field_equals", "source": "execution",
                                    "field": "arm_cold.matched", "equals": True}]}


def build_bundle(directory, selected):
    if selected is None:
        selected = shutil.which("qemu-arm") or shutil.which("qemu-arm-static")
    if not selected:
        raise ValueError("select qemu-arm or qemu-arm-static with --qemu")
    qemu = Path(shutil.which(str(selected)) or selected).expanduser().resolve(strict=True)
    if qemu.name not in ("qemu-arm", "qemu-arm-static") or not os.access(qemu, os.X_OK):
        raise ValueError("the ARM cold profile requires an executable qemu-arm or qemu-arm-static")
    directory.mkdir(parents=True)
    host = canonical_arch(platform.machine())
    target = inspect_elf_target(qemu)
    if target.arch != host:
        raise ValueError("ARM emulator must be an executable for the analysis host")
    try:
        help_result = subprocess.run([qemu, "-help"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
    except subprocess.TimeoutExpired as exc:
        raise ValueError("timed out identifying the ARM emulator") from exc
    if help_result.returncode or b"Linux CPU emulator (compiled for arm emulation)" not in help_result.stdout.splitlines():
        raise ValueError("selected QEMU does not identify itself as the ARM Linux user emulator")
    runtime = provision_guest(qemu, directory, sysroot=Path("/"), binary_guest_path="/" + QEMU)
    if runtime["target"]["sha256"] != target.sha256:
        raise ValueError("ARM emulator changed during preparation")
    loader = runtime["target"]["interpreter"]
    if loader and "ld-linux" not in PurePosixPath(loader).name:
        raise ValueError("dynamic ARM emulator requires a glibc host loader")
    files = []
    for row in runtime["files"]:
        path = row["guest_path"].lstrip("/")
        files.append({"path": path, "sha256": row["sha256"], "size": (directory / path).stat().st_size})
    manifest = {"schema_version": 1, "kind": KIND, "host_arch": host, "target_arch": "arm",
                "qemu": QEMU, "loader": loader, "library_path": runtime["library_path"],
                "files": sorted(files, key=lambda row: row["path"])}
    manifest["bundle_sha256"] = canonical_hash(manifest)
    write_json(directory / "bundle.json", manifest)
    return verify_bundle(directory, manifest["bundle_sha256"])


def verify_bundle(directory, expected):
    manifest, names = verified_inventory(directory, expected, KIND)
    loader = manifest.get("loader")
    if (manifest.get("qemu") != QEMU or QEMU not in names or manifest.get("target_arch") != "arm"
            or loader != inspect_elf_target(directory / QEMU).interpreter
            or (loader and guest_path(loader).lstrip("/") not in names)):
        raise ValueError("invalid ARM emulator bundle")
    libraries = manifest.get("library_path")
    if not isinstance(libraries, list) or any(":" in path or guest_path(path) != path for path in libraries):
        raise ValueError("invalid ARM emulator library search path")
    return manifest


def seed_files(rootfs, case):
    for name in set(case["files"]) | set(case["output_files"]):
        if (rootfs / name).exists() or (rootfs / name).is_symlink():
            raise ValueError(f"ARM replay filename collides with the prepared rootfs: {name}")
    for name, encoded in case["files"].items():
        with (rootfs / name).open("xb") as stream:
            stream.write(base64.b64decode(encoded, validate=True))


def sandbox_fragments(context, temporary):
    config = temporary / "config"
    bundle = config / "arm_runtime"
    plan = context.execution_plan
    shutil.copytree(plan.analyzer_bundle_path, bundle, symlinks=True)
    manifest = verify_bundle(bundle, plan.analyzer_bundle_sha256)
    replay = json.loads(context.template_runtime_path.read_bytes())["rebuilt_input"]["replay"]
    case = validate_cases([replay["case"]])[0]
    (config / "arm-stdin.bin").write_bytes(base64.b64decode(case["stdin_base64"], validate=True))
    mount = shlex.quote(str(context.execution_rootfs / GUEST_TOOL_DIR.lstrip("/")))
    run = context.run_dir
    source = shlex.quote(str(run / "config/arm_runtime"))
    setup = f'mkdir -m 0700 {mount}\nmount --bind {source} {mount}\nmount -o remount,bind,ro,nosuid,nodev {mount}'
    cleanup = f'umount -l {mount} >/dev/null 2>&1 || true\nrmdir {mount} >/dev/null 2>&1 || true'
    command = []
    if manifest["loader"]:
        libraries = ":".join(GUEST_TOOL_DIR + path for path in manifest["library_path"])
        command.extend([GUEST_TOOL_DIR + manifest["loader"], "--inhibit-cache", "--library-path", libraries])
    command.append(GUEST_TOOL_DIR + "/" + QEMU)
    if plan.arm_coverage:
        command.extend(["-d", "exec,nochain"])
    command.extend(["-strace", "-D", "/proc/self/fd/3",
                    "-0", replay["argv0"], context.guest_binary, *case["argv"]])
    stdin = shlex.quote(str(run / "config/arm-stdin.bin"))
    trace = shlex.quote(str(run / "logs" / ("arm-trace.fifo" if plan.arm_coverage else "qemu_strace.log")))
    stdout = shlex.quote(str(run / "logs/arm-stdout"))
    stderr = shlex.quote(str(run / "logs/arm-stderr"))
    # Keep timeout diagnostics outside guest stderr. Exit 124 is also a valid
    # guest exit code, including on an otherwise silent input.
    monitor = shlex.quote(str(run / "logs/arm-timeout"))
    redirect = shlex.quote('exec "$@" 2>"$0"')
    execution = (f'timeout --verbose --signal=TERM --kill-after=2s "$TIMEOUT_SECONDS" bash -c {redirect} {stderr} '
                 f'env -i {shlex.join(GUEST_ENV)} '
                 f'"$CHROOT" "$ROOTFS" {shlex.join(command)} < {stdin} > {stdout} 2> {monitor} 3> {trace}')
    execution += f'\narm_status=$?\ncat {stdout}\ncat {stderr} >&2\ncat {monitor} >&2\n(exit "$arm_status")'
    return setup, cleanup, execution


def _observed_file(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except FileNotFoundError:
        return {"present": False, "bytes": 0, "sha256": None}
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 1024**2:
            raise ValueError("invalid or oversized ARM replay output: " + path.name)
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"present": True, "bytes": info.st_size, "sha256": digest}


def snapshot_outputs(path, rootfs, names):
    if not names:
        return {}
    snapshot = json.loads(path.read_bytes())
    options = snapshot["options"]
    if (snapshot["observation_phase"] != "after_runtime" or snapshot["rootfs"] != str(rootfs.resolve())
            or not options["strict"] or not options["hash_regular_files"] or snapshot["errors"]):
        raise ValueError("incomplete post-run snapshot for ARM replay outputs")
    skipped = {row["path"] for row in snapshot["skipped"]}
    files = {}
    for name in names:
        guest = "/" + name
        if guest in skipped:
            raise ValueError("ARM replay output skipped by the snapshot: " + name)
        entry = snapshot["entries"].get(guest)
        if entry is None:
            files[name] = {"present": False, "bytes": 0, "sha256": None}
        else:
            if (entry["type"] != "file" or not 0 <= entry["size"] <= 1024**2
                    or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"] or "")):
                raise ValueError("invalid or oversized ARM replay output: " + name)
            files[name] = {"present": True, "bytes": entry["size"], "sha256": entry["sha256"]}
    return files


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
    launch["sha256"] = canonical_hash({
        **launch, "qemu_sha256": result["qemu_sha256"], "rebuilt_sha256": result["rebuilt_sha256"],
        "stdin_sha256": result["stdin_sha256"], "scope": coverage["scope"],
        "input_file": coverage.get("input_file"),
    })
    return launch


def observe(context, rebuilt, returncode):
    replay = rebuilt["replay"]
    case = validate_cases([replay["case"]])[0]
    observed = {"returncode": returncode}
    for channel in ("stdout", "stderr"):
        item = _observed_file(context.run_dir / "logs" / ("arm-" + channel))
        if not item["present"]:
            raise ValueError("missing ARM guest output: " + channel)
        observed[channel + "_sha256"] = item["sha256"]
    observed["output_files"] = snapshot_outputs(context.run_dir / "config/rootfs_after.json",
                                                context.execution_rootfs, case["output_files"])
    stdin_hash = _observed_file(context.run_dir / "config/arm-stdin.bin")["sha256"]
    expected_stdin = hashlib.sha256(base64.b64decode(case["stdin_base64"], validate=True)).hexdigest()
    monitor = _observed_file(context.run_dir / "logs/arm-timeout")
    if not monitor["present"]:
        raise ValueError("missing ARM timeout monitor output")
    trace = (context.run_dir / "logs/qemu_strace.log").lstat()
    if not stat.S_ISREG(trace.st_mode) or (not trace.st_size and not context.execution_plan.arm_coverage):
        raise ValueError("missing ARM guest syscall trace")
    timed_out = returncode in (124, 137) and bool(monitor["bytes"])
    result = {"matched": bool(trace.st_size) and not monitor["bytes"] and observed == replay["expected"] and stdin_hash == expected_stdin,
            "timed_out": timed_out, "case_id": case["id"], "observed": observed,
            "expected": replay["expected"], "rebuilt_sha256": rebuilt["rebuilt_sha256"],
            "qemu_sha256": context.execution_plan.qemu_host_sha256,
            "stdin_sha256": stdin_hash, "syscall_trace_bytes": trace.st_size}
    if context.execution_plan.arm_coverage:
        coverage = json.loads((context.run_dir / "config/arm_coverage.json").read_bytes())
        if timed_out or (coverage["status"] == "complete" and coverage["exit_code"] != returncode):
            selection = {key: coverage[key] for key in ("scope", "input_file") if key in coverage}
            coverage = {**selection, "status": "incomplete", "reason": "timeout" if timed_out else "exit_mismatch"}
        result["coverage"] = coverage
        result["coverage_context"] = _coverage_context(context.guest_binary, replay["argv0"], case, result)
        if coverage["status"] == "complete":
            result["coverage_sets_sha256"] = canonical_hash({"blocks": coverage["blocks"], "edges": coverage["edges"]})
    return result
