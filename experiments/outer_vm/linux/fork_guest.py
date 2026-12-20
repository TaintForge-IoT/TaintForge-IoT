"""Guest entry point for the two fixed offline fork/file integration checks."""
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys

from .fork_case import (CASE, CONFIG, CONFIG_PATH, ELF_SHA256, JOBS, PACKED_SHA256,
                        PROBE_CASE, PROBE_ELF_SHA256, REBUILT_JOBS, digest)


def build_fixture(source, directory, writer, *, archive_probe=False):
    binary = directory / (writer + ".elf")
    obj = directory / "fixture.o"
    flags = ["--defsym", "PARENT_OUTPUT=1"] if writer == "parent" else []
    if archive_probe:
        flags.extend(["--defsym", "ARCHIVE_PROBE=1"])
    subprocess.run(["as", "--32", "-mx86-used-note=no", *flags, "-o", obj, source], check=True)
    subprocess.run(["ld", "-m", "elf_i386", "-static", "-s", "--build-id=none",
                    "-z", "max-page-size=0x1000", "-o", binary, obj], check=True)
    expected = PROBE_ELF_SHA256 if archive_probe else ELF_SHA256
    if digest(binary.read_bytes()) != expected[writer]:
        raise ValueError(f"unexpected {writer}-writer ELF")
    return binary


def build_archive(source, directory, writer, qemu, plugin):
    from unpacker import unpack

    plain = build_fixture(source, directory, writer, archive_probe=True)
    packed = directory / (writer + ".upx")
    subprocess.run(["upx", "--best", "--no-progress", "-o", packed, plain], check=True)
    if digest(packed.read_bytes()) != PACKED_SHA256[writer]:
        raise ValueError(f"unexpected UPX-packed {writer} fixture")
    plain.unlink()
    archive = directory / ("unpack-" + writer)
    unpack.unpack_sample(packed, archive, qemu=qemu, plugin=plugin, cases=[PROBE_CASE])
    return archive


def reject_changed_image(commands, work, archive, options):
    bad = work / "damaged"
    shutil.copytree(archive, bad)
    image = bad / "rebuilt.elf"
    data = image.read_bytes()
    image.chmod(0o600)
    image.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    out = work / "rejected"
    with (work / "rejection.log").open("w") as log:
        result = subprocess.run([*commands, "run", "--rebuilt-from", bad, "--out", out, *options],
                                stdout=log, stderr=subprocess.STDOUT)
    if result.returncode != 1 or out.exists():
        raise ValueError("the damaged image was not rejected before publication")
    return result.returncode


def resume_without_terminal(out):
    # The control removes one known observation only in its own second attempt.
    from scripts import run_unified_pipeline as unified
    from taintforge_env.prebuilt_runner import PrebuiltRootfsRunner

    class MissingTerminal(PrebuiltRootfsRunner):
        def _save_execution(self, context, guest_exit_code):
            if context.iteration.index != 1:
                raise ValueError("terminal-loss control requires the second attempt")
            logs = context.run_dir / "logs"
            events = (json.loads(row) for row in (logs / "phase1/child/events.jsonl").read_bytes().splitlines())
            fork, = (event["data"] for event in events if event["event_type"] == "process_fork_child")
            pid = fork["child_pid"]
            if type(pid) is not int or pid <= 0:
                raise ValueError("invalid control child PID")
            trace = logs / f"fork/native.{pid}"
            raw = trace.read_bytes()
            terminal = b"+++ exited with 0 +++\n"
            if not raw.endswith(terminal):
                raise ValueError("missing the real child exit in the terminal-loss control")
            (out / "intact-child.trace").write_bytes(raw)
            trace.write_bytes(raw[:-len(terminal)])
            return super()._save_execution(context, guest_exit_code)

    launch = json.loads((out / "unified_launch.json").read_bytes())
    _, status = unified.run_session(out, launch, max_steps=1, runner_factory=MissingTerminal)
    return status


def check_namespaces(report):
    namespaces = {a["process_family"]["pid_namespace"] for a in report["fork_file_attempts"]}
    for entry in Path("/proc").glob("[0-9]*/ns/pid"):
        try:
            if os.readlink(entry) in namespaces:
                raise RuntimeError(f"surviving process in a completed attempt namespace: {entry}")
        except FileNotFoundError:
            pass
    return sorted(namespaces)


def execute(result, project, work, qemu, plugin):
    if not re.fullmatch(r"[a-f0-9]{32}", result["nonce"]):
        raise ValueError("invalid boot nonce")
    work = work / result["nonce"]
    work.mkdir()
    source = project / "tests/phase2_fork_file.S"
    case = work / "case.json"
    case.write_text(json.dumps(CASE))
    config = work / "supplied.conf"
    config.write_bytes(CONFIG)
    rebuilt = result["job"] in REBUILT_JOBS.values()
    parent_control = result["job"] in (JOBS["first"], REBUILT_JOBS["first"])
    commands = [sys.executable, "-B", "-m", "scripts.run_unified_pipeline"]
    options = ["--qemu", str(qemu), "--plugin", str(plugin), "--network", "none", "--fork-case", str(case),
               "--repair-file", f"{CONFIG_PATH}={config}", "--timeout", "60", "--max-iterations", "2", "--max-steps", "1"]
    inputs = {}
    for writer in (("child", "parent") if parent_control else ("child",)):
        inputs[writer] = (build_archive(source, work, writer, qemu, plugin) if rebuilt else
                          build_fixture(source, work, writer))
    checks = result["checks"] = {}
    if rebuilt:
        checks["damaged_exit"] = reject_changed_image(commands, work, inputs["child"], options)
    for name in ("positive", "control"):
        out = work / name
        selected = inputs["parent" if name == "control" and parent_control else "child"]
        args = ["run", "--rebuilt-from" if rebuilt else "--binary", str(selected), "--out", str(out), *options]
        # The unified reports and raw evidence are on the disk. Keep the serial console small.
        with (work / f"{name}.log").open("w") as log:
            first = subprocess.run([*commands, *args], stdout=log, stderr=subprocess.STDOUT).returncode
            if first:
                raise RuntimeError(f"{name} run exited {first}: {(work / (name + '.log')).read_text()[-1500:]}")
            report = out / "unified_report.json"
            shutil.copyfile(report, out / "paused.json")
            paused = json.loads(report.read_bytes())
            if paused["outcome"] != "paused" or len(paused["fork_file_attempts"]) != 1:
                raise ValueError(f"{name} failed to pause after observing the missing file: {paused.get('stop_reason')}")
            cleared_first = check_namespaces(paused)
            directory = out / "session/iterations/0000"
            pinned = [directory / "execution_attempt.json", directory / "artifacts/repair_plan.json",
                      directory / "run/config/prebuilt_execution.json",
                      directory / "run/logs/phase1/events.jsonl", directory / "run/logs/phase1/child/events.jsonl"]
            roles = paused["fork_file_attempts"][0]["process_family"]["processes"]
            for role in ("parent", "child"):
                pid = roles[role]["pid"]
                if type(pid) is not int or pid <= 0:
                    raise ValueError(f"invalid {role} PID after pause")
                pinned.append(directory / f"run/logs/fork/native.{pid}")
            hashes = {str(p.relative_to(directory)): digest(p.read_bytes()) for p in pinned}
            (out / "first-sha256.json").write_text(json.dumps(hashes))
            lost = name == "control" and not parent_control
            if lost:
                final = resume_without_terminal(out)
            else:
                final = subprocess.run([*commands, "resume", "--out", str(out), "--max-steps", "1"],
                                       stdout=log, stderr=subprocess.STDOUT).returncode
            if final != int(lost):
                raise RuntimeError(f"{name} resume exited {final}: {report.read_text()[-1500:]}")
            checks[name] = {"run_exit": first, "resume_exit": final,
                            "cleared_after_pause": cleared_first,
                            "cleared_pid_namespaces": check_namespaces(json.loads(report.read_bytes()))}
