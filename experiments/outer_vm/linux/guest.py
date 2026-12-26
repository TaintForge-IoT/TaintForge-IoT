"""systemd entry point for the fixed offline Linux acceptance jobs."""
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys
import traceback

from experiments.outer_vm.linux.output import FILE_LIMITS, LOG_LIMITS, TCP_STDOUT

PROJECT = Path("/opt/tf")
WORK = Path("/n")
RECEIPT = Path("/tf-result.json")


def read(path):
    return json.loads(path.read_bytes())


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def interfaces():
    return sorted(p.name for p in Path("/sys/class/net").iterdir())


def shared_mounts():
    mounts = Path("/proc/self/mountinfo").read_text().splitlines()
    types = {"9p", "virtiofs", "cifs", "nfs", "nfs4", "fuse.virtiofs"}
    return [line for line in mounts if line.split(" - ", 1)[1].split()[0] in types]


def wait_for_fault(result):
    with Path("/tf-fault.json").open("x") as stream:
        json.dump(result, stream)
    os.sync()
    with open("/dev/ttyS0", "wb", buffering=0) as serial:
        serial.write(f"\nTF-FAULT-READY {result['job']} {result['nonce']} {result['boot_id']}\n".encode())
        if result["job"] == "serial_limit":
            # The host must stop this boot while Linux is still running.
            chunk = b"x" * 4096
            for _ in range(LOG_LIMITS["console.log"] // len(chunk) + 1):
                serial.write(chunk)
    if result["job"] == "artifact_limit":
        return
    if result["job"] == "guest_timeout":
        if "panic=0" not in Path("/proc/cmdline").read_text().split():
            raise RuntimeError("fault fixture requires the no-reboot panic setting")
        Path("/proc/sysrq-trigger").write_text("c")
        raise RuntimeError("the guest kernel returned from SysRq crash")
    while True:
        signal.pause()


def pipeline(result):
    warm = Path("/opt/tf-warm/qemu-i386")
    result["built_warm_in_guest"] = not warm.is_file()
    if result["built_warm_in_guest"]:
        subprocess.run(["sh", PROJECT / "experiments/outer_vm/linux/build_pipeline.sh"], check=True)
    afl = Path("/usr/bin/afl-fuzz")
    result["runtime_sha256"] = {str(p): sha(p) for p in (warm, afl)}
    out = WORK / "p"
    argv = [sys.executable, "-B", "-m", "scripts.verify_afl_phase2_e2e", "--qemu", str(warm),
            "--afl-bin", str(afl.parent), "--out", str(out), "--seconds", "180", "--executions", "32"]
    result["command"] = argv
    result["returncode"] = subprocess.run(argv).returncode
    result["interfaces_after"] = interfaces()
    result["shared_mounts_after"] = shared_mounts()
    if result["returncode"]:
        tails = {}
        for name in ("mount-tests.log", "phase1-build.log", "pipeline.log", "campaign/afl.log",
                     "campaign/executor-error.log", "campaign/warm-session-result.json"):
            log = out / name
            if log.is_file():
                with log.open("rb") as stream:
                    stream.seek(max(log.stat().st_size - 4096, 0))
                    tails[name] = stream.read(4096).decode(errors="replace")
        result["log_tails"] = tails
        raise RuntimeError("three-phase acceptance: " + str(read(out / "acceptance.json").get("error")))


def execute(result):
    args = Path("/proc/cmdline").read_text().split()
    result.update(kernel=platform.release(), arch=platform.machine(),
                  boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                  nonce=next(word.removeprefix("tf_boot=") for word in
                             args if word.startswith("tf_boot=")),
                  job=next((x.removeprefix("tf_job=") for x in args if x.startswith("tf_job=")), "tcp"),
                  interfaces_before=interfaces(), shared_mounts_before=shared_mounts())
    if result["arch"] != "x86_64" or result["interfaces_before"] != ["lo"] or result["shared_mounts_before"]:
        raise ValueError("expected an x86-64 Linux guest with only loopback")
    # Exclusive creation detects earlier boots or stale acceptance output.
    WORK.mkdir()
    result["fresh_work_directory"] = True
    if result["job"] in ("guest_timeout", "controller_loss", "supervisor_loss", "serial_limit", "artifact_limit"):
        return wait_for_fault(result)
    if result["job"] == "pipeline":
        return pipeline(result)
    if result["job"] != "tcp":
        from experiments.outer_vm.linux.fork_case import FORK_JOBS, REBUILT_JOBS
        if result["job"] not in FORK_JOBS:
            raise ValueError(f"unknown fixed guest job {result['job']}")
    build = Path("/opt/tf-runtime")
    result["built_plugins_in_guest"] = not build.exists()
    if result["built_plugins_in_guest"]:
        subprocess.run(["sh", PROJECT / "experiments/outer_vm/linux/build_plugins.sh"], check=True)
    header = PROJECT / "experiments/execution_capsule_probe/vendor"
    phase1 = build / "libtaintforge_ir.so"
    observer = build / "observer/libnetwork_endpoint.so"
    qemu = Path("/usr/bin/qemu-i386")
    result["versions"] = {"python": platform.python_version()}
    for name in ("qemu-i386", "gcc", "as", "ld", "systemctl", "ip", "iptables"):
        result["versions"][name] = subprocess.check_output(
            [name, "-V" if name == "ip" else "--version"], text=True).splitlines()[0]
    result["runtime_sha256"] = {str(p): sha(p) for p in (qemu, phase1, observer)}
    result["runtime_metadata_sha256"] = {str(p): sha(p) for p in
        (header / "qemu-plugin.h", Path(str(phase1) + ".runtime.json"), Path(str(observer) + ".observer.json"))}
    if result["job"] != "tcp":
        from experiments.outer_vm.linux import fork_guest
        tracer = Path("/usr/bin/strace")
        result["runtime_sha256"][str(tracer)] = sha(tracer)
        if result["job"] in REBUILT_JOBS.values():
            result["runtime_sha256"]["/usr/bin/upx"] = sha(Path("/usr/bin/upx"))
        result["versions"]["strace"] = subprocess.check_output([tracer, "--version"], text=True).splitlines()[0]
        fork_guest.execute(result, PROJECT, WORK, qemu, phase1)
        result.update(interfaces_after=interfaces(), shared_mounts_after=shared_mounts())
        return
    dest = WORK / "net"
    argv = [sys.executable, "-B", "-m", "scripts.run_network_capsule_e2e", "--case", "tcp", "--tcp-port",
            "4444", "--qemu", str(qemu), "--plugin", str(phase1), "--observer", str(observer), "--out", str(dest)]
    result["command"] = argv
    result["returncode"] = subprocess.run(argv).returncode
    result["interfaces_after"] = interfaces()
    result["shared_mounts_after"] = shared_mounts()
    native = read(dest / "report.json")
    result["native"] = native
    if result["returncode"] != 0:
        raise RuntimeError(f"capsule/tcp exited {result['returncode']}: {native.get('cases') or native.get('error')}")
    result["fixture_build"] = read(dest / "tcp/input/build.json")
    run, = (dest / "tcp/pipeline/session/iterations").glob("*/run")
    result["inner_qemu_exit"] = read(run / "logs/capsule/supervisor.json")["qemu_exit"]
    with (run / "logs/runtime_stdout.log").open("rb") as stream:
        result["stdout_hex"] = stream.read(FILE_LIMITS[TCP_STDOUT] + 1).hex()
    result["fixture_sha256"] = sha(dest / "tcp/input/client.elf")


def main():
    result = {"status": "failed"}
    try:
        execute(result)
        result["status"] = "completed"
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        traceback.print_exc()
    # Host harvests the evidence from the private disk after waitpid.
    receipt = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if result.get("job") == "artifact_limit" and result["status"] == "completed":
        # A valid JSON prefix must still fail when an extra byte follows it.
        receipt = receipt.ljust(FILE_LIMITS[str(RECEIPT)] + 1)
    RECEIPT.write_text(receipt)
    return int(result["status"] != "completed")


if __name__ == "__main__":
    sys.exit(main())
