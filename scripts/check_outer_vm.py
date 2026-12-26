#!/usr/bin/env python3
"""Exercise a disposable full-system VM with the project's fixed BIOS disk fixture."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))
from taintforge_env.network_acceptance import require, write_json

BOOT_SHA = "2ae981b43e14dab062d2c5445feced44758e556d84e93e480b54a2d4206ad307"
MARKERS = b"TF3:CLEAN\nTF3:WRITE-READBACK\n"
START_SECONDS = 20
GUEST_TIMEOUT = 1
LIBC = ctypes.CDLL(None, use_errno=True)
PR_SET_PDEATHSIG, PR_SET_CHILD_SUBREAPER, PR_GET_CHILD_SUBREAPER = 1, 36, 37


def prctl(option, value):
    if LIBC.prctl(option, value, 0, 0, 0) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def die_with_parent(parent):
    prctl(PR_SET_PDEATHSIG, signal.SIGKILL)
    if os.getppid() != parent:
        os._exit(125)


def fixed_image(tmp):
    source = PROJECT / "experiments/outer_vm/probe.S"
    obj, elf, boot = tmp / "probe.o", tmp / "probe.elf", tmp / "boot.bin"
    subprocess.run(["as", "--32", "-o", obj, source], check=True, timeout=20)
    subprocess.run(["ld", "-m", "elf_i386", "--build-id=none", "-Ttext=0x7c00", "-e", "_start", "-o", elf, obj],
                   check=True, timeout=20)
    # Resolve the BIOS addresses before extracting the one section the guest boots.
    subprocess.run(["objcopy", "-O", "binary", "--only-section=.text", elf, boot], check=True, timeout=20)
    size = boot.stat().st_size
    require(size == 512, f"boot sector has {size} bytes, expected 512")
    data = boot.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    require(digest == BOOT_SHA, f"boot sector SHA-256 {digest}, expected {BOOT_SHA}")
    return data + bytes(1024 * 1024 - len(data))


def command(qemu, accel, private):
    # All paths visible to QEMU point into this one private directory or installed firmware.
    return [qemu, "-no-user-config", "-nodefaults", "-machine", "pc", "-accel", accel,
            "-smp", "1", "-m", "32M", "-display", "none", "-parallel", "none", "-serial", "none",
            "-nic", "none", "-no-reboot", "-S", "-boot", "order=c",
            "-drive", "if=ide,index=0,media=disk,format=raw,cache=writethrough,file=" + str(private / "disk.raw"),
            "-chardev", "file,id=mark,path=" + str(private / "guest.log"),
            "-device", "isa-debugcon,iobase=0xe9,chardev=mark",
            "-qmp", "stdio"]


def controller(channel, args, errors, qmp_endpoint, *, command_timeout=START_SECONDS + 5, pass_fds=()):
    """Own QEMU and enforce the deadline even if the guest stops responding."""
    owner = os.getpid()
    with subprocess.Popen(
        args, stdin=qmp_endpoint, stdout=qmp_endpoint, stderr=errors,
        preexec_fn=lambda: die_with_parent(owner), close_fds=True, pass_fds=pass_fds) as vm:
        qmp_endpoint.close()
        try:
            channel.send(str(vm.pid).encode())
            channel.settimeout(command_timeout)
            action = channel.recv(32)
            if action == b"deadline":
                try:
                    vm.wait(GUEST_TIMEOUT)
                except subprocess.TimeoutExpired:
                    vm.terminate()
                    channel.send(b"deadline_expired")
                else:
                    raise RuntimeError("guest exited before its deadline")
            elif action != b"finish":
                raise RuntimeError("test supervisor disconnected")
            escalated = False
            try:
                returncode = vm.wait(4)
            except subprocess.TimeoutExpired:
                if action != b"deadline":
                    raise
                vm.kill()
                escalated = True
                returncode = vm.wait(4)
            channel.send(json.dumps({"qemu_returncode": returncode, "escalated": escalated}).encode())
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait(4)


class Monitor:
    def __init__(self, sock):
        self.sock = sock
        self.reader = sock.makefile("rb")

    def message(self):
        line = self.reader.readline(2 * 1024 * 1024)
        if not line:
            raise EOFError("QEMU closed its monitor")
        return json.loads(line)

    def run(self, name, arguments=None):
        cmd = {"execute": name}
        if arguments is not None:
            cmd["arguments"] = arguments
        self.sock.sendall(json.dumps(cmd).encode() + b"\n")
        while True:
            message = self.message()
            if "event" not in message:
                require("return" in message, f"QMP {name}: {message}")
                return message["return"]


def inspect_machine(qmp, accel, disk, *, console_device="isa-debugcon"):
    enabled = qmp.run("query-kvm")["enabled"]
    require(enabled is (accel == "kvm"), "accelerator differs from request")
    drives = [b["inserted"] for b in qmp.run("query-block") if "inserted" in b]
    require(len(drives) == 1 and drives[0].get("drv") == "raw" and drives[0].get("ro") is False
            and drives[0].get("file") == str(disk) and not drives[0].get("backing_file"),
            "guest storage differs from the single private raw disk")
    network = qmp.run("human-monitor-command", {"command-line": "info network"})
    tree = qmp.run("human-monitor-command", {"command-line": "info qtree"})
    require(not network.strip(), "network backend present in offline VM")
    require(console_device in tree and not any(s in tree.lower() for s in
            ("virtio-9p", "vhost-user-fs", "virtio-fs", "ivshmem", "vfio", "usb-redir")), "unexpected shared device")
    return {"kvm_enabled": enabled, "attached_disks": 1, "network_backends": 0, "shared_filesystems": 0}


def kill_if_alive(fd):
    try:
        signal.pidfd_send_signal(fd, signal.SIGKILL)
    except ProcessLookupError:
        pass


def readable(fd, seconds):
    return bool(select.select([fd], [], [], max(0, seconds))[0])


def start_guest(private, accel, vmfd, qmp):
    deadline = time.monotonic() + START_SECONDS
    require("QMP" in qmp.message(), "missing QMP greeting; see scenario stderr")
    qmp.run("qmp_capabilities")
    observed = inspect_machine(qmp, accel, private / "disk.raw")
    qmp.run("cont")
    while time.monotonic() < deadline:
        guest = (private / "guest.log").read_bytes()
        require(b"ERROR" not in guest, "guest reported a dirty initial disk or failed I/O")
        if guest == MARKERS:
            return observed
        require(not readable(vmfd, 0.02), "guest exited before disk readback")
    raise TimeoutError("guest never confirmed a clean disk and successful write")


def scenario(name, qemu, accel, base, out):
    with tempfile.TemporaryDirectory(prefix="tf-outer-", dir="/tmp") as temp:
        private = Path(temp)
        disk = private / "disk.raw"
        disk.write_bytes(base)
        args = command(qemu, accel, private)
        parent_channel, child_channel = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        monitor_end, vm_end = socket.socketpair()
        outer = os.getpid()
        owner = os.fork()
        if owner == 0:
            parent_channel.close()
            monitor_end.close()
            try:
                die_with_parent(outer)
                with (out / (name + ".stderr")).open("xb") as log:
                    controller(child_channel, args, log, vm_end)
            except BaseException as exc:
                try:
                    child_channel.send(("error: " + str(exc)).encode()[:4096])
                finally:
                    os._exit(1)
            os._exit(0)
        child_channel.close()
        vm_end.close()
        monitor_end.settimeout(START_SECONDS)
        qmp = Monitor(monitor_end)
        ownerfd = os.pidfd_open(owner)
        vmfd = None
        vm = None
        reaped_owner = False
        try:
            parent_channel.settimeout(START_SECONDS)
            vm = int(parent_channel.recv(64))
            vmfd = os.pidfd_open(vm)
            observed = start_guest(private, accel, vmfd, qmp)
            require(not readable(vmfd, 0), "fixture stopped before the lifecycle check")
            if name == "controller_loss":
                signal.pidfd_send_signal(ownerfd, signal.SIGKILL)
            elif name == "guest_timeout":
                parent_channel.send(b"deadline")
                require(parent_channel.recv(256) == b"deadline_expired", "watchdog did not enforce the guest deadline")
            else:
                qmp.run("quit")
                parent_channel.send(b"finish")
            require(readable(ownerfd, 7), "controller did not stop")
            _, status = os.waitpid(owner, 0)
            reaped_owner = True
            require(readable(vmfd, 4), "QEMU survived its controller")
            if name == "controller_loss":
                _, vm_status = os.waitpid(vm, 0)
                vm_rc = os.waitstatus_to_exitcode(vm_status)
                require(os.waitstatus_to_exitcode(status) == vm_rc == -signal.SIGKILL,
                        "controller or adopted QEMU did not die from the injected loss")
            else:
                require(os.waitstatus_to_exitcode(status) == 0, "controller failed to reap QEMU")
                vm_rc = json.loads(parent_channel.recv(4096))["qemu_returncode"]
                require(vm_rc in ((0, -signal.SIGTERM) if name == "guest_timeout" else (0,)), "unexpected QEMU exit")
            changed = bytearray(base)
            changed[512:516] = b"TF3!"
            require(disk.read_bytes() == changed, "private disk write or sector contents differ")
            require((private / "guest.log").read_bytes() == MARKERS, "wrong guest observations")
        finally:
            qmp.reader.close()
            monitor_end.close()
            parent_channel.close()
            if not reaped_owner:
                kill_if_alive(ownerfd)
                os.waitpid(owner, 0)
            os.close(ownerfd)
            if vmfd is not None:
                try:
                    if not readable(vmfd, 2):
                        kill_if_alive(vmfd)
                    try:
                        os.waitpid(vm, 0)
                    except ChildProcessError:
                        pass
                finally:
                    os.close(vmfd)
    require(not private.exists(), "private VM working directory survived")
    return {"case": name, **observed, "controller_returncode": os.waitstatus_to_exitcode(status),
            "termination": {"guest_timeout": "deadline", "controller_loss": "controller_sigkill"}.get(name, "qmp_quit"),
            "guest_timeout_seconds": GUEST_TIMEOUT if name == "guest_timeout" else None,
            "guest_initial_sector_zero": True, "write_readback": True,
            "qemu_reaped": True, "private_disk_removed": True, "qemu_returncode": vm_rc}


def run(out, accel):
    require(accel in ("kvm", "tcg"), "unknown accelerator")
    out = Path(out).absolute()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    report = {"schema": 1, "profile": "outer-vm-fixed-disk-v1", "status": "blocked", "accelerator": accel,
              "kvm_fixture_verified": False, "hostile_sample_ready": False, "cases": []}
    old = ctypes.c_int()
    adopted = False
    try:
        if accel == "kvm":
            with open("/dev/kvm", "rb+", buffering=0):
                pass
        qemu = shutil.which("qemu-system-x86_64")
        require(qemu and all(shutil.which(tool) for tool in ("as", "ld", "objcopy")),
                "qemu-system-x86_64 and GNU as, ld and objcopy are required")
        require(sys.platform == "linux" and hasattr(os, "pidfd_open"), "Linux pidfds are required")
        os.close(os.pidfd_open(os.getpid()))
        report["qemu_version"] = subprocess.check_output([qemu, "--version"], text=True, timeout=5).splitlines()[0]
        report["status"] = "failed"
        prctl(PR_GET_CHILD_SUBREAPER, ctypes.byref(old))
        prctl(PR_SET_CHILD_SUBREAPER, 1)
        adopted = True
        with tempfile.TemporaryDirectory(prefix="tf-base-") as tmp:
            base = fixed_image(Path(tmp))
        report["base_sha256"] = hashlib.sha256(base).hexdigest()
        for name in ("normal", "guest_timeout", "controller_loss", "cold_restart"):
            report["stage"] = name
            write_json(out / "report.json", report)
            row = scenario(name, qemu, accel, base, out)
            report["cases"].append(row)
        report.update(status="passed_kvm_fixture" if accel == "kvm" else "passed_tcg_fixture",
                      kvm_fixture_verified=(accel == "kvm"), stage="completed")
    except (OSError, RuntimeError, ValueError, KeyError, EOFError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
    finally:
        if adopted:
            prctl(PR_SET_CHILD_SUBREAPER, old.value)
        write_json(out / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--accel", choices=("kvm", "tcg"), default="kvm")
    args = parser.parse_args()
    try:
        report = run(args.out, args.accel)
    except (OSError, ValueError) as exc:
        parser.exit(1, str(exc) + "\n")
    print(json.dumps(report, indent=2))
    return 0 if report["status"].startswith("passed_") else 2 if report["status"] == "blocked" else 1


if __name__ == "__main__":
    raise SystemExit(main())
