"""Supervise the actual Linux VM controller and reap QEMU after controller loss."""
from contextlib import ExitStack
import ctypes
import json
import os
import re
import signal
import socket
import time
import uuid

from scripts.check_outer_vm import (GUEST_TIMEOUT, Monitor, PR_GET_CHILD_SUBREAPER, PR_SET_CHILD_SUBREAPER,
                                   controller, die_with_parent, prctl, readable)
from taintforge_env.network_acceptance import require

FAULTS = ("guest_timeout", "controller_loss", "supervisor_loss")
READY_SECONDS = 300


def await_fault(row, console, vmfd):
    marker = re.compile(rb"(?m)^TF-FAULT-READY " + row["case"].encode() + b" "
                        + row["nonce"].encode() + rb" ([0-9a-f-]{36})\r?$")
    deadline = time.monotonic() + READY_SECONDS
    data = b""
    while time.monotonic() < deadline:
        if console.is_file():
            with console.open("rb") as stream:
                stream.seek(len(data))
                data += stream.read(1024 * 1024)
            require(len(data) <= 2 * 1024 * 1024, "fault boot exceeded the console limit")
            match = marker.search(data)
            if match:
                panic = b"Kernel panic - not syncing:" in data[match.end():]
                if row["case"] != "guest_timeout" or panic:
                    require(not readable(vmfd, 0), "QEMU exited before fault injection")
                    row.update(boot_id=str(uuid.UUID(match[1].decode())), kernel_panic_observed=panic)
                    return
        require(not readable(vmfd, 0.1), "QEMU exited before the Linux fault marker")
    raise TimeoutError("guest fault readiness deadline expired")


def run_owned(row, destination, argv, drive, deadline):
    previous = ctypes.c_int()
    prctl(PR_GET_CHILD_SUBREAPER, ctypes.byref(previous))
    prctl(PR_SET_CHILD_SUBREAPER, 1)
    try:
        with ExitStack() as stack:
            ends = (*socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET), *socket.socketpair())
            for sock in ends:
                stack.enter_context(sock)
            _run(row, destination, argv, drive, deadline, *ends)
    finally:
        prctl(PR_SET_CHILD_SUBREAPER, previous.value)


def _run(row, destination, argv, drive, deadline, parent, child, qmp_host, qmp_guest):
    supervisor = os.getpid()
    started = time.monotonic()
    owner = os.fork()
    if owner == 0:
        parent.close()
        qmp_host.close()
        try:
            os.setpgid(0, 0)
            die_with_parent(supervisor)
            os.chdir(destination)
            controller(child, argv, destination / "qemu.stderr", qmp_guest,
                       command_timeout=deadline + READY_SECONDS + 60)
        except BaseException as exc:
            try:
                child.send(str(exc).encode()[:1024])
            finally:
                os._exit(1)
        os._exit(0)
    child.close()
    qmp_guest.close()
    owner_reaped = False
    ownerfd = vmfd = None
    monitor = Monitor(qmp_host)
    try:
        os.setpgid(owner, owner)
        ownerfd = os.pidfd_open(owner)
        parent.settimeout(20)
        qmp_host.settimeout(20)
        vm = int(parent.recv(1024))
        vmfd = os.pidfd_open(vm)
        row.update(controller_pid=owner, qemu_pid=vm)
        action = drive(monitor, vmfd)
        if action == "controller_loss":
            signal.pidfd_send_signal(ownerfd, signal.SIGKILL)
        else:
            before = time.monotonic()
            parent.send(action.encode())
            if action == "deadline":
                require(parent.recv(256) == b"deadline_expired", "controller did not enforce the deadline")
                row.update(watchdog_expired=True, watchdog_seconds=GUEST_TIMEOUT,
                           watchdog_elapsed_seconds=round(time.monotonic() - before, 3))
        require(readable(ownerfd, 12), "controller survived the shutdown request")
        _, status = os.waitpid(owner, 0)
        owner_reaped = True
        row["controller_returncode"] = os.waitstatus_to_exitcode(status)
        require(readable(vmfd, 5), "QEMU survived its controller")
        if action == "controller_loss":
            _, status = os.waitpid(vm, 0)
            row.update(qemu_returncode=os.waitstatus_to_exitcode(status), qemu_reaped=True,
                       reaped_by="supervisor")
            require(row["controller_returncode"] == row["qemu_returncode"] == -signal.SIGKILL,
                    "controller loss did not kill the adopted QEMU")
        else:
            require(row["controller_returncode"] == 0, "controller failed to reap QEMU")
            receipt = json.loads(parent.recv(4096))
            row.update(qemu_returncode=receipt["qemu_returncode"], qemu_reaped=True,
                       reaped_by="controller", escalated=receipt["escalated"])
            if action == "deadline":
                acceptable = (-signal.SIGKILL,) if receipt["escalated"] else (0, -signal.SIGTERM)
                require(row["qemu_returncode"] in acceptable, "unexpected watchdog termination")
                require(row["case"] == "guest_timeout", "Linux guest exceeded its execution deadline")
            else:
                while True:
                    try:
                        message = monitor.message()
                    except EOFError:
                        break
                    if message.get("event") == "SHUTDOWN":
                        row["shutdown"] = message["data"]
                require(row["qemu_returncode"] == 0 and row.get("shutdown") == {
                    "guest": True, "reason": "guest-shutdown"}, "missing clean guest poweroff")
    finally:
        # Drain only the controller's private process group, including an orphan
        # that died before the controller could publish its PID.
        if not owner_reaped or not row.get("qemu_reaped"):
            try:
                os.killpg(owner, signal.SIGKILL)
            except ProcessLookupError:
                if not owner_reaped:
                    try:
                        os.kill(owner, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            if not owner_reaped:
                os.waitpid(owner, 0)
            while True:
                try:
                    pid, status = os.waitpid(-owner, 0)
                    if pid == row.get("qemu_pid"):
                        row.update(qemu_reaped=True, qemu_returncode=os.waitstatus_to_exitcode(status),
                                   reaped_by="supervisor_cleanup")
                except ChildProcessError:
                    break
        for fd in (vmfd, ownerfd):
            if fd is not None:
                os.close(fd)
        monitor.reader.close()
        row["elapsed_seconds"] = round(time.monotonic() - started, 2)
