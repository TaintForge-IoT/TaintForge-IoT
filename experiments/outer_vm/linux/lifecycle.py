"""Supervise the actual Linux VM controller and reap QEMU after controller loss."""
from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor
import ctypes
import json
import os
import re
import signal
import socket
from threading import Event, get_native_id
import time
import uuid

from scripts.check_outer_vm import (GUEST_TIMEOUT, Monitor, PR_GET_CHILD_SUBREAPER, PR_SET_CHILD_SUBREAPER,
                                   controller, die_with_parent, kill_if_alive, prctl, readable)
from taintforge_env.network_acceptance import require, write_json
from .output import LOG_LIMITS, OutputLimit, drain_streams

FAULTS = ("guest_timeout", "controller_loss", "supervisor_loss")
READY_SECONDS = 300


def fault_marker(row, data):
    marker = re.compile(rb"(?m)^TF-FAULT-READY " + row["case"].encode() + b" "
                        + row["nonce"].encode() + rb" ([0-9a-f-]{36})\r?$")
    match = marker.search(data)
    if not match:
        return False
    panic = b"Kernel panic - not syncing:" in data[match.end():]
    if row["case"] == "guest_timeout" and not panic:
        return False
    row.update(boot_id=str(uuid.UUID(match[1].decode())), kernel_panic_observed=panic)
    return True


def await_fault(row, console, vmfd):
    deadline = time.monotonic() + READY_SECONDS
    data = bytearray()
    while time.monotonic() < deadline:
        if console.is_file():
            with console.open("rb") as stream:
                stream.seek(len(data))
                chunk = stream.read(LOG_LIMITS["console.log"] + 1 - len(data))
            data.extend(chunk)
            require(len(data) <= LOG_LIMITS["console.log"], "fault boot exceeded the console limit")
            if chunk and fault_marker(row, data):
                require(not readable(vmfd, 0), "QEMU exited before fault injection")
                return
        require(not readable(vmfd, 0.1), "QEMU exited before the Linux fault marker")
    raise TimeoutError("guest fault readiness deadline expired")


def capture_logs(row, destination, vmfd, sources, stopped):
    try:
        with ExitStack() as stack:
            streams = []
            for name, sock in sources.items():
                log = stack.enter_context((destination / name).open("xb", buffering=0))
                streams.append((sock, name, LOG_LIMITS[name], log.write))
            drain_streams(streams, row["output_bytes"], stopped=stopped)
    except BaseException as exc:
        kill_if_alive(vmfd)
        if isinstance(exc, OutputLimit):
            exc.details["stage"] = "boot"
            row["output_limit"] = exc.details
        raise


def wait_for_log_thread(tid):
    # On CPython 3.12 the Python join can finish before Linux retires the
    # native task. The next boot forks a controller that calls preexec_fn.
    deadline = time.monotonic() + 2
    while os.path.exists(f"/proc/self/task/{tid}"):
        if time.monotonic() >= deadline:
            raise TimeoutError("log reader thread survived shutdown")
        time.sleep(.001)


def run_owned(row, destination, argv, drive, deadline, *, serial=False):
    previous = ctypes.c_int()
    prctl(PR_GET_CHILD_SUBREAPER, ctypes.byref(previous))
    prctl(PR_SET_CHILD_SUBREAPER, 1)
    try:
        with ExitStack() as stack:
            def pair(kind=socket.SOCK_STREAM):
                return tuple(stack.enter_context(sock) for sock in socket.socketpair(socket.AF_UNIX, kind))

            control = pair(socket.SOCK_SEQPACKET)
            qmp = pair()
            logs = {"qemu.stderr": pair()}
            if serial:
                logs["console.log"] = pair()
                serial_fd = logs["console.log"][1].fileno()
                argv = [*argv, "-chardev", f"socket,id=console,fd={serial_fd}"]
                write_json(destination / "qemu-command.json", argv)
            _run(row, destination, argv, drive, deadline, *control, *qmp, logs)
    finally:
        prctl(PR_SET_CHILD_SUBREAPER, previous.value)


def _run(row, destination, argv, drive, deadline, parent, child, qmp_host, qmp_guest, logs):
    supervisor = os.getpid()
    started = time.monotonic()
    owner = os.fork()
    if owner == 0:
        parent.close()
        qmp_host.close()
        try:
            for source, _ in logs.values():
                source.close()
            inherited = (logs["console.log"][1].fileno(),) if "console.log" in logs else ()
            os.setpgid(0, 0)
            die_with_parent(supervisor)
            os.chdir(destination)
            controller(child, argv, logs["qemu.stderr"][1], qmp_guest, pass_fds=inherited,
                       command_timeout=deadline + READY_SECONDS + 60)
        except BaseException as exc:
            try:
                child.send(str(exc).encode()[:1024])
            finally:
                os._exit(1)
        os._exit(0)
    child.close()
    qmp_guest.close()
    for _, writer in logs.values():
        writer.close()
    owner_reaped = False
    ownerfd = vmfd = None
    monitor = Monitor(qmp_host)
    reader = worker_tid = None
    stopped = Event()
    pool = ThreadPoolExecutor(max_workers=1)
    try:
        os.setpgid(owner, owner)
        ownerfd = os.pidfd_open(owner)
        parent.settimeout(20)
        qmp_host.settimeout(20)
        vm = int(parent.recv(1024))
        vmfd = os.pidfd_open(vm)
        row.update(controller_pid=owner, qemu_pid=vm)
        # Start only after the controller has forked and published QEMU's PID.
        sources = {name: pair[0] for name, pair in logs.items()}
        row["output_bytes"] = dict.fromkeys(sources, 0)
        worker_tid = pool.submit(get_native_id).result()
        reader = pool.submit(capture_logs, row, destination, vmfd, sources, stopped)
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
        # Both writers have exited. Drain queued bytes, including any last
        # byte over the limit, before accepting a clean shutdown.
        stopped.set()
        pool.shutdown()
        for fd in (vmfd, ownerfd):
            if fd is not None:
                os.close(fd)
        monitor.reader.close()
        row["elapsed_seconds"] = round(time.monotonic() - started, 2)
        if worker_tid is not None:
            wait_for_log_thread(worker_tid)
        if reader is not None:
            reader.result()
