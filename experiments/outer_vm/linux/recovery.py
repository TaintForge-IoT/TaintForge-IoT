"""Own a single outer VM run across the loss of its supervisor or its CLI."""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import stat
import time
import uuid

from scripts.check_outer_vm import PR_SET_CHILD_SUBREAPER, die_with_parent, kill_if_alive, prctl, readable
from taintforge_env.network_acceptance import require, write_json

JOURNAL = "outer-run.json"
SCHEMA = "outer-linux-recovery-v1"
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")


@contextmanager
def locked(out):
    fd = os.open(out, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
                "expected a private, owned outer VM result directory")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError("this outer VM run is active") from exc
        yield fd
    finally:
        # The guardian inherits this open file description. Closing the caller's
        # copy must not explicitly unlock the guardian's lease.
        os.close(fd)


def read_record(directory, name):
    fd = os.open(directory / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd) as src:
        require(stat.S_ISREG(os.fstat(fd).st_mode), "expected a regular host record")
        value = json.load(src)
    require(isinstance(value, dict), "invalid host record")
    return value


def save(fd, name, data):
    write_json(Path(f"/proc/self/fd/{fd}") / name, data)
    os.fsync(fd)


def identity(fd):
    info = os.fstat(fd)
    return [info.st_dev, info.st_ino]


def remove_workspace(fd, name):
    require(shutil.rmtree.avoids_symlink_attacks, "fd-based tree removal required")
    try:
        shutil.rmtree(name, dir_fd=fd)
    except PermissionError:
        # A stopped package extraction can leave read-only staging directories.
        # Pin each directory before changing its mode. Skip links to other trees.
        for _, children, _, parent in os.fwalk(name, dir_fd=fd, follow_symlinks=False):
            os.fchmod(parent, 0o700)
            for entry in children:
                try:
                    child = os.open(entry, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_PATH, dir_fd=parent)
                except NotADirectoryError:
                    continue
                try:
                    os.chmod(f"/proc/self/fd/{child}", 0o700)
                finally:
                    os.close(child)
        shutil.rmtree(name, dir_fd=fd)


def checked_result(result, run_id):
    require(isinstance(result, dict) and result.get("run_id") == run_id
            and isinstance(result.get("runs"), list) and all(isinstance(row, dict) for row in result["runs"]),
            "report belongs to a different run")
    return result


def save_active(fd, journal):
    journal.pop("result", None)
    journal.pop("process_exit", None)
    journal["state"] = "active"
    save(fd, JOURNAL, journal)


def save_drained(fd, journal, result):
    journal.update(state="drained", result=result)
    journal.pop("process_exit", None)
    save(fd, JOURNAL, journal)


def unverified_result(root, journal, error):
    """Keep host observations when the final workload receipt is unavailable."""
    run_id = journal["run_id"]
    result = checked_result(journal["result"], run_id)
    observed = journal["process_exit"]
    require(isinstance(observed, dict) and observed.get("descendants_reaped") is True
            and type(observed.get("supervisor_returncode")) is int
            and isinstance(observed.get("forced_descendants"), list), "incomplete process exit record")
    try:
        checkpoint = read_record(root, "report.json")
    except (OSError, ValueError):
        pass  # The journal has the initial report for this run.
    else:
        result = checked_result(checkpoint, run_id)
    set_outcome(result, "failed", "result_unavailable")
    result.update(supervisor_returncode=observed["supervisor_returncode"], descendants_reaped=True,
                  forced_descendants=observed["forced_descendants"])
    if error:
        result["error"] = error
    return result


def finish(fd, journal, *, receipt_error=None):
    root = Path(f"/proc/self/fd/{fd}")
    run_id = journal["run_id"]
    require(journal["schema"] == SCHEMA and journal["directory"] == identity(fd)
            and isinstance(run_id, str) and uuid.UUID(run_id).hex == run_id,
            "journal belongs to a different run")
    boot_id = journal["host_boot_id"]
    require(isinstance(boot_id, str) and str(uuid.UUID(boot_id)) == boot_id, "invalid registered host boot ID")
    work = "image-" + run_id
    if journal["state"] == "reaped":
        save_drained(fd, journal, unverified_result(root, journal, receipt_error))
    state = journal["state"]
    result = journal["result"] if state == "drained" else read_record(root, "report.json")
    checked_result(result, run_id)
    if state == "finished":
        require(result.get("workspace_removed") is True and not os.path.lexists(root / work),
                "work directory reappeared or final report is incomplete")
        return result
    if state != "drained":
        require(state == "registered" or (state == "active" and boot_id != BOOT_ID.read_text().strip()),
                "no proof that this run's descendants have exited; retained its workspace")
        interrupt(result, "interrupted_before_start" if state == "registered" else "host_restarted")
        save_drained(fd, journal, result)
    # This is the only recursive deletion in recovery. The name is derived
    # from the registered UUID, under the locked, inode-bound result directory.
    if os.path.lexists(root / work):
        remove_workspace(fd, work)
    require(not os.path.lexists(root / work), "private workspace survived cleanup")
    result["workspace_removed"] = True
    for row in result["runs"]:
        if row.get("disk_created") and (row.get("status") == "interrupted"
                                        or row.get("reason") == "result_unavailable"):
            row.update(private_disk_removed=True, disk_directory_removed=True)
    save(fd, "report.json", result)
    journal.pop("result", None)
    journal["state"] = "finished"
    save(fd, JOURNAL, journal)
    return result


def recover(out):
    with locked(out) as fd:
        root = Path(f"/proc/self/fd/{fd}")
        return finish(fd, read_record(root, JOURNAL))


def set_outcome(report, status, reason):
    report.update(status=status, reason=reason, kvm_verified=False)
    for row in report["runs"]:
        if row.get("status") == "running":
            row.update(status=status, reason=reason)


def interrupt(report, reason):
    set_outcome(report, "interrupted", reason)


def fork_with_channel(kind):
    parent, child = socket.socketpair(socket.AF_UNIX, kind)
    try:
        pid = os.fork()
    except BaseException:
        parent.close()
        child.close()
        raise
    return pid, parent, child


def failed_start(fd, journal, report, reason, exc):
    set_outcome(report, "failed", reason)
    report["error"] = f"{type(exc).__name__}: {exc}"
    save_drained(fd, journal, report)
    return finish(fd, journal)


def kill_children():
    # Only this single-threaded subreaper calls waitpid on its adopted children.
    # An unreaped direct child's PID cannot be reused between the PPid check
    # and pidfd_open. No signal is ever sent to a PID taken from a journal.
    killed = []
    for proc in Path("/proc").iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            fields = (proc / "stat").read_text(errors="replace").rsplit(")", 1)[1].split()
            if int(fields[1]) != os.getpid():
                continue
            fd = os.pidfd_open(int(proc.name))
            try:
                signal.pidfd_send_signal(fd, signal.SIGKILL)
                killed.append(int(proc.name))
            finally:
                os.close(fd)
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    return killed


def drain():
    exits = {}
    forced = set()
    started = time.monotonic()
    while True:
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return exits, sorted(forced)
        if pid:
            exits[pid] = os.waitstatus_to_exitcode(status)
            continue
        elapsed = time.monotonic() - started
        if elapsed > 15:
            raise TimeoutError("live descendants remain; retained the private workspace")
        if elapsed > 2:
            forced.update(kill_children())
        time.sleep(.025)


def run_worker(work, report, execute, ready):
    def interrupted(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        work.mkdir(mode=0o700)
        execute(report, work, ready)
    except KeyboardInterrupt:
        interrupt(report, "signal")
    except Exception as exc:
        if report["status"] != "blocked":
            report["status"] = "failed"
        report.update(kvm_verified=False, error=f"{type(exc).__name__}: {exc}")
    write_json(work / "worker-result.json", report)


def watch(worker, fd, control, notice, expected_nonce):
    reason = None
    ready = {}
    readers = [fd, control]
    if expected_nonce is not None:
        readers.append(notice)
    while True:
        events = select.select(readers, [], [])[0]
        if fd in events:
            break
        if control in events:
            reason = "launcher_interrupted" if control.recv(1) else "launcher_lost"
            break
        message = notice.recv(16384)
        readers.remove(notice)
        if message:
            ready = json.loads(message)
            require(ready["case"] == "supervisor_loss" and ready["nonce"] == expected_nonce
                    and ready["supervisor_pid"] == worker and ready["disk_created"] is True,
                    "unexpected host fault readiness record")
            reason = "supervisor_lost"
            break
    return reason, ready


def guardian(out, fd, journal, initial, execute, control, after_loss):
    os.setsid()
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    prctl(PR_SET_CHILD_SUBREAPER, 1)
    work = out / ("image-" + journal["run_id"])
    save_active(fd, journal)
    parent = os.getpid()
    try:
        worker, receive, send = fork_with_channel(socket.SOCK_SEQPACKET)
    except OSError as exc:
        failed_start(fd, journal, initial, "supervisor_start_failed", exc)
        return
    if worker == 0:
        code = 1
        try:
            receive.close()
            control.close()
            os.close(fd)
            die_with_parent(parent)
            run_worker(work, initial, execute, send)
            code = 0
        finally:
            os._exit(code)
    send.close()
    reason, ready, error = None, {}, None
    workerfd = os.pidfd_open(worker)
    try:
        with receive:
            nonce = initial["runs"][0]["nonce"] if after_loss else None
            reason, ready = watch(worker, workerfd, control, receive, nonce)
    except Exception as exc:
        error = str(exc)
    finally:
        try:
            if not readable(workerfd, 0):
                kill_if_alive(workerfd)
                require(readable(workerfd, 15), "supervisor survived SIGKILL")
            _, status = os.waitpid(worker, 0)
            exits, forced = drain()
            rc = os.waitstatus_to_exitcode(status)
            observed = dict(supervisor_returncode=rc, descendants_reaped=True, forced_descendants=forced)
            # Record exit evidence before reading the workload result.
            journal.update(state="reaped", process_exit=observed, result=initial)
            save(fd, JOURNAL, journal)
        finally:
            os.close(workerfd)
    root = Path(f"/proc/self/fd/{fd}")
    directory, name = (work, "worker-result.json") if rc == 0 else (root, "report.json")
    try:
        result = checked_result(read_record(directory, name), journal["run_id"])
    except (OSError, ValueError) as exc:
        finish(fd, journal, receipt_error=f"{name}: {type(exc).__name__}: {exc}")
        return
    if rc != 0:
        if result["runs"] and result["runs"][-1]["status"] == "running":
            row = result["runs"][-1]
            row.update(ready)
            for role in ("controller", "qemu"):
                pid = row.get(role + "_pid")
                if pid in exits:
                    row[role + "_returncode"] = exits[pid]
            if row.get("qemu_pid") in exits:
                row.update(qemu_reaped=True, reaped_by="guardian")
        interrupt(result, reason or "supervisor_lost")
        if rc > 0:
            error = f"supervisor exited with status {rc}"
    result.update(observed)
    if rc == 0 and exits and result["status"] == "passed":
        error = "live or unreaped descendants remained after the supervisor finished"
    if ready and after_loss:
        # The disk evidence reader may start another host process (debugfs).
        save_active(fd, journal)
        try:
            after_loss(work, result)
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
        reader_exits, reader_forced = drain()
        if reader_exits:
            result["forced_descendants"] = sorted(set(forced).union(reader_forced))
            error = error or "unreaped descendants remained after fault evidence collection"
    if error:
        result.update(status="failed", kvm_verified=False, error=error)
    save_drained(fd, journal, result)
    finish(fd, journal)


def guarded(out, report, execute, *, after_loss=None):
    """Run execute in a supervised process. The CLI may itself be killed."""
    out = out.absolute()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    with locked(out) as fd:
        journal = {"schema": SCHEMA, "run_id": uuid.uuid4().hex, "directory": identity(fd),
                   "host_boot_id": BOOT_ID.read_text().strip(), "state": "registered"}
        report["run_id"] = journal["run_id"]
        save(fd, "report.json", report)
        save(fd, JOURNAL, journal)
        try:
            keeper, caller, control = fork_with_channel(socket.SOCK_STREAM)
        except OSError as exc:
            return failed_start(fd, journal, report, "guardian_start_failed", exc)
        if keeper == 0:
            code = 1
            try:
                caller.close()
                guardian(out, fd, journal, report, execute, control, after_loss)
                code = 0
            except BaseException as exc:
                root = Path(f"/proc/self/fd/{fd}")
                current = read_record(root, "report.json")
                current.update(status="recovery_pending", kvm_verified=False, error=f"{type(exc).__name__}: {exc}")
                save(fd, "report.json", current)
            finally:
                os._exit(code)
        control.close()
    with caller:
        try:
            _, status = os.waitpid(keeper, 0)
        except KeyboardInterrupt:
            try:
                caller.sendall(b"I")
            except BrokenPipeError:
                pass
            _, status = os.waitpid(keeper, 0)
    result = read_record(out, "report.json")
    if os.waitstatus_to_exitcode(status) != 0 and result["status"] != "recovery_pending":
        raise RuntimeError(f"guardian stopped; inspect {out / JOURNAL}")
    return result
