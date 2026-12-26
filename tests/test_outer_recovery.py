import ctypes
import errno
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

from experiments.outer_vm.linux import lifecycle, recovery
from scripts import check_outer_linux as vm
from scripts.check_outer_vm import PR_GET_CHILD_SUBREAPER, PR_SET_CHILD_SUBREAPER, prctl


def initial():
    return {"runs": [], "status": "running", "stage": "build", "kvm_verified": False}


def record(file):
    return json.loads(file.read_text())


def wait_for(check):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(.025)
    raise AssertionError("timed out waiting for the host observation")


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.out = self.root / "result"

    def test_completed_and_repeated_recovery(self):
        def execute(report, work, notice):
            (work / "root.raw").write_text("private")
            report.update(status="passed", stage="completed")
        result = recovery.guarded(self.out, initial(), execute)
        self.assertEqual(result["status"], "passed")
        self.assertTrue(result["descendants_reaped"])
        self.assertTrue(result["workspace_removed"])
        self.assertEqual(list(self.out.glob("image-*")), [])
        self.assertEqual(recovery.recover(self.out), result)
        self.assertEqual(recovery.recover(self.out), result)
        self.assertEqual(record(self.out / recovery.JOURNAL)["state"], "finished")

    def test_refused_fork_finishes_without_starting_the_workload(self):
        fork = os.fork
        launcher = os.getpid()
        for role in ("guardian", "supervisor"):
            with self.subTest(role=role):
                out = self.root / role

                def start():
                    child_role = "guardian" if os.getpid() == launcher else "supervisor"
                    if child_role == role:
                        raise BlockingIOError(errno.EAGAIN, "injected fork failure")
                    return fork()

                def execute(report, work, notice):
                    (out / "started").touch()

                with patch.object(os, "fork", start):
                    result = recovery.guarded(out, initial(), execute)
                self.assertEqual((result["status"], result["reason"]), ("failed", role + "_start_failed"))
                self.assertIn("injected fork failure", result["error"])
                self.assertFalse((out / "started").exists())
                self.assertNotIn("supervisor_returncode", result)
                self.assertNotIn("descendants_reaped", result)
                self.assertFalse(result["kvm_verified"])
                self.assertTrue(result["workspace_removed"])
                self.assertEqual(record(out / recovery.JOURNAL)["state"], "finished")
                self.assertEqual(recovery.recover(out), result)

    def test_worker_receipt_read_error_keeps_checkpoint_and_cleans_disk(self):
        def execute(report, work, notice):
            (work / "root.raw").touch()
            report["runs"] = [{"case": "first", "status": "passed"},
                              {"case": "next", "status": "running", "disk_created": True}]
            vm.write_json(self.out / "report.json", report)
            report.update(status="passed", kvm_verified=True)

        read = recovery.read_record

        def fail_read(directory, name):
            if name == "worker-result.json":
                raise OSError(errno.EIO, "injected receipt read failure")
            return read(directory, name)

        with patch.object(recovery, "read_record", fail_read):
            result = recovery.guarded(self.out, initial(), execute)
        self.assertEqual((result["status"], result["reason"]), ("failed", "result_unavailable"))
        self.assertIn("injected receipt read failure", result["error"])
        self.assertEqual([row["status"] for row in result["runs"]], ["passed", "failed"])
        self.assertTrue(result["runs"][1]["private_disk_removed"] and result["runs"][1]["disk_directory_removed"])
        self.assertEqual(result["supervisor_returncode"], 0)
        self.assertTrue(result["descendants_reaped"] and result["workspace_removed"])
        self.assertFalse(result["kvm_verified"])
        self.assertFalse((self.out / ("image-" + result["run_id"])).exists())
        self.assertEqual(recovery.recover(self.out), result)
        self.assertEqual(recovery.recover(self.out), result)

    def test_guardian_loss_before_receipt_read_allows_same_boot_recovery(self):
        def execute(report, work, notice):
            (work / "root.raw").touch()
            report.update(status="passed", kvm_verified=True)

        read = recovery.read_record

        def stop_guardian(directory, name):
            if name == "worker-result.json":
                os.kill(os.getpid(), signal.SIGKILL)
            return read(directory, name)

        with patch.object(recovery, "read_record", stop_guardian):
            with self.assertRaisesRegex(RuntimeError, "guardian stopped"):
                recovery.guarded(self.out, initial(), execute)
        journal = record(self.out / recovery.JOURNAL)
        self.assertEqual(journal["state"], "reaped")
        work = self.out / ("image-" + journal["run_id"])
        self.assertTrue((work / "root.raw").exists())
        # A foreign checkpoint cannot authorize cleanup. If the checkpoint
        # is missing, the registered journal alone identifies this run.
        checkpoint = self.out / "report.json"
        vm.write_json(checkpoint, dict(initial(), run_id=uuid.uuid4().hex))
        with self.assertRaisesRegex(ValueError, "different run"):
            recovery.recover(self.out)
        self.assertTrue(work.exists())
        checkpoint.unlink()
        result = json.loads(subprocess.check_output([sys.executable, "-B", vm.__file__, "--recover", self.out]))
        self.assertEqual((result["status"], result["reason"]), ("failed", "result_unavailable"))
        self.assertEqual(result["supervisor_returncode"], 0)
        self.assertTrue(result["descendants_reaped"] and result["workspace_removed"])
        self.assertFalse(result["kvm_verified"])
        self.assertFalse(work.exists())
        self.assertEqual(recovery.recover(self.out), result)

    def test_unconfirmed_drain_keeps_workspace_on_the_same_boot(self):
        def execute(report, work, notice):
            (work / "root.raw").touch()

        with patch.object(recovery, "drain", side_effect=TimeoutError("drain incomplete")):
            result = recovery.guarded(self.out, initial(), execute)
        self.assertEqual(result["status"], "recovery_pending")
        self.assertEqual(record(self.out / recovery.JOURNAL)["state"], "active")
        with self.assertRaisesRegex(ValueError, "no proof"):
            recovery.recover(self.out)
        self.assertTrue((self.out / ("image-" + result["run_id"]) / "root.raw").is_file())

    def test_guardian_loss_with_live_receipt_reader_retains_disk(self):
        previous = ctypes.c_int()
        prctl(PR_GET_CHILD_SUBREAPER, ctypes.byref(previous))
        prctl(PR_SET_CHILD_SUBREAPER, 1)
        self.addCleanup(prctl, PR_SET_CHILD_SUBREAPER, previous.value)
        row = {"case": "supervisor_loss", "nonce": "current", "status": "running"}

        def execute(report, work, notice):
            (work / "root.raw").touch()
            notice.send(json.dumps(dict(row, supervisor_pid=os.getpid(), disk_created=True)).encode())
            time.sleep(10)

        def collect(work, report):
            reader = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"])
            (self.root / "reader.pid").write_text(str(reader.pid))
            os.kill(os.getpid(), signal.SIGKILL)

        with self.assertRaisesRegex(RuntimeError, "guardian stopped"):
            recovery.guarded(self.out, dict(initial(), runs=[row]), execute, after_loss=collect)
        pid = int((self.root / "reader.pid").read_text())
        readerfd = os.pidfd_open(pid)
        try:
            self.assertFalse(recovery.readable(readerfd, 0))
            with self.assertRaisesRegex(ValueError, "no proof"):
                recovery.recover(self.out)
            journal = record(self.out / recovery.JOURNAL)
            self.assertTrue((self.out / ("image-" + journal["run_id"]) / "root.raw").is_file())
        finally:
            signal.pidfd_send_signal(readerfd, signal.SIGKILL)
            os.waitpid(pid, 0)
            os.close(readerfd)

    def test_loss_of_real_supervisor_and_loss_of_command_line_process(self):
        previous = ctypes.c_int()
        prctl(PR_GET_CHILD_SUBREAPER, ctypes.byref(previous))
        prctl(PR_SET_CHILD_SUBREAPER, 1)
        self.addCleanup(prctl, PR_SET_CHILD_SUBREAPER, previous.value)
        for target in ("supervisor", "launcher"):
            with self.subTest(target=target):
                out = self.root / target
                row = {"case": "first", "status": "running", "qemu_reaped": False}
                def execute(report, work, notice):
                    disk = work / "root.raw"
                    disk.write_text("private")
                    def drive(monitor, vmfd):
                        row.update(disk_created=True)
                        vm.write_json(out / "report.json", report)
                        vm.write_json(out / "ready", {"supervisor": os.getpid(), "guardian": os.getppid(),
                                                       "disk": str(disk)})
                        time.sleep(8)
                        raise TimeoutError("test supervisor outlived fault injection")
                    lifecycle.run_owned(row, out, [sys.executable, "-c", "import time; time.sleep(15)"], drive, 10)
                caller = os.fork()
                if caller == 0:
                    try:
                        recovery.guarded(out, dict(initial(), runs=[row]), execute)
                        os._exit(0)
                    finally:
                        os._exit(1)
                wait_for(lambda: (out / "ready").exists())
                ready = record(out / "ready")
                self.assertTrue(Path(ready["disk"]).exists())
                with self.assertRaisesRegex(ValueError, "active"):
                    recovery.recover(out)
                fd = os.pidfd_open(caller if target == "launcher" else ready["supervisor"])
                try:
                    signal.pidfd_send_signal(fd, signal.SIGKILL)
                finally:
                    os.close(fd)
                wait_for(lambda: record(out / recovery.JOURNAL)["state"] == "finished")
                _, status = os.waitpid(caller, 0)
                if target == "launcher":
                    self.assertEqual(os.waitstatus_to_exitcode(status), -signal.SIGKILL)
                    self.assertEqual(os.waitpid(ready["guardian"], 0)[1], 0)
                else:
                    self.assertEqual(status, 0)
                evidence = recovery.recover(out)
                actual, = evidence["runs"]
                self.assertEqual(evidence["status"], "interrupted")
                self.assertEqual(evidence["reason"], target + "_lost")
                self.assertFalse(evidence["kvm_verified"])
                self.assertEqual(evidence["supervisor_returncode"], -signal.SIGKILL)
                self.assertEqual(actual["qemu_returncode"], -signal.SIGKILL)
                self.assertEqual(actual["controller_returncode"], -signal.SIGKILL)
                self.assertEqual(actual["reaped_by"], "guardian")
                self.assertTrue(actual["qemu_reaped"] and actual["private_disk_removed"])
                self.assertEqual(evidence["forced_descendants"], [])
                self.assertFalse(Path(ready["disk"]).parent.exists())

    def test_builder_in_another_session_and_parallel_run(self):
        def execute(report, work, notice):
            proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(15)"], start_new_session=True)
            (work / "partial.raw").write_text("partial")
            (self.root / "builder.pid").write_text(str(proc.pid))
            os.kill(os.getpid(), signal.SIGKILL)
        # Keep a second real job (and its workspace) alive during the first cleanup.
        other = self.root / "neighbor"
        def neighbor(report, work, notice):
            (work / "keep").touch()
            (other / "ready").touch()
            wait_for(lambda: (other / "finish").exists())
            if not (work / "keep").exists():
                raise RuntimeError("another guardian removed a live workspace")
            report["status"] = "passed"
        pid = os.fork()
        if pid == 0:
            try:
                result = recovery.guarded(other, initial(), neighbor)
                os._exit(int(result["status"] != "passed"))
            finally:
                os._exit(1)
        try:
            wait_for(lambda: (other / "ready").exists())
            evidence = recovery.guarded(self.out, initial(), execute)
            with self.assertRaisesRegex(ValueError, "active"):
                recovery.recover(other)
            self.assertEqual(evidence["forced_descendants"], [int((self.root / "builder.pid").read_text())])
            self.assertEqual(evidence["status"], "interrupted")
            self.assertTrue(evidence["workspace_removed"])
        finally:
            (other / "finish").touch()
            self.assertEqual(os.waitpid(pid, 0)[1], 0)

    def test_recover_validates_owner_and_evidence_before_deleting(self):
        self.out.mkdir(mode=0o700)
        run_id = uuid.uuid4().hex
        work = self.out / ("image-" + run_id)
        work.mkdir()
        (work / "root.raw").write_bytes(b"private disk")
        neighbor = self.root / "neighbor"
        neighbor.mkdir()
        (neighbor / "keep").touch()
        with self.assertRaises(FileNotFoundError):
            recovery.recover(self.out)
        with recovery.locked(self.out) as fd:
            journal = {"schema": recovery.SCHEMA, "host_boot_id": recovery.BOOT_ID.read_text().strip(),
                       "run_id": run_id, "directory": recovery.identity(fd), "state": "active"}
            recovery.save(fd, "report.json", dict(initial(), run_id=run_id))
            recovery.save(fd, recovery.JOURNAL, journal)
        with self.assertRaisesRegex(ValueError, "no proof"):
            recovery.recover(self.out)
        self.assertTrue((work / "root.raw").exists())
        (self.root / "link").symlink_to(self.out)
        with self.assertRaises(OSError):
            recovery.recover(self.root / "link")
        with recovery.locked(self.out) as fd:
            wrong = dict(journal, state="drained", result=initial(), directory=[0, 0])
            recovery.save(fd, recovery.JOURNAL, wrong)
        with self.assertRaisesRegex(ValueError, "different run"):
            recovery.recover(self.out)
        journal.update(state="drained", result=dict(initial(), run_id=run_id, status="interrupted"))
        with recovery.locked(self.out) as fd:
            recovery.save(fd, recovery.JOURNAL, journal)
        # An interrupted cleanup can be repeated after some contents are gone.
        (work / "root.raw").unlink()
        (work / "outside").symlink_to(neighbor, target_is_directory=True)
        nested = work / "package-tree"
        nested.mkdir()
        (nested / "data").touch()
        nested.chmod(0o500)
        result = recovery.recover(self.out)
        self.assertTrue((neighbor / "keep").exists())
        self.assertTrue(result["workspace_removed"])
        self.assertEqual(recovery.recover(self.out), result)
        work.symlink_to(neighbor, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "reappeared"):
            recovery.recover(self.out)
        self.assertTrue((neighbor / "keep").exists())

    def test_host_boot_change_does_not_invent_exit_status(self):
        self.out.mkdir(mode=0o700)
        with recovery.locked(self.out) as fd:
            journal = {"schema": recovery.SCHEMA, "host_boot_id": str(uuid.uuid4()),
                       "run_id": uuid.uuid4().hex, "directory": recovery.identity(fd), "state": "active"}
            recovery.save(fd, "report.json", dict(initial(), run_id=journal["run_id"],
                                                   runs=[{"status": "running", "disk_created": True}]))
            recovery.save(fd, recovery.JOURNAL, journal)
        result = recovery.recover(self.out)
        self.assertEqual(result["reason"], "host_restarted")
        self.assertFalse(result["kvm_verified"])
        self.assertNotIn("qemu_returncode", result["runs"][0])
        self.assertNotIn("qemu_reaped", result["runs"][0])

    def test_stale_fault_marker_fails_and_still_cleans_the_workspace(self):
        run = dict(initial(), runs=[{"case": "supervisor_loss", "nonce": "current", "status": "running"}])
        def execute(report, work, notice):
            (work / "root.raw").touch()
            notice.send(json.dumps(dict(report["runs"][0], nonce="previous", supervisor_pid=os.getpid(),
                                         disk_created=True)).encode())
            time.sleep(8)
        def unexpected_collection(work, report):
            raise AssertionError("collected a different boot")
        result = recovery.guarded(self.out, run, execute, after_loss=unexpected_collection)
        self.assertEqual(result["status"], "failed")
        self.assertIn("unexpected host fault readiness", result["error"])
        self.assertTrue(result["descendants_reaped"] and result["workspace_removed"])
        self.assertEqual(list(self.out.glob("image-*")), [])


class RecoveryBootTests(unittest.TestCase):
    def test_fault_boot_binds_real_process_exits_to_qmp_and_two_guest_receipts(self):
        # The stand-in speaks just the QMP used here and publishes a disk record
        # and a serial record. Linux process ownership and signals are real.
        program = """
import json, os, sys, time, uuid
from pathlib import Path
disk, nonce = sys.argv[1:3]
serial_fd = int(sys.argv[-1].split("fd=")[-1])
def send(value):
    print(json.dumps(value), flush=True)
send({"QMP": {}})
for line in sys.stdin:
    msg = json.loads(line)
    cmd = msg["execute"]
    value = {}
    if cmd == "query-kvm":
        value = {"enabled": False}
    elif cmd == "query-block":
        value = [{"inserted": {"drv":"raw","ro":False,"file":disk}}]
    elif cmd == "human-monitor-command":
        value = "isa-serial" if msg["arguments"]["command-line"] == "info qtree" else ""
    elif cmd == "query-pci":
        value = []
    elif cmd == "cont":
        boot = str(uuid.uuid4())
        Path(disk).write_text(json.dumps({"arch":"x86_64", "nonce":nonce, "boot_id":boot,
               "job":"supervisor_loss", "kernel":"test", "fresh_work_directory":True,
               "interfaces_before":["lo"], "shared_mounts_before":[]}))
        os.write(serial_fd, (f"TF-FAULT-READY supervisor_loss {nonce} {boot}" + chr(10)).encode())
    send({"return":value})
time.sleep(10)
"""
        def command(qemu, accel, image, disk, nonce, job, virtual_clock):
            return [sys.executable, "-c", program, str(disk), nonce]
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            image = out / "reference"
            image.mkdir()
            (image / "base.raw").write_bytes(bytes(4096))
            before = vm.sha(image / "base.raw")
            row = {"case":"supervisor_loss", "nonce":uuid.uuid4().hex, "status":"running", "qemu_reaped":False}
            with patch.object(vm, "command", command), patch.object(vm, "extract", lambda disk, path, row: disk.read_bytes()):
                vm.supervisor_loss(row, out, image, "qemu", "tcg", before, None)
            rec = record(out / row["case"] / "interrupted.json")
            self.assertTrue(rec["descendants_reaped"] and rec["workspace_removed"])
            self.assertEqual(row["qemu_returncode"], -signal.SIGKILL)
            self.assertEqual(row["workload_status"], "interrupted")
            self.assertEqual(row["boot_id"], record(out / row["case"] / "fault.json")["boot_id"])
            self.assertEqual(row["machine"]["pci_network_adapters"], [])
            self.assertEqual(vm.sha(image / "base.raw"), before)
