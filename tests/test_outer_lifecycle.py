import hashlib
import os
from pathlib import Path
import signal
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

from experiments.outer_vm.linux import lifecycle
from scripts import check_outer_linux as vm


class ControllerTests(unittest.TestCase):
    def child(self, case, action, ignore_term=False):
        row = dict(case=case, qemu_reaped=False)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            program = "import time; time.sleep(60)"
            if ignore_term:
                program = ("import signal,time; from pathlib import Path; "
                           "signal.signal(signal.SIGTERM,signal.SIG_IGN); Path('ready').touch(); time.sleep(60)")

            def drive(monitor, pidfd):
                if ignore_term:
                    deadline = time.monotonic() + 5
                    while not (path / "ready").exists() and time.monotonic() < deadline:
                        time.sleep(.01)
                    self.assertTrue((path / "ready").exists())
                return action

            lifecycle.run_owned(row, path, [sys.executable, "-c", program], drive, 5)
        for key in ("controller_pid", "qemu_pid"):
            with self.assertRaises(ProcessLookupError):
                os.kill(row[key], 0)
        return row

    def test_loss_adopts_and_waits_for_actual_child(self):
        row = self.child("controller_loss", "controller_loss")
        self.assertEqual((row["controller_returncode"], row["qemu_returncode"]), (-signal.SIGKILL,) * 2)
        self.assertEqual(row["reaped_by"], "supervisor")
        self.assertTrue(row["qemu_reaped"])

    def test_timeout_and_escalation(self):
        for ignore, expected in ((False, signal.SIGTERM), (True, signal.SIGKILL)):
            with self.subTest(ignore_term=ignore):
                row = self.child("guest_timeout", "deadline", ignore)
                self.assertEqual(row["reaped_by"], "controller")
                self.assertEqual(row["escalated"], ignore)
                self.assertEqual(row["qemu_returncode"], -expected)
                self.assertTrue(row["watchdog_expired"])
                self.assertGreaterEqual(row["watchdog_elapsed_seconds"], row["watchdog_seconds"] - .02)

    def test_normal_boot_timing_out_is_a_failure(self):
        with self.assertRaisesRegex(ValueError, "exceeded its execution deadline"):
            self.child("cold_restart", "deadline")

    def test_panic_must_follow_current_marker_while_qemu_lives(self):
        nonce = uuid.uuid4().hex
        boot = str(uuid.uuid4())
        row = {"case": "guest_timeout", "nonce": nonce}
        marker = f"TF-FAULT-READY guest_timeout {nonce} {boot}\n"
        panic = "Kernel panic - not syncing: sysrq triggered crash\n"
        with tempfile.TemporaryDirectory() as temp, open("/dev/null", "rb") as exited:
            console = Path(temp) / "console.log"
            console.write_text(marker + panic)
            with self.assertRaisesRegex(ValueError, "exited"):
                lifecycle.await_fault(row, console, exited.fileno())
            reader, writer = os.pipe()
            try:
                lifecycle.await_fault(row, console, reader)
                self.assertEqual(row["boot_id"], boot)
                for txt in (panic + marker, marker, marker.replace(nonce, "other") + panic):
                    console.write_text(txt)
                    with patch.object(lifecycle, "READY_SECONDS", .05), self.assertRaises(TimeoutError):
                        lifecycle.await_fault(row, console, reader)
            finally:
                os.close(reader)
                os.close(writer)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.binary = b"unit fixture"
        self.digest = hashlib.sha256(self.binary).hexdigest()
        self.guest = dict(job="pipeline", status="completed", nonce="new", arch="x86_64", kernel="linux",
                          built_warm_in_guest=False, fresh_work_directory=True, returncode=0,
                          interfaces_before=["lo"], interfaces_after=["lo"], shared_mounts_before=[],
                          shared_mounts_after=[], boot_id=str(uuid.uuid4()),
                          runtime_sha256={"/opt/tf-warm/qemu-i386": "warm", "/usr/bin/afl-fuzz": "afl"})
        self.recipe = dict(afl_fuzz_sha256="afl", warm_qemu_sha256="warm", warm_build="during_image_build")
        self.accept = dict(scope="real_m5_capsule_afl_per_child_phase2", status="passed", fault_fixture=False,
                           phase1_runs=1, phase2_cases=4, children=4, phase2_completed_during_afl=1,
                           queue_entries=2, retirement_verified=True, service_cleanup_verified=True,
                           control_guard_verified=True)
        self.manifest = dict(launch={"binary_path": "/n/p/fixture/guest-i386"},
                             assets={"/n/p/fixture/guest-i386": self.digest}, status="completed",
                             phase1_runs=1, cases=4, completed_cases=4, evidence_complete=True,
                             executor_errors=[], afl_exit=0)

    def check(self):
        stats = b"execs_done : 4\ncommand_line : /usr/bin/afl-fuzz\n"
        with patch.object(vm, "PIPELINE_SHA256", self.digest):
            return vm.validate_pipeline(self.guest, {"nonce": "new"}, self.accept, self.manifest,
                                        hashlib.sha256(self.binary).hexdigest(), stats, self.recipe)

    def test_receipts_bind_binary_runtime_and_all_phases(self):
        self.assertEqual(self.check()["phase2_cases"], 4)
        for source, key, wrong in ((self.guest, "nonce", "old"), (self.accept, "phase1_runs", 2),
                                   (self.accept, "phase2_cases", 3), (self.manifest, "afl_exit", 1),
                                   (self.accept, "queue_entries", 1), (self.guest, "interfaces_after", ["eth0"]),
                                   (self.manifest, "completed_cases", 3), (self.recipe, "warm_qemu_sha256", "other")):
            with self.subTest(key=key), patch.dict(source, {key: wrong}), self.assertRaises(ValueError):
                self.check()
        self.binary = b"substituted ELF"
        with self.assertRaisesRegex(ValueError, "different ELF"):
            self.check()

    def test_disk_fault_receipt_must_match_serial_and_job(self):
        row = {"case": "controller_loss", "nonce": "new", "boot_id": self.guest["boot_id"]}
        self.guest["job"] = row["case"]
        vm.validate_fault(self.guest, row)
        for key, wrong in (("job", "guest_timeout"), ("boot_id", str(uuid.uuid4())),
                           ("nonce", "old"), ("interfaces_before", ["lo", "eth0"])):
            with self.subTest(key=key), patch.dict(self.guest, {key: wrong}), self.assertRaises(ValueError):
                vm.validate_fault(self.guest, row)
