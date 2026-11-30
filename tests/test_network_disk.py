"""NET-9 storage guards exercised through actual iteration publication."""
from copy import deepcopy
import errno
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from scripts import run_network_stability_e2e as native
from taintforge_env.iteration_controller import IterationController, IterationControllerError
from taintforge_env.network_disk import MIB, NetworkDisk, validate_disk
from tests.test_iteration_controller import GOAL_ID, SAMPLE_SHA256, make_seed, write_artifacts
from tests.test_network_acceptance import runtime_reference


class NetworkDiskTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out = Path(temp.name)
        self.disk = NetworkDisk(self.out, floor_mib=1, round_mib=1)
        self.disk.open()
        self.addCleanup(self.disk.close)

    def controller_and_log(self):
        session = self.out / "round-01/capsule/test/pipeline/session"
        IterationController.initialize(session_dir=session, snapshot_store=self.out / "store", seed_rootfs=make_seed(self.out),
                                      sample_sha256=SAMPLE_SHA256, packed_binary_sha256=SAMPLE_SHA256, goal_id=GOAL_ID,
                                      max_iterations=3)
        ctrl = IterationController(session)
        ctrl.prepare_next()
        root = session / "iterations/0000/run"
        write_artifacts(root, automatic=False, resource="/etc/device.conf")
        log = root / "logs/phase1/ir_runtime.jsonl"
        log.parent.mkdir()
        log.write_bytes(b"event\n" * 8192)
        ctrl.artifact_copy_monitor = self.disk.observe_copy
        return ctrl, root, log

    def test_published_bundle_witnesses_original_and_temporary_log_together(self):
        ctrl, source, log = self.controller_and_log()
        self.disk.begin_round(1)
        ctrl.complete_iteration(iteration_index=0, artifacts_dir=source)
        sample, = self.disk.data["rounds"][0]["copies"]
        self.assertEqual(sample["source_size"]["ir_runtime_bytes"], log.stat().st_size)
        self.assertEqual(sample["staged_size"]["ir_runtime_bytes"], log.stat().st_size)
        self.assertGreaterEqual(sample["combined_allocated_bytes"], 2 * log.stat().st_blocks * 512)
        self.assertGreater(sample["staged_size"]["logical_bytes"], sample["source_size"]["logical_bytes"])
        self.assertFalse((source.parent / ".artifacts.tmp").exists())
        self.assertEqual(log.read_bytes(), (source.parent / "artifacts/logs/phase1/ir_runtime.jsonl").read_bytes())
        validate_disk(self.disk.data, 1)
        damaged = deepcopy(self.disk.data)
        damaged["rounds"][0]["copies"][0]["combined_allocated_bytes"] = 0
        with self.assertRaises(ValueError):
            validate_disk(damaged, 1)

    def test_space_is_physically_reserved_when_fallocate_is_unsupported(self):
        other = self.out / "fallback"
        other.mkdir()
        disk = NetworkDisk(other, floor_mib=1, round_mib=1)
        with patch("os.posix_fallocate", side_effect=OSError(errno.EOPNOTSUPP, "unsupported")):
            disk.open()
        try:
            info = disk.reserve_path.stat()
            self.assertEqual(info.st_size, disk.data["diagnostic_reserve_bytes"])
            self.assertGreaterEqual(info.st_blocks * 512, info.st_size)
            disk.stop("fixture", errno_value=errno.EDQUOT)
            self.assertEqual(json.loads((other / "storage-diagnostic.json").read_text())["errno"], errno.EDQUOT)
        finally:
            disk.close()

    def test_scarce_space_stops_copy_before_the_first_byte_even_for_a_sparse_log(self):
        ctrl, source, log = self.controller_and_log()
        with log.open("r+b") as stream:
            stream.truncate(4 * MIB)
        self.disk.begin_round(1)
        with patch.object(self.disk, "free", return_value=2 * MIB), patch("shutil.copy2") as copy:
            with self.assertRaisesRegex(IterationControllerError, "before_artifact_copy"):
                ctrl.complete_iteration(iteration_index=0, artifacts_dir=source)
        copy.assert_not_called()
        diag = json.loads((self.out / "storage-diagnostic.json").read_text())
        self.assertGreater(diag["required_free_bytes"], 4 * MIB)
        self.assertIsNone(diag["copy"]["staged_size"])
        self.assertTrue(log.exists())

    def test_enospc_and_quota_preserve_diagnostic_before_partial_copy_is_removed(self):
        for number in (errno.ENOSPC, errno.EDQUOT):
            with self.subTest(number=number), tempfile.TemporaryDirectory() as td:
                local = NetworkDisk(Path(td), floor_mib=1, round_mib=1)
                local.open()
                reserve_inode = local.reserve_path.stat().st_ino
                try:
                    local.begin_round(1)
                    source = Path(td) / "run"
                    source.mkdir()
                    log = source / "log"
                    log.write_bytes(b'initial trace')
                    staged = Path(td) / ".artifacts.tmp"
                    with self.assertRaises(OSError):
                        with local.observe_copy(source, staged):
                            staged.mkdir()
                            (staged / "log").write_bytes(b'initial')
                            raise OSError(number, os.strerror(number))
                    shutil.rmtree(staged)
                finally:
                    local.close()
                path = Path(td) / "storage-diagnostic.json"
                diag = json.loads(path.read_text())
                self.assertEqual((diag["stage"], diag["errno"], diag["copy"]["staged_size"]["logical_bytes"]),
                                 ("artifact_copy", number, len(b'initial')))
                self.assertEqual(path.stat().st_ino, reserve_inode)
                self.assertEqual(log.read_bytes(), b'initial trace')

    def test_measured_first_round_feeds_next_round_forecast(self):
        with patch.object(self.disk, "free", return_value=20 * MIB):
            self.disk.begin_round(1)
        with patch.object(self.disk, "free", return_value=13 * MIB):
            self.disk.check("after_case")
        with patch.object(self.disk, "free", return_value=7 * MIB):
            with self.assertRaisesRegex(OSError, "before_round"):
                self.disk.begin_round(2)
        current = self.disk.data["rounds"][1]
        self.assertEqual(current["forecast_bytes"], 7 * MIB)
        self.assertEqual(self.disk.data["stop"]["required_free_bytes"], 8 * MIB)
        self.assertFalse(current["copies"])

    def test_low_round_budget_returns_blocked_without_launching_any_case(self):
        out = self.out / "native"
        with patch.object(native, "runtime_identity", return_value=runtime_reference()), \
             patch.object(native, "prerequisites", return_value=[]), patch.object(native, "preflight"), \
             patch.object(native.net6, "check_runtime_inputs", return_value={"plugin_api": 6}), \
             patch.object(native.net6, "validate_observer", return_value={"plugin_api": 6}), \
             patch.object(native, "source_identity", return_value={"sha256": "a" * 64}), \
             patch.object(NetworkDisk, "free", return_value=MIB), patch.object(native, "run_audited_case") as attempt:
            report = native.run_campaign(out, qemu=None, plugin=None, observer=None, floor_mib=1, round_mib=1)
        attempt.assert_not_called()
        self.assertEqual((report["status"], report["exit_code"], report["guest_executions"]), ("blocked", 2, 0))
        self.assertFalse(report["full_stability"])
        self.assertEqual(report["rounds"][0]["status"], "blocked")
        self.assertEqual(report["storage"]["stop"], json.loads((out / "storage-diagnostic.json").read_text()))
        self.assertFalse((out / ".net9-diagnostic-reserve").exists())

    def test_temporary_copy_error_keeps_original_and_allows_clean_retry(self):
        ctrl, source, log = self.controller_and_log()
        self.disk.begin_round(1)
        with patch("shutil.copy2", side_effect=OSError(errno.ENOSPC, "simulated full device")):
            with self.assertRaises(IterationControllerError):
                ctrl.complete_iteration(iteration_index=0, artifacts_dir=source)
        self.assertTrue(log.is_file())
        self.assertFalse((source.parent / "artifacts").exists())
        self.assertFalse((source.parent / ".artifacts.tmp").exists())
        self.assertEqual(ctrl.load().iterations[0].state.value, "prepared")
        # A later caller can still publish this intact source once space is available.
        ctrl.artifact_copy_monitor = None
        ctrl.complete_iteration(iteration_index=0, artifacts_dir=source)
        self.assertTrue((source.parent / "artifacts/artifact_manifest.json").is_file())


if __name__ == "__main__":
    unittest.main()
