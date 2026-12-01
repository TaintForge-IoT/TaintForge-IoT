import fcntl
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from taintforge_env import afl_rebuilt as rebuilt


FIXTURE_MAP = b"\x01" + bytes(rebuilt.MAP_SIZE - 1)


def verified(branches):
    return {"status": "passed", "guest_exit": 0, "coverage": {
        "status": "verified", "map_sha256": hashlib.sha256(FIXTURE_MAP).hexdigest(),
        "branch_outcomes": branches}}


def quarantined():
    return {"status": "quarantined", "classification": "unverified_abnormal_exit",
            "error_scope": "guest_or_infrastructure_undetermined", "service_result": "timeout",
            "coverage": {"status": "unavailable", "map_sha256": None}}


class RebuiltReplayTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.manifest = self.root / "campaign.json"
        bridge = self.root / "fixture-bridge"
        bridge.write_bytes(b"fixture")
        self.prepared = {"profile": rebuilt.PROFILE, "status": "prepared",
                         "bridge": str(bridge), "bridge_sha256": rebuilt.digest(bridge)}
        self.manifest.write_text(json.dumps(self.prepared))
        self.seed = self.root / "seeds" / "initial"
        self.seed.parent.mkdir()
        self.seed.write_bytes(b"initial")
        self.queue = self.root / "afl" / "default" / "queue"
        self.queue.mkdir(parents=True)

    def record_cases(self, receipts):
        observations = iter(receipts)

        def execute(root, data, out):
            result = {"input_sha256": hashlib.sha256(data).hexdigest(), **next(observations)}
            rebuilt.write_json(out / "result.json", result)
            return result, bytes(rebuilt.MAP_SIZE) if result["status"] == "quarantined" else FIXTURE_MAP
        return patch.object(rebuilt, "execute_case", side_effect=execute)

    def test_baseline_quarantine_aborts_before_afl_and_retains_the_receipt(self):
        for repetition in (1, 2):
            with self.subTest(repetition=repetition):
                self.manifest.write_text(json.dumps(self.prepared))
                cases = [verified([])] * (repetition - 1) + [quarantined()]
                with self.record_cases(cases) as run, patch.object(rebuilt, "Server") as server:
                    with self.assertRaisesRegex(RuntimeError, f"quarantined on repetition {repetition}"):
                        rebuilt.campaign(self.root, sys.executable)
                self.assertEqual(run.call_count, repetition)
                server.assert_not_called()
                state = json.loads(self.manifest.read_text())
                self.assertEqual(state["status"], "failed")
                self.assertIn("unverified_abnormal_exit", state["error"])
                baseline = json.loads((self.root / "baseline.json").read_text())
                self.assertFalse(baseline["stable"])
                self.assertEqual(baseline["status"], "quarantined")
                case = baseline["case"]
                self.assertEqual(case["input_sha256"], rebuilt.digest(self.seed))
                self.assertEqual(case["input"], str(self.seed))
                self.assertEqual(case["repetition"], repetition)
                self.assertEqual(case["service_result"], "timeout")
                self.assertEqual(json.loads(Path(case["receipt"]).read_text())["status"], "quarantined")
                self.assertFalse((self.root / "new-branches.json").exists())

    def test_verified_empty_baseline_retains_the_success_schema(self):
        with self.record_cases([verified([]), verified([])]):
            with patch.object(rebuilt, "Server", side_effect=RuntimeError("reached AFL transport")):
                with self.assertRaisesRegex(RuntimeError, "reached AFL transport"):
                    rebuilt.campaign(self.root, sys.executable)
        baseline = json.loads((self.root / "baseline.json").read_text())
        self.assertTrue(baseline["stable"])
        self.assertEqual(baseline["branch_outcomes"], [])
        self.assertEqual(baseline["maps"]["initial"], verified([])["coverage"]["map_sha256"])

    def test_first_and_second_replay_quarantines_do_not_hide_an_independent_proof(self):
        inputs = [self.queue / f"id:{i:06d}" for i in range(3)]
        for path in inputs:
            path.write_bytes(path.name.encode())
        new = verified([(0x120, 1)])
        with self.record_cases([quarantined(), new, quarantined(), new, new]) as run:
            proof = rebuilt.verify_queue(self.root, set(), 256)
        self.assertEqual(run.call_count, 5)
        self.assertEqual(proof["input_sha256"], rebuilt.digest(inputs[2]))
        self.assertEqual(proof["new_branch_outcomes"], [{"pc": "0x120", "taken": True}])
        report = json.loads((self.root / "new-branches.json").read_text())
        self.assertEqual(report["status"], "verified")
        records = report["quarantined_replays"]
        self.assertEqual([case["input"] for case in records], list(map(str, inputs[:2])))
        self.assertEqual([case["repetition"] for case in records], [1, 2])
        self.assertTrue(all(Path(case["receipt"]).is_file() for case in records))

    def test_quarantine_and_verified_empty_replay_cannot_create_a_proof(self):
        for i in range(2):
            (self.queue / f"id:{i}").write_bytes(bytes([i]))
        with self.record_cases([quarantined(), verified([])]):
            self.assertIsNone(rebuilt.verify_queue(self.root, set(), 256))
        report = json.loads((self.root / "new-branches.json").read_text())
        self.assertIsNone(report["proof"])
        self.assertEqual(report["status"], "no_new_branch_verified")
        self.assertEqual(len(report["quarantined_replays"]), 1)

    def test_malformed_passed_receipt_fails_closed(self):
        (self.queue / "id:0").write_bytes(b"case")
        case = verified([])
        del case["coverage"]["branch_outcomes"]
        with self.record_cases([case]), self.assertRaisesRegex(RuntimeError, "Unverified replay coverage"):
            rebuilt.verify_queue(self.root, set(), 256)
        self.assertFalse((self.root / "new-branches.json").exists())

    def test_replay_checks_input_bitmap_and_branch_values_before_publishing(self):
        seed = self.queue / "id:0"
        seed.write_bytes(b"case")
        wrong_hash = hashlib.sha256(b"other").hexdigest()
        foreign = dict(verified([(123, 1)]), input_sha256=wrong_hash)
        wrong_map = verified([(123, 1)])
        wrong_map["coverage"]["map_sha256"] = wrong_hash
        for label, receipt in (
            ("input", foreign), ("bitmap", wrong_map),
            ("quarantined input", dict(quarantined(), input_sha256=wrong_hash)),
            ("direction", verified([(123, 2)])), ("address", verified([(0, 1)])),
        ):
            with self.subTest(label=label), self.record_cases([receipt, receipt]):
                with self.assertRaises(RuntimeError):
                    rebuilt.verify_queue(self.root, set(), 256)
                self.assertFalse((self.root / "new-branches.json").exists())

    def test_fixed_corpus_cannot_be_claimed_by_a_regular_campaign(self):
        original = json.dumps(dict(self.prepared, fixed_inputs=[rebuilt.digest(self.seed)])).encode()
        self.manifest.write_bytes(original)
        with patch.object(rebuilt, "execute_case") as execute:
            with self.assertRaisesRegex(RuntimeError, "fixed.corpus|fixed.replay"):
                rebuilt.campaign(self.root, sys.executable)
            execute.assert_not_called()
        self.assertEqual(self.manifest.read_bytes(), original)

    def test_retry_preserves_prior_campaign_byte_for_byte(self):
        for status in ("completed", "running", "failed"):
            with self.subTest(status=status):
                prior = json.dumps(dict(self.prepared, status=status, cases=41)).encode()
                self.manifest.write_bytes(prior)
                with self.assertRaisesRegex(RuntimeError, "Expected a new rebuilt campaign"):
                    rebuilt.campaign(self.root, sys.executable)
                self.assertEqual(self.manifest.read_bytes(), prior)

    def test_competing_start_cannot_write_the_active_campaign(self):
        prior = self.manifest.read_bytes()
        lock = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaisesRegex(RuntimeError, "already in use"):
                rebuilt.campaign(self.root, sys.executable)
            self.assertEqual(self.manifest.read_bytes(), prior)
        finally:
            os.close(lock)
