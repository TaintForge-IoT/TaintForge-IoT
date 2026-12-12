import json
from pathlib import Path
import tempfile
import unittest

from scripts.run_unified_pipeline import _fork_file_history


class ForkFileHistoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.session = Path(temp.name)
        self.guest_path = "/etc/device.conf"

    def save(self, index, name, data):
        path = self.session / f"iterations/{index:04d}" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data))

    def test_foreign_family_and_missing_finalized_plan(self):
        binding = dict(session_id="test", iteration_index=0, attempt_id="first",
                       attempt_contract_sha256="a" * 64, environment_tree_sha256="b" * 64)
        self.save(0, "execution_attempt.json", binding)
        self.save(0, "run/config/prebuilt_execution.json", {"process_family": {
            **binding, "attempt_id": "unrelated", "status": "complete", "goal_reached": True}})
        row, = _fork_file_history(self.session, "test", 1, self.guest_path)
        self.assertEqual(row["process_family"]["status"], "unavailable")
        self.assertIsNone(row["target_sha256"])
        self.assertIsNone(row["repair_plan"])

    def test_application_from_a_different_plan_is_unavailable(self):
        decision = {"resource": self.guest_path, "action": "provide_file"}
        self.save(0, "artifacts/repair_plan.json", {"decisions": [decision, {"resource": "/other"}]})
        self.save(1, "repair_application.json", {"plan_sha256": "c" * 64, "state": "completed",
                                                  "dry_run": False, "results": [decision]})
        first, second = _fork_file_history(self.session, "test", 2, self.guest_path)
        self.assertEqual(first["repair_plan"], [decision])
        self.assertEqual(second["repair_application"]["status"], "unavailable")
