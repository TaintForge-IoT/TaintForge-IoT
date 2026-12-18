import copy
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

from scripts.report_arm_stability import main
from taintforge_env import arm_cold, arm_coverage as single, arm_thread_coverage as threaded
from taintforge_env.arm_stability import CoverageSeries, summarize_reports
from taintforge_env.elf_runtime import canonical_hash


class StabilityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def report(self, name, *, blocks=(4, 8), edges=((4, 8),), tids=(), path=None,
               qemu="a", guest="/bin/sample", reason=None, status=26):
        observed = {"returncode": status, "stdout_sha256": "b" * 64, "stderr_sha256": "c" * 64,
                    "output_files": {}}
        cov = {"scope": single.FILE_SCOPE if path else single.SCOPE}
        if path:
            cov["input_file"] = path
        arm = {"schema_version": 1, "profile": "isolated_qemu", "architecture": "arm",
               "argv0": "sample", "case_id": "test", "case_sha256": "1" * 64,
               "qemu_sha256": qemu * 64, "rebuilt_sha256": "2" * 64, "stdin_sha256": "3" * 64,
               "observed": observed, "expected": dict(observed), "timed_out": False,
               "matched": True, "coverage": cov}
        if tids:
            cov["thread_policy"] = threaded.POLICY
        if reason:
            cov.update(status="incomplete", reason=reason)
        else:
            sets = {"blocks": list(blocks), "edges": list(map(list, edges))}
            arm["coverage_sets_sha256"] = canonical_hash(sets)
            cov.update(status="complete", entry_pc=4, exit_code=status,
                       block_count=len(blocks), edge_count=len(edges), **sets)
            if tids:
                cov.update(thread_count=len(tids), threads=[
                    {"tid": tid, "cpu": i, "children": list(tids[1:]) if i == 0 else [],
                     "termination": "exit" if i else "exit_group", "block_count": len(blocks),
                     "edge_count": len(edges), "sets_sha256": arm["coverage_sets_sha256"]}
                    for i, tid in enumerate(tids)])
        case = {"argv": ["-d"], "files": {}}
        arm["coverage_context"] = arm_cold._coverage_context(guest, "sample", case, arm)
        p = self.root / name
        p.write_text(json.dumps({"outcome": "completed", "run_dir": str(p / "run"),
                                 "execution": {"arm_cold": arm}}))
        return p

    def test_equal_counts_different_sets_and_nonzero_exit(self):
        files = [self.report("a"), self.report("b", edges=((8, 4),)), self.report("c")]
        row, = summarize_reports(files)["groups"]
        self.assertEqual(row["combined"], {"pairs": 3, "equal_pairs": 1, "unique_sets": 2})
        self.assertEqual(row["blocks"]["always_over_ever"], 1)
        self.assertEqual(row["edges"]["always_over_ever"], 0)
        self.assertEqual(row["edges"]["frequency_histogram"], {"1": 1, "2": 1})
        self.assertEqual(row["edges"]["variable_hits"], [[(4, 8), 2], [(8, 4), 1]])

    def test_context_and_thread_width_partition(self):
        files = [self.report("a", tids=[11, 12]), self.report("b", tids=[77, 78]),
                 self.report("c", tids=[99, 100]), self.report("d", tids=[11]),
                 self.report("e"), self.report("f", tids=[11, 12], qemu="b"),
                 self.report("g", tids=[11, 12], path="/first"),
                 self.report("h", tids=[11, 12], path="/second"),
                 self.report("i", tids=[11, 12], guest="/bin/other")]
        report = summarize_reports(files)
        self.assertEqual(report["measured_groups"], 1)
        self.assertEqual([x["runs"] for x in report["groups"]], [2] + [1] * 7)
        self.assertEqual(report["groups"][0]["identity"]["tid_digits"], [2, 2])
        self.assertNotIn("edges", report["groups"][1])

    def test_missing_read_is_distinct_from_empty_edges(self):
        files = [self.report("a", edges=()), self.report("b", edges=()),
                 self.report("c", reason="stdin_read_not_seen"),
                 self.report("d", path="/absent", reason="file_read_not_seen", tids=[10])]
        report = summarize_reports(files)
        self.assertEqual(len(report["excluded"]), 2)
        row, = report["groups"]
        self.assertEqual(row["runs"], 2)
        self.assertEqual(row["edges"]["ever"], 0)
        self.assertIsNone(row["edges"]["always_over_ever"])

    def test_invalid_sets_even_with_matching_hash(self):
        for blocks, edges in [([4, 4], []), ([8, 4], []), ([4, 5], []), ([False], []),
                              ([4], [[4, 8]]), ([4, 8], [[4, 8]] * 2), ([4], [[4]])]:
            with self.subTest(blocks=blocks, edges=edges), self.assertRaises(ValueError):
                summarize_reports([self.report("a", blocks=blocks, edges=edges)])

    def test_changed_replay_hashes_outcome_or_thread_inventory(self):
        p = self.report("a", tids=[10, 11])
        saved = json.loads(p.read_bytes())
        for key, value in [("matched", False), ("timed_out", True), ("stdin_sha256", "9" * 64),
                           ("coverage_sets_sha256", "1" * 64), ("observed.returncode", 0),
                           ("coverage_context.guest_binary", "/changed"), ("coverage.exit_code", 0),
                           ("coverage.edge_count", 2), ("coverage.thread_count", 1),
                           ("coverage.threads", [{"tid": 10}, {"tid": 10}])]:
            doc = copy.deepcopy(saved)
            obj = doc["execution"]["arm_cold"]
            if "." in key:
                obj = obj[key.split(".")[0]]
            obj[key.split(".")[-1]] = value
            p.write_text(json.dumps(doc))
            with self.subTest(key=key), self.assertRaises(ValueError):
                summarize_reports([p])
        p.write_text(json.dumps({**saved, "outcome": "failed"}))
        with self.assertRaises(ValueError):
            summarize_reports([p])

    def test_replay_alias_and_conflicting_copies(self):
        p = self.report("a")
        doc = json.loads(p.read_bytes())
        execution = doc["execution"]
        execution["cold_replay"] = execution.pop("arm_cold")
        p.write_text(json.dumps(doc))
        self.assertEqual(summarize_reports([p, self.report("b")])["measured_groups"], 1)
        execution["arm_cold"] = {**execution["cold_replay"], "matched": False}
        p.write_text(json.dumps(doc))
        with self.assertRaisesRegex(ValueError, "conflicting"):
            summarize_reports([p])

    def test_same_run_twice_rejected_including_copy(self):
        p, q = self.report("a"), self.root / "copy"
        q.write_bytes(p.read_bytes())
        for other in (q, p):
            with self.assertRaisesRegex(ValueError, "duplicate"):
                summarize_reports([p, other])

    def test_holdout_respects_order_within_group(self):
        files = [self.report("a"), self.report("other", status=0, qemu="b"), self.report("b"),
                 self.report("c", blocks=[4, 12], edges=[[4, 12]]), self.report("d", edges=[])]
        row = summarize_reports(files, baseline=2)["groups"][0]
        self.assertEqual(row["blocks"]["holdout"]["missing_in_some_later"], [8])
        self.assertEqual(row["blocks"]["holdout"]["missing_in_all_later"], [])
        self.assertEqual(row["edges"]["holdout"]["missing_in_all_later"], [(4, 8)])
        self.assertEqual(row["edges"]["holdout"]["first_seen_later"], [(4, 12)])
        self.assertNotIn("holdout", summarize_reports(files, baseline=4)["groups"][0]["edges"])
        with self.assertRaises(ValueError):
            CoverageSeries(1)

    def test_cli_sessions_immutable_and_insufficient_repeats(self):
        a, b = self.report("unified_report.json"), self.report("b")
        out = self.root / "result.json"
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["--out", str(out), str(self.root), str(b)]), 0)
            self.assertEqual(json.loads(out.read_bytes())["measured_groups"], 1)
            self.assertEqual(main(["--out", str(self.root / "single.json"), str(a)]), 1)
            before = a.read_bytes()
            with self.assertRaises(SystemExit):
                main(["--out", str(a), str(a), str(b)])
            self.assertEqual(a.read_bytes(), before)
