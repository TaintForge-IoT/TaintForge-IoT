"""Run the child-owned file repair acceptance on the Linux QEMU-i386 adapter."""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from unpacker import unpack


PROJECT = Path(__file__).resolve().parents[1]
GUEST_PATH = "/etc/device.conf"
REQUEST = b"PING"
CONFIG = b"blue"
RESPONSE = REQUEST + b":" + CONFIG + b"\n"


def digest(data):
    return hashlib.sha256(data).hexdigest()


@unittest.skipUnless(os.environ.get("TF_TEST_PHASE2_FORK_FILE") == "1", "requires Linux sudo and QEMU-i386")
class ForkFileRepairTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        cls.qemu = os.environ.get("TF_QEMU_I386") or os.environ.get("TF_WARM_QEMU") or shutil.which("qemu-i386")
        sdk = os.environ.get("TF_QEMU_INCLUDE")
        plugin = os.environ.get("TF_PHASE1_PLUGIN")
        if not cls.qemu or not (plugin or sdk):
            raise RuntimeError("configure TF_QEMU_I386 and TF_QEMU_INCLUDE or TF_PHASE1_PLUGIN")
        cls.plugin = Path(plugin) if plugin else unpack.build_plugin(sdk, cls.work / "plugin")
        lookup = ["--defsym", "PARENT_LOOKUP=1"]
        for name, options in (("child-writes", []), ("parent-writes", ["--defsym", "PARENT_OUTPUT=1"]),
                              ("decoy", lookup), ("ambiguous", [*lookup, "--defsym", "SECOND_LOOKUP=1"])):
            obj = cls.work / (name + ".o")
            subprocess.run(["as", "--32", *options, "-o", obj, PROJECT / "tests/phase2_fork_file.S"], check=True)
            subprocess.run(["ld", "-m", "elf_i386", "-static", "-o", cls.work / name, obj], check=True)

    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=self.work)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.out = self.root / "out"
        self.case = self.root / "case.json"
        self.case.write_text(json.dumps({
            "stdin_base64": base64.b64encode(REQUEST).decode(),
            "expected_stdout_base64": base64.b64encode(RESPONSE).decode(),
            "required_file": {"path": GUEST_PATH, "sha256": digest(CONFIG)},
        }))

    def arguments(self, *, executable="child-writes", supplied=CONFIG, steps=2):
        binary = self.work / executable
        self.binary_sha256 = digest(binary.read_bytes())
        args = ["run", "--binary", str(binary), "--qemu", str(self.qemu), "--plugin", str(self.plugin),
                "--out", str(self.out), "--network", "none", "--fork-case", str(self.case),
                "--max-iterations", "2", "--max-steps", str(steps), "--timeout", "60"]
        if supplied is not None:
            source = self.root / "supplied.conf"
            source.write_bytes(supplied)
            args.extend(["--repair-file", f"{GUEST_PATH}={source}"])
        return args

    def selection_arguments(self, executable):
        case = json.loads(self.case.read_bytes())
        del case["required_file"]
        self.case.write_text(json.dumps(case))
        decoy = self.root / "parent.conf"
        decoy.write_bytes(b"gray")
        args = self.arguments(executable=executable, steps=1)
        return [*args, "--repair-file", f"/etc/parent.conf={decoy}"]

    def invoke(self, args, *, check_file=True):
        proc = subprocess.run([sys.executable, "-B", "-m", "scripts.run_unified_pipeline", *args],
                              cwd=PROJECT, capture_output=True, text=True, timeout=360)
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        return self.read_report(check_file=check_file)

    def read_report(self, *, check_file=True):
        report = json.loads((self.out / "unified_report.json").read_text())
        attempts = report["fork_file_attempts"]
        self.assertTrue(attempts, report)
        namespaces = []
        for index, attempt in enumerate(attempts):
            family = attempt["process_family"]
            self.assertEqual(attempt["iteration_index"], index)
            self.assertEqual(family["session_id"], report["session_id"])
            self.assertEqual(attempt["target_sha256"], self.binary_sha256)
            self.assertEqual(attempt["input_sha256"], digest(REQUEST))
            for key in ("attempt_id", "attempt_contract_sha256", "target_sha256", "input_sha256"):
                self.assertEqual(attempt[key], family[key])
            self.assertRegex(attempt["environment_tree_sha256"], "^[a-f0-9]{64}$")
            rows = family["processes"]
            self.assertEqual(rows["child"]["parent_pid"], rows["parent"]["pid"])
            self.assertEqual(rows["parent"]["exit_code"], 0)
            self.assertEqual(family["input_reader"], "child")
            if check_file:
                observed = family["file_observation"]
                self.assertEqual((observed["path"], observed["expected_sha256"]), (GUEST_PATH, digest(CONFIG)))
                self.assertEqual((observed["role"], observed["pid"]), ("child", rows["child"]["pid"]))
            namespaces.append(family["pid_namespace"])
        # Enumerate from the host PID namespace after the runtime returns.
        check = """import os, sys
from pathlib import Path
for entry in Path('/proc').glob('[0-9]*/ns/pid'):
    try:
        if os.readlink(entry) in sys.argv[1:]:
            sys.exit('surviving process in a completed attempt namespace: ' + str(entry))
    except FileNotFoundError:
        pass
"""
        subprocess.run(["sudo", sys.executable, "-c", check, *namespaces], check=True)
        return report

    def assert_missing(self, attempt):
        family = attempt["process_family"]
        self.assertEqual(family["status"], "complete", family)
        self.assertFalse(family["goal_reached"])
        self.assertEqual(family["file_observation"]["status"], "missing")
        self.assertEqual(family["processes"]["child"]["exit_code"], 10)

    def assert_read(self, family):
        observed = family["file_observation"]
        self.assertEqual((observed["status"], observed["bytes"], observed["sha256"]),
                         ("read", len(CONFIG), digest(CONFIG)))

    def test_resume_repairs_config_only_in_second_attempt(self):
        first = self.invoke(self.arguments(steps=1))
        self.assertEqual(first["outcome"], "paused", first)
        before, = first["fork_file_attempts"]
        self.assert_missing(before)
        self.assertTrue(any(decision["action"] == "provide_file" and decision["automatic_allowed"]
                            for decision in before["repair_plan"]), before)
        run = Path(first["run_dir"])
        original = [run / "config/prebuilt_execution.json", run / "config/repair_plan.json",
                    run / "logs/phase1/child/events.jsonl", *sorted((run / "logs/fork").glob("native.*"))]
        fingerprints = {p: digest(p.read_bytes()) for p in original}

        final = self.invoke(["resume", "--out", str(self.out), "--max-steps", "1"])
        previous, after = final["fork_file_attempts"]
        self.assertEqual(previous, before)
        self.assertEqual(fingerprints, {p: digest(p.read_bytes()) for p in original})
        self.assertNotEqual(before["attempt_id"], after["attempt_id"])
        self.assertNotEqual(before["attempt_contract_sha256"], after["attempt_contract_sha256"])
        self.assertNotEqual(before["environment_tree_sha256"], after["environment_tree_sha256"])
        self.assertNotIn("repair_application", before)
        receipt = after["repair_application"]
        self.assertEqual(receipt["state"], "completed")
        self.assertIs(receipt["dry_run"], False)
        self.assertEqual(receipt["source_attempt_id"], before["attempt_id"])
        self.assertEqual(receipt["plan_sha256"], before["repair_plan_sha256"])
        self.assertRegex(receipt["plan_sha256"], "^[a-f0-9]{64}$")
        self.assertTrue(any((row["resource"], row["action"], row["status"]) == (GUEST_PATH, "provide_file", "applied")
                            for row in receipt["results"]), receipt)
        fam = after["process_family"]
        self.assert_read(fam)
        self.assertEqual((fam["status"], fam["response_writer"], fam["processes"]["child"]["exit_code"]),
                         ("complete", "child", 0))
        self.assertTrue(fam["goal_reached"], fam)
        self.assertEqual(final["stop_reason"], "goal_reached")

    def test_selects_child_path_without_required_file(self):
        first = self.invoke(self.selection_arguments("decoy"))
        before, = first["fork_file_attempts"]
        self.assert_missing(before)
        self.assertEqual([(row["role"], row["path"]) for row in before["process_family"]["file_dependencies"]],
                         [("parent", "/etc/parent.conf"), ("child", GUEST_PATH)])
        self.assertEqual([d["resource"] for d in before["repair_plan"] if d["automatic_allowed"]], [GUEST_PATH])
        final = self.invoke(["resume", "--out", str(self.out)])
        previous, after = final["fork_file_attempts"]
        self.assertEqual(previous, before)
        self.assert_read(after["process_family"])
        self.assertTrue(after["process_family"]["repair_verified"])
        self.assertEqual(after["process_family"]["processes"]["parent"]["exit_code"], 0)
        self.assertEqual(final["stop_reason"], "goal_reached")

    def test_multiple_child_paths_without_required_file_stop_before_retry(self):
        report = self.invoke(self.selection_arguments("ambiguous"), check_file=False)
        row, = report["fork_file_attempts"]
        self.assertEqual(row["process_family"]["file_selection"], "ambiguous_child_files")
        self.assertFalse(any(d["automatic_allowed"] for d in row["repair_plan"]))
        self.assertEqual(report["stop_reason"], "no_automatic_repairs")

    def denied_catalog(self, supplied):
        report = self.invoke(self.arguments(supplied=supplied))
        attempt, = report["fork_file_attempts"]
        self.assert_missing(attempt)
        self.assertFalse(any(d["automatic_allowed"] for d in attempt["repair_plan"]), attempt)
        self.assertNotEqual(report["stop_reason"], "goal_reached")

    def test_missing_catalog_never_installs_a_file(self):
        self.denied_catalog(None)

    def test_wrong_catalog_digest_never_installs_a_file(self):
        self.denied_catalog(b"pink")

    def test_parent_reply_does_not_satisfy_child_goal(self):
        report = self.invoke(self.arguments(executable="parent-writes"))
        before, after = report["fork_file_attempts"]
        self.assert_missing(before)
        family = after["process_family"]
        self.assert_read(family)
        self.assertEqual((family["status"], family["response_writer"]), ("complete", "parent"))
        self.assertFalse(family["goal_reached"])
        self.assertNotEqual(report["stop_reason"], "goal_reached")

    def test_child_read_and_reply_without_terminal_are_incomplete(self):
        from scripts import run_unified_pipeline as unified
        from taintforge_env.prebuilt_runner import PrebuiltRootfsRunner

        class LostSecondTerminal(PrebuiltRootfsRunner):
            def _save_execution(self, context, guest_exit_code):
                if context.iteration.index == 1:
                    logs = context.run_dir / "logs"
                    events = (json.loads(row) for row in (logs / "phase1/child/events.jsonl").read_text().splitlines())
                    fork = next(e["data"] for e in events if e["event_type"] == "process_fork_child")
                    trace = logs / f"fork/native.{fork['child_pid']}"
                    lines = trace.read_bytes().splitlines(keepends=True)
                    if lines[-1] != b"+++ exited with 0 +++\n":
                        raise RuntimeError("expected an actual child exit before removing the terminal record")
                    trace.write_bytes(b"".join(lines[:-1]))
                return super()._save_execution(context, guest_exit_code)

        launch = unified.prepare(unified.parser().parse_args(self.arguments()))
        _, rc = unified.run_session(self.out, launch, max_steps=2, runner_factory=LostSecondTerminal)
        self.assertEqual(rc, 1)
        report = self.read_report()
        before, after = report["fork_file_attempts"]
        self.assert_missing(before)
        family = after["process_family"]
        self.assertEqual((report["outcome"], report["execution"]["guest_exit_code"]), ("intervention_required", 0))
        self.assert_read(family)
        self.assertEqual((family["status"], family["response_writer"]), ("incomplete", "child"))
        self.assertFalse(family["processes"]["child"]["terminal_observed"])
        self.assertFalse(family["goal_reached"])
