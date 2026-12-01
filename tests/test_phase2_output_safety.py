import io
import json
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import run_sample
from taintforge_env.auto_sysroot import create_auto_sysroot
from taintforge_env.orchestrator import OrchestratorConfig, OrchestratorError, Phase2Orchestrator
from taintforge_env.parser import load_taint_log


class Phase2OutputTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.taint = self.root / "input.json"
        self.binary = self.root / "fixture"
        self.binary.write_bytes(b"output handling fixture")
        self.taint.write_text(json.dumps({"arch": "X86", "oep": "0x1000", "base": "0x1000"}))
        self.out = self.root / "result"

        stack = ExitStack()
        self.addCleanup(stack.close)
        for name in ("check_dependencies", "build_environment", "fix_output_ownership",
                     "cleanup_network_namespace"):
            setattr(self, name, stack.enter_context(patch.object(Phase2Orchestrator, name)))

    def run_cli(self, *args):
        argv = ["run_sample", "--network", "none", "--build-only",
                "--taint", str(self.taint), "--binary", str(self.binary), *map(str, args)]
        with patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            run_sample.main()

    def test_foreign_output_is_untouched_in_both_modes(self):
        self.out.mkdir()
        report = self.out / "report.json"
        marker = self.out / "marker"
        report.write_bytes(b"previous result")
        marker.touch()
        for flags in ([], ["--keep-workdir"]):
            with self.subTest(flags=flags), self.assertRaises(SystemExit):
                self.run_cli("--out", self.out, *flags)
            self.assertEqual(report.read_bytes(), b"previous result")
            self.assertEqual(set(self.out.iterdir()), {report, marker})
        self.assertFalse((self.root / "_auto_sysroots").exists())
        self.fix_output_ownership.assert_not_called()
        self.cleanup_network_namespace.assert_not_called()

    def test_two_callers_cannot_claim_the_same_new_output(self):
        config = OrchestratorConfig(self.taint, self.binary, None, self.out)
        owner = Phase2Orchestrator(config)
        contender = Phase2Orchestrator(config)
        owner.prepare_workdir()
        prior = self.out / "report.json"
        prior.write_bytes(b"owned result")
        with self.assertRaisesRegex(OrchestratorError, "Output already exists"):
            contender.run()
        self.assertEqual(prior.read_bytes(), b"owned result")
        self.fix_output_ownership.assert_not_called()
        self.cleanup_network_namespace.assert_not_called()

    def test_previous_manifest_must_name_this_output(self):
        config = self.out / "config"
        config.mkdir(parents=True)
        path = config / "run_manifest.json"
        raw = json.dumps({"schema_version": 1, "run_id": "old", "output": {"path": str(self.root)}})
        path.write_text(raw)
        with self.assertRaises(SystemExit):
            self.run_cli("--out", self.out, "--keep-workdir")
        self.assertEqual(path.read_text(), raw)
        self.assertEqual(list(self.root.glob("result-*")), [])

    def test_retry_preserves_prior_report_manifest_and_sysroot(self):
        self.run_cli("--out", self.out)
        manifest = self.out / "config" / "run_manifest.json"
        original = manifest.read_bytes()
        (self.out / "report.json").write_bytes(b"saved report")
        old_base = Path(json.loads(original)["inputs"]["sysroot"]["path"])
        (old_base / "etc" / "hostname").write_text("previous host")
        with self.assertRaises(SystemExit):
            self.run_cli("--out", self.out)
        self.run_cli("--out", self.out, "--keep-workdir")
        retry, = self.root.glob("result-*")
        new = json.loads((retry / "config" / "run_manifest.json").read_text())
        self.assertEqual(new["output"]["path"], str(retry))
        self.assertNotEqual(new["run_id"], json.loads(original)["run_id"])
        self.assertEqual(manifest.read_bytes(), original)
        self.assertEqual((self.out / "report.json").read_bytes(), b"saved report")
        self.assertEqual((old_base / "etc" / "hostname").read_text(), "previous host")
        new_base = Path(new["inputs"]["sysroot"]["path"])
        self.assertEqual(new_base.parent, retry)
        self.assertIn("arch=x86\n", (new_base / ".taintforge-auto-sysroot").read_text())
        self.assertEqual((new_base / "etc" / "hostname").read_text(), "iot-device\n")

    def test_default_output_is_unique_and_explicit_sysroot_is_preserved(self):
        supplied = self.root / "vendor"
        supplied.mkdir()
        with patch.object(Path, "cwd", return_value=self.root):
            self.run_cli("--sysroot", supplied)
            self.run_cli("--sysroot", supplied)
        outputs = list((self.root / "workdir").glob("phase2-*"))
        self.assertEqual(len(outputs), 2)
        for out in outputs:
            manifest = json.loads((out / "config" / "run_manifest.json").read_text())
            self.assertEqual(manifest["inputs"]["sysroot"]["path"], str(supplied))
            self.assertFalse((out / "base-sysroot").exists())
        self.assertEqual(list(supplied.iterdir()), [])

    def test_invalid_arch_precedes_all_output_writes(self):
        self.taint.write_text(json.dumps({"arch": "unknown-arch", "oep": "0x1", "base": "0x0"}))
        before = set(self.root.iterdir())
        with self.assertRaises(SystemExit) as error:
            self.run_cli("--out", self.out)
        self.assertEqual(error.exception.code, 2)
        self.assertEqual(set(self.root.iterdir()), before)
        self.fix_output_ownership.assert_not_called()

    def test_linked_output_and_existing_sysroot_are_refused(self):
        target = self.root / "stored"
        target.mkdir()
        self.out.symlink_to(target, target_is_directory=True)
        with self.assertRaises(SystemExit):
            self.run_cli("--out", self.out / "nested")
        self.assertEqual(list(target.iterdir()), [])
        base = target / "base-sysroot"
        base.mkdir()
        log = load_taint_log(self.taint)
        with self.assertRaises(FileExistsError):
            create_auto_sysroot(target, log)
        self.assertEqual(list(base.iterdir()), [])

    def test_parent_replaced_by_a_symlink_before_claim_is_refused(self):
        parent = self.root / "parent"
        foreign = self.root / "foreign"
        parent.mkdir()
        foreign.mkdir()
        runner = Phase2Orchestrator(OrchestratorConfig(self.taint, self.binary, None, parent / "run"))
        parent.rmdir()
        parent.symlink_to(foreign, target_is_directory=True)
        with self.assertRaises(OrchestratorError):
            runner.run()
        self.assertEqual(list(foreign.iterdir()), [])
        self.fix_output_ownership.assert_not_called()

    def test_network_wrapper_checks_output_before_starting_services(self):
        self.out.mkdir()
        marker = self.out / "marker"
        marker.touch()
        script = Path(run_sample.__file__).with_name("run_c2_record_local_e2e.sh")
        linked = self.root / "linked"
        linked.symlink_to(self.out, target_is_directory=True)
        for out, expected in ((self.out, "Output already exists"), (linked / "new", "Invalid output path")):
            with self.subTest(out=out):
                result = subprocess.run(["bash", str(script), str(out)], capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr)
                self.assertNotIn("Starting local mock", result.stdout)
        self.assertEqual(list(self.out.iterdir()), [marker])
