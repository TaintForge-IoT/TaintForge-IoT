import copy
import platform
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from experiments.outer_vm.linux import build_image, fork_evidence as evidence
from experiments.outer_vm.linux.fork_case import CONFIG, CONFIG_PATH, ELF_SHA256, JOBS, REPLY, digest
from experiments.outer_vm.linux.fork_guest import build_fixture
from scripts import check_outer_linux as vm
from taintforge_env import fork_observation
from tests import test_fork_observation as stdio


class ForkVmTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)

    def test_guest_imports_from_the_packaged_tree(self):
        sources = build_image.copy_sources(self.work, fork_file=True)
        for name in ("tests/phase2_fork_file.S", "experiments/outer_vm/linux/fork_guest.py"):
            self.assertIn(name, sources)
        script = ("import sys; sys.path.insert(0,sys.argv[1]); "
                  "from experiments.outer_vm.linux import fork_guest; "
                  "from scripts import run_unified_pipeline; "
                  "from taintforge_env import fork_observation; from unpacker import unpack")
        subprocess.run([sys.executable, "-IB", "-c", script, str(self.work / "opt/tf")], cwd=self.work, check=True)

    @unittest.skipUnless(shutil.which("as") and shutil.which("ld") and sys.platform == "linux"
                         and platform.machine() == "x86_64", "requires GNU x86 binutils")
    def test_both_fixture_binaries_have_the_pinned_identity(self):
        for writer in ("child", "parent"):
            binary = build_fixture(build_image.PROJECT / "tests/phase2_fork_file.S", self.work, writer)
            self.assertEqual(digest(binary.read_bytes()), ELF_SHA256[writer])

    def test_relocation_uses_the_original_descriptor_paths(self):
        previous = stdio.EvidenceTests()
        previous.setUp()
        self.addCleanup(previous.doCleanups)
        old = previous.run
        original = previous.verify()
        self.assertTrue(original["goal_reached"], original)
        archive = self.work / "evidence"
        shutil.copytree(old, archive)
        previous.context.run_dir = archive
        observed = fork_observation.collect(previous.context, previous.case, 0, recorded_run=old)
        self.assertEqual(observed, original)
        wrong = fork_observation.collect(previous.context, previous.case, 0, recorded_run=self.work / "other-boot")
        self.assertEqual(wrong["status"], "incomplete")
        self.assertFalse(wrong["goal_reached"])

    def test_empty_file_is_distinct_from_missing_file_and_directory(self):
        path = Path("/file")
        def result(stdout=b"", stderr=b""):
            return subprocess.CompletedProcess([], 0, stdout, stderr)
        with patch.object(subprocess, "run", side_effect=[result(b"Inode: 2 Type: regular Size: 0"), result()]):
            self.assertEqual(evidence.disk_file("disk", path, 32), b"")
        for stat in (result(stderr=b"File not found by ext2_lookup"), result(b"Type: directory Size: 0"),
                     result(b"Type: regular Size: 33")):
            with patch.object(subprocess, "run", return_value=stat), self.assertRaises(ValueError):
                evidence.disk_file("disk", path, 32)
        with patch.object(subprocess, "run", return_value=result(stderr=b"I/O error")), self.assertRaises(ValueError):
            evidence.disk_file("disk", path, 32, missing=True)

    def test_correct_stdout_can_still_be_a_failed_goal(self):
        family = {"input_reader": "child", "response_writer": "parent", "status": "complete", "goal_reached": False,
                  "processes": {"parent": {"pid": 7, "exit_code": 0, "terminal_observed": True},
                                "child": {"pid": 9, "parent_pid": 7, "exit_code": 0, "terminal_observed": True}},
                  "file_observation": {"role": "child", "pid": 9, "path": CONFIG_PATH, "after_input": True,
                                       "status": "read", "sha256": digest(CONFIG), "expected_sha256": digest(CONFIG),
                                       "bytes": len(CONFIG)}}
        self.assertFalse(evidence.check_family(family, 1, "parent", REPLY)["goal_reached"])
        lost = copy.deepcopy(family)
        lost.update(response_writer="child", status="incomplete")
        lost["processes"]["child"].update(terminal_observed=False, exit_code=None)
        self.assertFalse(evidence.check_family(lost, 1, "terminal", REPLY)["goal_reached"])
        for f, mode in ((family, "positive"), (lost, "positive"), (family | {"goal_reached": True}, "parent"),
                        (lost | {"goal_reached": True}, "terminal")):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                evidence.check_family(f, 1, mode, REPLY)

    def test_binding_and_cold_repeat(self):
        a = dict(status="passed", fixture_sha256=ELF_SHA256["child"], runtime_sha256={"qemu": "p"},
                 job=JOBS["first"], boot_id="a", nonce="1"*32)
        b = a | dict(job=JOBS["cold_restart"], boot_id="b", nonce="2"*32)
        vm.validate_repeat([a, b], a["runtime_sha256"])
        for key in ("nonce", "job", "boot_id"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                vm.validate_repeat([a, b | {key: a[key]}], a["runtime_sha256"])
        with patch.object(evidence, "disk_file") as read, self.assertRaises(ValueError):
            evidence.collect_boot("disk", self.work, {"nonce": a["nonce"]}, b)
        read.assert_not_called()
