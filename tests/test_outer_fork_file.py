import copy
import json
import platform
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

from experiments.outer_vm.linux import build_image, fork_evidence as evidence
from experiments.outer_vm.linux.fork_case import CASE, CONFIG, CONFIG_PATH, ELF_SHA256, JOBS, PROFILES, REPLY, digest
from experiments.outer_vm.linux.fork_guest import build_fixture
from experiments.outer_vm.linux.output import DiskReader, FORK_LIMITS, OutputLimit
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

    @unittest.skipUnless(shutil.which("debugfs") and shutil.which("mke2fs"), "requires e2fsprogs")
    def test_empty_file_is_distinct_from_missing_file_and_directory(self):
        root = self.work / "root"
        (root / "dir").mkdir(parents=True)
        (root / "empty").touch()
        (root / "large").write_bytes(b"x" * 33)
        (root / "link").symlink_to("empty")
        (root / "file").write_bytes(CONFIG)
        disk = self.work / "ext4.raw"
        subprocess.run(["mke2fs", "-q", "-t", "ext4", "-F", "-d", root, disk, "16M"], check=True)
        row = {}
        reader = DiskReader(disk, row)
        self.assertEqual(reader.read("/empty"), b"")
        self.assertIsNone(reader.read("/missing", missing=True))
        for path in ("/missing", "/dir", "/link"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                reader.read(path)
        with self.assertRaises(ValueError):
            reader.read("/empty", missing=True)
        self.assertEqual(reader.read("/file", digest=True), digest(CONFIG))
        with self.assertRaises(OutputLimit):
            reader.read("/large", "config")
        self.assertEqual(row["output_limit"]["declared_bytes"], 33)
        self.assertEqual(row["output_limit"]["operation"], "stat")
        self.assertNotIn("fork.config", row["output_bytes"])
        self.assertEqual(row["output_bytes"]["fork.record"], len(CONFIG))
        self.assertGreater(row["output_bytes"]["fork.stat"], 0)

    @unittest.skipUnless(shutil.which("debugfs") and shutil.which("mke2fs"), "requires e2fsprogs")
    def test_unexpected_overrun_fails_both_file_profiles_and_removes_private_disk(self):
        for profile, jobs in PROFILES.items():
            with self.subTest(profile=profile):
                out = self.work / profile
                root = out / "tree"
                row = dict(case="first", nonce=uuid.uuid4().hex, job=jobs["first"])
                boot = root / "n" / row["nonce"]
                boot.mkdir(parents=True)
                (boot / "case.json").write_text(json.dumps(CASE))
                (boot / "supplied.conf").write_bytes(CONFIG)
                programs = [evidence.QEMU, evidence.PLUGIN, "/usr/bin/strace",
                            "/opt/tf-runtime/observer/libnetwork_endpoint.so"]
                if profile == "rebuilt-fork-file":
                    programs.append("/usr/bin/upx")
                    guest_path = Path(evidence.PLUGIN)
                    dest = out / "first/unpack-runtime" / guest_path.name
                    kind = "plugin"
                else:
                    guest_path = Path("/n") / row["nonce"] / "positive/paused.json"
                    dest = out / "first/positive/paused.json"
                    kind = "record"
                for path in programs:
                    tool = root / path.lstrip("/")
                    tool.parent.mkdir(parents=True, exist_ok=True)
                    tool.write_bytes(b"tool")
                receipt = dict(status="completed", nonce=row["nonce"], job=row["job"], arch="x86_64",
                               fresh_work_directory=True, interfaces_before=["lo"], interfaces_after=["lo"],
                               shared_mounts_before=[], shared_mounts_after=[], boot_id=str(uuid.uuid4()),
                               kernel="test", runtime_sha256={p: digest(b"tool") for p in programs},
                               checks={"positive": {}})
                (root / "tf-result.json").write_text(json.dumps(receipt))
                oversized = root / guest_path.relative_to("/")
                oversized.parent.mkdir(parents=True, exist_ok=True)
                with oversized.open("wb") as stream:
                    stream.truncate(FORK_LIMITS[kind] + 1)
                disk = out / "base.raw"
                subprocess.run(["mke2fs", "-q", "-t", "ext4", "-F", "-d", root, disk, "16M"], check=True)
                with patch.object(vm, "boot"), self.assertRaises(OutputLimit):
                    vm.run_case(row, out, out, "qemu", "tcg", vm.sha(disk))
                self.assertEqual(row["workload_status"], "failed")
                self.assertEqual(row["output_limit"]["guest_path"], str(guest_path))
                self.assertEqual(row["output_limit"]["declared_bytes"], FORK_LIMITS[kind] + 1)
                self.assertTrue(row["private_disk_removed"] and row["disk_directory_removed"])
                self.assertFalse(dest.exists())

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
        with patch.object(evidence, "DiskReader") as read, self.assertRaises(ValueError):
            evidence.collect_boot("disk", self.work, {"nonce": a["nonce"]}, b)
        read.assert_not_called()
