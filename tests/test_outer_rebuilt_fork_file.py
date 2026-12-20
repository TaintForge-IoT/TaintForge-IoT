import copy
import json
import os
from pathlib import Path
import platform
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

from experiments.outer_vm.linux import build_image, fork_evidence, rebuilt_fork_evidence as evidence
from experiments.outer_vm.linux.fork_case import (CASE, CONFIG, CONFIG_PATH, JOBS, PACKED_SHA256, PROBE_ELF_SHA256,
                                                 PROBE_REPLY, REBUILT_JOBS, REBUILT_SHA256, digest)
from experiments.outer_vm.linux.fork_guest import build_fixture, reject_changed_image
from scripts import check_outer_linux as vm
from taintforge_env.phase1_runtime import Phase1Runtime, Phase1RuntimeError


class RebuiltForkFileTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)

    @unittest.skipUnless(sys.platform == "linux" and platform.machine() == "x86_64"
                         and shutil.which("as") and shutil.which("ld"),
                         "requires x86 GNU binutils")
    def test_comparison_fixtures_have_distinct_pinned_identities(self):
        for writer in ("child", "parent"):
            elf = build_fixture(build_image.PROJECT / "tests/phase2_fork_file.S", self.work, writer,
                                archive_probe=True)
            self.assertEqual(digest(elf.read_bytes()), PROBE_ELF_SHA256[writer])
        hashes = [value for table in (PROBE_ELF_SHA256, PACKED_SHA256, REBUILT_SHA256) for value in table.values()]
        self.assertEqual(len(set(hashes)), len(hashes))

    def test_verify_process_requires_expected_bytes_exit_and_recorded_invocation(self):
        folder = Path("runs/case-000/rebuilt/0")
        dest = self.work / folder
        dest.mkdir(parents=True)
        guest = Path("/n/first/unpack-child")
        argv = [evidence.QEMU, "-0", "target.elf", str(guest / "rebuilt.elf"), "--identity"]
        case = {"id": "identity"}
        (dest / "command.json").write_text(json.dumps({"argv": argv, "cwd": str(guest / folder), "case": case}))
        row = dict(returncode=0, timed_out=False, rss_limit_hit=False, output_limit_exceeded=False)
        for name, data in (("stdout", PROBE_REPLY), ("stderr", b"")):
            (dest / name).write_bytes(data)
            row[name + "_bytes"], row[name + "_sha256"] = len(data), digest(data)
        (dest / "stdin.bin").write_bytes(b"")
        (dest / "result.json").write_text(json.dumps(row))
        evidence.verify_process(self.work, guest, folder, case, argv, row)
        for change in ({"returncode": False}, {"timed_out": True},
                       {"stdout_sha256": digest(b"other")}, {"stdout_bytes": 0}):
            modified = row | change
            (dest / "result.json").write_text(json.dumps(modified))
            with self.subTest(change=change), self.assertRaises(ValueError):
                evidence.verify_process(self.work, guest, folder, case, argv, modified)
        (dest / "result.json").write_text(json.dumps(row))
        for recorded, command in ((Path("/n/second/unpack-child"), argv), (guest, [evidence.QEMU, "direct.elf"])):
            with self.assertRaises(ValueError):
                evidence.verify_process(self.work, recorded, folder, case, command, row)

    def test_both_reports_must_name_the_same_verified_import(self):
        receipt = {"rebuilt_sha256": REBUILT_SHA256["child"], "packed_sha256": PACKED_SHA256["child"]}
        good = {"launch_source": "rebuilt_elf", "rebuilt_input": receipt}
        for wrong in (good | {"launch_source": "original_elf"},
                      good | {"rebuilt_input": receipt | {"packed_sha256": PACKED_SHA256["parent"]}}):
            for reports in ((wrong, good), (good, wrong)):
                raw = [json.dumps(report).encode() for report in reports]
                with patch.object(fork_evidence, "save_file", side_effect=raw), self.assertRaisesRegex(
                        ValueError, "differs from the verified unpack archive"):
                    fork_evidence.collect_session(None, self.work, self.work, "positive", "positive", {}, {},
                                                  archive=(receipt, {}))

    def test_repeat_requires_new_capture_and_same_artifacts(self):
        handoff = dict(packed_sha256=PACKED_SHA256["child"], rebuilt_sha256=REBUILT_SHA256["child"],
                       capture_session_id="unpack-first")
        first = dict(status="passed", fixture_sha256=REBUILT_SHA256["child"], runtime_sha256={"qemu": "one"},
                     job=REBUILT_JOBS["first"], boot_id="a", nonce="1" * 32, positive={"handoff": handoff})
        second = first | dict(job=REBUILT_JOBS["cold_restart"], boot_id="b", nonce="2" * 32,
                              positive={"handoff": handoff | {"capture_session_id": "unpack-second"}})
        vm.validate_repeat([first, second], first["runtime_sha256"])
        for change in ({"capture_session_id": "unpack-first"}, {"packed_sha256": PACKED_SHA256["parent"]},
                       {"rebuilt_sha256": REBUILT_SHA256["parent"]}):
            altered = copy.deepcopy(second)
            altered["positive"]["handoff"].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                vm.validate_repeat([first, altered], first["runtime_sha256"])
        with self.assertRaises(ValueError):
            vm.validate_repeat([first, second | {"job": JOBS["cold_restart"]}], first["runtime_sha256"])

    def test_tcg_deadline_covers_four_attempts(self):
        row = dict(job=REBUILT_JOBS["first"], case="first", nonce="1" * 32, guest_clock="default")
        for accel, deadline in (("tcg", 3600), ("kvm", vm.DEADLINE)):
            with patch.object(vm, "run_owned") as run:
                vm.boot(row, self.work, self.work / "disk", self.work, "qemu-system-x86_64", accel)
            self.assertEqual(run.call_args.args[-1], deadline)


@unittest.skipUnless(os.environ.get("TF_REBUILT_FORK_VM_RESULT"), "set TF_REBUILT_FORK_VM_RESULT to a finished run")
class SavedArchiveTests(unittest.TestCase):
    def setUp(self):
        out = Path(os.environ["TF_REBUILT_FORK_VM_RESULT"]).resolve(strict=True)
        report = json.loads((out / "report.json").read_bytes())
        self.assertEqual(report["profile"], "outer-linux-rebuilt-fork-file-v1")
        self.first = report["runs"][0]
        self.original = out / "first/unpack-child"
        self.recorded = Path("/n") / self.first["nonce"] / "unpack-child"
        self.plugin = Phase1Runtime.load(out / "first/unpack-runtime/libtaintforge_ir.so")
        self.qemu_sha = self.first["runtime_sha256"][evidence.QEMU]

    def test_saved_reconstruction_binds_import_to_both_attempts(self):
        receipt, observed = evidence.verify_archive(self.original, self.recorded, "child", self.plugin, self.qemu_sha)
        self.assertEqual(observed, self.first["positive"]["handoff"])
        for attempt in self.first["positive"]["attempts"]:
            self.assertEqual(attempt["executed_elf_sha256"], receipt["rebuilt_sha256"])
            self.assertNotEqual(attempt["executed_elf_sha256"], receipt["packed_sha256"])

    def test_saved_archive_rejects_foreign_boot_or_writer(self):
        for path, writer in ((Path("/n/foreign/unpack-child"), "child"), (self.recorded, "parent")):
            with self.assertRaises((Phase1RuntimeError, ValueError)):
                evidence.verify_archive(self.original, path, writer, self.plugin, self.qemu_sha)

    def test_cli_rejects_a_damaged_relocated_elf_before_publishing_a_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            case, config = work / "case.json", work / "config"
            case.write_text(json.dumps(CASE))
            config.write_bytes(CONFIG)
            command = [sys.executable, "-B", "-m", "scripts.run_unified_pipeline"]
            options = ["--network", "none", "--fork-case", str(case),
                       "--repair-file", f"{CONFIG_PATH}={config}", "--max-steps", "1"]
            with patch.dict(os.environ, PYTHONPATH=str(build_image.PROJECT)):
                status = reject_changed_image(command, work, self.original, options)
            self.assertEqual(status, 1)
            self.assertIn("rebuilt ELF identity", (work / "rejection.log").read_text())
            self.assertFalse((work / "rejected").exists())

    def test_byte_changes_to_capture_commands_dump_or_rebuilt_fail(self):
        for member in ("capture/unpacked.bin", "rebuilt.elf", "capture-process/command.json",
                       "runs/case-000/packed/0/stdout"):
            with self.subTest(member=member), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "unpack-child"
                shutil.copytree(self.original, root)
                path = root / member
                data = path.read_bytes()
                if member.endswith("command.json"):
                    value = json.loads(data)
                    value["argv"][-2] = str(self.recorded / "rebuilt.elf")
                    path.write_text(json.dumps(value))
                else:
                    path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
                with self.assertRaises((Phase1RuntimeError, ValueError)):
                    evidence.verify_archive(root, self.recorded, "child", self.plugin, self.qemu_sha)
