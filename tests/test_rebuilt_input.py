"""Cold import contracts for the fixed static i386 fork fixture."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from taintforge_env.elf_target import inspect_elf_target
from taintforge_env.rebuilt_input import import_rebuilt
from tests.elf_fixture import write_elf
from unpacker import unpack


PROJECT = Path(__file__).resolve().parents[1]


def load(path):
    return json.loads(path.read_bytes())


def save(path, value):
    path.write_text(json.dumps(value) + "\n")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class OrdinaryImportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "old-unpack"
        (self.root / "inputs").mkdir(parents=True)
        (self.root / "capture").mkdir()
        binary = self.root / "rebuilt.elf"
        write_elf(binary, arch="i386")
        shutil.copyfile(binary, self.root / "inputs/packed.elf")
        for name in ("unpacked.bin", "unpacked.json"):
            (self.root / "capture" / name).write_bytes(b"{}")
        entry = inspect_elf_target(binary).entry_point
        digest = sha(binary)
        summary = dict(schema_version=1, status=unpack.STATUS, all_selected_cases_match=True,
                       rebuilt_sha256=digest, packed_sha256=digest, entry=entry,
                       compared_artifacts=["packed", "rebuilt"], repetitions_per_artifact=2,
                       cases=1, guest_executions=4, reconstructed_elf_bytes=binary.stat().st_size)
        save(self.root / "summary.json", summary)
        save(self.root / "rebuild.json", dict(status="REBUILT_IMAGE", elf_sha256=digest, entry=hex(entry),
            elf_bytes=binary.stat().st_size, report_sha256=sha(self.root / "capture/unpacked.json"),
            dump_sha256=sha(self.root / "capture/unpacked.bin")))
        empty = hashlib.sha256(b"").hexdigest()
        row = dict(returncode=0, timed_out=False, rss_limit_hit=False, output_limit_exceeded=False,
                   stdout_bytes=0, stdout_sha256=empty, stderr_bytes=0, stderr_sha256=empty, output_files={})
        save(self.root / "comparisons.json", [dict(id="old", matched=True,
             executions={"packed": [row, row], "rebuilt": [row, row]})])
        self.dest = self.root.parent / "input/rebuilt.elf"

    def test_existing_ordinary_schema(self):
        receipt = import_rebuilt(self.root, self.dest)
        self.assertEqual(receipt["rebuilt_sha256"], sha(self.dest))
        self.assertEqual(set(receipt["receipt_sha256"]), {"summary", "comparisons", "rebuild"})
        self.assertNotIn("process_capture", receipt)

    def test_competing_imports_publish_one_complete_executable(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            receipts = list(pool.map(lambda _: import_rebuilt(self.root, self.dest), range(2)))
        self.assertEqual(receipts[0], receipts[1])
        self.assertEqual(sha(self.dest), receipts[0]["rebuilt_sha256"])
        self.assertTrue(os.access(self.dest, os.X_OK))
        self.assertEqual(list(self.dest.parent.iterdir()), [self.dest])

    def test_existing_unrelated_destination_is_preserved(self):
        self.dest.parent.mkdir()
        self.dest.write_bytes(b"prior output")
        with self.assertRaises(ValueError):
            import_rebuilt(self.root, self.dest)
        self.assertEqual(self.dest.read_bytes(), b"prior output")

    def test_invalid_image_is_not_installed(self):
        (self.root / "rebuilt.elf").write_bytes(b"bad")
        with self.assertRaises((ValueError, RuntimeError)):
            import_rebuilt(self.root, self.dest)
        self.assertFalse(self.dest.exists())

    def test_downgrade_and_linked_inputs_are_rejected(self):
        save(self.root / "process-capture.json", {})
        with self.assertRaisesRegex(ValueError, "ordinary unpack"):
            import_rebuilt(self.root, self.dest)
        (self.root / "process-capture.json").unlink()
        inputs = self.root / "inputs"
        moved = self.root.parent / "inputs"
        inputs.rename(moved)
        inputs.symlink_to(moved, target_is_directory=True)
        with self.assertRaises(OSError):
            import_rebuilt(self.root, self.dest)
        self.assertFalse(self.dest.exists())


class ColdForkImportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        qemu = os.environ.get("TF_QEMU_I386") or os.environ.get("TF_WARM_QEMU") or shutil.which("qemu-i386")
        plugin = os.environ.get("TF_PHASE1_PLUGIN")
        sdk = os.environ.get("TF_QEMU_INCLUDE")
        if not qemu or not (plugin or sdk):
            message = "set TF_QEMU_I386 and TF_QEMU_INCLUDE or TF_PHASE1_PLUGIN"
            if os.environ.get("TF_TEST_COLD_HANDOFF_E2E") == "1":
                raise RuntimeError(message)
            raise unittest.SkipTest(message)
        cls.qemu = Path(qemu).resolve(strict=True)
        cls.plugin = Path(plugin).resolve(strict=True) if plugin else unpack.build_plugin(sdk, cls.work / "plugin")
        for name, defines, follow in (("child", ["ROOT_FIRST"], True), ("parent", ["BOTH", "CHILD_IDLE"], True),
                                      ("no-fork", ["NO_FORK"], True), ("ordinary", ["NO_FORK"], False)):
            build = cls.work / name
            build.mkdir()
            obj, elf = build / "guest.o", build / "guest.elf"
            flags = [arg for define in defines for arg in ("--defsym", define + "=1")]
            subprocess.run(["as", "--32", *flags, "-o", obj, PROJECT / "tests/phase1_unpack_fork.S"], check=True)
            subprocess.run(["ld", "-m", "elf_i386", "-static", "-o", elf, obj], check=True)
            unpack.unpack_sample(elf, build / "out", qemu=cls.qemu, plugin=cls.plugin,
                                 cases=[{"id": "fork"}], follow_fork=follow)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "relocated-capture"
        shutil.copytree(self.work / "child/out", self.root)
        self.dest = self.root.parent / "input/rebuilt.elf"

    def family(self, change):
        summary = load(self.root / "summary.json")
        selection = summary["process_capture"]
        change(selection)
        save(self.root / "process-capture.json", selection)
        save(self.root / "summary.json", summary)

    def rejected(self):
        with self.assertRaises((ValueError, OSError, RuntimeError)):
            import_rebuilt(self.root, self.dest)
        self.assertFalse(self.dest.exists())

    def test_relocated_child_cold_executes(self):
        receipt = import_rebuilt(self.root, self.dest)
        selected = receipt["process_capture"]
        self.assertEqual((selected["selected_role"], selected["selected_directory"]), ("child", "capture/child"))
        self.assertTrue(selected["fork_observed"])
        self.assertTrue(selected["artifact_hashes_recorded"])
        self.assertEqual(selected["selected_instance"], load(self.root / "capture/child/unpacked.json")["analysis_instance_id"])
        self.assertEqual(receipt["packed_sha256"], sha(self.root / "inputs/packed.elf"))
        self.assertEqual(receipt["rebuilt_sha256"], sha(self.dest))
        child = subprocess.run([self.qemu, self.dest], capture_output=True, timeout=30, check=True)
        self.assertEqual((child.stdout, child.stderr), (b"fork-child-ok\n", b""))

    def test_parent_and_no_fork_keep_their_distinct_profiles(self):
        for name, observed in (("parent", True), ("no-fork", False), ("ordinary", False)):
            with self.subTest(name=name):
                receipt = import_rebuilt(self.work / name / "out", self.root.parent / name / "rebuilt.elf")
                if name == "ordinary":
                    self.assertNotIn("process_capture", receipt)
                else:
                    selected = receipt["process_capture"]
                    self.assertEqual((selected["selected_role"], selected["selected_directory"]), ("parent", "capture"))
                    self.assertIs(selected["fork_observed"], observed)

    def test_fork_archive_from_before_artifact_hashes(self):
        self.family(lambda family: family.pop("artifact_sha256"))
        receipt = import_rebuilt(self.root, self.dest)
        self.assertFalse(receipt["process_capture"]["artifact_hashes_recorded"])
        self.assertEqual(receipt["process_capture"]["selected_role"], "child")

    def test_packed_file_and_edited_summary_cannot_replace_the_capture_input(self):
        packed = self.root / "inputs/packed.elf"
        packed.write_bytes(packed.read_bytes() + b"other")
        summary = load(self.root / "summary.json")
        summary["packed_sha256"] = sha(packed)
        save(self.root / "summary.json", summary)
        self.rejected()

    def test_conflicting_summary_and_standalone_receipt(self):
        family = load(self.root / "process-capture.json")
        family["selected_role"] = "parent"
        save(self.root / "process-capture.json", family)
        self.rejected()

    def test_role_directory_and_instance_must_match(self):
        for directory in ("capture", "../foreign", str(self.root / "capture/child")):
            with self.subTest(directory=directory):
                self.family(lambda s: s.update(selected_directory=directory))
                self.rejected()
        self.family(lambda s: s.update(selected_directory="capture/child", selected_instance=s["processes"]["parent"]["analysis_instance_id"]))
        self.rejected()

    def test_symlink_to_valid_child_is_rejected(self):
        child = self.root / "capture/child"
        other = self.root.parent / "other"
        child.rename(other)
        child.symlink_to(other, target_is_directory=True)
        self.rejected()

    def test_foreign_verification_is_rejected(self):
        shutil.copyfile(self.work / "parent/out/capture-verification.json", self.root / "capture-verification.json")
        self.rejected()

    def test_ambiguous_capture_is_rejected(self):
        self.family(lambda s: s["processes"]["parent"].update(capture_status="success"))
        self.rejected()

    def test_corrupt_selected_dump_is_rejected(self):
        dump = self.root / "capture/child/unpacked.bin"
        dump.write_bytes(dump.read_bytes()[::-1])
        self.rejected()

    def test_native_fork_record_is_bound_to_both_processes(self):
        self.family(lambda s: s["fork"].update(fork_trace_seq=s["fork"]["fork_trace_seq"] + 1))
        self.rejected()

    def test_comparison_requires_process_evidence_even_in_legacy_archive(self):
        self.family(lambda s: s.pop("artifact_sha256"))
        rows = load(self.root / "comparisons.json")
        for group in rows[0]["executions"].values():
            for record in group:
                record.pop("process_exits")
                record.pop("payload_role")
        save(self.root / "comparisons.json", rows)
        self.rejected()

    def test_role_evidence_cannot_be_downgraded_to_ordinary_status(self):
        summary = load(self.root / "summary.json")
        summary.update(status=unpack.STATUS)
        del summary["process_capture"]
        save(self.root / "summary.json", summary)
        (self.root / "process-capture.json").unlink()
        self.rejected()

    def test_cold_rebuilt_root_cannot_hide_a_second_process(self):
        self.family(lambda s: s.pop("artifact_sha256"))
        rows = load(self.root / "comparisons.json")
        for i, record in enumerate(rows[0]["executions"]["rebuilt"]):
            record["process_exits"]["child"] = {"pid": record["root_pid"] + 1000, "returncode": 0, "signal": None}
            save(self.root / f"runs/case-000/rebuilt/{i}/result.json", record)
        save(self.root / "comparisons.json", rows)
        self.rejected()

    def test_missing_or_incomplete_capture_is_rejected(self):
        evidence = self.root / "capture/child/events.jsonl"
        events = evidence.read_bytes().splitlines(keepends=True)
        evidence.write_bytes(b"".join(events[:-1]))
        self.rejected()
        (self.root / "process-capture.json").unlink()
        self.rejected()

    def test_two_cases_and_optional_original(self):
        corpus = PROJECT / "unpacker/mvp/corpus"
        archive = self.root.parent / "with-original"
        unpack.unpack_sample(corpus / "jsmn.upx", archive, qemu=self.qemu, plugin=self.plugin,
                             cases=[{"id": "object", "stdin_base64": "e30K"}, {"id": "array", "stdin_base64": "W10K"}],
                             oracle=corpus / "jsmn.original", follow_fork=True)
        receipt = import_rebuilt(archive, self.dest)
        self.assertEqual(receipt["cases"], 2)
        (archive / "inputs/original.elf").write_bytes(b"foreign")
        with self.assertRaisesRegex(ValueError, "original comparison ELF"):
            import_rebuilt(archive, self.root.parent / "another.elf")

    def test_foreign_replay_and_substituted_stdout_are_rejected(self):
        run = self.root / "runs/case-000/rebuilt/0"
        original = (run / "result.json").read_bytes()
        shutil.copyfile(self.work / "parent/out/runs/case-000/rebuilt/0/result.json", run / "result.json")
        self.rejected()
        (run / "result.json").write_bytes(original)
        (run / "stdout").write_bytes(b"other-output!\n")
        self.rejected()

    @unittest.skipUnless(os.environ.get("TF_TEST_COLD_HANDOFF_E2E") == "1",
                         "enable the privileged Phase 2 test with TF_TEST_COLD_HANDOFF_E2E=1")
    def test_root_first_through_phase2(self):
        out = self.root.parent / "phase2"
        cli = [sys.executable, "-B", "-m", "scripts.run_unified_pipeline"]
        result = subprocess.run([*cli, "run", "--rebuilt-from", self.root, "--out", out,
            "--qemu", self.qemu, "--plugin", self.plugin, "--network", "none", "--max-iterations", "1",
            "--max-steps", "1", "--timeout", "120"], cwd=PROJECT, capture_output=True, text=True, timeout=300)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        report = load(out / "unified_report.json")
        selected = report["rebuilt_input"]["process_capture"]
        self.assertEqual((selected["selected_role"], selected["selected_directory"]), ("child", "capture/child"))
        self.assertEqual(report["launch_source"], "rebuilt_elf")
        self.assertEqual(report["executions_this_invocation"], 1)
        self.assertEqual(report["execution"]["guest_exit_code"], 0)
        self.assertEqual(report["finalization"]["status"], "completed")
        self.assertIs(report["finalization"]["guest_stop_confirmed"], True)
        self.assertEqual(report["rebuilt_input"]["packed_sha256"], sha(self.root / "inputs/packed.elf"))
        self.assertEqual(report["rebuilt_input"]["rebuilt_sha256"], sha(out / "input/rebuilt.elf"))
        stdout = (Path(report["run_dir"]) / "logs/runtime_stdout.log").read_bytes()
        self.assertEqual(stdout.splitlines().count(b"fork-child-ok"), 1)
        verification = subprocess.check_output([*cli, "verify", "--out", out], cwd=PROJECT, timeout=120)
        self.assertIs(json.loads(verification)["binding_verified"], True)
