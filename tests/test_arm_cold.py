"""ARM32 import contracts, independent of an installed guest emulator."""
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest

from taintforge_env.arm_cold import snapshot_outputs
from taintforge_env.rootfs_diff import snapshot_rootfs
from taintforge_env.rebuilt_input import import_rebuilt
from unpacker.unpack import ARM_PACKED_LAYOUT_STATUS, ARM_STATUS
from unpacker.unpack_process import validate_cases


def save(path, data):
    path.write_text(json.dumps(data))


def digest(data):
    return hashlib.sha256(data).hexdigest()


class ArmColdImportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "unpack"
        self.dest = self.root.parent / "phase2" / "rebuilt.elf"
        (self.root / "inputs").mkdir(parents=True)
        (self.root / "capture").mkdir()
        body = bytes.fromhex("00207047")
        self.pc = 0x10000 + 84
        self.entry = self.pc | 1
        size = 84 + len(body)
        header = struct.pack("<16sHHIIIIIHHHHHH", b"\x7fELF\x01\x01\x01", 2, 40, 1,
                             self.entry, 52, 0, 0x5000000, 52, 32, 1, 0, 0, 0)
        load = struct.pack("<8I", 1, 0, 0x10000, 0x10000, size, size + 8, 5, 0x1000)
        image = header + load + body
        for name in ("rebuilt.elf", "inputs/packed.elf"):
            (self.root / name).write_bytes(image)
        report = {"status": "selected", "isa": "thumb", "cpsr": "0x20", "runtime_pc": hex(self.pc),
                  "selected_oep": hex(self.entry), "successor_pc": hex(self.pc + 2), "exec_seq": 8,
                  "writer_range": ["0x20000", "0x21000"], "writer_unmap_seq": 5, "unmap_seq": 6,
                  "entry_bytes": [{"value": byte, "writer_pc": "0x20008", "write_seq": 3} for byte in body[:2]],
                  "image_status": "rebuilt", "image_size": size, "load_count": 1, "bss_bytes": 8,
                  "backing": "private_anonymous"}
        save(self.root / "capture/arm-oep.json", report)
        save(self.root / "capture-verification.json", {"isa": "thumb", "entry_bytes": body[:2].hex(),
             "runtime_pc": hex(self.pc), "successor_pc": hex(self.pc + 2), "write_before_execution": True})
        save(self.root / "rebuild.json", {"elf_sha256": digest(image), "elf_flags": "0x5000000",
             "load_count": 1, "observed_bytes": size + 8, "file_bytes": size, "bss_bytes": 8})
        self.cases = validate_cases([{"id": "binary", "argv": ["-r", "-p"], "stdin_base64": "MDA="}])
        save(self.root / "cases.json", self.cases)
        self.row = {"returncode": 0, "timed_out": False, "rss_limit_hit": False,
                    "output_limit_exceeded": False, "output_files": {}, "stdout_bytes": 1, "stderr_bytes": 0,
                    "stdout_sha256": digest(b"\0"), "stderr_sha256": digest(b"")}
        runs = {}
        for form in ("rebuilt", "packed"):
            runs[form] = [self.row, self.row]
            for i in range(2):
                run = self.root / f"runs/case-000/{form}/{i}"
                run.mkdir(parents=True)
                for name, content in (("stdin.bin", b"00"), ("stdout", b"\0"), ("stderr", b"")):
                    (run / name).write_bytes(content)
                save(run / "result.json", self.row)
                save(run / "command.json", {"case": self.cases[0],
                     "argv": ["qemu-arm", "-0", "xxd", "/former/location/" + form + ".elf", "-r", "-p"]})
        save(self.root / "comparisons.json", [{"id": "binary", "matched": True, "executions": runs}])
        self.summary = {"schema_version": 1, "status": ARM_STATUS, "architecture": "arm", "isa": "thumb",
                        "entry": self.entry, "runtime_pc": self.pc, "capture_trace_seq": 8,
                        "capture_budget_bytes": 65536, "observed_capture_bytes": size + 8,
                        "packed_sha256": digest(image), "rebuilt_sha256": digest(image), "cases": 1,
                        "repetitions_per_artifact": 2, "compared_artifacts": ["packed", "rebuilt"],
                        "guest_executions": 4, "capture_case_id": "binary", "all_selected_cases_match": True,
                        "optional_original_compared": False, "original_program_headers_recovered": None,
                        "reconstructed_elf_bytes": size}
        save(self.root / "summary.json", self.summary)

    def rejected(self):
        with self.assertRaises((ValueError, OSError)):
            import_rebuilt(self.root, self.dest)
        self.assertFalse(self.dest.exists())

    def test_import_moved_thumb_run_and_recover_legacy_argv0(self):
        result = import_rebuilt(self.root, self.dest)
        self.assertEqual((result["entry"], result["isa"]), (self.entry, "thumb"))
        self.assertEqual(result["replay"]["argv0"], "xxd")
        self.assertEqual(result["replay"]["expected"]["stdout_sha256"], digest(b"\0"))
        self.assertFalse(result["original_program_headers_verified"])

    def test_reject_changed_image_or_unknown_case_without_installing(self):
        with self.assertRaisesRegex(ValueError, "unknown ARM replay case"):
            import_rebuilt(self.root, self.dest, case_id="other")
        self.assertFalse(self.dest.exists())
        with (self.root / "rebuilt.elf").open("ab") as stream:
            stream.write(b"x")
        self.rejected()

    def test_reject_changed_stdin_and_result_stream(self):
        run = self.root / "runs/case-000/rebuilt/1"
        for name in ("stdin.bin", "stdout"):
            with self.subTest(name=name):
                original = (run / name).read_bytes()
                (run / name).write_bytes(b"other")
                self.rejected()
                (run / name).write_bytes(original)

    def test_reject_changed_argv0_layout_and_isa(self):
        for fields in ({"guest_argv0": "another-name"}, {"isa": "arm"}, {"status": ARM_PACKED_LAYOUT_STATUS},
                       {"original_program_headers_recovered": True}):
            with self.subTest(fields=fields):
                save(self.root / "summary.json", {**self.summary, **fields})
                self.rejected()


class ArmColdOutputTests(unittest.TestCase):
    def test_private_output_is_read_from_the_post_run_snapshot(self):
        with tempfile.TemporaryDirectory() as name:
            base = Path(name)
            rootfs = base / "rootfs"
            rootfs.mkdir()
            output = rootfs / "result.bin"
            output.write_bytes(b"CD")
            output.chmod(0o600)
            (rootfs / "other").symlink_to("result.bin")
            after = snapshot_rootfs(rootfs)
            after["observation_phase"] = "after_runtime"
            report = base / "after.json"
            save(report, after)
            output.chmod(0)
            files = snapshot_outputs(report, rootfs, ["result.bin", "missing"])
            self.assertEqual(files["result.bin"], {"present": True, "bytes": 2, "sha256": digest(b"CD")})
            self.assertEqual(files["missing"], {"present": False, "bytes": 0, "sha256": None})
            self.assertEqual(output.stat().st_mode & 0o777, 0)
            with self.assertRaisesRegex(ValueError, "invalid or oversized"):
                snapshot_outputs(report, rootfs, ["other"])
            after["skipped"].append({"path": "/missing", "reason": "excluded"})
            save(report, after)
            with self.assertRaisesRegex(ValueError, "skipped"):
                snapshot_outputs(report, rootfs, ["missing"])
