"""Live controls for a rewrite in a file-backed ARM32 executable segment."""
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

from taintforge_env.elf_runtime import ElfImage
from unpacker.arm_image import check_entry, check_packed_layout


SCRIPT = """
ENTRY(_start)
PHDRS { code PT_LOAD FILEHDR PHDRS FLAGS(7); data PT_LOAD FLAGS(7); }
SECTIONS {
  . = 0x12000 + SIZEOF_HEADERS;
  .one : { *(.body) } :code
  . = 0x26000;
  .two : { *(.data) } :data
  .zero (NOLOAD) : { *(.bss) } :data
  . = ALIGN(0x1000);
  .three : { *(.stage) } :data
  __packed_end = .;
}
"""

SPLIT_LOADS = """
ENTRY(_start)
PHDRS {
  header PT_LOAD FILEHDR PHDRS FLAGS(4); code PT_LOAD FLAGS(7);
  kept PT_LOAD FLAGS(6); data PT_LOAD FLAGS(7);
}
SECTIONS {
  . = 0x12000 + SIZEOF_HEADERS;
  .ro (READONLY) : { LONG(0x12345678) } :header
  . = 0x18000;
  .one : { *(.body) } :code
  . = 0x21000;
  .keep : { LONG(0x87654321) } :kept
  . = 0x26000;
  .two : { *(.data) } :data
  .zero ALIGN(16) (NOLOAD) : { *(.bss) } :data
  . = ALIGN(0x1000);
  .three : { *(.stage) } :data
}
"""


class ArmInplaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qemu = shutil.which(os.environ.get("TF_QEMU_ARM", "qemu-arm"))
        plugin = os.environ.get("TF_PHASE1_PLUGIN")
        cls.assembler = shutil.which("arm-linux-gnueabi-as") or shutil.which("arm-linux-gnueabihf-as")
        if not (cls.qemu and plugin and cls.assembler):
            raise unittest.SkipTest("provide qemu-arm, the Phase 1 plugin and ARM binutils")
        cls.linker = cls.assembler[:-2] + "ld"
        cls.plugin = str(Path(plugin).resolve()).replace(",", ",,")

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)

    def guest(self, mode=0, scenario=0, *, remove_sections=False, invalid_extent=False, split=False):
        (self.work / "layout.ld").write_text(SPLIT_LOADS if split else SCRIPT)
        source = Path(__file__).with_name("arm_inplace.S")
        subprocess.run([self.assembler, "--defsym", f"mode={mode}", "--defsym", f"scenario={scenario}",
                        "-o", "guest.o", source], cwd=self.work, check=True)
        subprocess.run([self.linker, "-T", "layout.ld", "guest.o", "-o", "packed"],
                       cwd=self.work, check=True, capture_output=True)
        packed = self.work / "packed"
        data = bytearray(packed.read_bytes())
        phoff, = struct.unpack_from("<I", data, 28)
        entsize, count = struct.unpack_from("<HH", data, 42)
        loads = [pos for pos in range(phoff, phoff + entsize * count, entsize)
                 if struct.unpack_from("<I", data, pos)[0] == 1]
        self.assertEqual(len(loads), 4 if split else 2)
        if split:
            struct.pack_into("<I", data, loads[0] + 28, 0x10000)
        # The split fixture aligns its eight-byte BSS twelve bytes past initialized data.
        tail = 20 if split else 8
        filesz, = struct.unpack_from("<I", data, loads[-1] + 16)
        struct.pack_into("<I", data, loads[-1] + 20, filesz + tail + int(invalid_extent))
        if remove_sections:
            last = max(struct.unpack_from("<I", data, pos + 4)[0] + struct.unpack_from("<I", data, pos + 16)[0]
                       for pos in loads)
            self.assertLessEqual(last, struct.unpack_from("<I", data, 32)[0])
            del data[last:]
            data[32:36] = bytes(4)
            data[46:52] = bytes(6)
        packed.write_bytes(data)
        return packed

    def observe(self, packed, *, budget=None):
        image = self.work / "rebuilt"
        report = self.work / "event.json"
        image.unlink(missing_ok=True)
        report.unlink(missing_ok=True)
        options = f"{self.plugin},tf-arm-oep=event.json,tf-arm-image=rebuilt"
        if budget is not None:
            options += f",tf-max-capture-bytes={budget}"
        run = subprocess.run([self.qemu, "-plugin", options, packed], cwd=self.work,
                             input=b"", timeout=10, capture_output=True)
        self.assertEqual(run.returncode, 42, run.stderr)
        return json.loads(report.read_bytes()), image

    def test_arm_thumb16_and_thumb32(self):
        for mode, isa, width in ((0, "arm", 4), (1, "thumb", 2), (2, "thumb", 4)):
            with self.subTest(isa=isa, width=width):
                event, path = self.observe(self.guest(mode))
                self.assertEqual((event["status"], event["image_status"]), ("selected", "rebuilt"))
                self.assertEqual((event["backing"], event["isa"]), ("initial_elf_text", isa))
                image = ElfImage(path)
                self.assertEqual(len(check_entry(event, image)), width)
                self.assertEqual(image.target.entry_point, int(event["rewritten_range"][0], 16) + 4 + (mode != 0))
                self.assertEqual(event["verified_store_bytes"], 16 if not mode else 12)
                self.assertEqual(event["bss_bytes"], 8)
                self.assertEqual([s.flags for s in image.segments if s.kind == 1], [5, 6])
                self.assertEqual(subprocess.run([self.qemu, path], cwd=self.work, timeout=10).returncode, 42)

    def test_partial_section_and_unchanged_entry(self):
        for scenario in (1, 2):
            with self.subTest(scenario=scenario):
                event, image = self.observe(self.guest(scenario=scenario))
                self.assertEqual((event["status"], event["selected_oep"]), ("no_candidate", None))
                self.assertFalse(image.exists())

    def test_separate_header_and_preserved_load(self):
        packed = self.guest(split=True)
        original_layout = ElfImage(packed)
        event, path = self.observe(packed)
        self.assertEqual((event["status"], event["image_status"]), ("selected", "rebuilt"))
        rebuilt = ElfImage(path)
        self.assertEqual(len(check_entry(event, rebuilt)), 4)
        self.assertEqual((rebuilt.target.entry_point, event["verified_store_bytes"]), (0x18004, 16))
        self.assertEqual([s.flags for s in rebuilt.segments], [4, 5, 6, 6])
        for i in (0, 2):
            self.assertEqual(rebuilt.segments[i], original_layout.segments[i])
        kept = rebuilt.segments[2]
        self.assertEqual(rebuilt.data[kept.offset:kept.offset + kept.file_size], struct.pack("<I", 0x87654321))
        self.assertEqual((rebuilt.segments[3].file_size, rebuilt.segments[3].memory_size, event["bss_bytes"]),
                         (4, 24, 20))
        self.assertEqual(subprocess.run([self.qemu, path], timeout=10).returncode, 42)

    def test_split_load_partial_rewrite_and_bad_tail(self):
        for kwargs in ({"scenario": 1}, {"invalid_extent": True}):
            with self.subTest(kwargs=kwargs):
                event, path = self.observe(self.guest(split=True, **kwargs))
                self.assertEqual((event["status"], event["selected_oep"]), ("no_candidate", None))
                self.assertFalse(path.exists())

    def test_split_load_rejects_bad_metadata(self):
        for field in ("alignment", "section_offset"):
            with self.subTest(field=field):
                guest = self.guest(split=True)
                data = bytearray(guest.read_bytes())
                if field == "alignment":
                    phoff, = struct.unpack_from("<I", data, 28)
                    struct.pack_into("<I", data, phoff + 28, 0x3000)
                else:
                    shoff, = struct.unpack_from("<I", data, 32)
                    size, count = struct.unpack_from("<HH", data, 46)
                    kept = next(p for p in range(shoff, shoff + count * size, size)
                                if struct.unpack_from("<I", data, p + 12)[0] == 0x21000)
                    offset, = struct.unpack_from("<I", data, kept + 16)
                    struct.pack_into("<I", data, kept + 16, offset + 1)
                guest.write_bytes(data)
                event, path = self.observe(guest)
                self.assertEqual((event["status"], event["selected_oep"]), ("no_candidate", None))
                self.assertFalse(path.exists())

    def test_sectionless_split_loads(self):
        event, image = self.observe(self.guest(split=True, remove_sections=True))
        self.assertEqual((event["status"], event["selected_oep"]), ("no_candidate", None))
        self.assertFalse(image.exists())

    def test_inconsistent_load(self):
        event, image = self.observe(self.guest(invalid_extent=True))
        self.assertEqual(event["status"], "no_candidate")
        self.assertFalse(image.exists())

    def test_sectionless_arm_thumb16_and_thumb32(self):
        for mode, isa, width in ((0, "arm", 4), (1, "thumb", 2), (2, "thumb", 4)):
            with self.subTest(mode=mode):
                _, path = self.observe(self.guest(mode))
                reference = ElfImage(path)
                packed = self.guest(mode, remove_sections=True)
                event, image = self.observe(packed)
                self.assertEqual((event["status"], event["image_status"]), ("selected", "rebuilt"))
                self.assertEqual((event["backing"], event["isa"]), ("initial_elf_write_span", isa))
                self.assertEqual(len(check_entry(event, reference)), width)
                self.assertEqual(event["verified_store_bytes"], 16 if mode == 0 else 12)
                rebuilt = ElfImage(image)
                check_packed_layout(event, ElfImage(packed), rebuilt)
                self.assertEqual(rebuilt.target.entry_point, reference.target.entry_point)
                self.assertEqual(subprocess.run([self.qemu, image], timeout=10).returncode, 42)

    def test_sectionless_handoff_controls(self):
        controls = ((2, "no_candidate"), (4, "ambiguous"), (5, "no_candidate"),
                    (6, "ambiguous"), (7, "no_candidate"))
        for scenario, expected in controls:
            with self.subTest(scenario=scenario):
                event, image = self.observe(self.guest(scenario=scenario, remove_sections=True))
                self.assertEqual((event["status"], event["selected_oep"]), (expected, None))
                self.assertFalse(image.exists())

    def test_sectionless_unwritten_prefix_is_excluded(self):
        complete, _ = self.observe(self.guest(remove_sections=True))
        event, image = self.observe(self.guest(scenario=1, remove_sections=True))
        self.assertEqual(event["selected_oep"], complete["selected_oep"])
        self.assertEqual(event["rewritten_range"][0], event["runtime_pc"])
        self.assertEqual(event["verified_store_bytes"], complete["verified_store_bytes"] - 4)
        self.assertTrue(image.is_file())

    def test_sectionless_entry_before_thread_creation(self):
        packed = self.guest(scenario=8, remove_sections=True)
        for _ in range(12):
            event, image = self.observe(packed)
            self.assertEqual((event["status"], event["image_status"]), ("selected", "rebuilt"))
            self.assertEqual(event["handoff_scope"], "before_first_thread_clone")
            self.assertGreater(event["first_thread_clone_seq"], event["exec_seq"])
            self.assertTrue(image.is_file())

    def test_sectionless_header_fields(self):
        for offset, value, status in ((46, 40, "selected"), (46, 2, "no_candidate"),
                                      (48, 1, "no_candidate"), (50, 1, "no_candidate")):
            with self.subTest(offset=offset, value=value):
                packed = self.guest(remove_sections=True)
                raw = bytearray(packed.read_bytes())
                struct.pack_into("<H", raw, offset, value)
                packed.write_bytes(raw)
                event, image = self.observe(packed)
                self.assertEqual(event["status"], status)
                self.assertEqual(image.exists(), status == "selected")
                if image.exists():
                    check_packed_layout(event, ElfImage(packed), ElfImage(image))

    def test_sectionless_snapshot_limits(self):
        for scenario, budget, reason in ((10, None, "nonzero_bss"), (0, 32, "image_budget")):
            with self.subTest(reason=reason):
                event, image = self.observe(self.guest(scenario=scenario, remove_sections=True), budget=budget)
                self.assertEqual((event["status"], event["image_status"]), ("selected", reason))
                self.assertFalse(image.exists())

    def test_sectionless_packed_phdr_verification(self):
        packed = self.guest(remove_sections=True)
        event, path = self.observe(packed)
        original = ElfImage(packed)
        raw = bytearray(path.read_bytes())
        raw[original.phoff + 12] ^= 1  # p_paddr is absent from the Python Segment type.
        path.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "program headers"):
            check_packed_layout(event, original, ElfImage(path))

    def test_sectionless_live_data_and_register_dependency(self):
        root = Path(__file__).resolve().parents[1]
        cases = self.work / "cases.json"
        cases.write_text(json.dumps([{"id": "empty"}, {"id": "one-zero", "stdin_base64": "AA=="},
                                     {"id": "one-ff", "stdin_base64": "/w=="}]))
        for scenario in (9, 11):
            with self.subTest(scenario=scenario):
                packed = self.guest(scenario=scenario, remove_sections=True)
                output = self.work / f"case-{scenario}"
                command = [sys.executable, "-B", "-m", "unpacker.unpack", packed,
                           "--qemu", self.qemu, "--plugin", Path(os.environ["TF_PHASE1_PLUGIN"]).resolve(),
                           "--cases", cases, "--output", output]
                run = subprocess.run(command, cwd=root, capture_output=True, timeout=30)
                result = json.loads((output / "summary.json").read_bytes())
                if scenario == 11:
                    self.assertEqual((run.returncode, result["reason"]), (1, "SELECTED_CASE_MISMATCH"))
                    continue
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertEqual(result["status"], "PASS_WITH_ARM32_PACKED_LAYOUT_AND_SELECTED_CASE_EQUIVALENCE")
                self.assertEqual(result["layout_source"], "packed_program_headers")
                self.assertIsNone(result["original_program_headers_recovered"])
                self.assertTrue(result["observed_program_headers_preserved"])
                for i, expected in enumerate((b"", b"Z", b"\xa5")):
                    for role in ("packed", "rebuilt"):
                        self.assertEqual((output / "runs" / f"case-{i:03d}" / role / "0/stdout").read_bytes(), expected)

    def test_sectionless_evidence_matches_reference(self):
        _, path = self.observe(self.guest())
        reference = ElfImage(path)
        event, _ = self.observe(self.guest(remove_sections=True))
        check_entry(event, reference)
        for change in ({"rewritten_sha256": "0" * 64}, {"successor_pc": event["runtime_pc"]},
                       {"successor_size": 0}, {"changed_range": [event["successor_pc"], event["rewritten_range"][1]]}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check_entry(dict(event, **change), reference)

    def test_competing_handoffs(self):
        event, image = self.observe(self.guest(scenario=4))
        self.assertEqual((event["status"], event["selected_oep"]), ("ambiguous", None))
        self.assertFalse(image.exists())

    def test_overlapping_section_alias(self):
        packed = self.guest()
        data = bytearray(packed.read_bytes())
        shoff, = struct.unpack_from("<I", data, 32)
        entsize, count = struct.unpack_from("<HH", data, 46)
        positions = list(range(shoff, shoff + count * entsize, entsize))
        code = next(p for p in positions if struct.unpack_from("<I", data, p + 8)[0] == 6)
        spare = next(p for p in positions if struct.unpack_from("<I", data, p + 4)[0] == 2)
        data[spare:spare + entsize] = data[code:code + entsize]
        struct.pack_into("<I", data, spare + 8, 2)
        packed.write_bytes(data)
        event, image = self.observe(packed)
        self.assertEqual((event["status"], event["selected_oep"]), ("no_candidate", None))
        self.assertFalse(image.exists())

    def test_nonzero_bss_and_budget(self):
        for scenario, budget, reason in ((3, None, "nonzero_bss"), (0, 32, "image_budget")):
            with self.subTest(reason=reason):
                event, image = self.observe(self.guest(scenario=scenario), budget=budget)
                self.assertEqual((event["status"], event["image_status"]), ("selected", reason))
                self.assertFalse(image.exists())

    def test_evidence_is_checked_against_image(self):
        event, path = self.observe(self.guest())
        image = ElfImage(path)
        first = check_entry(event, image).hex()
        for change in ({"verified_store_bytes": 4}, {"entry_before": first}, {"branch_pc": event["runtime_pc"]},
                       {"successor_pc": event["branch_pc"]}, {"exec_seq": 1}, {"changed_bytes": 0}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check_entry(dict(event, **change), image)
