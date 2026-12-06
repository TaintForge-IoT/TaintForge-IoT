"""Live controls for a rewrite in a file-backed ARM32 executable segment."""
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

from taintforge_env.elf_runtime import ElfImage
from unpacker.arm_image import check_entry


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
        (self.work / "layout.ld").write_text(SCRIPT)

    def guest(self, mode=0, scenario=0, *, remove_sections=False, invalid_extent=False):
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
        self.assertEqual(len(loads), 2)
        # Keep the pre-existing eight zero-fill bytes at the end of the expanded LOAD.
        filesz, = struct.unpack_from("<I", data, loads[1] + 16)
        struct.pack_into("<I", data, loads[1] + 20, filesz + (9 if invalid_extent else 8))
        if remove_sections:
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
                             timeout=10, capture_output=True)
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

    def test_missing_sections_and_inconsistent_load(self):
        for kwargs in ({"remove_sections": True}, {"invalid_extent": True}):
            with self.subTest(kwargs=kwargs):
                event, image = self.observe(self.guest(**kwargs))
                self.assertEqual(event["status"], "no_candidate")
                self.assertFalse(image.exists())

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
