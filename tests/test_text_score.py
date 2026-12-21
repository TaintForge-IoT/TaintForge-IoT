from pathlib import Path
import struct
import tempfile
import unittest

from tests.elf_fixture import write_elf
from unpacker.text_score import text_score


class TextScoreTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def image(self, name, arch="i386", *, reference=False, loads=((0, 8, 8),), code=b"abcdef\0\0"):
        path = write_elf(self.root / name, arch=arch, executable=False)
        data = bytearray(path.read_bytes())
        struct.pack_into("<I", data, 28, len(data))
        struct.pack_into("<H", data, 44, len(loads))
        offset = 128 if reference else 4224
        for start, size, memory in loads:
            data.extend(struct.pack("<8I", 1, offset + start, 0x1080 + start, 0, size, memory, 5, 4096))
        data.extend(bytes(offset - len(data)) + code)
        if reference:
            strings = b"\0.text\0.shstrtab\0"
            data.extend(strings)
            struct.pack_into("<I", data, 32, len(data))
            struct.pack_into("<3H", data, 46, 40, 3, 2)
            data.extend(bytes(40))
            data.extend(struct.pack("<10I", 1, 1, 6, 0x1080, offset, len(code), 0, 0, 1, 0))
            data.extend(struct.pack("<10I", 7, 3, 0, 0, offset + len(code), len(strings), 0, 0, 1, 0))
        path.write_bytes(data)
        return path

    def test_sectionless_output_at_different_file_offset(self):
        for arch in ("arm", "i386"):
            original = self.image("original", arch, reference=True)
            self.assertEqual(text_score(original, self.image("rebuilt", arch))["score"], 1.0)

    def test_split_loads_gaps_and_bss(self):
        original = self.image("original", reference=True)
        rebuilt = self.image("rebuilt", loads=((0, 2, 2), (3, 3, 5)), code=b"aXcdef\0\0")
        self.assertEqual(text_score(original, rebuilt), dict(score=0.5, address="0x1080", expected_bytes=8,
                         covered_bytes=5, equal_bytes=4, unequal_bytes=1, missing_bytes=3))

    def test_unavailable_is_distinct_from_zero(self):
        original = self.image("original", reference=True)
        rebuilt = self.image("rebuilt", code=b"ABCDEFGH")
        self.assertEqual(text_score(original, rebuilt)["score"], 0.0)
        for a, b in [(rebuilt, original), (original, self.image("overlap", loads=((0, 7, 7), (6, 2, 2)))),
                     (original, self.image("other", "arm"))]:
            result = text_score(a, b)
            self.assertIsNone(result["score"])
            self.assertTrue(result["reason"])

    def test_bad_reference_metadata(self):
        rebuilt = self.image("rebuilt")
        original = self.image("original", reference=True, loads=((0, 8, 8), (2, 2, 2)))
        self.assertIsNone(text_score(original, rebuilt)["score"])
        data = bytearray(self.image("original", reference=True).read_bytes())
        data.extend(data[-80:-40])
        struct.pack_into("<H", data, 48, 4)
        original.write_bytes(data)
        self.assertIsNone(text_score(original, rebuilt)["score"])
        original.write_bytes(data[:-1])
        self.assertIsNone(text_score(original, rebuilt)["score"])
