import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from unpacker.mvp import ct_elf as elf


PAGE = elf.PAGE
BASE = 0x8048000
ENTRY = BASE + 3 * PAGE
DATA = BASE + 6 * PAGE
# The active table straddles two captured pages and differs from the table at e_phoff.
TABLE = PAGE - 16
EH = (elf.PT_GNU_EH_FRAME, 256, BASE + 256, BASE + 256, 32, 32, 4, 4)
RELRO = (elf.PT_GNU_RELRO, 3 * PAGE + 64, DATA + 64, DATA + 64, 16, PAGE - 64, 4, 1)
STACK = (elf.PT_GNU_STACK, 0, 0, 0, 0, 0x45000, 6, 32)


class CapturedGNUHeaders(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def rebuild(self, extra, *, observe=True, aux_updates=None, keep_data=True, keep_second_page=True, wrong_phdr=False):
        headers = [
            (elf.PT_LOAD, 0, BASE, BASE, 2 * PAGE, 2 * PAGE, 4, PAGE),
            (elf.PT_LOAD, 2 * PAGE, ENTRY, ENTRY, PAGE, PAGE, 5, PAGE),
            (elf.PT_LOAD, 3 * PAGE, DATA, DATA, 80, PAGE, 6, PAGE),
            *extra,
        ]
        size = (len(headers) + 1) * elf.PROGRAM_HEADER.size
        ptr = BASE + TABLE
        headers.insert(0, (elf.PT_PHDR, TABLE, ptr + int(wrong_phdr), ptr, size, size, 4, 4))
        metadata = bytearray(2 * PAGE)
        ident = b'\x7fELF\x01\x01\x01' + bytes(9)
        elf.ELF_HEADER.pack_into(metadata, 0, ident, 2, 3, 1, ENTRY, 52, 0, 0, 52, 32, 1, 0, 0, 0)
        elf.PROGRAM_HEADER.pack_into(metadata, 52, elf.PT_GNU_STACK, 0, 0, 0, 0, PAGE, 6, 16)
        for index, header in enumerate(headers):
            elf.PROGRAM_HEADER.pack_into(metadata, TABLE + index * 32, *header)
        pages = [(BASE, 1, metadata[:PAGE])]
        if keep_second_page:
            pages.append((BASE + PAGE, 1, metadata[PAGE:]))
        pages.append((ENTRY, 5, bytes(PAGE)))
        if keep_data:
            pages.append((DATA, 3, bytes(range(80)) + bytes(PAGE - 80)))
        dump = self.root / 'dump.bin'
        report = self.root / 'capture.json'
        output = self.root / 'rebuilt.elf'
        output.unlink(missing_ok=True)
        dump.write_bytes(b''.join(data for _, _, data in pages))
        regions = [dict(addr=addr, size=PAGE, offset=i * PAGE, prot=prot, lib=False,
                        sha256=hashlib.sha256(data).hexdigest())
                   for i, (addr, prot, data) in enumerate(pages)]
        capture = dict(schema_version=1, arch='x86', byte_order='little', capture_status='success',
                       capture_method='candidate_entry_before_instruction', main_image_verified=True,
                       base=BASE, capture_pc=ENTRY, oep=ENTRY, capture_gaps=[], library_dependencies=[],
                       resolved_imports=[], regions=regions)
        if observe:
            encoded = base64.b64encode(metadata[TABLE:TABLE + size]).decode('ascii')
            capture['entry_auxv'] = dict(phdr=ptr, phnum=len(headers), phent=32, entry=ENTRY, table_b64=encoded)
            capture['entry_auxv'].update(aux_updates or {})
        report.write_text(json.dumps(capture))
        elf.rebuild(report, dump, output)
        image = output.read_bytes()
        _, _, rows = elf._program_headers(image, 100)
        return rows, image

    def test_active_table_relocates_file_prefix_and_preserves_memory_tail(self):
        rows, image = self.rebuild([RELRO, EH, STACK])
        by_type = {p[0]: p for p in rows}
        self.assertEqual(by_type[elf.PT_GNU_STACK], STACK)
        self.assertEqual(by_type[elf.PT_PHDR][4:6], (len(rows) * 32,) * 2)
        for original in (EH, RELRO):
            p = by_type[original[0]]
            self.assertEqual(p[2:], original[2:])
            load, = [l for l in rows if l[0] == elf.PT_LOAD and l[2] <= p[2] < l[2] + l[5]]
            self.assertEqual(p[1], load[1] + p[2] - load[2])
            self.assertNotEqual(p[1], original[1])
        offset = by_type[elf.PT_GNU_RELRO][1]
        self.assertEqual(image[offset:offset + 16], bytes(range(64, 80)))

    def test_optional_segments_and_legacy_capture(self):
        for extra in ([], [EH], [RELRO], [STACK], [(*RELRO[:4], 0, *RELRO[5:])]):
            with self.subTest(extra=extra):
                rows, _ = self.rebuild(extra)
                self.assertEqual([r[0] for r in rows if r[0] in (EH[0], RELRO[0])],
                                 [r[0] for r in extra if r[0] in (EH[0], RELRO[0])])
        rows, _ = self.rebuild([EH, RELRO, STACK], observe=False)
        self.assertFalse(any(r[0] in (EH[0], RELRO[0]) for r in rows))
        self.assertEqual(next(r for r in rows if r[0] == STACK[0])[5:], (0, 6, 16))

    def test_table_can_extend_beyond_dumped_pages(self):
        rows, _ = self.rebuild([EH, RELRO, STACK], keep_second_page=False)
        self.assertEqual(next(p for p in rows if p[0] == STACK[0]), STACK)
        self.assertEqual(next(p for p in rows if p[0] == RELRO[0])[2:], RELRO[2:])

    def test_invalid_observations_are_not_published(self):
        wrong_offset = (EH[0], EH[1] + 4, *EH[2:])
        short_memory = (*RELRO[:5], 8, *RELRO[6:])
        oversized = (*RELRO[:5], PAGE, *RELRO[6:])
        different_table = base64.b64encode(bytes(5 * 32)).decode('ascii')
        cases = [
            ('duplicate', [EH, EH], {}),
            ('PHDR disagrees with auxv', [EH], {'wrong_phdr': True}),
            ('different entry', [EH], {'aux_updates': {'entry': ENTRY + 1}}),
            ('conflicting live reads', [EH], {'aux_updates': {'table_b64': different_table}}),
            ('unmapped table', [EH], {'aux_updates': {'phdr': DATA + 10 * PAGE}}),
            ('wrong file offset', [wrong_offset], {}),
            ('file prefix exceeds memory', [short_memory], {}),
            ('memory tail outside source LOAD', [oversized], {}),
            ('missing output LOAD', [RELRO], {'keep_data': False}),
        ]
        for label, extra, options in cases:
            with self.subTest(label=label):
                with self.assertRaises(elf.CaptureError):
                    self.rebuild(extra, **options)
                self.assertFalse((self.root / 'rebuilt.elf').exists())

    def test_file_prefix_can_span_contiguous_loads(self):
        def load(address, offset):
            return dict(address=address, offset=offset, filesz=PAGE, memsz=PAGE, flags=4)
        header = (elf.PT_GNU_RELRO, 0, BASE + PAGE - 16, BASE + PAGE - 16, 24, 48, 4, 1)
        self.assertEqual(elf._relocated_gnu_header(header, [load(BASE, PAGE), load(BASE + PAGE, 2 * PAGE)])[1],
                         2 * PAGE - 16)
        with self.assertRaises(elf.CaptureError):
            elf._relocated_gnu_header(header, [load(BASE, PAGE), load(BASE + PAGE, 3 * PAGE)])
