"""Check the decoder profile and optionally run the paired i386 BusyBox fixtures."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts import i386_base64
from scripts import run_decoder_analysis as runner
from taintforge_env.elf_target import inspect_elf_target


OFFSETS = [[0, 1], [1, 2], [2, 3], [4, 5], [5, 6], [6, 7]]
RUNTIME = ('TF_QEMU_I386', 'TF_PHASE1_PLUGIN', 'TF_I386_BASE64_ORIGINAL', 'TF_I386_BASE64_REBUILT')


class DecoderProfileTests(unittest.TestCase):
    def test_selects_only_pinned_i386_base64_images(self):
        for digest in i386_base64.IMAGES.values():
            target = SimpleNamespace(arch='i386', sha256=digest, entry_point=0)
            self.assertIsNone(runner.unsupported_reason(target, 'base64', Path('plugin')))
            self.assertEqual(runner.unsupported_reason(target, 'base64', None), 'plugin_not_provided')
            self.assertEqual(runner.unsupported_reason(target, 'xxd', Path('plugin')), 'decoder_profile_requires_thumb')
        target = SimpleNamespace(arch='i386', sha256='0' * 64, entry_point=0)
        self.assertEqual(runner.unsupported_reason(target, 'base64', Path('plugin')), 'no_verified_sites_for_elf')

    def test_incomplete_or_external_shadow_never_counts_as_exact(self):
        for complete, other in ((False, 0), (True, 1)):
            row = i386_base64.byte_row(dict(value=65, stdin_offsets=[0, 1], data_complete=complete, other_roots=other))
            detail, = runner.byte_details([row], (b'QU', b'JD'), b'A', [[0, 1]])
            self.assertFalse(detail['exact'])

    def test_equal_output_bytes_keep_separate_offsets(self):
        rows = [dict(value=v, data_offsets=offsets, external_data=False)
                for v, offsets in zip(b'ABCABC', OFFSETS[:3] * 2, strict=True)]
        details = runner.byte_details(rows, (b'QU', b'JDQU', b'JD'), b'ABCABC', OFFSETS)
        self.assertEqual([row['exact'] for row in details], [True] * 3 + [False] * 3)

    def test_guest_stderr_write_fails_even_with_matching_exit_and_stdout(self):
        target = SimpleNamespace(arch='i386', path='/busybox', sha256=i386_base64.IMAGES['original'])
        plain = (0, b'ABC', b'')
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            for op in ('write', 'writev'):
                (directory / 'observer.strace').write_text(f'123 {op}(2,0x405000,1) = 1\n')
                with patch.object(runner, 'run_guest', return_value=((0, b'ABC', b'diagnostics'), 1)):
                    matched, result, _ = runner.observe_case(Path('qemu'), Path('plugin'), target, 'base64',
                                                             (b'QUJD',), directory, plain, OFFSETS[:3])
                self.assertFalse(matched)
                self.assertEqual(result['status'], 'mismatch')


@unittest.skipUnless(all(os.environ.get(key) for key in RUNTIME), 'requires the paired i386 BusyBox fixtures and plugin')
class PairedBusyBoxTests(unittest.TestCase):
    def test_same_size_unknown_image(self):
        qemu, plugin, _, rebuilt = (Path(os.environ[key]).resolve(strict=True) for key in RUNTIME)
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            image = work / 'busybox'
            raw = bytearray(rebuilt.read_bytes())
            raw[9] ^= 1  # EI_PAD, outside the guest instructions
            image.write_bytes(raw)
            image.chmod(0o700)
            run = subprocess.run([qemu, *i386_base64.plugin_options(plugin, work), '-0', 'busybox',
                                  image, 'base64', '-d'], cwd=work, input=b'QUJD', capture_output=True, timeout=30)
            self.assertEqual((run.returncode, run.stdout), (0, b'ABC'))
            finish, = (json.loads(row) for row in (work / 'observer.jsonl').read_text().splitlines())
            self.assertEqual((finish['status'], finish['reason']), ('unsupported', 'unrecognized_image'))

    def test_two_quartets(self):
        qemu, plugin, original, rebuilt = (Path(os.environ[key]).resolve(strict=True) for key in RUNTIME)
        if 'TF_I386_BASE64_OUTPUT' in os.environ:
            out = Path(os.environ['TF_I386_BASE64_OUTPUT']).resolve()
            out.mkdir(parents=True)
        else:
            work = tempfile.TemporaryDirectory()
            self.addCleanup(work.cleanup)
            out = Path(work.name)
        cases = []
        for form, elf in (('original', original), ('rebuilt', rebuilt)):
            target = inspect_elf_target(elf)
            if form == 'original':
                self.assertEqual(target.sha256, i386_base64.IMAGES['original'])
            else:
                self.assertIn(target.sha256, (i386_base64.IMAGES['rebuilt'], i386_base64.IMAGES['rebuilt_relro']))
            for raw in (b'QUJDQUJD', b'QUJDREVG'):
                for layout, packets in (('one', (raw,)), ('split', (raw[:2], raw[2:6], raw[6:]))):
                    name = f'{form}-{raw.decode()}-{layout}'
                    directory = out / name
                    with self.subTest(case=name):
                        case = runner.run_case(qemu, plugin, target, 'base64', name, packets, directory)
                        self.assertTrue(case['concrete_match'])
                        self.assertTrue(case['observed_execution_match'])
                        self.assertEqual(case['read_returns'], [len(p) for p in packets] + [0])
                        labels = case['provenance']
                        self.assertEqual(labels['status'], 'verified', labels)
                        for sink in ('store_bytes', 'bytes'):
                            self.assertEqual([row['data_offsets'] for row in labels[sink]], OFFSETS)
                        cases.append(case)
                        if form == 'original' and raw == b'QUJDQUJD' and layout == 'split':
                            self.check_stale_sources(directory, qemu, plugin, target, packets)
        summary = runner.summarize(cases)
        self.assertEqual((summary['verified_cases'], summary['expected_bytes'], summary['exact_store_bytes'],
                          summary['exact_bytes'], summary['cross_read_exact_bytes']), (8, 48, 48, 48, 8))
        (out / 'report.json').write_text(json.dumps(dict(status='verified', summary=summary, cases=cases), indent=2)
                                         + '\n', encoding='utf-8')

    def check_stale_sources(self, directory, qemu, plugin, target, packets):
        trace = (directory / 'observer.strace').read_bytes()
        lines = (directory / 'observer.jsonl').read_text().splitlines()
        plain = (0, b'ABCABC', b'')
        for sink, expected in (('decoder_store', 'store_bytes'), ('write', 'bytes')):
            # Keep all observed values, the other sink and the terminal success record intact.
            records = [json.loads(line) for line in lines]
            cells = [cell for event in records if event['event'] == sink for cell in event['bytes']]
            for cell, stale in zip(cells[3:], OFFSETS[:3], strict=True):
                cell['stdin_offsets'] = stale
            damaged = directory / ('stale-' + sink)
            damaged.mkdir()
            (damaged / 'observer.jsonl').write_text('\n'.join(map(json.dumps, records)) + '\n')
            (damaged / 'observer.strace').write_bytes(trace)
            with patch.object(runner, 'run_guest', return_value=((0, b'ABCABC', b'plugin diagnostics'), 1)):
                matched, labels, _ = runner.observe_case(qemu, plugin, target, 'base64', packets, damaged, plain, OFFSETS)
            self.assertTrue(matched)
            self.assertEqual(labels['status'], 'mismatch')
            self.assertEqual([row['exact'] for row in labels[expected]], [True] * 3 + [False] * 3)


if __name__ == '__main__':
    unittest.main()
