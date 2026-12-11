"""Live Phase 1 bounds on an i386 memfd and its last shared page."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from taintforge_env.phase1_runtime import Phase1Run, Phase1Runtime
from unpacker.unpack import CAPTURE_EXTRAS


@unittest.skipUnless(os.environ.get('TF_QEMU_I386') and os.environ.get('TF_PHASE1_PLUGIN'),
                     'requires qemu-i386 and the Phase 1 plugin')
class MemfdExtentTests(unittest.TestCase):
    def observe(self, size):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp).resolve()
            source = Path(__file__).with_name('i386_memfd_extent.S').resolve()
            subprocess.run(['as', '--32', '--defsym', f'file_bytes={size}', source, '-o', 'extent.o'],
                           cwd=work, check=True)
            subprocess.run(['ld', '-m', 'elf_i386', 'extent.o', '-o', 'extent'], cwd=work, check=True)
            runtime = Phase1Runtime.load(Path(os.environ['TF_PHASE1_PLUGIN']).resolve(strict=True))
            run = Phase1Run(runtime, 'memfd', 'attempt', 'extent', work / 'capture')
            option = run.plugin_argument(ir=False, extra=CAPTURE_EXTRAS)
            guest = subprocess.run([os.environ['TF_QEMU_I386'], '-plugin', option, work / 'extent'],
                                   cwd=work, capture_output=True, timeout=30)
            self.assertEqual(guest.returncode, 0, guest.stderr[-2048:])
            self.assertEqual(guest.stdout, b'Z')
            events = run.events()
            self.assertEqual(events[-1]['event_type'], 'analysis_finished')
            self.assertEqual(events[-1]['data']['storage_status'], 'ok')
            self.assertEqual(events[-1]['data']['dropped_events'], 0)
            return [r for e in events if e['event_type'] == 'profile_lost' for r in e['incomplete_reasons']]

    def test_in_budget(self):
        for size in (2**20, 2**20 + 1, 2**21):
            with self.subTest(size=size):
                self.assertEqual(self.observe(size), [])

    def test_one_byte_over_budget(self):
        self.assertEqual(self.observe(2**21 + 1), ['memfd_byte_budget_exceeded'])
