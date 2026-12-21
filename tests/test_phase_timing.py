import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from unpacker.phase_timing import PhaseTiming
from unpacker.unpack import UnpackError, unpack_sample


class PhaseTimingTests(unittest.TestCase):
    def test_interleaved_replays_do_not_double_count(self):
        with patch('unpacker.phase_timing.monotonic', side_effect=[10, 11, 15, 17, 18, 21]):
            timer = PhaseTiming()
            timer.enter('capture')
            timer.captured(dict(wall_seconds=3.9, max_rss_kib=128, timed_out=False))
            timer.arm(dict(timing_us=dict(oep_observed=100, image_captured=200,
                                          oep_selected=300, elf_write=10)))
            timer.enter('replay')
            timer.replay('rebuilt', dict(wall_seconds=1.5))
            timer.enter('oracle')
            timer.enter('replay')
            timer.replay('rebuilt', dict(wall_seconds=2.5))
            result = timer.finish()
        self.assertEqual(result['total_seconds'], 11)
        self.assertEqual(result['stage_seconds'], dict(setup=1, capture=4, replay=5, oracle=1))
        self.assertEqual(result['replay_process_seconds'], dict(rebuilt=4))
        self.assertEqual(result['plugin_elapsed_seconds']['oep_observed'], 0.0001)
        self.assertEqual(result['elf_write_seconds'], 0.00001)
        self.assertIsNone(result['failed_stage'])

    def test_live_and_retrospective_events(self):
        observed = dict(data=dict(retrospective=False), monotonic_us=20)
        captured, selected = dict(monotonic_us=25), dict(monotonic_us=30)
        timer = PhaseTiming()
        timer.i386(10, observed, captured, selected)
        self.assertEqual(timer.milestones, dict(oep_observed=0.00001, image_captured=0.000015,
                                                oep_selected=0.00002))
        observed['data']['retrospective'] = True
        timer = PhaseTiming()
        timer.i386(10, observed, captured, selected)
        self.assertEqual(timer.milestones, dict(oep_selected=0.00002))

    def test_timeout_does_not_promote_a_candidate(self):
        timer = PhaseTiming()
        timer.enter('capture')
        timer.captured(dict(wall_seconds=3, timed_out=True, returncode=-9))
        timer.partial([dict(monotonic_us=1), dict(event_type='oep_candidate_observed',
                       data=dict(retrospective=False), monotonic_us=500001)])
        result = timer.finish(failed=True)
        self.assertEqual(result['failed_stage'], 'capture')
        self.assertEqual(result['plugin_elapsed_seconds'], dict(first_candidate_observed=0.5))
        self.assertEqual(result['replay_process_seconds'], {})
        self.assertTrue(result['capture_process']['timed_out'])

    def test_no_trust_in_missing_or_invalid_timing(self):
        timer = PhaseTiming()
        timer.arm({})
        timer.arm(dict(timing_us=dict(oep_selected=-1, elf_write=False)))
        timer.i386(20, dict(data={}, monotonic_us=10), {}, dict(monotonic_us=2**2048))
        self.assertFalse(timer.milestones)
        self.assertFalse(timer.capture_info)

    def test_setup_failure_has_no_score(self):
        with tempfile.TemporaryDirectory() as root:
            out = Path(root) / 'out'
            with self.assertRaises(UnpackError):
                unpack_sample(None, out, qemu=None, plugin=None, cases=[], oracle='absent', timeout=0)
            report = json.loads((out / 'summary.json').read_bytes())
            self.assertEqual(report['reason'], 'INVALID_BUDGET')
            self.assertEqual(report['timings']['failed_stage'], 'setup')
            self.assertEqual(set(report['timings']['stage_seconds']), {'setup'})
            self.assertIsNone(report['text_score']['score'])
