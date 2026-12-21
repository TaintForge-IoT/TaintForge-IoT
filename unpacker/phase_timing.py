"""Non-overlapping host phases and nested guest-run milestones, all in seconds."""
from time import monotonic


class PhaseTiming:
    def __init__(self):
        self.start = self.since = monotonic()
        self.current = 'setup'
        self.stages = {}
        self.milestones = {}
        self.replays = {}
        self.capture_info = {}
        self.elf_write_seconds = None

    def enter(self, stage):
        now = monotonic()
        self.stages[self.current] = self.stages.get(self.current, 0.) + (now - self.since)
        self.since, self.current = now, stage

    def captured(self, result):
        self.capture_info = {key: result[key] for key in
                             ('wall_seconds', 'max_rss_kib', 'timed_out', 'rss_limit_hit', 'returncode')
                             if key in result}

    def partial(self, events):
        # A live prefix cannot establish the selected OEP or a usable image.
        start = events[0].get('monotonic_us')
        for event in events:
            if event.get('event_type') != 'oep_candidate_observed':
                continue
            data = event.get('data')
            stamp = event.get('monotonic_us')
            if isinstance(data, dict) and data.get('retrospective') is False:
                if type(start) is int and type(stamp) is int and 0 <= start <= stamp < 2**63:
                    self.milestones['first_candidate_observed'] = (stamp - start) / 1e6
                break

    def i386(self, start, observed, captured, selected):
        # Deferred events mark publication, not the instruction that was observed.
        if type(start) is not int:
            return
        for key, event in (('oep_observed', observed), ('image_captured', captured), ('oep_selected', selected)):
            stamp = event.get('monotonic_us')
            if key != 'oep_selected' and observed['data'].get('retrospective'):
                continue
            if type(stamp) is int and 0 <= start <= stamp < 2**63:
                self.milestones[key] = (stamp - start) / 1e6

    def arm(self, report):
        marks = report.get('timing_us')
        if isinstance(marks, dict):
            for key in ('oep_observed', 'image_captured', 'oep_selected', 'elf_write'):
                value = marks.get(key)
                if type(value) is int and 0 <= value < 2**63:
                    if key == 'elf_write':
                        self.elf_write_seconds = value / 1e6
                    else:
                        self.milestones[key] = value / 1e6

    def replay(self, name, result):
        self.replays[name] = self.replays.get(name, 0.) + result['wall_seconds']

    def finish(self, failed=False):
        failure_stage = self.current if failed else None
        now = monotonic()
        stages = self.stages.copy()
        stages[self.current] = stages.get(self.current, 0.) + (now - self.since)
        return dict(total_seconds=now - self.start, stage_seconds=stages,
                    failed_stage=failure_stage, capture_process=self.capture_info,
                    elf_write_seconds=self.elf_write_seconds,
                    plugin_elapsed_seconds=self.milestones, replay_process_seconds=self.replays)
