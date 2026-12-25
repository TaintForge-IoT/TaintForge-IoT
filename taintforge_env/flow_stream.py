"""Opt-in stdin byte provenance for single-threaded Linux user-mode runs.

The consumer must check normal process completion and compare the ordinary CLI
result separately. An observation describes executed data flow, not a proof of
sensitivity to all alternative inputs. The optional select policy includes
bounded byte indices and matched-pointer returns. Treat these as inferred
dependencies, distinct from direct byte transfers.
"""
from dataclasses import dataclass
import hashlib
import json
import re
from pathlib import Path

from .flow_format import hex_padding
from .flow_structure import StructureFlow, StructureModel, fit_structure
from .flow_records import RecordFlow, RecordModel, fit


def _window_start(window):
    if window is None:
        return 0
    if type(window) is not int or not 0 <= window < 4096 or window % 128:
        raise ValueError('invalid stream window')
    return window


def stream_argument(plugin: Path, fd: int, policy: str = 'data', *, window=None) -> str:
    if policy not in ('data', 'address', 'select') or type(fd) is not int or not 3 <= fd <= 1023:
        raise ValueError('invalid stream transport')
    path = str(plugin)
    if not path or ',' in path or '\0' in path:
        raise ValueError('invalid stream plugin path')
    arg = f'{path},tf-stream-fd={fd},tf-stream={policy}'
    return arg if window is None else f'{arg},tf-window={_window_start(window)}'


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError('duplicate stream field')
    return result


def parse_stream(raw: bytes, arch: str, policy: str, stdin: bytes, stdout: bytes, *, window=None) -> dict:
    """Bind the fd observation to the exact observed channels, including consumed input length."""
    if not raw or len(raw) > 160 * 1024 or not raw.endswith(b'\n') or raw.count(b'\n') != 1:
        raise ValueError('invalid stream framing')
    try:
        event = json.loads(raw.decode('ascii'), object_pairs_hook=_unique)
    except RecursionError as exc:
        raise ValueError('invalid stream record') from exc
    nums = {'version', 'reads', 'writes', 'consumed', 'produced', 'steps', 'calls',
            'across_calls', 'unsupported', 'skipped'}
    keys = nums | {'arch', 'policy', 'status', 'first', 'labels', 'stdin', 'stdout'}
    start = _window_start(window)
    if window is not None:
        nums.update({'window', 'branches', 'tagged_branches', 'selects', 'tagged_selects'})
        keys |= nums | {'fingerprint', 'branch_mask', 'select_mask'}
    if (not isinstance(event, dict) or set(event) != keys or
            not all(type(event[k]) is int and 0 <= event[k] < 2**32 for k in nums) or
            event['version'] != (1 if window is None else 2) or event['arch'] != arch or arch not in ('i386', 'arm') or
            event['policy'] != policy or policy not in ('data', 'address', 'select')):
        raise ValueError('invalid stream identity')
    labels = event['labels']
    if (not isinstance(labels, list) or not isinstance(event['first'], str) or
            not re.fullmatch('[a-zA-Z0-9_]{0,47}', event['first']) or
            not isinstance(event['status'], str) or not re.fullmatch('[a-z_]{1,48}', event['status'])):
        raise ValueError('invalid stream diagnostics')
    if event['status'] != 'observed':
        if labels:
            raise ValueError('partial stream cannot provide labels')
        raise ValueError('incomplete stream: ' + event['status'])
    n, m = event['consumed'], event['produced']
    if (event['first'] or event['unsupported'] or n > min(128 if window is None else 4096, len(stdin)) or
            m != len(stdout) or m > 4096 or len(labels) != m or
            event['stdin'] != hashlib.sha256(stdin[:n]).hexdigest() or
            event['stdout'] != hashlib.sha256(stdout).hexdigest() or
            bool(n) != bool(event['reads']) or bool(m) != bool(event['writes']) or
            event['reads'] > n or event['writes'] > m or event['steps'] > 4000000 or
            event['skipped'] + event['calls'] > event['steps'] or
            (event['across_calls'] and not event['calls'])):
        raise ValueError('stream counters or channel digests disagree')
    width = min(128, max(0, n - start))
    if window is not None:
        if (event['window'] != start or not isinstance(event['fingerprint'], str) or
                not re.fullmatch('[0-9a-f]{64}', event['fingerprint']) or
                event['branches'] + event['selects'] > event['steps']):
            raise ValueError('invalid stream window evidence')
        for category in ('branch', 'select'):
            count = category + ('es' if category == 'branch' else 's')
            mask, tagged = event[category + '_mask'], event['tagged_' + count]
            if (not isinstance(mask, str) or not re.fullmatch('[0-9a-f]{32}', mask) or
                    int(mask, 16) >> width or tagged > event[count] or bool(int(mask, 16)) != bool(tagged)):
                raise ValueError('invalid stream condition summary')
    for mask in labels:
        if not isinstance(mask, str) or not re.fullmatch('[0-9a-f]{32}', mask) or int(mask, 16) >> width:
            raise ValueError('source label outside consumed stdin')
    return event


def offsets(event: dict) -> list[list[int]]:
    """One sorted list of stdin offsets per stdout byte, in write order."""
    if event.get('status') != 'observed':
        raise ValueError('incomplete stream')
    start = _window_start(event.get('window'))
    width = min(128, max(0, event['consumed'] - start))
    return [[start + i for i in range(width) if mask & (1 << i)] if mask else []
            for mask in (int(code, 16) for code in event['labels'])]


def merge_windows(events: list[dict]) -> list[list[int]]:
    """Combine parsed v2 records for one CLI invocation with identical process results.

    The caller must also compare status, stdout and stderr with a plain run.
    The fingerprint covers observed instructions, memory accesses and stream I/O.
    """
    if not events or any(e.get('version') != 2 or e.get('status') != 'observed' for e in events):
        raise ValueError('need complete v2 observations')
    first = events[0]
    # The number of bytes consumed can be less than the bytes supplied on stdin.
    if ([e['window'] for e in events] != list(range(0, max(1, first['consumed']), 128)) or
            first['consumed'] > 4096):
        raise ValueError('missing or unordered windows')
    stable = ('arch', 'policy', 'fingerprint', 'stdin', 'stdout', 'consumed', 'produced',
              'reads', 'writes', 'steps', 'calls', 'skipped', 'branches', 'selects')
    result = [[] for _ in range(first['produced'])]
    for e in events:
        if any(e[k] != first[k] for k in stable) or len(e['labels']) != len(result):
            raise ValueError('executions diverged across windows')
        for merged, part in zip(result, offsets(e)):
            merged.extend(part)
    return result


def _selection(stdin, stdout, events):
    if (type(stdin) is not bytes or type(stdout) is not bytes or not isinstance(events, (list, tuple))
            or not events or len(events) > 32 or not isinstance(events[0], dict)):
        raise ValueError('invalid stream evidence')
    arch = events[0].get('arch')
    records = [parse_stream((json.dumps(e) + '\n').encode('ascii'), arch, 'select',
                            stdin, stdout, window=128*i) for i, e in enumerate(events)]
    if records[0]['consumed'] != len(stdin):
        raise ValueError('incomplete input for stream inference')
    return arch, tuple(map(tuple, merge_windows(records)))


def calibrate_records(scope: str, observations) -> RecordModel | None:
    """Fit an optional record summary to (stdin, stdout, select windows) triples.

    The caller binds scope to one specific image, command and environment,
    independently checks CLI completion, and keeps calibration inputs separate
    from the observations to evaluate. An ambiguous fit returns None.
    """
    if not isinstance(scope, str) or not scope:
        raise ValueError('missing stream scope')
    cases = []
    arch = None
    for stdin, stdout, windows in observations:
        if len(cases) == 32:
            raise ValueError('too many calibration observations')
        current, labels = _selection(stdin, stdout, windows)
        if arch is not None and arch != current:
            raise ValueError('mixed stream architectures')
        arch = current
        cases.append((stdin, stdout, labels))
    return fit(scope, arch, cases)


def _predicates(events):
    mask = 0
    for event in events:
        bits = int(event['branch_mask'], 16) | int(event['select_mask'], 16)
        mask |= bits << event['window']
    return mask


def calibrate_structure(scope: str, observations, *, argv=None) -> StructureModel | None:
    """Infer a unique transform from disjoint (stdin, stdout, select windows) triples.

    Bind scope to the executable, argv and environment. As for calibrate_records,
    the caller must check CLI completion and the uninstrumented response.
    Optional argv includes argv[0]. Pass it to enable source directives
    (-D/-U), wrapping, column ranges, delimiter and line-number profiles.
    These hypotheses also require corroborating byte and label evidence.
    """
    if not isinstance(scope, str) or not scope:
        raise ValueError('missing stream scope')
    cases = []
    arch = None
    for stdin, stdout, windows in observations:
        if len(cases) == 32:
            raise ValueError('too many calibration observations')
        current, labels = _selection(stdin, stdout, windows)
        if arch is not None and arch != current:
            raise ValueError('mixed stream architectures')
        arch = current
        cases.append((stdin, stdout, labels, _predicates(windows)))
    return fit_structure(scope, arch, cases, argv=argv)


@dataclass(frozen=True)
class StreamSummary:
    """Keep select labels, inferred padding and conditional predictions separate."""
    labels: tuple[tuple[int, ...], ...]
    padding: tuple[tuple[int, int], ...]
    format_matched: bool
    records: RecordFlow | None
    structure: StructureFlow | None = None

    def with_padding(self) -> tuple[tuple[int, ...], ...]:
        result = list(self.labels)
        for pos, index in self.padding:
            result[pos] = (index,)
        return tuple(result)


def summarize_stream(stdin: bytes, stdout: bytes, events, *, scope: str = '',
                     model: RecordModel | None = None, check_hex: bool = False,
                     structure_model: StructureModel | None = None) -> StreamSummary:
    """Refine a complete v2 select observation after the plain CLI check.

    Raw labels are always retained. A prediction describes a specific edit
    under a fitted model and must not be unioned into the direct labels.
    """
    arch, labels = _selection(stdin, stdout, events)
    records = None
    if model is not None:
        if not isinstance(model, RecordModel) or not scope or scope != model.scope or model.arch != arch:
            raise ValueError('wrong record model for this stream')
        if model.matches(stdin, stdout, labels):
            records = RecordFlow(model, stdin, stdout)
    inferred = hex_padding(stdin, stdout, list(map(list, labels))) if check_hex else None
    pads = tuple((pos, tag[0]) for pos, tag in (inferred or {}).items())
    structure = None
    if structure_model is not None:
        if (not isinstance(structure_model, StructureModel) or not scope
                or scope != structure_model.scope or structure_model.arch != arch):
            raise ValueError('wrong structural model for this stream')
        if structure_model.matches(stdin, stdout, labels, _predicates(events)):
            structure = StructureFlow(structure_model, stdin, stdout)
    return StreamSummary(labels, pads, inferred is not None, records, structure)
