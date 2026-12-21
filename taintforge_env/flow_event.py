"""Checked tf-flow options and diagnostic records for single function calls.

A verified record describes this invocation. Structural checks cannot establish
the origin of a diagnostic if it shares a channel with guest-controlled output.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import re


MAX_EVENT_BYTES = 8 * 1024**2
_MAX = 2**32 - 1
# Byte and step limits in unpacker/test/dta_flow.h.
_LIMITS = {'classic': (16, 512), 'full': (256, 16384), 'batch': (256, 16384),
           'mem': (4096, 65536), 'abi': (4096, 65536)}


def _check(ok, message):
    if not ok:
        raise ValueError('tf-flow: ' + message)


def _uint(n, high=_MAX):
    return type(n) is int and 0 <= n <= high


def _digest(s):
    return isinstance(s, str) and re.fullmatch('[a-f0-9]{64}', s) is not None


def _layout(mode, layout, size):
    """Distinguish physical storage from ABI arguments, including aliases."""
    _check(isinstance(layout, str) and len(layout) <= 128, 'invalid layout')
    if mode not in ('mem', 'abi'):
        _check(not layout, 'unexpected layout')
        return (), ()
    tokens = layout.split('+')
    _check(len(tokens) <= 4, 'too many arguments')
    buffers, args = [], []
    for token in tokens:
        if mode == 'abi' and token == 'i':
            args.append(('i', 0, 0))
            continue
        if mode == 'abi' and token == 'b':
            args.append(('b', len(buffers), 0))
            buffers.append(('b', 1, 0))
            continue
        if mode == 'abi' and token.startswith('p'):
            alias = re.fullmatch(r'p([0-3])@([0-9]+)', token)
            _check(alias, 'invalid alias')
            index, offset = map(int, alias.groups())
            _check(index < len(buffers) and buffers[index][0] != 'b' and offset < buffers[index][1],
                   'invalid alias target')
            args.append(('p', index, offset))
            continue
        match = re.fullmatch(r'([mrw])([0-9]+)(?:~([0-9]+))?(?:@([0-9]+))?', token)
        _check(match, 'invalid buffer')
        role, length, suffix, start = match.groups()
        length, frozen, offset = int(length), int(suffix or 0), int(start or 0)
        _check(mode == 'abi' or (suffix is None and start is None), 'unexpected ABI layout')
        _check(offset < length and (suffix is None or (role == 'r' and 0 < frozen < length)),
               'invalid extent')
        args.append((role, len(buffers), offset))
        buffers.append((role, length, frozen))
    roles = {role for role, _, _ in buffers}
    _check(sum(n for _, n, _ in buffers) == size and roles - {'b'} and roles - {'w'}
           and (mode == 'abi' or roles - {'r'}), 'inconsistent buffers')
    return buffers, args


@dataclass(frozen=True)
class FlowSpec:
    arch: str
    entry: int
    length: int
    pc: int
    size: int
    base: int
    mode: str
    code: str
    layout: str = ''
    ecx_edx: bool = False
    word_tail: bool = False
    helper_base: int = 0
    helper_length: int = 0
    helper_code: str = ''

    def __post_init__(self):
        _check(self.arch in ('i386', 'arm') and isinstance(self.mode, str) and self.mode in _LIMITS,
               'invalid architecture or mode')
        _check(_digest(self.code), 'expected code SHA-256')
        _check(all(_uint(v) and v for v in (self.entry, self.length, self.pc, self.size, self.base))
               and self.size <= _LIMITS[self.mode][0] and self.length <= 4096, 'invalid dimensions')
        end = self.base + self.length
        _check(self.base <= self.entry < end <= _MAX and not self.base <= self.pc < end,
               'invalid code range')
        if self.arch == 'arm':
            _check(not (self.base | self.length | self.entry | self.pc) & 1, 'unaligned Thumb range')
        buffers, args = _layout(self.mode, self.layout, self.size)
        _check(type(self.ecx_edx) is bool and type(self.word_tail) is bool and
               _uint(self.helper_base) and _uint(self.helper_length) and
               isinstance(self.helper_code, str), 'invalid ABI options')
        if self.ecx_edx:
            _check(self.mode == 'abi' and self.arch == 'i386' and len(args) >= 2,
                   'invalid ECX/EDX arguments')
        if self.word_tail:
            _check(self.mode == 'abi' and buffers == [('r', self.size, 1)],
                   'word tail requires one read-only string')
        if self.helper_base or self.helper_length or self.helper_code:
            hi = self.helper_base + self.helper_length
            _check(self.mode == 'abi' and self.helper_base and self.helper_length
                   and self.length + self.helper_length <= 4096 and hi <= _MAX
                   and (hi <= self.base or self.helper_base >= end)
                   and not self.helper_base <= self.pc < hi and _digest(self.helper_code),
                   'invalid helper range or digest')
            if self.arch == 'arm':
                _check(not (self.helper_base | self.helper_length) & 1, 'unaligned Thumb helper')

    def code_regions(self):
        yield self.base, self.length, self.code
        if self.helper_length:
            yield self.helper_base, self.helper_length, self.helper_code

    def option(self):
        opt = f'tf-flow={self.entry}:{self.length}:{self.pc}:{self.size}:{self.base}'
        if self.mode != 'classic':
            opt += ':' + self.mode
        if self.ecx_edx:
            opt += ':ecx-edx'
        if self.word_tail:
            opt += ':word-tail'
        if self.helper_length:
            opt += f':helper={self.helper_base}/{self.helper_length}'
        if self.layout:
            opt += ':' + self.layout
        return opt

    def as_dict(self):
        # Preserve the serialized bindings of existing profiles.
        return {key: value for key, value in asdict(self).items() if value or key == 'layout'}


def _validate_memory(event, spec, verified):
    buffers, args = _layout(spec.mode, spec.layout, spec.size)
    actual = event['buffers']
    abi = spec.mode == 'abi'
    _check(event['version'] == (2 if abi else 1) and _digest(event['output']), 'memory schema')
    _check(isinstance(actual, list) and len(actual) == len(buffers), 'buffer count')
    spans = [(start, start + length) for start, length, _ in spec.code_regions()]
    sources = 0
    for buf, (role, n, frozen) in zip(actual, buffers):
        _check(isinstance(buf, dict) and buf.keys() == {'ptr', 'role', 'size'}
               and buf['role'] == role and _uint(buf['size']) and buf['size'] == n
               and _uint(buf['ptr'], _MAX - n), 'invalid buffer')
        ptr = buf['ptr']
        if role == 'b':
            _check(ptr == 0, 'scalar storage')
        else:
            end = ptr + n
            if spec.word_tail:
                tail = (-end) & 3
                _check(event['tail_size'] == tail and end + tail <= _MAX, 'invalid word tail')
                end += tail
            _check(ptr and all(ptr >= hi or end <= lo for lo, hi in spans), 'overlapping storage')
            spans.append((ptr, end))
        if role != 'w':
            sources += n - frozen
    if abi:
        frozen, values = event['frozen'], event['arguments']
        _check(isinstance(frozen, list) and all(_uint(x) for x in frozen)
               and frozen == [f for _, _, f in buffers], 'fixed suffix mismatch')
        _check(isinstance(values, list) and len(values) == len(args), 'argument count')
        for arg, (kind, index, offset) in zip(values, args):
            _check(isinstance(arg, list) and len(arg) == 4 and arg[0] == kind
                   and all(_uint(v) for v in arg[1:]) and arg[2:] == [index, offset]
                   and (kind in ('i', 'b') or arg[1] == actual[index]['ptr'] + offset),
                   'invalid argument binding')
    edges = event['edges']
    _check(isinstance(edges, list) and len(edges) <= 262144, 'invalid edge list')
    if verified:
        _check(event['exhaustive'] == sources, 'incomplete byte scan')
        if all(role in ('r', 'b') for role, _, _ in buffers):
            _check(event['input'] == event['output'], 'read-only storage changed')
    else:
        _check(not edges, 'partial byte dependency set')
    # The plugin writes in source/destination order, followed by return bytes
    # for each source. Check uniqueness without building a second edge set.
    previous = ()
    for edge in edges:
        _check(isinstance(edge, list) and len(edge) == 5 and all(type(v) is int for v in edge),
               'invalid edge')
        src, j, dst, k, x = edge
        _check(0 <= src < len(buffers) and buffers[src][0] != 'w'
               and 0 <= j < buffers[src][1] - buffers[src][2] and 0 <= x < 256, 'invalid source')
        if dst == -1:
            _check(0 <= k < 4, 'invalid return byte')
            dst = len(buffers)
        else:
            _check(0 <= dst < len(buffers) and buffers[dst][0] in ('w', 'm')
                   and 0 <= k < buffers[dst][1], 'invalid destination')
        key = (src, j, dst, k)
        _check(previous < key, 'duplicate or unordered edge')
        previous = key


def _validate_wide(event, spec, verified):
    read, pairs = event['read'], event['witnesses']
    _check(event['mode'] == spec.mode and isinstance(read, list) and isinstance(pairs, list)
           and len(pairs) <= len(read) <= spec.size and all(_uint(i, spec.size - 1) for i in read)
           and read == sorted(set(read)), 'invalid reads')
    prev = -1
    for pair in pairs:
        _check(isinstance(pair, list) and len(pair) == 2 and _uint(pair[0]) and _uint(pair[1], 255)
               and pair[0] in read and pair[0] > prev, 'invalid witness')
        prev = pair[0]
    if not verified:
        _check(not read and not pairs, 'partial witnesses')
    elif spec.mode == 'full':
        _check(event['batches'] == 0 and event['exhaustive'] == len(read), 'incomplete scan')
    else:
        _check(bool(event['batches']) == bool(read) and
               len(read) - len(pairs) <= event['exhaustive'] <= len(read), 'incomplete batch')


def validate_event(event, spec: FlowSpec):
    """Return one schema-checked record. Only status == 'verified' has usable labels."""
    _check(isinstance(event, dict) and isinstance(event.get('status'), str)
           and re.fullmatch('[a-z][a-z0-9_]{0,63}', event['status']), 'invalid status')
    verified = event['status'] == 'verified'
    memory = spec.mode in ('mem', 'abi')
    if memory and not verified and event.keys() == {'status', 'buffers', 'edges'}:
        _check(event['buffers'] == [] and event['edges'] == [], 'invalid capture failure')
        return event
    numbers = {'entry', 'pc', 'value', 'steps', 'at', 'work', 'splits'}
    fields = {'input', 'code', 'status'}
    if spec.mode == 'classic':
        numbers.update(('calls', 'depth', 'repeated', 'read', 'data', 'address', 'control'))
    else:
        numbers.update(('exhaustive', 'peak_columns', 'collections'))
        if memory:
            numbers.add('version')
            fields.update(('output', 'buffers', 'edges'))
            if spec.mode == 'abi':
                fields.update(('arguments', 'frozen'))
                if spec.ecx_edx:
                    fields.add('ecx_edx')
                    _check(event.get('ecx_edx') is True, 'missing ECX/EDX binding')
                if spec.word_tail:
                    fields.add('word_tail')
                    numbers.add('tail_size')
                    _check(event.get('word_tail') is True, 'missing word tail')
                if spec.helper_length:
                    fields.add('helper_code')
                    numbers.update(('helper_base', 'helper_length'))
                    _check(event.get('helper_base') == spec.helper_base and
                           event.get('helper_length') == spec.helper_length and
                           event.get('helper_code') == spec.helper_code, 'mismatched helper')
        else:
            numbers.update(('batches', 'repeated'))
            fields.update(('mode', 'read', 'witnesses'))
    _check(event.keys() == fields | numbers and all(_uint(event[k]) for k in numbers),
           'unexpected event fields')
    _check(event['entry'] == spec.entry and event['pc'] == spec.pc and event['code'] == spec.code
           and _digest(event['input']) and 0 < event['steps'] <= _LIMITS[spec.mode][1],
           'mismatched call')
    if verified:
        _check(any(start <= event['at'] < start + n for start, n, _ in spec.code_regions())
               and event['work'] >= event['steps'],
               'inconsistent execution record')
    if memory:
        _validate_memory(event, spec, verified)
    elif spec.mode == 'classic':
        labels = event['data'] | event['address'] | event['control']
        _check(event['read'] < 1 << spec.size and (labels & ~event['read']) == 0
               and (verified or not labels), 'invalid dependency masks')
    else:
        _validate_wide(event, spec, verified)
    return event


def _unique(items):
    obj = dict(items)
    _check(len(obj) == len(items), 'duplicate JSON key')
    return obj


def parse_event(raw: bytes, spec: FlowSpec):
    """Require exactly one complete record on the dedicated diagnostic channel."""
    _check(isinstance(raw, bytes) and len(raw) <= MAX_EVENT_BYTES, 'oversize diagnostic')
    prefix = b'[DTA-MEM] ' if spec.mode in ('abi', 'mem') else b'[DTA-FLOW] '
    _check(raw.startswith(prefix) and raw.endswith(b'\n') and raw.count(b'\n') == 1,
           'missing, truncated or ambiguous event')
    try:
        event = json.loads(raw[len(prefix):].decode('ascii'), object_pairs_hook=_unique)
    except (ValueError, RecursionError) as exc:
        raise ValueError('tf-flow: invalid event JSON') from exc
    return validate_event(event, spec)
