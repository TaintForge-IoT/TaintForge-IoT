"""Infer inserted separators and word suffixes from observed copy runs."""
import re

AFFIXES = ('record_controls', 'rotate_words')
_LIMIT = 4096
_BODY = re.compile(rb'[ -~]+\n')
_WORDS = re.compile(rb'[a-z]+|[^a-z]')


def _lines(data):
    lines = _BODY.findall(data)
    if lines and b''.join(lines) == data and all(len(line) >= 3 for line in lines):
        return lines


def _separators(cases):
    # A tag on the first payload byte anchors the end of the inferred prefix.
    seen = {}
    for raw, out, labels, _ in cases:
        lines = _lines(raw)
        if not lines or len(lines) < 2:
            return
        src = dst = 0
        for line in lines:
            stop = dst
            while stop < len(labels) and not labels[stop]:
                stop += 1
            if stop >= len(labels) or labels[stop] != (src+1,):
                return
            key, value = (not src, line[0]), out[dst:stop]
            if (len(value) > 4 or value.strip(b'\t\n\r\f ') or
                    seen.setdefault(key, value) != value):
                return
            src += len(line)
            dst = stop + len(line) - 2
    keys = sorted({c for _, c in seen})
    if (2 <= len(keys) <= 32 and 2 * len(keys) == len(seen)
            and len(set(seen.values())) > 1):
        yield b''.join(bytes([key]) + seen[True, key] + b'\0' + seen[False, key] + b'\0'
                       for key in keys)


def _records(data, table):
    lines = _lines(data)
    parts = table.split(b'\0')
    if not lines or parts[-1] or len(parts) % 2 == 0:
        return None
    mapping = {}
    for first, later in zip(parts[:-1:2], parts[1::2]):
        if (not first or first[0] in mapping or len(first) > 5 or len(later) > 4
                or (first[1:] + later).strip(b'\t\n\r\f ')):
            return None
        mapping[first[0]] = first[1:], later
    pos = 0
    out = bytearray()
    labels = []
    for line in lines:
        if line[0] not in mapping:
            return None
        prefix = mapping[line[0]][int(pos != 0)]
        out.extend(prefix + line[1:-1])
        labels.extend([()] * len(prefix))
        labels.extend((j,) for j in range(pos+1, pos+len(line)-1))
        pos += len(line)
    return bytes(out) + b'\n', tuple(labels) + ((),)


def _chunks(data):
    if (not data.endswith(b'\n') or re.search(rb'[^a-z ,.!?\n]', data)):
        return
    for m in _WORDS.finditer(data):
        word = m[0]
        if len(word) > 64:
            return
        start = m.start()
        kind, pivot = None, 0
        if word.isalpha():
            kind = int(word[0] not in b'aeiou')
            while pivot < len(word) and word[pivot] not in b'aeiouy':
                pivot += 2 if word.startswith(b'qu', pivot) else 1
        yield kind, tuple(range(start+pivot, m.end())) + tuple(range(start, start+pivot))


def _suffixes(cases):
    suffixes = {}
    rotations = set()
    for data, out, labels, _ in cases:
        pos = 0
        for kind, indices in _chunks(data):
            if kind is not None and indices[0] != min(indices):
                rotations.add(indices[0] - min(indices))
            pos += len(indices)
            if kind is None:
                continue
            end = pos
            while end < len(labels) and not labels[end]:
                end += 1
            suffix = out[pos:end]
            if not re.fullmatch(rb'[a-z]{1,8}', suffix) or suffixes.setdefault(kind, suffix) != suffix:
                return
            pos = end
    if len(rotations) > 1 and len(suffixes) == 2 and suffixes[0] != suffixes[1]:
        yield suffixes[0] + b'\0' + suffixes[1]


def _rotate(data, table):
    if not re.fullmatch(rb'[a-z]{1,8}\x00[a-z]{1,8}', table):
        return None
    suffixes = table.split(b'\0')
    positions = []
    out = bytearray()
    count = 0
    for kind, indices in _chunks(data):
        suffix = b'' if kind is None else suffixes[kind]
        out.extend(data[i] for i in indices)
        out.extend(suffix)
        positions.extend((i,) for i in indices)
        positions.extend([()] * len(suffix))
        count += len(indices)
        if len(out) > _LIMIT:
            return None
    if count == len(data):
        return bytes(out), tuple(positions)


def _transform(op, table, data):
    if (type(data) is not bytes or not 1 <= len(data) <= _LIMIT or
            type(table) is not bytes or len(table) > 352):
        return None
    if op == 'record_controls':
        return _records(data, table)
    if op == 'rotate_words':
        return _rotate(data, table)


def render_affixes(op, table, data):
    result = _transform(op, table, data)
    if result and len(result[0]) <= _LIMIT:
        return result[0]


def matches_affixes(op, table, data, out, labels, predicates):
    return (len(data) <= _LIMIT and predicates == (1 << len(data)) - 1
            and _transform(op, table, data) == (out, tuple(labels)))


def fit_affixes(cases):
    if len(cases) < 4 or len({out for _, out, *_ in cases}) < 3:
        return
    for op, infer in zip(AFFIXES, (_separators, _suffixes)):
        for table in infer(cases):
            if all(matches_affixes(op, table, *case) for case in cases):
                yield op, table
