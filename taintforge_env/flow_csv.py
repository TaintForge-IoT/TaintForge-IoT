"""Guarded CSV summary for comma-separated input and quoted, LF-ended output.

Only the payload bytes are copied. Field separators, doubled quotes and row
terminators are emitted by the formatter. Never attach their inferred effects
to the underlying data-flow labels.
"""
import re

_LIMIT = 4096
_QUOTED = re.compile(br'"((?:[^"]|"")*)"[ \t]*(?=[,\r\n]|\Z)')
_BARE = re.compile(br'[^",\r\n]*')


def _canonical(data):
    """Return emitted bytes and a source offset tuple for each output byte."""
    if (type(data) is not bytes or len(data) > _LIMIT
            or any(c == 127 or (c < 32 and c not in b'\t\n\r') for c in data)):
        return None
    try:
        data.decode('utf-8')
    except UnicodeDecodeError:
        return None

    out = bytearray()
    origins = []
    pos = 0
    pending = False
    while pos < len(data) or pending:
        while pos < len(data) and data[pos] in b' \t':
            pos += 1
        # Ignore empty physical lines, but preserve an empty final field.
        if not pending and (pos == len(data) or data[pos] in b'\r\n'):
            pos += 1
            continue
        if data.startswith(b'"', pos):
            match = _QUOTED.match(data, pos)
            if match is None:
                return None
            first, last = match.span(1)
            pos = match.end()
        else:
            first, pos = _BARE.match(data, pos).span()
            if data.startswith(b'"', pos):
                return None  # Ambiguous quote inside an unquoted field.
            last = pos
            while last > first and data[last-1] in b' \t':
                last -= 1
        if len(out) + last - first + 3 > _LIMIT:
            return None
        pending = data.startswith(b',', pos)
        out.append(34)
        out.extend(data[first:last])
        out.extend(b'",' if pending else b'"\n')
        origins.append(())
        origins.extend((i,) if data[i] != 34 else () for i in range(first, last))
        origins.extend(((), ()))
        pos += 1
    return bytes(out), tuple(origins)


def render_csv(data: bytes) -> bytes | None:
    result = _canonical(data)
    return None if result is None else result[0]


def matches_csv(data, stdout, labels, predicates):
    result = _canonical(data)
    if (result is None or not stdout or stdout != result[0] or len(labels) != len(stdout)
            or predicates != (1 << len(data)) - 1):
        return False
    # A quoted delimiter may itself be emitted as a constant after comparison.
    # A present label must always refer to its exact input offset.
    return all(tag == expected or (not tag and c in b',\r\n')
               for c, tag, expected in zip(stdout, labels, result[1]))


def supports_csv(cases):
    """Require evidence for quoting, multiple columns and protected separators."""
    if (len({data for data, *_ in cases}) < 3
            or len({out for _, out, *_ in cases}) < 3
            or sum(data != out for data, out, *_ in cases) < 2):
        return False
    columns = 0
    shielded = False
    for data, out, labels, predicates in cases:
        if not matches_csv(data, out, labels, predicates):
            return False
        origins = _canonical(data)[1]
        columns += any(c == 44 and not sources for c, sources in zip(out, origins))
        shielded |= any(c in b',\r\n' and sources for c, sources in zip(out, origins))
    return columns >= 2 and shielded
