"""Small lookup tables inferred from complete, unedited select observations.

The hypotheses describe single token decoding, fixed-width column expansion
and paired rows of a raw bitmap. Predicate masks only guard a match. They are
not themselves used as per-output data labels.
"""
from itertools import product
import re

TILES = ('binary_tokens', 'framed_columns', 'vertical_pairs')
_LIMIT = 4096
_PRINT = frozenset(range(32, 127))


def _codes(alphabet, depth):
    return [bytes(code) for n in range(1, depth + 1) for code in product(alphabet, repeat=n)]


def _fit_tokens(cases):
    seen = {}
    for raw, out, *_ in cases:
        tokens = raw[:-1].split(b' ')
        if len(tokens) != len(out) - 1 or any(not 1 <= len(t) <= 6 for t in tokens):
            return
        for token, char in zip(tokens, out):
            if seen.setdefault(token, char) != char:
                return
    if not seen:
        return
    alphabet = bytes(sorted(set(b''.join(seen))))
    depth = max(map(len, seen))
    if len(alphabet) == 2 and depth >= 2:
        codes = _codes(alphabet, depth)
        if set(codes) == seen.keys():
            yield 'binary_tokens', depth, alphabet + bytes(seen[k] for k in codes)


def _tokens(depth, table, raw):
    if (not 2 <= depth <= 6 or len(table) != 2 ** (depth + 1)
            or not _PRINT.issuperset(table) or b' ' in table
            or table[0] >= table[1] or len(set(table[2:])) != len(table) - 2
            or not raw.endswith(b'\n')):
        return None
    symbols = dict(zip(_codes(table[:2], depth), table[2:]))
    words = raw[:-1].split(b' ')
    if all(t in symbols for t in words):
        return bytes(symbols[t] for t in words) + b'\n'


def _fit_columns(cases):
    lines = cases[0][1].split(b'\n')
    height = len(lines) - 4
    width = len(lines[0]) - 1
    if not 2 <= height <= 32 or not 4 <= width <= 256:
        return
    # Header contains the height, border fill, echo prefix and body delimiters.
    header = bytes([height]) + lines[0][1:2] + lines[1][:1] + lines[2][:1] + lines[2][-1:]
    seen = {}
    for raw, out, *_ in cases:
        rows = out.split(b'\n')[2:-2]
        if (len(rows) != height or any(len(r) != width + 2 for r in rows)
                or not 1 <= len(raw) - 1 < width):
            return
        for i, key in enumerate(raw[:-1].ljust(width), 1):
            column = bytes(r[i] for r in rows)
            if seen.setdefault(key, column) != column:
                return
    if (len(seen) >= 4 and len(set(seen.values())) == len(seen)
            and all(len(set(row)) > 1 for row in zip(*seen.values()))):
        yield 'framed_columns', width, header + b''.join(bytes([k]) + seen[k] for k in sorted(seen))


def _columns(width, table, raw):
    if (not 4 <= width <= 256 or not 5 <= len(table) <= _LIMIT or not _PRINT.issuperset(table[1:])
            or not raw.endswith(b'\n') or not 1 <= len(raw) - 1 < width):
        return None
    height = table[0]
    if (not 2 <= height <= 32 or (len(table) - 5) % (height + 1)
            or (width + 3) * (height + 3) - 1 > _LIMIT):
        return None
    mapping = {table[i]: table[i+1:i+height+1] for i in range(5, len(table), height + 1)}
    text = raw[:-1].ljust(width)
    if len(mapping) * (height + 1) != len(table) - 5 or not mapping.keys() >= set(text):
        return None
    frame = table[1:2] * width
    echo, left, right = table[2:3], table[3:4], table[4:5]
    lines = [b' ' + frame, echo + text + right]
    for row in zip(*(mapping[k] for k in text)):
        lines.append(left + bytes(row) + right)
    return b'\n'.join(lines + [left + frame + right, b''])


def _pairs(raw):
    # Raw P4 only, no comments, partial bytes, unpaired rows or trailing frames.
    header = re.match(rb'P4\n([1-9][0-9]{0,3}) ([1-9][0-9]{0,3})\n', raw)
    if not header:
        return None
    width, height = map(int, header.groups())
    src = raw[header.end():]
    if (width % 8 or height % 2 or width * height != 8 * len(src)
            or (width + 1) * (height // 2) > _LIMIT):
        return None
    stride = width // 8
    return [bytes(((src[i] >> bit) & 1) | (((src[i + stride] >> bit) & 1) << 1)
                  for i in range(start, start + stride) for bit in range(7, -1, -1))
            for start in range(0, len(src), 2 * stride)]


def _fit_pairs(cases):
    seen = {}
    widths = set()
    trimmed = False
    for raw, out, *_ in cases:
        rows = _pairs(raw)
        lines = out[:-1].split(b'\n')
        if not rows or len(lines) != len(rows):
            return
        widths.add(len(rows[0]))
        for row, line in zip(rows, lines):
            trimmed |= len(line) < len(row)
            for key, char in zip(row, line.ljust(len(row))):
                if seen.setdefault(key, char) != char:
                    return
    if len(widths) > 1 and trimmed and len(seen) == 4:
        yield 'vertical_pairs', 2, bytes(seen[i] for i in range(4))


def render_tiles(operation, width, table, data):
    if (type(width) is not int or type(table) is not bytes
            or type(data) is not bytes or len(data) > _LIMIT):
        return None
    if operation == 'binary_tokens':
        return _tokens(width, table, data)
    if operation == 'framed_columns':
        return _columns(width, table, data)
    if (operation == 'vertical_pairs' and width == 2 and len(table) == len(set(table)) == 4
            and table[0] == 32 and _PRINT.issuperset(table)):
        rows = _pairs(data)
        if rows:
            return b''.join(bytes(table[k] for k in row).rstrip(b' ') + b'\n' for row in rows)


def matches_tiles(operation, width, table, data, stdout, labels, predicates):
    rendered = render_tiles(operation, width, table, data)
    if (rendered is None or rendered != stdout or len(labels) != len(stdout)
            or predicates != (1 << len(data)) - 1):
        return False
    if operation != 'framed_columns':
        return not any(labels)
    # Only the echo of a non-padding character carries a direct byte label.
    expected = [()] * len(stdout)
    for i, c in enumerate(data[:-1]):
        if c != 32:
            expected[width + 3 + i] = (i,)
    return expected == list(labels)


def fit_tiles(cases):
    if (len(cases) < 3 or len({out for _, out, *_ in cases}) < 3
            or len({len(raw) for raw, *_ in cases}) < 2
            or any(not out.endswith(b'\n') or len(out) > _LIMIT or len(raw) > _LIMIT
                   or mask != (1 << len(raw)) - 1 for raw, out, _, mask in cases)):
        return
    for fit in (_fit_tokens, _fit_columns, _fit_pairs):
        for hypothesis in fit(cases):
            if all(matches_tiles(*hypothesis, *case) for case in cases):
                yield hypothesis
