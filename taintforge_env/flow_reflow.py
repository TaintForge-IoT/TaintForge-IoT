"""Guarded word wrapping for ASCII paragraphs with an explicit width.

A structural prediction accounts for regenerated whitespace. The byte
provenance of a word must still agree with the original stream observation.
"""
import re

_LIMIT = 4096
_TEXT = frozenset((9, 10, *range(32, 127)))


def render_reflow(width, data):
    """Wrap adjacent lines of equal indentation. Limit the output as well."""
    if (type(width) is not int or not 1 <= width <= _LIMIT
            or type(data) is not bytes or len(data) > _LIMIT or not _TEXT.issuperset(data)):
        return None
    out = bytearray()
    column = gap = 0
    previous = None
    for raw in data.splitlines(keepends=True):
        # Blank lines and unindented dot directives end the current paragraph.
        # A directive retains its literal tabs. Ignore spaces before the LF.
        if raw.startswith(b'.'):
            if column:
                out.append(10)
            out.extend(raw.rstrip(b' \n') + b'\n')
            column = 0
            continue
        line = raw.rstrip(b' \t\n').expandtabs(8)
        indent = len(line) - len(line.lstrip(b' '))
        if column and (not line or indent != previous):
            out.append(10)
            column = 0
        if not line:
            if raw.endswith(b'\n'):
                out.append(10)
            continue
        previous = indent
        # Preserve internal spaces. Between physical lines the gap depends
        # on the preceding word's punctuation. Never split a long word.
        end = None
        for match in re.finditer(br'[^ ]+', line):
            word = match.group()
            if end is not None:
                gap = match.start() - end
            if column and column + gap + len(word) > width:
                out.append(10)
                column = 0
            if not column:
                out.extend(b'\t' * (indent // 8) + b' ' * (indent % 8))
                column = indent
            else:
                out.extend(b' ' * gap)
                column += gap
            out.extend(word)
            if len(out) >= _LIMIT:  # every word is followed by at least one LF
                return None
            column += len(word)
            end = match.end()
        gap = 2 if line[-1] in b'.!?' else 1
    if column:
        out.append(10)
    return bytes(out) if len(out) <= _LIMIT else None


def _literals(data):
    """Word bytes and tabs in literal dot directives keep their offsets."""
    offset = 0
    for line in data.splitlines(keepends=True):
        literal = line.startswith(b'.')
        for i, c in enumerate(line):
            if c > 32 or (literal and c == 9):
                yield offset + i
        offset += len(line)


def matches_reflow(width, data, stdout, labels, predicates):
    """Require all word bytes in order and no copied tags on generated gaps."""
    expected = render_reflow(width, data)
    if (expected is None or stdout != expected or len(labels) != len(stdout)
            or predicates != (1 << len(data)) - 1):
        return False
    tags = [()] * len(stdout)
    for i, j in zip(_literals(data), _literals(stdout), strict=True):
        tags[j] = (i,)
    return tuple(tags) == tuple(labels)


def fit_reflow(cases, argv):
    """A width argument alone cannot distinguish reflow from hard wrapping."""
    if (not isinstance(argv, (list, tuple)) or len(argv) != 3
            or not all(type(a) is str and a for a in argv) or argv[1] != '-w'
            or not re.fullmatch(r'[1-9][0-9]{0,3}', argv[2])
            or len({b for b, *_ in cases}) < 3 or len({o for _, o, *_ in cases}) < 3):
        return None
    width = int(argv[2])
    if not all(matches_reflow(width, *case) for case in cases):
        return None
    # Demand independent evidence of both joining and wrapping.
    changes = [out.count(b'\n') - data.count(b'\n') for data, out, *_ in cases
               if data.endswith(b'\n')]
    return width if changes and min(changes) < 0 < max(changes) else None
