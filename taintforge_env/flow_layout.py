"""Verified layouts for CRLF conversion and prefixing physical lines.

A retained byte has exactly its own offset. Printed counters and separators
must be unlabelled. Any other observed geometry rejects the hypothesis.
"""
_LIMIT = 4096
LAYOUTS = ('normalize_crlf', 'number_lines')
_TEXT = frozenset((9, 10, *range(32, 127)))
_SECTIONS = (b'\\:\n', b'\\:\\:\n', b'\\:\\:\\:\n')


def _numbering(argv):
    """Only the all-lines, right-justified decimal profile is modelled."""
    if (not isinstance(argv, (list, tuple)) or not 2 <= len(argv) <= 7
            or not all(type(x) is str and x.isascii() and 0 < len(x) <= 256 for x in argv)):
        return None
    args = iter(argv[1:])
    opts = {}
    for arg in args:
        opt = arg[:2]
        if opt not in ('-b', '-s', '-w') or opt in opts:
            return None
        opts[opt] = arg[2:] or next(args, '')
    width = opts.get('-w', '6')
    sep = opts.get('-s', '\t').encode('ascii')
    if (opts.get('-b') != 'a' or not 1 <= len(width) <= 2 or not width.isdecimal()
            or not 1 <= int(width) <= 32 or not 1 <= len(sep) <= 32
            or b'\n' in sep or not _TEXT.issuperset(sep)):
        return None
    return int(width), sep


def _layout(operation, width, table, data):
    if type(data) is not bytes or len(data) > _LIMIT:
        return None
    if operation == 'normalize_crlf':
        if not _TEXT.issuperset(data.replace(b'\r', b'')):
            return None
        sources = tuple((i,) for i in range(len(data)) if not data.startswith(b'\r\n', i))
        return data.replace(b'\r\n', b'\n'), sources

    if (operation != 'number_lines' or type(width) is not int or not 1 <= width <= 32
            or type(table) is not bytes or not 1 <= len(table) <= 32
            or b'\n' in table or not _TEXT.issuperset(table) or not _TEXT.issuperset(data)):
        return None
    out = bytearray()
    sources = []
    start = 0
    for n, line in enumerate(data.splitlines(keepends=True), 1):
        if len(line) > 2048 or line in _SECTIONS:
            return None
        # Wider numbers may be truncated or expand depending on the implementation.
        field = str(n).encode('ascii')
        if len(field) > width or len(out) + width + len(table) + len(line) > _LIMIT:
            return None
        out.extend(field.rjust(width) + table)
        out.extend(line)
        sources.extend([()] * (width + len(table)))
        sources.extend((i,) for i in range(start, start + len(line)))
        start += len(line)
    return bytes(out), tuple(sources)


def render_layout(operation, width, table, data):
    result = _layout(operation, width, table, data)
    return None if result is None else result[0]


def matches_layout(operation, width, table, data, stdout, labels, predicates):
    result = _layout(operation, width, table, data)
    return (result is not None and result == (stdout, tuple(labels))
            and predicates == (1 << len(data)) - 1)


def fit_layout(cases, argv):
    if len({out for _, out, *_ in cases}) < 3:
        return
    # Require both deletion and preservation of LF in independent observations.
    if (sum(b'\r\n' in raw for raw, *_ in cases) >= 2
            and any(b'\n' in raw.replace(b'\r\n', b'') for raw, *_ in cases)):
        op = ('normalize_crlf', 0, b'')
        if all(matches_layout(*op, *case) for case in cases):
            yield op
    args = _numbering(argv)
    if (args and any(b'\n\n' in raw or raw.startswith(b'\n') for raw, *_ in cases)
            and sum(raw.count(b'\n') >= 2 for raw, *_ in cases) >= 2):
        op = ('number_lines', *args)
        if all(matches_layout(*op, *case) for case in cases):
            yield op
