"""Conditional ASCII line transforms with explicit CLI parameters.

All three hypotheses require whole-stream predicate evidence and an exact
source map for every observed output. Edits can move line boundaries, so
their effects are evaluated by rendering the edited stream from the start.
"""
LINES = ('wrap_columns', 'join_lines', 'omit_columns')
_LIMIT = 4096
_TEXT = frozenset((9, 10, *range(32, 127)))


def _column(arg):
    if (1 <= len(arg) <= 4 and arg.isascii() and arg.isdecimal()
            and not arg.startswith('0') and int(arg) <= _LIMIT):
        return int(arg)
    return 0


def _options(argv):
    if (not isinstance(argv, (tuple, list)) or not 3 <= len(argv) <= 5
            or not all(type(a) is str and a and '\0' not in a for a in argv)):
        return None
    args = tuple(argv[1:])
    if len(args) == 2:
        first, last = args
        end = _column(last)
        if first == '-w' and end:
            return 'wrap_columns', end, b''
        if 0 < _column(first) <= end:
            # Preserve the inclusive end column as an ASCII CLI parameter.
            return 'omit_columns', int(first), last.encode('ascii')
    if (len(args) == 4 and args[:2] == ('-s', '-d') and args[3] == '-'
            and len(args[2]) == 1 and args[2].isascii()):
        return 'join_lines', 0, args[2].encode('ascii')
    return None


def _project(operation, width, table, data):
    if (type(data) is not bytes or len(data) > _LIMIT or not _TEXT.issuperset(data)
            or type(width) is not int or type(table) is not bytes):
        return None
    if operation == 'wrap_columns':
        if table or not 1 <= width <= _LIMIT or (width < 8 and b'\t' in data):
            return None
    elif operation == 'omit_columns':
        if not table.isascii() or not 1 <= width <= (end := _column(table.decode('ascii'))):
            return None
    elif operation == 'join_lines':
        # A final unterminated record has implementation-dependent semantics.
        if (width or len(table) != 1 or table[0] not in _TEXT or table in (b'\\', b'\n')
                or not data.endswith(b'\n')):
            return None
        out = data[:-1].replace(b'\n', table) + b'\n'
        return out, tuple(() if ch == 10 else (i,) for i, ch in enumerate(data))
    else:
        return None

    out = bytearray()
    tags = []
    col = 0
    for i, ch in enumerate(data):
        if ch == 10:
            col = 0
        else:
            col += (8 - col % 8) if ch == 9 else 1
        if operation == 'wrap_columns':
            if col > width:
                out.append(10)
                tags.append(())
                col = 8 if ch == 9 else 1
            # Wrapping regenerates even the original LF separators.
            tags.append(() if ch == 10 else (i,))
        elif width <= col <= end:
            continue
        else:
            tags.append((i,))
        out.append(ch)
        if len(out) > _LIMIT:
            return None
    return bytes(out), tuple(tags)


def render_lines(operation, width, table, data):
    projection = _project(operation, width, table, data)
    return projection[0] if projection is not None else None


def matches_lines(operation, width, table, data, stdout, labels, predicates):
    projection = _project(operation, width, table, data)
    return (projection is not None and projection == (stdout, labels)
            and predicates == (1 << len(data)) - 1)


def fit_lines(cases, argv):
    options = _options(argv)
    if not options or len({raw for raw, *_ in cases}) < 3:
        return
    if sum(raw != out for raw, out, *_ in cases) < 2:
        return
    if options[0] == 'omit_columns':
        # Require a surviving suffix past the excluded interval.
        end = int(options[2])
        if not any(len(line) > end for raw, *_ in cases for line in raw.split(b'\n')):
            return
    if all(matches_lines(*options, *case) for case in cases):
        yield options
