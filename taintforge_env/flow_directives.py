"""Conditional source-line selection under explicit -D/-U arguments.

Strict subset: well-formed ifdef/ifndef groups and literal lines. Unknown
symbols and complex directives have no prediction. Only the original input
has trace evidence; an edited input uses the same command-line definitions.
"""
import re

_NAME = re.compile(br'[A-Za-z_][A-Za-z_0-9]*')
_DIRECTIVE = re.compile(br'[ \t]*#[ \t]*(?:(ifdef|ifndef)[ \t]+([A-Za-z_][A-Za-z_0-9]*)|(else|endif))[ \t]*')
_LIMIT = 4096


def definitions(argv):
    """Extract an immutable symbol table. Do not infer the value of unseen names."""
    if (not isinstance(argv, (list, tuple)) or not 2 <= len(argv) <= 128
            or not all(type(arg) is str and 0 < len(arg) <= 256 for arg in argv)):
        return ()
    symbols = {}
    args = iter(argv[1:])
    for arg in args:
        if arg == '-x' and next(args, '') == '2':
            continue
        if arg[:2] not in ('-D', '-U'):
            return ()
        token = arg[2:] or next(args, '')
        if not token.isascii():
            return ()
        name = token.encode('ascii')
        if not _NAME.fullmatch(name) or name in symbols:
            return ()
        symbols[name] = arg.startswith('-D')
    return tuple(sorted(symbols.items()))


def _select(data, symbols):
    if (type(data) is not bytes or len(data) > _LIMIT or not symbols
            or (data and not data.endswith(b'\n'))
            or any(c == 127 or (c < 32 and c not in b'\t\n') for c in data)):
        return None
    environment = dict(symbols)
    result = bytearray()
    origins = []
    stack = []
    active = True
    tests = 0
    start = 0
    for line in data.splitlines(keepends=True):
        text = line[:-1]
        pos = start
        start += len(line)
        if b'\\' in text or b'??' in text or b'%:' in text:
            return None
        if text.lstrip(b' \t').startswith(b'#'):
            m = _DIRECTIVE.fullmatch(text)
            if not m:
                return None
            op, name, other = m.groups()
            if op:
                if name not in environment or len(stack) >= 16:
                    return None
                tests += 1
                stack.append((active, False))
                active = active and environment[name] == (op == b'ifdef')
            elif not stack:
                return None
            elif other == b'else':
                parent, seen = stack[-1]
                if seen:
                    return None
                stack[-1] = (parent, True)
                active = parent and not active
            else:
                active, _ = stack.pop()
            continue
        # Avoid assuming how comments, quotes or continuations affect parsing.
        if b'/*' in text or b'*/' in text:
            if not re.fullmatch(br'[ \t]*/\*[^*]*\*/[ \t]*', text):
                return None
        elif b'"' in text or b"'" in text or b'#' in text:
            return None
        if active:
            result.extend(line)
            origins.extend((i,) for i in range(pos, start))
    if stack:
        return None
    return bytes(result), tuple(origins), tests


def render_directives(data, symbols):
    result = _select(data, symbols)
    return None if result is None else result[0]


def matches_directives(data, stdout, labels, predicates, symbols):
    result = _select(data, symbols)
    return (result is not None and result[2] > 0 and result[0] == stdout
            and result[1] == tuple(labels) and predicates == (1 << len(data)) - 1)


def supports_directives(cases, symbols):
    return (bool(symbols) and len({out for _, out, *_ in cases}) >= 3
            and all(matches_directives(*case, symbols) for case in cases))
