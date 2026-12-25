"""Checked compact JSON output for a single UTF-8 value.

Validate syntax, then walk the original bytes to preserve duplicate keys,
number lexemes and source offsets. Generated separators carry no copy tag.
"""
import json

_LIMIT = 4096
_DEPTH = 64


def _nonfinite(token):
    raise ValueError('non-JSON number')


def _compact(data):
    if type(data) is not bytes or len(data) > _LIMIT:
        return None
    try:
        json.loads(data.decode('utf-8'), parse_int=str, parse_float=str,
                   parse_constant=_nonfinite)
    except (ValueError, RecursionError):
        return None

    quoted = False
    depth = pos = 0
    out = bytearray()
    origins = []
    while pos < len(data):
        start = pos
        c = data[pos]
        pos += 1
        sources = ()
        if c == 34:
            quoted = not quoted
        elif quoted and c == 92:
            # Syntax is already checked. Decode one scalar at a time so that
            # its evidence cannot be borrowed from a different escape.
            if data[pos] == ord('u'):
                pos += 5
                if 0xd800 <= int(data[start+2:pos], 16) <= 0xdbff:
                    if not data.startswith(b'\\u', pos):
                        return None
                    pos += 6
            else:
                pos += 1
            try:
                char = json.loads(b'"' + data[start:pos] + b'"')
                encoded = json.dumps(char, ensure_ascii=False)[1:-1].encode('utf-8')
            except ValueError:
                return None
            if encoded.startswith(b'\\u'):
                encoded = b'\\u' + encoded[2:].upper()
            if not encoded.startswith(b'\\') and data[start+1] == ord('u'):
                sources = tuple(i for i in range(start+2, pos) if (i-start) % 6 >= 2)
            out.extend(encoded)
            origins.extend([sources] * len(encoded))
            continue
        elif quoted:
            sources = (start,)
        elif c in b' \t\r\n':
            continue
        elif c in b'[{':
            depth += 1
            if depth > _DEPTH:
                return None
        elif c in b']}':
            depth -= 1
        elif c in b'tfn':
            pos += 4 if c == ord('f') else 3
        elif c in b'-+0123456789.eE':
            sources = (start,)
        out.extend(data[start:pos])
        origins.extend([sources] * (pos - start))
    return bytes(out), tuple(origins)


def render_json(data: bytes) -> bytes | None:
    result = _compact(data)
    return None if result is None else result[0]


def matches_json(data, stdout, labels, predicates):
    result = _compact(data)
    return (result is not None and result[0] == stdout and result[1] == tuple(labels)
            and predicates == (1 << len(data)) - 1)


def supports_json(cases):
    return (len({data for data, *_ in cases}) >= 3
            and len({out for _, out, *_ in cases}) >= 3
            and sum(len(data) > len(out) for data, out, *_ in cases) >= 2
            and any(out.startswith((b'{', b'[')) for _, out, *_ in cases)
            and all(matches_json(*case) for case in cases))
