"""Checked compact JSON output for a single UTF-8 value.

The lexical profile preserves duplicate keys and number spellings. The
numeric profile requires evidence of conversion before predicting edits.
Both walk validated input bytes to keep source positions intact.
"""
import json
import math
import sys

_LIMIT = 4096
_DEPTH = 64


def _nonfinite(token):
    raise ValueError('non-JSON number')


def _unique_keys(pairs):
    obj = dict(pairs)
    if len(pairs) != len(obj):
        raise ValueError('ambiguous duplicate JSON key')
    return obj


def _number(token, start, include_sign, *, evidence):
    """Signed int64 or bounded binary64, with stricter checks on source tags."""
    if len(token) > 32:
        return None
    mantissa, _, exponent = token.lower().partition(b'e')
    if exponent or b'.' in mantissa:
        if exponent and abs(int(exponent)) > 308:
            return None
        number = float(token)
        if (not math.isfinite(number)
                or (abs(number) < sys.float_info.min and mantissa.strip(b'-0.'))):
            return None
        # Compact real conversion prints 17 significant digits. A real
        # rendered without an exponent must keep its decimal point.
        text = format(number, '.17g')
        if 'e' in text:
            digits, power = text.split('e')
            text = digits + 'e' + str(int(power))
        elif '.' not in text:
            text += '.0'
        # Exponent origins differ across implementations. A proposed edit
        # can still be rendered, but cannot supply evidence for a new model.
        if evidence and (exponent or 'e' in text):
            return None
        encoded = text.encode('ascii')
    else:
        value = int(token)
        if not -(1 << 63) <= value < (1 << 63):
            return None
        encoded = str(value).encode('ascii')
    if not evidence:
        return encoded, []

    # All significant input digits accumulate into one value. The i386
    # lowering also uses the sign in that value. Formatting emits signs,
    # decimal points and leading zeroes separately.
    first = len(token) - len(token.lstrip(b'-0.'))
    sources = tuple(start + i for i in range(first, len(token)) if token[i] != 46)
    if sources and include_sign and token.startswith(b'-'):
        sources = (start,) + sources
    origins = []
    active = False
    dot = encoded.find(b'.')
    for j, b in enumerate(encoded):
        # In this fixed-point layout the formatter produces fractional
        # digits in base 10^9 groups. Each group's left padding is literal.
        # Require the whole source map to agree before using this layout.
        if dot >= 0 and j > dot and (j - dot - 1) % 9 == 0:
            active = False
        if b in b'-.':
            active = False
        elif b != 48:
            active = True
        origins.append(sources if active else ())
    return encoded, origins


def _compact(data, *, numeric=False, include_sign=False, evidence=True):
    if type(data) is not bytes or len(data) > _LIMIT:
        return None
    try:
        value = json.loads(data.decode('utf-8'), parse_int=str, parse_float=str,
                           parse_constant=_nonfinite,
                           object_pairs_hook=_unique_keys if numeric else None)
    except (ValueError, RecursionError):
        return None
    if numeric and not isinstance(value, (list, dict)):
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
            if numeric and encoded.startswith(b'\\u'):
                # Control escapes can carry additional formatter evidence.
                return None
            if numeric and encoded == b'/':
                encoded = b'\\/'
            if encoded.startswith(b'\\u'):
                encoded = b'\\u' + encoded[2:].upper()
            if not encoded.startswith(b'\\') and data[start+1] == ord('u'):
                sources = tuple(i for i in range(start+2, pos) if (i-start) % 6 >= 2)
            out.extend(encoded)
            origins.extend([sources] * len(encoded))
            continue
        elif numeric and quoted and c == 47:
            out.extend(b'\\/')
            origins.extend(((), ()))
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
            if numeric:
                while pos < len(data) and data[pos] in b'-+0123456789.eE':
                    pos += 1
                field = _number(data[start:pos], start, include_sign, evidence=evidence)
                if field is None:
                    return None
                out.extend(field[0])
                origins.extend(field[1])
                continue
            sources = (start,)
        out.extend(data[start:pos])
        origins.extend([sources] * (pos - start))
    if numeric:
        if len(out) >= _LIMIT:
            return None
        out.append(10)
        origins.append(())
    return bytes(out), tuple(origins) if evidence else None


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


def render_numeric_json(data: bytes) -> bytes | None:
    # Only the evidence for a sign depends on the architecture.
    result = _compact(data, numeric=True, evidence=False)
    return None if result is None else result[0]


def matches_numeric_json(data, stdout, labels, predicates, *, arch):
    if arch not in ('arm', 'i386'):
        return False
    result = _compact(data, numeric=True, include_sign=arch == 'i386')
    return (result is not None and result[0] == stdout and result[1] == tuple(labels)
            and predicates == (1 << len(data)) - 1)


def supports_numeric_json(cases, *, arch):
    """Require repeated evidence of the same joined source on adjacent digits."""
    def joined(out, labels):
        return any(len(labels[i]) > 1 and labels[i] == labels[i+1]
                   and out[i:i+2].isdigit() for i in range(len(out) - 1))

    return (len({data for data, *_ in cases}) >= 3
            and len({out for _, out, *_ in cases}) >= 3
            and all(matches_numeric_json(*case, arch=arch) for case in cases)
            and sum(joined(out, labels) for _, out, labels, _ in cases) >= 2)
