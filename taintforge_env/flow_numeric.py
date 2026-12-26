"""Bounded numeric projections. Select evidence and the full baseline must agree."""
import re
import struct

NUMERIC = ('decimal_words', 'invert_samples', 'blend_rgb8', 'rgba16_passthrough')
_LIMIT = 4096
_NUMBERS = (b'zero one two three four five six seven eight nine ten eleven twelve '
            b'thirteen fourteen fifteen sixteen seventeen eighteen nineteen').split()
_TENS = b'zero ten twenty thirty forty fifty sixty seventy eighty ninety'.split()
_SCALES = (b'', b'thousand', b'million', b'billion', b'trillion', b'quadrillion')
_DECIMAL = re.compile(rb'(-?)([0-9]{1,15})\.([0-9]{1,15})\n')
_PNM = re.compile(rb'P([56])\n([1-9][0-9]{0,3}) ([1-9][0-9]{0,3})\n255\n')


def _triples(digits):
    """Short scale, with a separator after each nonempty scaled group."""
    groups = []
    for end in range(len(digits), 0, -3):
        value = int(digits[max(0, end-3):end])
        hundreds, pair = divmod(value, 100)
        phrase = [_NUMBERS[hundreds], b'hundred'] if hundreds else []
        if 0 < pair < 20:
            phrase.append(_NUMBERS[pair])
        elif pair:
            tens, ones = divmod(pair, 10)
            phrase.append(_TENS[tens] + (b'-' + _NUMBERS[ones] if ones else b''))
        if groups and phrase:
            phrase.append(_SCALES[len(groups)] + b' ')
        groups.append(b' '.join(phrase))
    return b''.join(reversed(groups))


def _words(raw):
    parts = _DECIMAL.fullmatch(raw)
    if not parts:
        return None
    sign, whole, suffix = parts.groups()
    integer = _triples(whole)
    fraction = _triples(suffix)
    parts = [b'minus '] if sign else []
    if not integer and not fraction:
        parts.append(b'zero')
    if integer:
        parts.append(integer)
    if fraction:
        if integer:
            parts.append(b' and ')
        power, prefix = divmod(len(suffix), 3)
        denom = (b'', b'ten', b'hundred')[prefix]
        if power:
            denom += (b'-' if prefix else b'') + _SCALES[power]
        parts.extend([fraction, b' ', denom, b'ths.\n'])
    return b''.join(parts) + b'\n'


def _image(op, data):
    if op == 'invert_samples':
        m = _PNM.match(data)
        if not m:
            return None
        kind, w, h = map(int, m.groups())
        pixels = data[m.end():]
        if len(pixels) != w * h * (1 if kind == 5 else 3):
            return None
        return m.end(), m.end(), data[:m.end()] + bytes(x ^ 255 for x in pixels)
    if len(data) < 16 or not data.startswith(b'farbfeld'):
        return None
    w, h = struct.unpack_from('>II', data, 8)
    if not w or not h or 8 * w * h != len(data) - 16:
        return None
    if op == 'blend_rgb8':
        # Composite over opaque white in the 16-bit domain, round down once.
        header = b'P6\n%d %d\n255\n' % (w, h)
        pixels = bytearray()
        for r, g, b, alpha in struct.iter_unpack('>4H', data[16:]):
            background = (65535 - alpha) * 65535
            pixels.extend((alpha * c + background) // (257 * 65535) for c in (r, g, b))
    elif op == 'rgba16_passthrough':
        header = (b'P7\nWIDTH %d\nHEIGHT %d\nDEPTH 4\nMAXVAL 65535\n'
                  b'TUPLTYPE RGB_ALPHA\nENDHDR\n') % (w, h)
        pixels = data[16:]
    else:
        return None
    return 16, len(header), header + pixels


def render_numeric(op, data):
    if type(data) is not bytes or len(data) > _LIMIT:
        return None
    if op == 'decimal_words':
        return _words(data)
    image = _image(op, data)
    if image and len(image[2]) <= _LIMIT:
        return image[2]


def matches_numeric(op, data, out, labels, predicates):
    if not out or len(out) > _LIMIT or len(data) > _LIMIT or len(labels) != len(out):
        return False
    if op == 'decimal_words':
        return (predicates == (1 << len(data)) - 1 and _words(data) == out
                and all(48 <= data[i] <= 57 for group in labels for i in group))
    image = _image(op, data)
    if not image or image[2] != out:
        return False
    src, dst, _ = image
    if (predicates & ((1 << src) - 1)) != (1 << src) - 1:
        return False
    if any(group and group[-1] >= src for group in labels[:dst]):
        return False
    for j, group in enumerate(labels[dst:]):
        if op == 'blend_rgb8':
            pixel, component = divmod(j, 3)
            base = src + pixel * 8
            if (base + 2 * component not in group or base + 6 not in group):
                return False
        elif src + j not in group:
            return False
    return True


def fit_numeric(cases):
    if (len(cases) < 4 or len({len(raw) for raw, *_ in cases}) < 3
            or len({out for _, out, *_ in cases}) < 3):
        return
    for op in NUMERIC:
        if not all(matches_numeric(op, *case) for case in cases):
            continue
        if op == 'decimal_words':
            if (len({raw.startswith(b'-') for raw, *_ in cases}) < 2 or
                    len({len(raw.partition(b'.')[2]) for raw, *_ in cases}) < 3):
                continue
        elif op == 'invert_samples' and {raw[:2] for raw, *_ in cases} != {b'P5', b'P6'}:
            continue
        yield op
