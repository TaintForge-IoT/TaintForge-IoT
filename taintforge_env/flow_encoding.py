"""Checked codecs for edit projection. No CLI names, execution or target callbacks."""
import re

ENCODINGS = ('radix91', 'uu_lines', 'escaped_octets')
_ALPHABET = (b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
             b'!#$%&()*+,./:;<=>?@[]^_' + bytes([96]) + b'{|}~"')
_LIMIT = 4096
_HEADER = re.compile(rb'begin [0-7]{3} [\x21-\x7e]{1,128}\n')


def _pairs(data):
    """13/14 little-endian bits per pair. Report the last consumed byte too."""
    pool = count = 0
    for i, x in enumerate(data):
        pool |= x << count
        count += 8
        if count >= 14:
            size = 14 if (pool & 8191) < 91**2 - 8192 else 13
            yield pool & ((1 << size) - 1), size, i, False
            pool >>= size
            count -= size
    if count:
        yield pool, count, len(data) - 1, True


def _radix(data):
    output = bytearray()
    for value, size, _, _ in _pairs(data):
        high, low = divmod(value, 91)
        output.append(_ALPHABET[low])
        if size > 7 or high:
            output.append(_ALPHABET[high])
    return bytes(output)


def _uu(header, data):
    if not _HEADER.fullmatch(header):
        return None
    result = bytearray(header)
    for start in range(0, len(data), 45):
        block = data[start:start+45]
        result.append(32 + len(block))
        for i in range(0, len(block), 3):
            word = int.from_bytes(block[i:i+3].ljust(3, b'\0'), 'big')
            for n in (18, 12, 6, 0):
                result.append(32 + ((word >> n & 63) or 64))
        result.append(10)
    return bytes(result) + b'\x60\nend\n'


def _escape(data, width):
    out = bytearray()
    column = 0
    for x in data:
        token = bytes([x]) if x == 9 or (32 <= x <= 126 and x != 61) else b'=%02X' % x
        if column + len(token) > width:
            out.extend(b'=\r\n')
            column = 0
        out.extend(token)
        column += len(token)
        if len(out) > _LIMIT:
            return None
    return bytes(out) + b'=\r\n'


def _widths(table):
    return 0 < len(table) <= 3 and all(16 <= w <= 126 for w in table) and sorted(set(table)) == list(table)


def render_encoding(op, table, data):
    if type(data) is not bytes or not 1 <= len(data) <= _LIMIT or type(table) is not bytes:
        return None
    if op == 'radix91' and not table:
        out = _radix(data)
    elif op == 'uu_lines':
        out = _uu(table, data)
    elif op == 'escaped_octets' and _widths(table):
        # If calibration cannot resolve the wrap threshold, require consensus.
        outputs = {_escape(data, w) for w in table}
        out = outputs.pop() if len(outputs) == 1 else None
    else:
        return None
    return out if out and len(out) <= _LIMIT else None


def predict_escape(table, original, baseline, edited):
    # A new baseline may identify one of the calibration-compatible widths.
    if not edited or not _widths(table):
        return None
    options = bytes(w for w in table if _escape(original, w) == baseline)
    return render_encoding('escaped_octets', options, edited)


def matches_encoding(op, table, data, out, labels, predicates):
    if (not data or len(data) > _LIMIT or not out or len(out) > _LIMIT or len(labels) != len(out)
            or predicates != (1 << len(data)) - 1):
        return False
    if op == 'escaped_octets':
        if not _widths(table) or not any(_escape(data, w) == out for w in table):
            return False
        # The escape introducer and soft breaks are constants. Both hex digits
        # or the literal byte must be sourced from the corresponding octet.
        j = 0
        for i in range(len(data)):
            if out.startswith(b'=\r\n', j):
                if any(labels[j:j+3]):
                    return False
                j += 3
            if out[j] == 61:
                if labels[j] or labels[j+1] != (i,) or labels[j+2] != (i,):
                    return False
                j += 3
            else:
                if labels[j] != (i,):
                    return False
                j += 1
        return not any(labels[j:])
    if render_encoding(op, table, data) != out:
        return False
    if op == 'radix91':
        # Complete pairs must include the last input octet read. Residual
        # symbols can be constants. No future octet can influence this pair.
        for j, (_, _, end, residual) in enumerate(_pairs(data)):
            pair = labels[2*j:2*j+2]
            if any(src and src[-1] > end for src in pair):
                return False
            if not residual and not all(end in src for src in pair):
                return False
        return True
    if op == 'uu_lines':
        if any(labels[:len(table)]) or any(labels[-6:]):
            return False
        j = len(table)
        for start in range(0, len(data), 45):
            stop = min(start + 45, len(data))
            n = 4 * ((stop - start + 2) // 3)
            if labels[j] or labels[j+n+1]:
                return False
            tags = labels[j+1:j+n+1]
            if not any(tags) or any(t and (t[0] < start or t[-1] >= stop) for t in tags):
                return False
            j += n + 2
        return True
    return False


def fit_encoding(cases):
    if (len(cases) < 4 or len({len(raw) for raw, *_ in cases}) < 3 or
            len({out for _, out, *_ in cases}) < 3 or any(not raw for raw, *_ in cases)):
        return
    first = cases[0][1]
    if all(matches_encoding('radix91', b'', *case) for case in cases):
        sizes = {size for raw, *_ in cases for _, size, _, tail in _pairs(raw) if not tail}
        if {13, 14} <= sizes and any(len(out) % 2 for _, out, *_ in cases):
            yield 'radix91', b''
    header = _HEADER.match(first)
    if header and min(len(b) for b, *_ in cases) < 45 < max(len(b) for b, *_ in cases):
        if all(matches_encoding('uu_lines', header[0], *case) for case in cases):
            yield 'uu_lines', header[0]
    if all(out.endswith(b'=\r\n') for _, out, *_ in cases):
        lower = max(len(line) for _, out, *_ in cases for line in out.split(b'=\r\n'))
        if lower >= 16 and sum(out.count(b'=\r\n') > 1 for _, out, *_ in cases) >= 2:
            widths = bytes(w for w in range(lower, min(127, lower+3))
                           if all(_escape(b, w) == out for b, out, *_ in cases))
            if widths and all(matches_encoding('escaped_octets', widths, *case) for case in cases):
                yield 'escaped_octets', widths
