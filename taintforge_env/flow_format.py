"""Optional formatting summaries for verified, complete byte streams."""


def hex_padding(stdin: bytes, stdout: bytes, labels: list[list[int]]) -> dict[int, list[int]] | None:
    """Check a caller-selected two-digit hex format and infer missing zero pads.

    The caller supplies the complete input, checked output and merged stream
    labels. Each input byte must give one hexadecimal pair, with optional
    fixed-width LF wrapping. A final LF is optional. Every significant digit
    must already have the corresponding singleton label. A zero byte can
    produce two unlabelled pads when other pairs corroborate the layout.

    Return only inferred edges, keyed by absolute output offset. An empty
    mapping means the format matched without additions. None means the
    evidence was insufficient or inconsistent. Keep these inferences
    separate from observed data transfers.
    """
    if (not isinstance(stdin, bytes) or not stdin or not isinstance(stdout, bytes)
            or not isinstance(labels, list) or len(labels) != len(stdout)
            or not 2 * len(stdin) <= len(stdout) <= 3 * len(stdin)):
        return None

    lines = stdout.removesuffix(b'\n').split(b'\n')
    width = len(lines[0])
    if (not width or width % 2 or not 0 < len(lines[-1]) <= width
            or any(len(line) != width for line in lines[:-1])):
        return None
    digits = b''.join(lines)
    encoded = stdin.hex().encode('ascii')
    if digits != encoded and digits != encoded.upper():
        return None

    additions = {}
    anchored = False
    digit = 0
    for pos, (char, sources) in enumerate(zip(stdout, labels)):
        if not isinstance(sources, list):
            return None
        if char == ord('\n'):
            if sources:
                return None
            continue
        index, low = divmod(digit, 2)
        digit += 1
        if sources:
            if len(sources) != 1 or type(sources[0]) is not int or sources[0] != index:
                return None
            anchored = True
        elif stdin[index] < 16 and (not low or stdin[index] == 0):
            additions[pos] = [index]
        else:
            return None
    return additions if anchored else None
