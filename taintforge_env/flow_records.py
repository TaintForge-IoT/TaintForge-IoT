"""Guarded hypotheses about reordering ASCII records on a verified byte stream.

A summary describes a particular command and environment. Predictions depend
on the selected hypothesis continuing to hold for the proposed edit.
"""
from dataclasses import dataclass


def _text(data):
    return 0 < len(data) <= 4096 and all(c == 10 or 32 <= c <= 126 for c in data)


def _records(data):
    start = 0
    while start < len(data):
        newline = data.find(b'\n', start)
        end = len(data) if newline == -1 else newline
        yield start, end
        start = end + 1


@dataclass(frozen=True)
class RecordModel:
    """One hypothesis selected by disjoint calibration cases."""
    scope: str
    arch: str
    operation: str
    append_lf: bool

    def _render(self, data):
        lines = [data[i:j] for i, j in _records(data)]
        if self.operation == 'reverse_bytes':
            lines = [line[::-1] for line in lines]
        elif self.operation == 'lexicographic':
            lines.sort()
        else:
            raise ValueError('invalid record operation')
        suffix = b'\n' if self.append_lf or data.endswith(b'\n') else b''
        return b'\n'.join(lines) + suffix

    def matches(self, data, result, sources):
        """Require a bijection of labelled records as well as a byte match."""
        if (not _text(data) or not _text(result) or len(sources) != len(result)
                or self._render(data) != result):
            return False
        rev = self.operation == 'reverse_bytes'
        records = list(_records(data))
        pending = dict(records)
        # Free output separators can correspond to empty records. Assign
        # labelled ones first so ties do not require a stable sort.
        unlabelled = 0
        for line, (start, end) in enumerate(_records(result)):
            sep = sources[end] if end < len(result) else ()
            if len(sep) > 1:
                return False
            if rev:
                if line >= len(records):
                    return False
                origin = records[line][0]
            elif start < end:
                if len(sources[start]) != 1:
                    return False
                origin = sources[start][0]
            elif sep:
                origin = sep[0]
            else:
                unlabelled += 1
                continue
            stop = pending.pop(origin, None)
            if stop is None or stop-origin != end-start:
                return False
            if sep and (sep[0] != stop or stop >= len(data) or data[stop] != 10):
                return False
            for j in range(end-start):
                src = stop-1-j if rev else origin+j
                if sources[start+j] != (src,) or data[src] != result[start+j]:
                    return False
        return len(pending) == unlabelled and all(a == b for a,b in pending.items())


def fit(scope, arch, cases):
    """Select a unique operation and newline convention from independent traces."""
    if len({raw for raw, _, _ in cases}) < 3:
        return None
    if not any(raw.endswith(b'\n') for raw, _, _ in cases):
        return None
    if not any(not raw.endswith(b'\n') for raw, _, _ in cases):
        return None
    candidates = []
    for operation in ('reverse_bytes', 'lexicographic'):
        for append in (True, False):
            model = RecordModel(scope, arch, operation, append)
            if not all(model.matches(raw, out, labels) for raw, out, labels in cases):
                continue
            # A sequence of copies is not evidence of reordering.
            changed = [raw for raw, out, _ in cases if raw.rstrip(b'\n') != out.rstrip(b'\n')]
            if len(changed) >= 2:
                candidates.append(model)
    return candidates[0] if len(candidates) == 1 else None


@dataclass(frozen=True)
class EditEffect:
    """Changed positions in the common prefix, with the predicted new length."""
    positions: tuple[int, ...]
    length: int
    operation: str


@dataclass(frozen=True)
class RecordFlow:
    model: RecordModel
    stdin: bytes
    stdout: bytes

    def predict(self, index: int, value: int) -> EditEffect | None:
        """Project one replacement locally. No new execution or modified output is used."""
        if (type(index) is not int or not 0 <= index < len(self.stdin)
                or type(value) is not int or not 0 <= value < 256):
            raise ValueError('invalid edit')
        if value != 10 and not 32 <= value <= 126:
            return None
        raw = self.stdin[:index] + bytes([value]) + self.stdin[index+1:]
        projected = self.model._render(raw)
        if len(projected) > 4096:
            return None
        positions = tuple(i for i, (a, b) in enumerate(zip(self.stdout, projected)) if a != b)
        return EditEffect(positions, len(projected), self.model.operation)
