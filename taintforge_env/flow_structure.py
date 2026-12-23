"""Conditional predictions for a single edit to a checked ASCII input.

Fit from independent executions. These hypotheses never replace stream labels.
The caller identifies the executable, arguments and environment in the scope.
"""
from dataclasses import dataclass

_ALPHABET = frozenset((9, 10, *range(32, 127)))
_LIMIT = 4096


def _text(data):
    return type(data) is bytes and len(data) <= _LIMIT and _ALPHABET.issuperset(data)


def _expand(data, width):
    column = 0
    out = bytearray()
    for b in data:
        if b == 9:
            n = width - column % width
            out.extend(b' ' * n)
            column += n
        else:
            out.append(b)
            column = 0 if b == 10 else column + 1
        if len(out) > _LIMIT:
            return None
    return bytes(out)


@dataclass(frozen=True)
class StructureModel:
    scope: str
    arch: str
    operation: str
    width: int = 0
    table: bytes = b''

    def _render(self, data):
        if not _text(data):
            return None
        if self.operation == 'byte_count':
            value = len(data)
        elif self.operation == 'line_count':
            value = data.count(b'\n')
        elif self.operation == 'word_count':
            value = len(data.split())
        elif self.operation == 'tab_stops' and 2 <= self.width <= 32:
            return _expand(data, self.width)
        elif self.operation == 'byte_map' and len(self.table) == 256:
            return data.translate(self.table)
        else:
            raise ValueError('invalid structural hypothesis')
        return str(value).encode('ascii') + b'\n'

    def matches(self, data, stdout, labels, predicates):
        if not _text(stdout) or self._render(data) != stdout or len(labels) != len(stdout):
            return False
        # A predicate hit is a guard, never a per-output dependence. A length
        # from a read result need not involve any of the bytes themselves.
        if self.operation == 'byte_count':
            return True
        if self.operation in ('word_count', 'line_count'):
            return predicates == (1 << len(data)) - 1
        if self.operation == 'byte_map':
            for i, sources in enumerate(labels):
                if sources and sources != (i,):
                    return False
                if not sources and not (predicates >> i & 1):
                    return False
            return True
        offset = 0
        column = 0
        for i, b in enumerate(data):
            count = self.width - column % self.width if b == 9 else 1
            if b in (9, 10):
                if not (predicates >> i & 1):
                    return False
                if any(tag and tag != (i,) for tag in labels[offset:offset+count]):
                    return False
            elif labels[offset] != (i,):
                return False
            offset += count
            column = 0 if b == 10 else column + count
        return offset == len(stdout)


def _table(cases):
    # Reject mappings learnt from a single layout or incomplete alphabet.
    seen = {}
    layouts = 0
    for data, out, _, _ in cases:
        if len(data) != len(out):
            return None
        if set(data) == _ALPHABET:
            layouts += 1
        for src, dst in zip(data, out):
            if seen.setdefault(src, dst) != dst:
                return None
    if layouts < 2 or len(set(seen.values())) < 2 or all(k == v for k, v in seen.items()):
        return None
    return bytes(seen.get(i, i) for i in range(256))


def fit_structure(scope, arch, cases):
    if (len(cases) < 3 or len({data for data, *_ in cases}) != len(cases)
            or not all(_text(data) and _text(out) for data, out, *_ in cases)):
        return None
    hypotheses = []
    if len({len(raw) for raw, *_ in cases}) >= 3 and len({out for _, out, *_ in cases}) >= 3:
        for operation in ('word_count', 'line_count', 'byte_count'):
            hypotheses.append(StructureModel(scope, arch, operation))
    if (sum(b'\t' in raw for raw, *_ in cases) >= 2
            and any(b'\n' in raw and b'\t' in raw.split(b'\n', 1)[1] for raw, *_ in cases)):
        hypotheses.extend(StructureModel(scope, arch, 'tab_stops', width=n) for n in range(2, 33))
    table = _table(cases)
    if table is not None:
        hypotheses.append(StructureModel(scope, arch, 'byte_map', table=table))
    fits = [m for m in hypotheses if all(m.matches(*case) for case in cases)]
    return fits[0] if len(fits) == 1 else None


@dataclass(frozen=True)
class StructureEffect:
    """Absolute positions changed in the shared span and the complete new stdout."""
    positions: tuple[int, ...]
    stdout: bytes

    @property
    def length(self):
        return len(self.stdout)


@dataclass(frozen=True)
class StructureFlow:
    model: StructureModel
    stdin: bytes
    stdout: bytes

    def predict(self, index: int, value: int | None, *, delete: int = 1) -> StructureEffect | None:
        """Replace one byte, delete it with value=None, or insert one with delete=0."""
        if (type(index) is not int or type(delete) is not int or delete not in (0, 1)
                or not 0 <= index <= len(self.stdin) - delete
                or (value is None and not delete)
                or (value is not None and (type(value) is not int or not 0 <= value <= 255))):
            raise ValueError('invalid single-byte edit')
        replacement = b'' if value is None else bytes([value])
        edited = self.stdin[:index] + replacement + self.stdin[index+delete:]
        result = self.model._render(edited)
        if result is None:
            return None
        positions = tuple(i for i, (a, b) in enumerate(zip(self.stdout, result)) if a != b)
        return StructureEffect(positions, result)
