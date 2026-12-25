"""Conditional predictions for a single edit to a checked input.

Fit from independent executions. These hypotheses never replace stream labels.
The caller identifies the executable, arguments and environment in the scope.
"""
from dataclasses import dataclass

from .flow_csv import matches_csv, render_csv, supports_csv
from .flow_directives import definitions, matches_directives, render_directives, supports_directives
from .flow_json import matches_json, render_json, supports_json
from .flow_markdown import matches_markdown, render_markdown, supports_markdown

_ALPHABET = frozenset((9, 10, *range(32, 127)))
_COUNTERS = ('word_count', 'line_count', 'byte_count')
_COUNT_TEXT = _ALPHABET.union(b'\v\f\r')
_LIMIT = 4096


def _text(data):
    return type(data) is bytes and len(data) <= _LIMIT and _ALPHABET.issuperset(data)


def _count_text(data, words=False):
    """Keep byte coordinates for UTF-8. Avoid locale-sensitive word boundaries."""
    if type(data) is not bytes or len(data) > _LIMIT:
        return False
    if data.isascii():
        return _COUNT_TEXT.issuperset(data)
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        return False
    return all(ord(c) in _COUNT_TEXT if c.isascii() else not (words and c.isspace())
               for c in text)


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
    symbols: tuple[tuple[bytes, bool], ...] = ()

    def _render(self, data):
        if self.operation == 'compact_json':
            return render_json(data)
        if self.operation == 'conditional_lines':
            return render_directives(data, self.symbols)
        if self.operation == 'quoted_csv':
            return render_csv(data)
        if self.operation == 'markdown_blocks':
            return render_markdown(data)
        if self.operation in _COUNTERS:
            if (not _count_text(data, self.operation == 'word_count')
                    or type(self.width) is not int or not 0 <= self.width < _LIMIT):
                return None
        elif not _text(data):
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
        return str(value).encode('ascii').rjust(self.width) + b'\n'

    def matches(self, data, stdout, labels, predicates):
        if self.operation == 'compact_json':
            return matches_json(data, stdout, labels, predicates)
        if self.operation == 'conditional_lines':
            return matches_directives(data, stdout, labels, predicates, self.symbols)
        if self.operation == 'quoted_csv':
            return matches_csv(data, stdout, labels, predicates)
        if self.operation == 'markdown_blocks':
            return matches_markdown(data, stdout, labels, predicates)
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


def _count_width(cases):
    """Only leading spaces provide evidence of a minimum decimal field width."""
    widths = {len(out) - 1 for _, out, _, _ in cases if out.startswith(b' ')}
    if len(widths) > 1:
        return None
    return next(iter(widths), 0)


def fit_structure(scope, arch, cases, *, argv=None):
    if (len(cases) < 3 or len({data for data, *_ in cases}) != len(cases)
            or not all(type(data) is bytes and len(data) <= _LIMIT
                       and type(out) is bytes and len(out) <= _LIMIT for data, out, *_ in cases)):
        return None
    hypotheses = []
    width = _count_width(cases)
    if width is not None and len({len(raw) for raw, *_ in cases}) >= 3 and len({out for _, out, *_ in cases}) >= 3:
        for operation in _COUNTERS:
            hypotheses.append(StructureModel(scope, arch, operation, width=width))
    if (sum(b'\t' in raw for raw, *_ in cases) >= 2
            and any(b'\n' in raw and b'\t' in raw.split(b'\n', 1)[1] for raw, *_ in cases)):
        hypotheses.extend(StructureModel(scope, arch, 'tab_stops', width=n) for n in range(2, 33))
    table = _table(cases)
    if table is not None:
        hypotheses.append(StructureModel(scope, arch, 'byte_map', table=table))
    fits = [m for m in hypotheses if all(m.matches(*case) for case in cases)]
    symbols = definitions(argv)
    if supports_directives(cases, symbols):
        fits.append(StructureModel(scope, arch, 'conditional_lines', symbols=symbols))
    if supports_json(cases):
        fits.append(StructureModel(scope, arch, 'compact_json'))
    if supports_csv(cases):
        fits.append(StructureModel(scope, arch, 'quoted_csv'))
    if supports_markdown(cases):
        fits.append(StructureModel(scope, arch, 'markdown_blocks'))
    return fits[0] if len(fits) == 1 else None


@dataclass(frozen=True)
class StructureEffect:
    """Absolute positions changed in the shared span and the complete new stdout."""
    positions: tuple[int, ...]
    stdout: bytes
    previous_length: int | None = None

    @property
    def added_positions(self):
        """Absolute offsets now present beyond the old end, not an alignment."""
        if self.previous_length is None:
            return None
        return range(self.previous_length, self.length)

    @property
    def removed_positions(self):
        """Absolute offsets which no longer exist in the shortened output."""
        if self.previous_length is None:
            return None
        return range(self.length, self.previous_length)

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
        return StructureEffect(positions, result, len(self.stdout))
