"""Conditional predictions for a single edit to a checked input.

Fit from independent executions. These hypotheses never replace stream labels.
The caller identifies the executable, arguments and environment in the scope.
"""
from dataclasses import dataclass

from .flow_affixes import AFFIXES, fit_affixes, matches_affixes, render_affixes
from .flow_encoding import ENCODINGS, fit_encoding, matches_encoding, predict_escape, render_encoding
from .flow_numeric import NUMERIC, fit_numeric, matches_numeric, render_numeric
from .flow_tiles import TILES, fit_tiles, matches_tiles, render_tiles
from .flow_csv import matches_csv, render_csv, supports_csv
from .flow_directives import definitions, matches_directives, render_directives, supports_directives
from .flow_json import matches_json, render_json, supports_json
from .flow_json import matches_numeric_json, render_numeric_json, supports_numeric_json
from .flow_layout import LAYOUTS, fit_layout, matches_layout, render_layout
from .flow_lines import LINES, fit_lines, matches_lines, render_lines
from .flow_markdown import matches_markdown, render_markdown, supports_markdown
from .flow_reflow import fit_reflow, matches_reflow, render_reflow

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


def _quintets(data):
    """Most significant bit first, with zero bits in the last partial group."""
    bits = count = 0
    for b in data:
        bits = (bits << 8) | b
        count += 8
        while count >= 5:
            count -= 5
            yield (bits >> count) & 31
        bits &= (1 << count) - 1
    if count:
        yield bits << (5 - count)


def _base32_shape(data, out, labels):
    # Verify the entire byte-to-symbol map, including the unlabelled suffix.
    n = len(data)
    size = (n * 8 + 4) // 5
    pad = -size % 8
    if (not n or len(out) != size + pad + 1 or len(out) > _LIMIT or
            out[size:] != b'=' * pad + b'\n' or len(labels) != len(out)):
        return False
    for j, origins in enumerate(labels):
        start = 5 * j // 8
        stop = min(n, (5 * j + 4) // 8 + 1)
        if tuple(origins) != tuple(range(start, stop)):
            return False
    return True


def _base32_alphabet(cases):
    # Infer all 32 entries from calibration only. Require independent evidence
    # for every final-block size and reject wrapping or ambiguous alphabets.
    if {len(raw) % 5 for raw, *_ in cases} != set(range(5)):
        return None
    seen = {}
    for raw, out, labels, _ in cases:
        if not _base32_shape(raw, out, labels):
            return None
        for code, char in zip(_quintets(raw), out):
            if not 33 <= char <= 126 or char == 61 or seen.setdefault(code, char) != char:
                return None
    if len(set(seen.values())) != 32:
        return None
    return bytes(seen[i] for i in range(32))


@dataclass(frozen=True)
class StructureModel:
    scope: str
    arch: str
    operation: str
    width: int = 0
    table: bytes = b''
    symbols: tuple[tuple[bytes, bool], ...] = ()

    def _render(self, data):
        if self.operation in ENCODINGS:
            return render_encoding(self.operation, self.table, data)
        if self.operation in TILES:
            return render_tiles(self.operation, self.width, self.table, data)
        if self.operation in NUMERIC:
            return render_numeric(self.operation, data)
        if self.operation in AFFIXES:
            return render_affixes(self.operation, self.table, data)
        if self.operation == 'base32':
            if not data or len(self.table) != 32 or 8 * ((len(data) + 4) // 5) + 1 > _LIMIT:
                return None
            symbols = bytes(self.table[i] for i in _quintets(data))
            return symbols + b'=' * (-len(symbols) % 8) + b'\n'
        if self.operation in LAYOUTS:
            return render_layout(self.operation, self.width, self.table, data)
        if self.operation in LINES:
            return render_lines(self.operation, self.width, self.table, data)
        if self.operation == 'word_wrap':
            return render_reflow(self.width, data)
        if self.operation == 'numeric_json':
            return render_numeric_json(data)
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
        if self.operation in ENCODINGS:
            return matches_encoding(self.operation, self.table, data, stdout, labels, predicates)
        if self.operation in TILES:
            return matches_tiles(self.operation, self.width, self.table, data, stdout, labels, predicates)
        if self.operation in NUMERIC:
            return matches_numeric(self.operation, data, stdout, labels, predicates)
        if self.operation in AFFIXES:
            return matches_affixes(self.operation, self.table, data, stdout, labels, predicates)
        if self.operation == 'base32':
            return _base32_shape(data, stdout, labels) and self._render(data) == stdout
        if self.operation in LAYOUTS:
            return matches_layout(self.operation, self.width, self.table, data, stdout, labels, predicates)
        if self.operation in LINES:
            return matches_lines(self.operation, self.width, self.table, data, stdout, labels, predicates)
        if self.operation == 'word_wrap':
            return matches_reflow(self.width, data, stdout, labels, predicates)
        if self.operation == 'numeric_json':
            return matches_numeric_json(data, stdout, labels, predicates, arch=self.arch)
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
    alphabet = _base32_alphabet(cases)
    if alphabet is not None:
        hypotheses.append(StructureModel(scope, arch, 'base32', table=alphabet))
    fits = [m for m in hypotheses if all(m.matches(*case) for case in cases)]
    symbols = definitions(argv)
    if supports_directives(cases, symbols):
        fits.append(StructureModel(scope, arch, 'conditional_lines', symbols=symbols))
    fits.extend(StructureModel(scope, arch, op, width=w, table=sep)
                for op, w, sep in fit_lines(cases, argv))
    fits.extend(StructureModel(scope, arch, op, width=w, table=sep)
                for op, w, sep in fit_layout(cases, argv))
    wrap_width = fit_reflow(cases, argv)
    if wrap_width is not None:
        fits.append(StructureModel(scope, arch, 'word_wrap', width=wrap_width))
    if supports_numeric_json(cases, arch=arch):
        fits.append(StructureModel(scope, arch, 'numeric_json'))
    if supports_json(cases):
        fits.append(StructureModel(scope, arch, 'compact_json'))
    if supports_csv(cases):
        fits.append(StructureModel(scope, arch, 'quoted_csv'))
    if supports_markdown(cases):
        fits.append(StructureModel(scope, arch, 'markdown_blocks'))
    fits.extend(StructureModel(scope, arch, op, table=t) for op, t in fit_encoding(cases))
    fits.extend(StructureModel(scope, arch, op, width=w, table=t) for op, w, t in fit_tiles(cases))
    fits.extend(StructureModel(scope, arch, op) for op in fit_numeric(cases))
    fits.extend(StructureModel(scope, arch, op, table=t) for op, t in fit_affixes(cases))
    return fits[0] if len(fits) == 1 else None


@dataclass(frozen=True)
class StructureEffect:
    """Absolute positions changed in the shared span and the complete new stdout."""
    positions: tuple[int, ...]
    stdout: bytes
    previous_length: int | None = None

    @property
    def length_delta(self):
        """Signed difference in stdout bytes. A missing baseline is unknown."""
        return None if self.previous_length is None else self.length - self.previous_length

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
        if len(edited) > _LIMIT:
            return None
        if self.model.operation == 'escaped_octets':
            result = predict_escape(self.model.table, self.stdin, self.stdout, edited)
        else:
            result = self.model._render(edited)
        if result is None or len(result) > _LIMIT:
            return None
        positions = tuple(i for i, (a, b) in enumerate(zip(self.stdout, result)) if a != b)
        return StructureEffect(positions, result, len(self.stdout))
