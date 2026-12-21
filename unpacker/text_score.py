"""Compare the original .text with file-backed bytes at the same guest addresses."""
from pathlib import Path
import struct

from taintforge_env.elf_runtime import ElfImage
from taintforge_env.elf_target import ElfTargetError


def _text(image):
    data = image.data
    table = image.header[6]
    stride, count, names = image.header[11:14]
    if not table or not count or not names:
        raise ValueError("missing reference section table or names")
    if stride != 40 or names >= count or table + count * stride > len(data):
        raise ValueError("invalid reference section table")

    def section(index):
        return struct.unpack_from("<6I", data, table + index * stride)

    _, kind, _, _, start, length = section(names)
    if kind != 3 or not length or start + length > len(data) or data[start + length - 1]:
        raise ValueError("invalid reference section names")
    found = None
    for i in range(count):
        name, kind, flags, address, offset, size = section(i)
        if name >= length:
            raise ValueError("invalid reference section name offset")
        if not data.startswith(b".text\0", start + name, start + length):
            continue
        if found is not None:
            raise ValueError("multiple reference .text sections")
        if (kind != 1 or flags & 6 != 6 or not size or address + size > 2**32
                or offset + size > len(data)):
            raise ValueError("invalid reference .text")
        owners = [s for s in image.segments if s.kind == 1 and s.memory_size
                  and s.address < address + size and address < s.address + s.memory_size]
        if len(owners) != 1 or image.offset_for(address, size) != offset:
            raise ValueError("invalid or ambiguous reference .text mapping")
        found = address, memoryview(data)[offset:offset + size]
    if found is None:
        raise ValueError("missing reference .text")
    return found


def text_score(original: Path, rebuilt: Path) -> dict:
    """Report a fraction in [0, 1], or a reason when the comparison is undefined."""
    try:
        reference, result = ElfImage(original), ElfImage(rebuilt)
        if reference.target.arch not in ("i386", "arm") or result.target.arch != reference.target.arch:
            raise ValueError("expected matching i386 or ARM targets")
        if any((e.word, e.order, e.target.file_type_id) != (4, "<", 2) for e in (reference, result)):
            raise ValueError("expected little-endian ELF32 ET_EXEC")
        address, expected = _text(reference)
        size = len(expected)
        covered = equal = 0
        previous = address
        loads = [s for s in result.segments if s.kind == 1]
        if not loads:
            raise ValueError("missing rebuilt PT_LOAD mapping")
        for s in sorted(loads, key=lambda s: s.address):
            lo, hi = max(address, s.address), min(address + size, s.address + s.memory_size)
            if lo >= hi:
                continue
            if lo < previous:
                raise ValueError("overlapping rebuilt loads at reference .text")
            previous = hi
            # Zero-filled memory, including BSS, is not a recovered file byte.
            hi = min(hi, s.address + s.file_size)
            if lo >= hi:
                continue
            offset = s.offset + lo - s.address
            actual = memoryview(result.data)[offset:offset + hi - lo]
            wanted = expected[lo - address:hi - address]
            covered += len(actual)
            equal += len(actual) if actual == wanted else sum(a == b for a, b in zip(actual, wanted))
        return dict(score=equal / size, address=hex(address), expected_bytes=size, covered_bytes=covered,
                    equal_bytes=equal, unequal_bytes=covered - equal, missing_bytes=size - covered)
    except (ElfTargetError, OSError, ValueError, struct.error) as exc:
        return dict(score=None, reason=str(exc))
