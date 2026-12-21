"""Resolve a named direct call in a symbolized static ELF32 image.

The caller supplies the ABI layout and, for repeated call sites, the static
call ordinal. Library-specific options describe the supported C contracts.
Resolution never executes the guest or consumes a saved address profile.
"""
from __future__ import annotations

from collections import defaultdict
from functools import lru_cache
import hashlib
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from .elf_runtime import ElfImage
from .flow_event import FlowSpec
from .flow_pipeline import checked_spec


def _need(ok, why):
    if not ok:
        raise ValueError("tf-flow discovery: " + why)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _symbols(image):
    data = image.data
    off, step, count = image.header[6], image.header[11], image.header[12]
    _need(off and step == 40 and 0 < count <= 8192 and off + count * step <= len(data),
          "ELF32 section headers required")
    sections = [struct.unpack_from("<10I", data, off + n * step) for n in range(count)]

    def contents(section):
        pos, size = section[4:6]
        _need(size <= 16 * 1024**2 and pos + size <= len(data), "invalid section extent")
        return data[pos:pos + size]

    tables = [s for s in sections if s[1] == 2]
    _need(len(tables) == 1, "one static symbol table required")
    table = tables[0]
    _need(table[9] == 16 and table[5] % 16 == 0 and table[6] < count, "invalid symbols")
    names = sections[table[6]]
    _need(names[1] == 3, "missing symbol strings")
    strings = contents(names)
    funcs = defaultdict(list)
    mapping = {}
    for idx, value, length, info, _, sec in struct.iter_unpack("<IIIBBH", contents(table)):
        kind = info & 15
        if not (idx and kind in (0, 2) and 0 < sec < count and sections[sec][2] & 4):
            continue
        end = strings.find(b"\0", idx, idx + 1024)
        _need(end >= idx, "invalid symbol name")
        name = strings[idx:end].decode("ascii", "replace")
        if kind == 2:
            funcs[name].append((value, length))
        elif name.split(".")[0] in ("$d", "$t", "$a"):
            mapping[value] = name[:2]
    return funcs, mapping


@lru_cache(maxsize=256)
def _x86(base, code):
    """Use instruction boundaries from GNU objdump on just this function."""
    with tempfile.NamedTemporaryFile() as f:
        f.write(code)
        f.flush()
        out = subprocess.run(["objdump", "-D", "-b", "binary", "-m", "i386", "-M", "intel",
                              "-z", "--insn-width=16", f"--adjust-vma={base}", f.name],
                             stdout=subprocess.PIPE, check=True, timeout=5).stdout.decode("ascii", "replace")
    pc = base
    rows = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 3 or not parts[0].strip().endswith(":"):
            continue
        raw = bytes.fromhex(parts[1])
        _need(int(parts[0].strip()[:-1], 16) == pc and raw and "(bad)" not in parts[2]
              and code[pc-base:pc-base+len(raw)] == raw,
              "undecodable i386 function")
        rows.append((pc, raw, parts[2].strip()))
        pc += len(raw)
    _need(pc == base + len(code), "incomplete i386 function")
    return tuple(rows)


def _thumb(base, code, mapping):
    pc, end = base, base + len(code)
    _need(not (base | end) & 1, "unaligned Thumb function")
    mode = "$t"
    while pc < end:
        mode = mapping.get(pc, mode)
        if mode == "$d":
            pc += 2
            continue
        _need(mode == "$t", "mixed ARM and Thumb code")
        hi = struct.unpack_from("<H", code, pc-base)[0]
        if hi >= 0xe800:
            _need(pc + 4 <= end and pc + 2 not in mapping, "truncated Thumb instruction")
            yield pc, hi, struct.unpack_from("<H", code, pc-base+2)[0]
            pc += 4
        else:
            pc += 2


def _calls(arm, base, code, mapping):
    if arm:
        for pc, hi, lo in _thumb(base, code, mapping):
            if hi & 0xf800 == 0xf000 and lo & 0xd000 == 0xd000:  # Thumb BL T1
                sign = (hi >> 10) & 1
                i1 = 1 ^ sign ^ ((lo >> 13) & 1)
                i2 = 1 ^ sign ^ ((lo >> 11) & 1)
                delta = (i1 << 23) | (i2 << 22) | ((hi & 1023) << 12) | ((lo & 2047) << 1)
                yield pc + 4, pc + 4 + delta - (sign << 24)
    else:
        for pc, raw, _ in _x86(base, code):
            if raw[0] == 0xe8 and len(raw) == 5:
                yield pc + 5, pc + 5 + int.from_bytes(raw[1:], "little", signed=True)


def _lookup_table(image, arm, entry, code, mapping):
    if arm:
        halves = {}
        pairs = set()
        for _, hi, lo in _thumb(entry, code, mapping):
            op = hi & 0xfbf0
            if op not in (0xf240, 0xf2c0) or lo & 0x8000:
                continue
            reg = (lo >> 8) & 15
            imm = ((hi & 15) << 12) | ((hi & 1024) << 1) | ((lo >> 4) & 0x700) | (lo & 255)
            if op == 0xf240:
                halves[reg] = imm
            elif reg in halves:
                pairs.add(halves[reg] | (imm << 16))
    else:
        pairs = {int(m[1], 16) for _, _, text in _x86(entry, code)
                 if (m := re.search(r"BYTE PTR \[\w+\+0x([0-9a-f]+)\]", text))}
    pairs = {addr for addr in pairs if any(
        seg.kind == 1 and seg.flags == 4 and seg.address <= addr and
        addr + 64 <= seg.address + seg.file_size for seg in image.segments
    )}
    _need(len(pairs) == 1, "ambiguous byte table")
    return pairs.pop()


def discover(elf: Path, symbol: str, caller: str, layout: str, *, occurrence=None) -> FlowSpec:
    """Resolve a bounded direct call. Occurrence counts static sites starting at zero."""
    _need(all(isinstance(x, str) and 0 < len(x) <= 128 for x in (symbol, caller, layout)),
          "expected function name, caller and ABI layout")
    image = ElfImage(elf)
    target = image.target
    _need(target.arch in ("i386", "arm") and target.file_type_id == 2 and target.elf_class == 32
          and target.endianness == "little" and target.static, "expected a static ELF32 executable")
    arm = target.arch == "arm"
    funcs, mapping = _symbols(image)

    def fragment(addr, n):
        pos = image.offset_for(addr, n)
        return image.data[pos:pos+n]

    def function(name):
        _need(len(funcs.get(name, ())) == 1, "missing or ambiguous function " + name)
        addr, n = funcs[name][0]
        if arm:
            _need(addr & 1, "expected Thumb function " + name)
            addr &= ~1
        if not n and not arm and name in ("memcpy", "memmove"):
            # musl i386 assembly can omit st_size. Accept a bounded span only
            # when both the next symbol and the terminating return agree.
            starts = [a for group in funcs.values() for a, _ in group if a > addr]
            _need(starts and min(starts) - addr <= 4096, "unbounded copy function")
            n = min(starts) - addr
            _need(_x86(addr, fragment(addr, n))[-1][1] == b"\xc3", "missing final ret")
        _need(0 < n <= 65536, "unsupported function extent " + name)
        _need(any(seg.kind == 1 and seg.flags & 1 and seg.address <= addr and
                  addr + n <= seg.address + seg.file_size for seg in image.segments),
              "function outside executable mapping")
        return addr, fragment(addr, n)

    def calls(name, expected):
        addr, code = function(name)
        return [pc for pc, dest in _calls(arm, addr, code, mapping) if dest == expected]

    entry, code = function(symbol)
    base, end = entry, entry + len(code)
    positions = calls(caller, entry)
    _need(positions, "direct call not found")
    if occurrence is None:
        _need(len(positions) == 1, "multiple call sites, specify occurrence")
        occurrence = 0
    _need(type(occurrence) is int and 0 <= occurrence < len(positions), "invalid call ordinal")
    opt = {}

    def helper(name, owner):
        addr, block = function(name)
        _need(calls(owner, addr), "helper call missing")
        opt.update(helper_base=addr, helper_length=len(block), helper_code=_sha(block))

    if symbol == "charntorune":
        helper("runelen", symbol)
        # Additional UTF routines may consume arguments before input is read.
        if any(calls(name, entry) for name in funcs if name.startswith("utf")):
            opt["match_caller"] = True
    elif symbol == "fullrune":
        base, _ = function("runelen")
        nested, _ = function("charntorune")
        _need(base < nested < entry and calls(symbol, nested) and calls("charntorune", base),
              "unexpected rune helper layout")
    elif symbol == "xmemmem":
        helper("memcmp", symbol)
    elif symbol == "memmove" and not arm:
        base, copy = function("memcpy")
        _need(base+len(copy) == entry and any(raw[:2] == b"\x0f\x83" and
              pc + 6 + int.from_bytes(raw[2:], "little", signed=True) == base
              for pc, raw, _ in _x86(entry, code)), "unexpected copy layout")
    elif symbol == "strchr":
        opt["word_tail"] = True
        addr, block = function("__strchrnul")
        _need(addr >= end and calls(symbol, addr), "missing string helper")
        end = addr + len(block)
        if not arm:
            thunk = funcs.get("__x86.get_pc_thunk.bx", ())
            _need(len(thunk) == 1 and calls("__strchrnul", thunk[0][0]), "missing PIC thunk")
            t = thunk[0][0]
            stub = fragment(t, 4)
            _need(stub == b"\x8b\x1c\x24\xc3", "unexpected PIC thunk")
            opt.update(helper_base=t, helper_length=len(stub), helper_code=_sha(stub))
    elif symbol == "writeall":
        opt["stdout_write"] = True
    elif symbol == "b64e":
        addr = _lookup_table(image, arm, entry, code, mapping)
        opt.update(table_base=addr, table_length=64, table_sha256=_sha(fragment(addr, 64)))
    if not arm and symbol in ("rstrmatch", "b64e"):
        # Check that the pointer argument is live on entry in the declared register.
        for reg in (("ecx", "edx") if symbol == "rstrmatch" else ("ecx",)):
            first = next((t for _, _, t in _x86(entry, code) if reg in t), "")
            _need("[" + reg in first, "unexpected i386 register binding")
        opt["ecx_edx" if symbol == "rstrmatch" else "ecx"] = True
    _need(0 < end-base <= 4096, "invalid function span")
    size = sum(int(t[1:].split("~")[0].split("@")[0]) if t[:1] in ("r", "w", "m")
               else int(t == "b") for t in layout.split("+"))
    raw = dict(arch=target.arch, entry=entry, base=base, length=end-base, pc=positions[occurrence],
               code=_sha(fragment(base, end-base)), size=size, mode="abi", layout=layout, **opt)
    return checked_spec(raw, elf)
