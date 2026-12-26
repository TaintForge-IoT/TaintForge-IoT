#!/usr/bin/env python3
"""Check A32 TST and Thumb LSLS effects against plain QEMU on small, fixed ARMv7 guests."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from typing import NamedTuple


MASK = 0xffffffff
SIGN = 1 << 31
REJECT = {'predicated', 'shifted', 'reg_shift', 'wide', 'variable', 'ambient'}
FIXED = {'fixed', 'rotated_c'}


class Tst(NamedTuple):
    instruction: str
    cc: str
    x: int
    mask: int
    carry: int | None = None
    rn: int = 3


class Shift(NamedTuple):
    instruction: str
    cc: str
    x: int
    shift: int
    rn: int = 2
    rd: int = 3


# Each seed takes the selected branch. The first two rows match the corpus
# encodings. x is the initial value of the loaded byte plus a fixed bias.
A32 = {
    'low': Tst('tst r0, #3', 'eq', 128, 3, rn=0),
    'byte': Tst('tst r3, #255', 'ne', 128, 255),
    'negative': Tst('tst r3, #0x80000000', 'mi', SIGN, SIGN, 1),
    'positive': Tst('tst r3, #0x80000000', 'pl', SIGN-1, SIGN, 1),
    'clear_c': Tst('tst r3, #0x40000000', 'ne', 1 << 30, 1 << 30, 0),
    'register': Tst('tst r3, r6', 'eq', 128, 0x0f),
    'register_rhs': Tst('tst r6, r3', 'ne', 128, 0x80),
    'preserve_cs': Tst('tst r3, #3', 'cs', 128, 3),
    'preserve_cc': Tst('tst r3, r6', 'cc', 128, 255),
    'overflow': Tst('tst r3, #255', 'vs', SIGN-1, 255),
    'overwrite': Tst('tst r3, #0x80000000', 'eq', 128, SIGN, 1),
    'fixed': Tst('tst r6, #3', 'eq', 128, 3),
    'rotated_c': Tst('tst r3, #0x80000000', 'cs', 128, SIGN, 1),
    'predicated': Tst('tstcs r3, #3', 'eq', 128, 3),
    'shifted': Tst('tst r3, r6, lsl #1', 'ne', 128, 128, 0),
    'reg_shift': Tst('tst r3, r6, lsl r9', 'ne', 128, 128, 0),
    'ambient': Tst('tst r3, #3', 'cs', 128, 3),
}
THUMB = {
    'low': Shift('lsls.n r3, r0, #30', 'eq', 128, 30, rn=0),
    'byte': Shift('lsls.n r3, r2, #24', 'ne', 128, 24),
    'negative': Shift('lsls.n r3, r2, #24', 'mi', 128, 24),
    'positive': Shift('lsls.n r3, r2, #24', 'pl', 127, 24),
    'carry': Shift('lsls.n r3, r2, #1', 'cs', SIGN, 1),
    'no_carry': Shift('lsls.n r3, r2, #31', 'cc', 128, 31),
    'in_place': Shift('lsls.n r2, r2, #31', 'mi', 129, 31, rd=2),
    'write': Shift('lsls.n r3, r2, #8', 'eq', 128, 8),
    'overflow': Shift('lsls.n r3, r2, #1', 'vs', SIGN-1, 1),
    'overwrite': Shift('lsls.n r3, r2, #24', 'eq', 128, 24),
    'fixed': Shift('lsls.n r3, r6, #24', 'eq', 128, 24, rn=6),
    'wide': Shift('lsls.w r3, r2, #24', 'ne', 128, 24),
    'variable': Shift('lsls.n r2, r6', 'ne', 128, 1, rd=2),
    'ambient': Shift('lsls.n r3, r2, #24', 'vc', 128, 24),
}
CASES = {('a32', k): v for k, v in A32.items()} | {('thumb', k): v for k, v in THUMB.items()}


def assembly(isa, case):
    v = CASES[isa, case]
    thumb = isa == 'thumb'
    rn = 2 if thumb and case == 'fixed' else v.rn
    r6 = {'variable': 1, 'write': 128 << 8}.get(case, 0) if thumb else (
        {'fixed': 4, 'shifted': 64, 'reg_shift': 64}.get(case, v.mask))
    # CMP r8,r9 sets C and V. The reverse order clears C. For the
    # ambient checks there is no flag producer inside the read window.
    preset = {'preserve_cs': 'cmp r5, #128', 'preserve_cc': 'cmp r5, #129',
              'overflow': f'cmn r{rn}, r9', 'rotated_c': 'cmp r9, r8'}.get(case, 'cmp r8, r9')
    lines = ['.syntax unified', '.arch armv7-a', '.text', '.global _start',
             *(['.thumb', '.thumb_func'] if thumb else ['.arm']),
             '_start:', 'movs r0, #0', 'ldr r1, =buffer', 'movs r2, #2',
             f'ldr r4, ={(v.x-128)&MASK:#x}', f'ldr r6, ={r6:#x}',
             'ldr r8, =0x80000000', 'ldr r9, =1', 'movs r7, #3', 'cmp r7, #3',
             'svc #0', 'first:', 'ldrb r5, [r1, #1]', 'prepare:',
             f"add{'.w' if thumb else ''} r{rn}, r5, r4"]
    if case != 'ambient':
        lines += ['preset:', preset]
    lines += ['tested:', v.instruction]
    if case == 'overwrite':
        lines += ['compare:', 'cmp r5, #128']
    if case == 'write':
        lines += ['compare:', 'cmp r3, r6']
    lines += ['selected:', f'b{v.cc} matched', 'different:', 'movs r0, #1', 'movs r7, #1',
              'svc #0', 'matched:', 'movs r0, #0', 'movs r7, #1', 'svc #0',
              '.balign 4', '.ltorg', '.data', '.balign 4', 'buffer: .space 2',
              '.section .note.GNU-stack,"",%progbits', '']
    return '\n'.join(lines).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build(folder, prefix):
    folder.mkdir(parents=True, exist_ok=True)
    records = {}
    with tempfile.TemporaryDirectory() as directory:
        obj = Path(directory)/'guest.o'
        for isa, case in CASES:
            key = isa + '-' + case
            source = assembly(isa, case)
            elf = folder/(key + '.elf')
            subprocess.run([prefix+'as', '-o', obj, '-'], input=source, check=True, timeout=15)
            subprocess.run([prefix+'ld', '-o', elf, obj], check=True, timeout=15)
            raw = subprocess.check_output([prefix+'nm', elf], text=True, timeout=15)
            syms = {s[2]: int(s[0], 16) for line in raw.splitlines() if len(s := line.split()) == 3}
            names = [line[:-1] for line in source.decode().splitlines() if line.endswith(':')]
            records[key] = dict(source=digest(source), elf=digest(elf.read_bytes()),
                                syms={k: syms[k] for k in names + ['buffer']})
    (folder/'index.json').write_text(json.dumps(records, indent=2, sort_keys=True)+'\n')


def plain(qemu, elf, src, syms, isa, case, match):
    log = src.with_suffix('.log')
    with src.open('rb') as f:
        p = subprocess.run([qemu, '-one-insn-per-tb', '-d', 'exec,cpu,nochain,strace', '-D', log, elf],
                           stdin=f, cwd=src.parent, capture_output=True, timeout=30)
    assert p.returncode == int(not match), (p.returncode, p.stderr[-250:])
    raw = log.read_bytes()
    boundary = re.search(rb'\bread\(0,0x([0-9a-fA-F]+),(\d+)\)\s+=\s+(\d+)\b', raw)
    data = src.read_bytes()
    assert boundary and int(boundary[1], 16) == syms['buffer']
    assert int(boundary[2]) == int(boundary[3]) == len(data) == 2
    states = []
    for line in raw[boundary.end():].split(b'Trace 0:')[1:]:
        regs = {int(i): int(v, 16) for i, v in re.findall(rb'\bR(\d\d)=([0-9a-fA-F]+)', line)}
        psr = int(re.search(rb'PSR=([0-9a-fA-F]+)', line)[1], 16)
        assert len(regs) == 16 and bool(psr & 32) == (isa == 'thumb')
        states.append((regs, psr >> 28))
    pcs = [r[15] for r, _ in states]
    expected = [syms[name] for name in ('first', 'prepare', 'preset', 'tested', 'compare', 'selected')
                if name in syms]
    assert pcs[:len(expected)] == expected
    assert pcs[len(expected)] == syms['matched' if match else 'different']
    i = pcs.index(syms['tested'])
    before, old = states[i]
    after, new = states[i+1]
    v = CASES[isa, case]
    x = (v.x - 128 + data[1]) & MASK
    assert before[5] == data[1] and before[8] == SIGN and before[9] == 1
    assert before[v.rn] == (0 if isa == 'thumb' and case == 'fixed' else x)
    if case in ('preserve_cs', 'preserve_cc'):
        assert bool(old & 2) == (data[1] >= (128 if case == 'preserve_cs' else 129))
    elif case == 'overflow':
        assert bool(old & 1) == (x == SIGN-1)
    else:
        assert old == {'rotated_c': 9, 'ambient': 6}.get(case, 3)
    regs = before.copy()
    if isa == 'a32':
        if case in ('register', 'register_rhs'):
            assert before[6] == v.mask
        elif case in ('shifted', 'reg_shift'):
            assert before[6] << 1 == v.mask
        elif case == 'fixed':
            assert before[6] == 4
        result = (before[6] if case == 'fixed' else x) & v.mask
        carry = (old >> 1) & 1 if v.carry is None else v.carry
    else:
        if case == 'variable':
            assert before[6] == v.shift
        shifted = before[v.rn] << v.shift
        result = shifted & MASK
        carry = (shifted >> 32) & 1
        regs[v.rd] = result
    regs[15] += 4 if isa == 'a32' or case == 'wide' else 2
    assert after == regs
    flags = ((result >= SIGN) << 3) | ((result == 0) << 2) | (carry << 1) | (old & 1)
    assert new == flags, (old, result, new, flags)
    branch_flags = states[len(expected)-1][1]
    bit = {'eq': 4, 'ne': 4, 'mi': 8, 'pl': 8, 'cs': 2, 'cc': 2, 'vs': 1, 'vc': 1}[v.cc]
    assert (bool(branch_flags & bit) == (v.cc in ('eq', 'mi', 'cs', 'vs'))) == match
    return expected, old, new


def one(args, directory, elf, syms, isa, case, single):
    seed = directory/'seed'
    data = bytes([65, 128])
    seed.write_bytes(data)
    before, old, nzcv = plain(args.qemu_arm, elf, seed, syms, isa, case, True)
    report = directory/'plugin.json'
    options = f"{args.plugin},tf-arm-branch={report},pc={syms['selected']:#x},isa={isa}"
    with seed.open('rb') as f:
        cmd = [args.qemu_arm, *(['-one-insn-per-tb'] if single else []), '-plugin', options, elf]
        proc = subprocess.run(cmd, stdin=f, capture_output=True, cwd=directory, timeout=30)
    assert proc.returncode == 0 and report.is_file(), (proc.returncode, proc.stderr[-250:])
    raw = json.loads(report.read_bytes())
    outcome = dict(isa=isa, case=case, single=single, status=raw['status'], reason=raw['reason'],
                   steps=raw['steps'], replay=False, before_nzcv=old, nzcv=nzcv)
    assert raw['stdin_hex'] == data.hex() and raw['stdin_address'] == syms['buffer']
    assert raw['first_pc'] == syms['first'] and raw['last_pc'] == syms['selected']
    assert raw['steps'] == len(before), raw
    if args.pre_tst_lsls or case in REJECT:
        assert raw['status'] == 'unsupported' and 'candidate_hex' not in raw, raw
        return outcome
    assert raw.get('branch_pc') == syms['selected'] and raw['taken'], raw
    assert raw['compare_pc'] == syms.get('compare', syms['tested'])
    assert raw['observed_next'] == syms['matched'] == raw['target'] and raw['fallthrough'] == syms['different']
    if case in FIXED:
        assert raw['status'] == 'no_input_dependency' and raw['reason'] == 'fixed_condition', raw
        assert raw['taint_offsets'] == [] and 'candidate_hex' not in raw
        return outcome
    assert raw['status'] == 'boundary_witness', raw
    changed = bytes.fromhex(raw['candidate_hex'])
    assert len(changed) == len(data) and changed != data
    assert raw['taint_offsets'] == [1] and changed[0] == data[0]
    candidate = directory/'candidate'
    candidate.write_bytes(changed)
    after, prior, other = plain(args.qemu_arm, elf, candidate, syms, isa, case, False)
    assert before == after
    if case not in ('overwrite', 'write'):
        assert nzcv != other
    return dict(outcome, replay=True, replay_before_nzcv=prior, replay_nzcv=other)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--fixtures', type=Path)
    source.add_argument('--write-fixtures', type=Path)
    parser.add_argument('--qemu-arm', type=Path)
    parser.add_argument('--plugin', type=Path)
    parser.add_argument('--arm-prefix', default='arm-linux-gnueabihf-')
    parser.add_argument('--pre-tst-lsls', action='store_true')
    parser.add_argument('--results', type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error('run without -O')
    if args.write_fixtures:
        build(args.write_fixtures, args.arm_prefix)
        return
    if not args.qemu_arm or not args.plugin:
        parser.error('supply --qemu-arm and --plugin')
    args.qemu_arm = args.qemu_arm.resolve(strict=True)
    args.plugin = args.plugin.resolve(strict=True)
    records = []
    with tempfile.TemporaryDirectory(prefix='tf-arm-tst-lsls-') as td:
        folder = args.fixtures or Path(td)/'guests'
        if not args.fixtures:
            build(folder, args.arm_prefix)
        index = json.loads((folder/'index.json').read_text())
        assert len(index) == len(CASES)
        for isa, case in CASES:
            key = isa+'-'+case
            meta = index[key]
            assert meta['source'] == digest(assembly(isa, case))
            payload = (folder/(key+'.elf')).read_bytes()
            assert meta['elf'] == digest(payload)
            elf = Path(td)/'guest'
            elf.write_bytes(payload)
            elf.chmod(0o700)
            for single in (False, True):
                with tempfile.TemporaryDirectory(dir=td) as work:
                    try:
                        records.append(one(args, Path(work), elf, meta['syms'], isa, case, single))
                    except (AssertionError, KeyError, ValueError, IndexError) as exc:
                        raise AssertionError(f"{key} single={single}: {exc}") from exc
    if args.results:
        args.results.write_text(json.dumps(records, indent=2)+'\n')
    print(f"PASS {len(records)} controls, {sum(r['replay'] for r in records)} independent candidate replays, "
          f"{sum(r['status']=='no_input_dependency' for r in records)} fixed conditions, "
          f"{sum(r['status']=='unsupported' for r in records)} expected refusals")


if __name__ == '__main__':
    main()
