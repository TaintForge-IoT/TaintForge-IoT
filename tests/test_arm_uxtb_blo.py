#!/usr/bin/env python3
"""Check A32 UXTB and Thumb BLO against independent ARMv7 execution."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from typing import NamedTuple


WORD = bytes([128, 65, 0, 255])
REG = 0xfedcba98
SIGN = 1 << 31
MASK = 2 * SIGN - 1
REJECT = {'sxtb', 'uxth', 'uxtab', 'predicated', 'ambient', 'bhs'}
FIXED = {'fixed', 'fixed_lo', 'fixed_hs'}
GUARDED = {'guard_lo', 'guard_hs'}
SHIFT = {'shift_lo', 'shift_hs'}


class Extend(NamedTuple):
    instruction: str
    rd: int
    lane: int = 0


A32 = {
    'ip': Extend('uxtb ip, r3', 12),
    'same': Extend('uxtb r3, r3', 3),
    'ror8': Extend('uxtb r8, r3, ror #8', 8, 1),
    'ror16': Extend('uxtb r2, r3, ror #16', 2, 2),
    'ror24': Extend('uxtb r3, r3, ror #24', 3, 3),
    'same8': Extend('uxtb r3, r3, ror #8', 3, 1),
    'high': Extend('uxtb r10, r9, ror #16', 10, 2),
    'lr': Extend('uxtb lr, r3, ror #24', 14, 3),
    'clear': Extend('uxtb r2, r3', 2),
    'flags': Extend('uxtb r3, r3', 3),
    'fixed': Extend('uxtb r2, r4', 2),
    'sxtb': Extend('sxtb r2, r3', 2),
    'uxth': Extend('uxth r2, r3', 2),
    'uxtab': Extend('uxtab r2, r4, r3', 2),
    'predicated': Extend('uxtbeq r2, r3', 2),
}
SPECIAL = {'fixed': REG & 255, 'sxtb': 0xffffff80, 'uxth': 0x4180, 'uxtab': REG + 128}


class Compare(NamedTuple):
    x: int
    rhs: int = 4
    branch: str = 'blo.n'


# The seed byte is biased to exercise full-width CMP with only one variable
# byte. For shift_lo and shift_hs, the last flag producer is LSLS instead.
THUMB = {
    'low': Compare(3),
    'equal': Compare(4),
    'higher': Compare(8),
    'wide_lo': Compare(3, 4, 'blo.w'),
    'wide_hs': Compare(4, 4, 'bcc.w'),
    'sign_lo': Compare(SIGN-1, SIGN),
    'sign_hs': Compare(SIGN, SIGN-1),
    'wrap': Compare(MASK, 1),
    'zero': Compare(0, MASK),
    'overwrite_lhs': Compare(3),
    'overwrite_rhs': Compare(8),
    'shift_lo': Compare(8),
    'shift_hs': Compare(7),
    'fixed_lo': Compare(3),
    'fixed_hs': Compare(4),
    'guard_lo': Compare(3),
    'guard_hs': Compare(8),
    'ambient': Compare(8),
    'bhs': Compare(8, 4, 'bhs.n'),
}
CASES = [('a32', k) for k in A32] + [('thumb', k) for k in THUMB]


def assembly(isa, case):
    thumb = isa == 'thumb'
    value = int.from_bytes(WORD, 'little')
    if thumb:
        v = THUMB[case]
        r4, r6, r5 = (v.x - WORD[0]) & MASK, v.rhs, v.x
    else:
        v = A32[case]
        r4, r6, r5 = REG, value, SPECIAL.get(case, WORD[v.lane])
    lines = ['.syntax unified', '.arch armv7-a', '.text', '.global _start',
             *(['.thumb', '.thumb_func'] if thumb else ['.arm']),
             '_start:', 'movs r0, #0', 'ldr r1, =buffer', 'movs r2, #4',
             f'ldr r4, ={r4:#x}', f'ldr r5, ={r5:#x}', f'ldr r6, ={r6:#x}',
             'movs r7, #3', 'cmp r7, #3', 'svc #0', 'first:']
    if thumb:
        lines += ['ldrb r3, [r1]', 'prepare:', 'add.w r3, r3, r4']
        if case in GUARDED:
            lines += ['prior:', 'cmp r3, #4', 'guard:']
            # Keep the observed prefix edge, then repeat the same comparison.
            lines += ['blo.n compare', 'mov r4, r4'] if case == 'guard_lo' else ['blo.n matched']
        if case != 'ambient':
            cmp = 'cmp r5, r6' if case in FIXED else (
                'cmp r3, r6' if case == 'overwrite_rhs' or v.rhs != 4 else 'cmp r3, #4')
            lines += ['compare:', cmp]
        if case.startswith('overwrite'):
            lines += ['write:', 'mov r3, r6' if case == 'overwrite_lhs' else 'mov r6, r3']
        if case in SHIFT:
            lines += ['shift:', 'lsls.n r2, r3, #30']
        branch = v.branch
    else:
        lines += ['ldr r3, [r1]']
        if case == 'high':
            lines += ['copy:', 'mov r9, r3']
        lines += ['preset:', 'cmp r3, r6' if case != 'clear' else 'cmp r3, r4',
                  'tested:', v.instruction]
        if case != 'flags':
            lines += ['compare:', f'cmp r{v.rd}, r5']
        branch = 'beq'
    lines += ['selected:', branch + ' matched', 'different:', 'movs r0, #1', 'movs r7, #1',
              'svc #0', 'matched:', 'movs r0, #0', 'movs r7, #1', 'svc #0',
              '.balign 4', '.ltorg', '.data', '.balign 4', 'buffer: .space 4',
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


def cmp_flags(a, b):
    diff = (a - b) & MASK
    overflow = bool(((a ^ b) & (a ^ diff)) & SIGN)
    return ((diff >= SIGN) << 3) | ((diff == 0) << 2) | ((a >= b) << 1) | overflow


def plain(qemu, elf, src, syms, isa, case):
    log = src.with_suffix('.log')
    with src.open('rb') as f:
        p = subprocess.run([qemu, '-one-insn-per-tb', '-d', 'exec,cpu,nochain,strace', '-D', log, elf],
                           stdin=f, cwd=src.parent, capture_output=True, timeout=30)
    raw = log.read_bytes()
    boundary = re.search(rb'\bread\(0,0x([0-9a-fA-F]+),(\d+)\)\s+=\s+(\d+)\b', raw)
    data = src.read_bytes()
    assert boundary and int(boundary[1], 16) == syms['buffer']
    assert int(boundary[2]) == int(boundary[3]) == len(data) == 4
    states = []
    for line in raw[boundary.end():].split(b'Trace 0:')[1:]:
        regs = {int(i): int(v, 16) for i, v in re.findall(rb'\bR(\d\d)=([0-9a-fA-F]+)', line)}
        psr = int(re.search(rb'PSR=([0-9a-fA-F]+)', line)[1], 16)
        assert len(regs) == 16 and bool(psr & 32) == (isa == 'thumb')
        states.append((regs, psr >> 28))
    pcs = [r[15] for r, _ in states]
    order = ('first', 'copy', 'prepare', 'prior', 'guard', 'preset', 'tested', 'compare',
             'write', 'shift', 'selected')
    expected = [syms[name] for name in order if name in syms]
    assert pcs[:len(expected)] == expected
    selected = len(expected) - 1
    regs, flags = states[selected]
    if isa == 'a32':
        v = A32[case]
        i = pcs.index(syms['tested'])
        before, old = states[i]
        assert before[3] == int.from_bytes(data, 'little') and before[4] == REG
        assert old == cmp_flags(before[3], before[4 if case == 'clear' else 6])
        if case == 'high':
            assert before[9] == before[3]
        updated = dict(before)
        updated[v.rd] = SPECIAL.get(case, data[v.lane])
        updated[15] += 4
        assert states[i+1] == (updated, old)
        assert flags == (old if case == 'flags' else cmp_flags(regs[v.rd], regs[5]))
        taken = bool(flags & 4)
    else:
        v = THUMB[case]
        x = (v.x - WORD[0] + data[0]) & MASK
        assert states[2][0][3] == x
        assert states[2][0][6] == v.rhs
        old = 6 if case == 'ambient' else cmp_flags(v.x if case in FIXED else x, v.rhs)
        if case != 'ambient':
            assert states[pcs.index(syms['compare'])+1][1] == old
        if case in GUARDED:
            assert states[pcs.index(syms['guard'])][1] == old
            assert (x < 4) == (case == 'guard_lo')
        if case.startswith('overwrite'):
            assert regs[3] == regs[6] == (v.rhs if case == 'overwrite_lhs' else x)
        if case in SHIFT:
            shifted = x << 30
            assert regs[2] == shifted & MASK
            assert flags == ((regs[2] >= SIGN) << 3) | ((regs[2] == 0) << 2) | ((shifted >> 31) & 2) | (old & 1)
        else:
            assert flags == old
        taken = bool(flags & 2) == (case == 'bhs')
    assert p.returncode == int(not taken), (p.returncode, p.stderr[-250:])
    assert pcs[selected+1] == syms['matched' if taken else 'different']
    assert states[selected+1][1] == flags
    assert all(states[selected+1][0][j] == regs[j] for j in range(15))
    return expected, taken, flags


def one(args, directory, elf, syms, isa, case, single):
    seed = directory/'seed'
    seed.write_bytes(WORD)
    before, taken, nzcv = plain(args.qemu_arm, elf, seed, syms, isa, case)
    report = directory/'plugin.json'
    options = f"{args.plugin},tf-arm-branch={report},pc={syms['selected']:#x},isa={isa}"
    with seed.open('rb') as f:
        cmd = [args.qemu_arm, *(['-one-insn-per-tb'] if single else []), '-plugin', options, elf]
        proc = subprocess.run(cmd, stdin=f, capture_output=True, cwd=directory, timeout=30)
    assert proc.returncode == int(not taken) and report.is_file(), (proc.returncode, proc.stderr[-250:])
    raw = json.loads(report.read_bytes())
    outcome = dict(isa=isa, case=case, single=single, status=raw['status'], reason=raw['reason'],
                   steps=raw['steps'], replay=False, taken=taken, nzcv=nzcv)
    assert raw['stdin_hex'] == WORD.hex() and raw['stdin_address'] == syms['buffer']
    assert raw['first_pc'] == syms['first'] and raw['last_pc'] == syms['selected']
    assert raw['steps'] == len(before), raw
    if (args.pre_uxtb_blo and case not in SHIFT) or case in REJECT:
        assert raw['status'] == 'unsupported' and 'candidate_hex' not in raw, raw
        return outcome
    assert raw['branch_pc'] == syms['selected'] and raw['taken'] == taken, raw
    assert raw['compare_pc'] == syms['shift' if case in SHIFT else 'preset' if case == 'flags' else 'compare']
    assert raw['observed_next'] == syms['matched' if taken else 'different']
    assert raw['target'] == syms['matched'] and raw['fallthrough'] == syms['different']
    assert raw['branch_size'] == (4 if isa == 'a32' or case.startswith('wide') else 2)
    assert raw['prefix_branches'] == int(case in GUARDED)
    if case in FIXED:
        assert raw['status'] == 'no_input_dependency' and raw['reason'] == 'fixed_condition', raw
        assert raw['taint_offsets'] == [] and 'candidate_hex' not in raw
        return outcome
    if case in GUARDED:
        assert raw['status'] == 'unsat' and raw['reason'] == 'no_witness_preserving_prefix', raw
        assert raw['taint_offsets'] == [0] and 'candidate_hex' not in raw
        return outcome
    assert raw['status'] == 'boundary_witness', raw
    changed = bytes.fromhex(raw['candidate_hex'])
    assert len(changed) == len(WORD) and changed != WORD
    offsets = raw['taint_offsets']
    edits = [i for i, (x, y) in enumerate(zip(WORD, changed)) if x != y]
    assert set(edits) <= set(offsets)
    if case != 'flags':
        lane = A32[case].lane if isa == 'a32' else 0
        assert offsets == edits == [lane], raw
        outcome.update(lane=lane, offsets=offsets, changed=edits)
    candidate = directory/'candidate'
    candidate.write_bytes(changed)
    after, other, flags = plain(args.qemu_arm, elf, candidate, syms, isa, case)
    assert before == after and taken != other
    assert (nzcv ^ flags) & (4 if isa == 'a32' else 2)
    return dict(outcome, replay=True, replay_nzcv=flags)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--fixtures', type=Path)
    source.add_argument('--write-fixtures', type=Path)
    parser.add_argument('--qemu-arm', type=Path)
    parser.add_argument('--plugin', type=Path)
    parser.add_argument('--arm-prefix', default='arm-linux-gnueabihf-')
    parser.add_argument('--pre-uxtb-blo', action='store_true')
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
    with tempfile.TemporaryDirectory(prefix='tf-arm-uxtb-blo-') as td:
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
          f"{sum(r['status']=='unsat' for r in records)} guarded conditions, "
          f"{sum(r['status']=='unsupported' for r in records)} expected refusals")


if __name__ == '__main__':
    main()
