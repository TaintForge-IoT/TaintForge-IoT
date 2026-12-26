#!/usr/bin/env python3
"""Check Thumb UXTB and conditional A32 moves against plain QEMU, including skipped writes."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from typing import NamedTuple


# Distinct lanes, both sides of 0x80 and both extremes.
WORD = bytes([128, 65, 0, 255])
OLD = 0xdeadbeef
REG = 0xfedcba98
REJECT = {'sxtb', 'uxth', 'uxtab', 'shifted', 'movtne', 'movne'}


class Extend(NamedTuple):
    instruction: str
    rd: int
    lane: int = 0


THUMB = {
    'narrow': Extend('uxtb.n r2, r3', 2),
    'same': Extend('uxtb.n r3, r3', 3),
    'wide': Extend('uxtb.w r8, r3', 8),
    'ror8': Extend('uxtb.w r8, r3, ror #8', 8, 1),
    'ror16': Extend('uxtb.w r2, r3, ror #16', 2, 2),
    'ror24': Extend('uxtb.w r3, r3, ror #24', 3, 3),
    'high': Extend('uxtb.w r10, r9, ror #24', 10, 3),
    'flags': Extend('uxtb.n r2, r3', 2),
    'fixed': Extend('uxtb.n r2, r4', 2),
    'sxtb': Extend('sxtb r2, r3', 2),
    'uxth': Extend('uxth r2, r3', 2),
    'uxtab': Extend('uxtab r2, r4, r3', 2),
}


class Move(NamedTuple):
    instruction: str
    rd: int
    value: int
    seed: int = 128
    predicate: str = 'cmp r3, #128'
    skip: bool = False


# For each pair the CMP after the move tests for the new value. A replay
# must change the predicate in order to reverse the edge.
A32 = {
    'imm': Move('moveq r0, #0', 0, 0),
    'imm_skip': Move('moveq r0, #0x80000000', 0, 0x80000000, 127, skip=True),
    'reg': Move('moveq r2, r4', 2, REG),
    'reg_skip': Move('moveq r2, r4', 2, REG, 129, skip=True),
    'wide': Move('movwne lr, #1', 14, 1, 127),
    'wide_skip': Move('movwne lr, #0xabcd', 14, 0xabcd, skip=True),
    'old': Move('moveq r3, r4', 3, 128, predicate='cmp r4, #0', skip=True),
    'new': Move('moveq r2, r3', 2, 128, predicate='cmp r4, r4'),
    'fixed': Move('moveq r2, r4', 2, REG, predicate='cmp r4, r4'),
    'flags': Move('movwne r2, #1', 2, 1, 0, 'cmn r3, #0', True),
    'shifted': Move('moveq r2, r4, lsl #1', 2, (REG << 1) & 0xffffffff),
    'movtne': Move('movtne r2, #0x1234', 2, 0x1234beef, 127),
    # Capstone 5 can return ARM_INS_MOV for both MOVNE and MOVWNE.
    'movne': Move('movne lr, #1', 14, 1, 127),
}
CASES = [('a32', case) for case in A32] + [('thumb', case) for case in THUMB]
SPECIAL = {'fixed': REG & 255, 'sxtb': 0xffffff80, 'uxth': 0x4180, 'uxtab': REG + 128}


def seed_bytes(isa, case):
    return WORD if isa == 'thumb' else bytes([65, A32[case].seed])


def assembly(isa, case):
    thumb = isa == 'thumb'
    v = THUMB[case] if thumb else A32[case]
    ref = int.from_bytes(WORD, 'little') if thumb else v.value
    lines = ['.syntax unified', '.arch armv7-a', '.text', '.global _start',
             *(['.thumb', '.thumb_func'] if thumb else ['.arm']),
             '_start:', 'movs r0, #0', 'ldr r1, =buffer', f'movs r2, #{len(seed_bytes(isa, case))}',
             f'ldr r4, ={REG:#x}', f'ldr r6, ={ref:#x}', f'ldr lr, ={OLD:#x}', 'movs r7, #3']
    if thumb:
        lines += [f'ldr r5, ={SPECIAL.get(case, WORD[v.lane]):#x}']
    lines += ['svc #0', 'first:', 'ldr r3, [r1]' if thumb else 'ldrb r3, [r1, #1]']
    if case == 'high':
        lines += ['copy:', 'mov r9, r3']
    if not thumb and v.rd == 2:
        lines += ['copy:', 'mov r2, lr']
    lines += ['predicate:', 'cmp r3, r6' if thumb else v.predicate, 'tested:', v.instruction]
    if case != 'flags':
        lines += ['compare:', f'cmp r{v.rd}, r{5 if thumb else 6}']
    cc = 'ne' if case.endswith('_skip') else 'eq'
    lines += ['selected:', f'b{cc} matched', 'different:', 'movs r0, #1', 'movs r7, #1',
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
    assert int(boundary[2]) == int(boundary[3]) == len(data) == len(seed_bytes(isa, case))
    states = []
    for line in raw[boundary.end():].split(b'Trace 0:')[1:]:
        regs = {int(i): int(v, 16) for i, v in re.findall(rb'\bR(\d\d)=([0-9a-fA-F]+)', line)}
        psr = int(re.search(rb'PSR=([0-9a-fA-F]+)', line)[1], 16)
        assert len(regs) == 16 and bool(psr & 32) == (isa == 'thumb')
        states.append((regs, psr >> 28))
    pcs = [r[15] for r, _ in states]
    expected = [syms[name] for name in ('first', 'copy', 'predicate', 'tested', 'compare', 'selected')
                if name in syms]
    assert pcs[:len(expected)] == expected
    assert pcs[len(expected)] == syms['matched' if match else 'different']
    i = pcs.index(syms['tested'])
    before, nzcv = states[i]
    after, flags = states[i+1]
    assert flags == nzcv
    if isa == 'thumb':
        v = THUMB[case]
        width = 2 if case in ('narrow', 'same', 'flags', 'fixed', 'sxtb', 'uxth') else 4
        assert before[3] == int.from_bytes(data, 'little')
        if case == 'high':
            assert before[9] == before[3]
        result = SPECIAL.get(case, data[v.lane])
    else:
        v, width = A32[case], 4
        assert before[3] == data[1] and before[4] == REG
        assert before[v.rd] == {0: 2, 2: OLD, 3: data[1], 14: OLD}[v.rd]
        z = bool(nzcv & 4)
        execute = z if v.instruction.startswith('moveq') else not z
        assert execute == (not v.skip if match or case in ('old', 'new') else v.skip)
        result = (data[1] if case == 'new' else v.value) if execute else before[v.rd]
    assert after[15] == before[15] + width
    assert after[v.rd] == result, (after[v.rd], result)
    assert all(after[j] == before[j] for j in range(15) if j != v.rd)
    return expected, nzcv


def one(args, directory, elf, syms, isa, case, single):
    seed = directory/'seed'
    data = seed_bytes(isa, case)
    seed.write_bytes(data)
    before, nzcv = plain(args.qemu_arm, elf, seed, syms, isa, case, True)
    report = directory/'plugin.json'
    options = f"{args.plugin},tf-arm-branch={report},pc={syms['selected']:#x},isa={isa}"
    with seed.open('rb') as f:
        cmd = [args.qemu_arm, *(['-one-insn-per-tb'] if single else []), '-plugin', options, elf]
        proc = subprocess.run(cmd, stdin=f, capture_output=True, cwd=directory, timeout=30)
    assert proc.returncode == 0 and report.is_file(), (proc.returncode, proc.stderr[-250:])
    raw = json.loads(report.read_bytes())
    outcome = dict(isa=isa, case=case, single=single, status=raw['status'], reason=raw['reason'],
                   steps=raw['steps'], replay=False, nzcv=nzcv)
    assert raw['stdin_hex'] == data.hex() and raw['stdin_address'] == syms['buffer']
    assert raw['first_pc'] == syms['first'] and raw['last_pc'] == syms['selected']
    assert raw['steps'] == len(before), raw
    if args.pre_uxtb_mov or case in REJECT:
        assert raw['status'] == 'unsupported' and 'candidate_hex' not in raw, raw
        return outcome
    assert raw.get('branch_pc') == syms['selected'] and raw['taken'], raw
    assert raw['compare_pc'] == syms.get('compare', syms['predicate'])
    assert raw['observed_next'] == syms['matched'] == raw['target'] and raw['fallthrough'] == syms['different']
    if case == 'fixed':
        assert raw['status'] == 'no_input_dependency' and raw['reason'] == 'fixed_condition', raw
        assert raw['taint_offsets'] == [] and 'candidate_hex' not in raw
        return outcome
    assert raw['status'] == 'boundary_witness', raw
    changed = bytes.fromhex(raw['candidate_hex'])
    assert len(changed) == len(data) and changed != data
    if isa == 'a32':
        assert raw['taint_offsets'] == [1] and changed[0] == data[0]
    else:
        offsets = raw['taint_offsets']
        assert all(i in offsets for i, (x, y) in enumerate(zip(data, changed)) if x != y)
        if case != 'flags':
            lane = THUMB[case].lane
            assert offsets == raw['observed_taint_offsets'] == [lane], raw
            assert changed[lane] != data[lane]
            outcome['lane'] = lane
            outcome['offsets'] = offsets
            outcome['changed'] = [i for i, (x, y) in enumerate(zip(data, changed)) if x != y]
    candidate = directory/'candidate'
    candidate.write_bytes(changed)
    after, other = plain(args.qemu_arm, elf, candidate, syms, isa, case, False)
    assert before == after
    if case == 'flags' or (isa == 'a32' and case not in ('old', 'new')):
        assert bool(nzcv & 4) != bool(other & 4)
    return dict(outcome, replay=True, replay_nzcv=other)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--fixtures', type=Path)
    source.add_argument('--write-fixtures', type=Path)
    parser.add_argument('--qemu-arm', type=Path)
    parser.add_argument('--plugin', type=Path)
    parser.add_argument('--arm-prefix', default='arm-linux-gnueabihf-')
    parser.add_argument('--pre-uxtb-mov', action='store_true')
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
    with tempfile.TemporaryDirectory(prefix='tf-arm-uxtb-mov-') as td:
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
