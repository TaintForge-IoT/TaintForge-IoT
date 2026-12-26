#!/usr/bin/env python3
"""Check CMN operands, register preservation and NZCV in small A32 and Thumb-2 guests."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from typing import NamedTuple


MASK = (1 << 32) - 1
SIGN = 1 << 31
REJECT = {'predicated', 'shifted', 'excluded'}


class Vector(NamedTuple):
    condition: str
    x: int
    y: int = 6
    seed: int = 128


# At the initial byte, CMN sees x + y. For the register_rhs case operands are reversed.
# Both edges are possible in each variable test. The space test matches atoi's byte - 14.
VECTORS = {
    'eq': Vector('eq', -6), 'ne': Vector('ne', -5),
    'cs': Vector('cs', -1), 'cc': Vector('cc', -7),
    'mi': Vector('mi', -7), 'pl': Vector('pl', -6),
    'vs': Vector('vs', SIGN-2), 'vc': Vector('vc', SIGN-7),
    'hi': Vector('hi', 9-14, seed=9), 'ls': Vector('ls', 43-14, seed=43),
    'ge': Vector('ge', SIGN-3), 'lt': Vector('lt', SIGN),
    'gt': Vector('gt', SIGN-3), 'le': Vector('le', -6),
    'zero': Vector('eq', 0, 0), 'signbit': Vector('vs', SIGN, SIGN),
    'expanded': Vector('eq', -256, 256),
    'register': Vector('hi', -5), 'register_rhs': Vector('vs', SIGN-1),
    'overwrite': Vector('eq', 128), 'fixed': Vector('eq', -6),
    'predicated': Vector('eq', -6), 'shifted': Vector('eq', -12, 12),
    'excluded': Vector('eq', -6),
}


def vector(isa, case):
    if case == 'expanded' and isa == 'thumb':
        return Vector('eq', -0x00ff00ff, 0x00ff00ff)
    return VECTORS[case]


def assembly(isa, case):
    v = vector(isa, case)
    thumb = isa == 'thumb'
    suffix = '.w' if thumb else ''
    reg = 8 if case == 'expanded' else 2
    r4 = {'fixed': -6, 'shifted': 6, 'excluded': 6 if thumb else 12}.get(case, v.y)
    lines = ['.syntax unified', '.arch armv7-a', '.text', '.global _start',
             *(['.thumb', '.thumb_func'] if thumb else ['.arm']),
             '_start:', 'movs r0, #0', 'ldr r1, =buffer', 'movs r2, #2',
             f'ldr r3, ={(v.x-v.seed)&MASK:#x}', f'ldr r4, ={r4&MASK:#x}',
             'movs r7, #3', 'svc #0', 'first:', 'ldrb r5, [r1, #1]', 'prepare:',
             f'add{suffix} r{reg}, r5, r3']
    if case in ('fixed', 'predicated'):
        lines.extend(['preset:', 'cmp r5, #128'])
        if thumb and case == 'predicated':
            lines.extend(['predicate:', 'it eq'])
    cmn = 'cmn' + ('eq' if case == 'predicated' else '') + suffix
    args = {'register': 'r2, r4', 'register_rhs': 'r4, r2', 'fixed': 'r4, #6',
            'shifted': 'r2, r4, lsl #1', 'excluded': 'r2, r4' if thumb else 'r2, r4, ror #1'}
    if thumb and case == 'excluded':
        cmn = 'cmn.n'
    operands = args.get(case, f'r{reg}, #{v.y:#x}')
    lines.extend(['compare:', f'{cmn} {operands}'])
    if case == 'overwrite':
        lines.extend(['overwrite:', 'cmp r2, #128'])
    lines.extend(['selected:', f'b{v.condition} matched', 'different:', 'movs r0, #1', 'movs r7, #1',
                  'svc #0', 'matched:', 'movs r0, #0', 'movs r7, #1', 'svc #0',
                  '.balign 4', '.ltorg', '.data', 'buffer: .space 2',
                  '.section .note.GNU-stack,"",%progbits', ''])
    return '\n'.join(lines).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build(folder, prefix):
    folder.mkdir(parents=True, exist_ok=True)
    records = {}
    with tempfile.TemporaryDirectory() as directory:
        obj = Path(directory)/'guest.o'
        for isa in ('a32', 'thumb'):
            for case in VECTORS:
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


def flags(x, y):
    # Use Python's unbounded integers and signed ranges, independent of the IR.
    def signed(a):
        return a if a < SIGN else a - (1 << 32)
    total = x + y
    result = total & MASK
    overflow = not -SIGN <= signed(x) + signed(y) < SIGN
    return ((result >= SIGN) << 3) | ((result == 0) << 2) | ((total > MASK) << 1) | int(overflow)


def taken(cc, nzcv):
    n, z, c, v = (bool(nzcv & bit) for bit in (8, 4, 2, 1))
    return {'eq': z, 'ne': not z, 'cs': c, 'cc': not c, 'mi': n, 'pl': not n, 'vs': v,
            'vc': not v, 'hi': c and not z, 'ls': not c or z, 'ge': n == v,
            'lt': n != v, 'gt': n == v and not z, 'le': n != v or z}[cc]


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
    expected = [syms[name] for name in ('first', 'prepare', 'preset', 'predicate', 'compare',
                                        'overwrite', 'selected') if name in syms]
    assert pcs[:len(expected)] == expected
    assert pcs[len(expected)] == syms['matched' if match else 'different']
    i = pcs.index(syms['compare'])
    before, old_nzcv = states[i]
    after, new_nzcv = states[i+1]
    width = 2 if (isa, case) == ('thumb', 'excluded') else 4
    assert after[15] == before[15] + width
    assert all(after[j] == before[j] for j in range(15))
    v = vector(isa, case)
    reg = 8 if case == 'expanded' else 2
    assert before[5] == data[1] and before[reg] == (v.x-v.seed+data[1]) & MASK
    if case == 'predicated':
        assert old_nzcv == 6
    x = before[4] if case == 'fixed' else before[reg]
    y = v.y
    if case in ('register', 'register_rhs', 'shifted', 'excluded'):
        y = before[4]
        if case == 'shifted':
            y = (y << 1) & MASK
        if case == 'excluded' and isa == 'a32':
            y = (y >> 1) | ((y & 1) << 31)
        assert y == v.y
    if case == 'register_rhs':
        x, y = y, x
    assert new_nzcv == flags(x, y), (x, y, new_nzcv)
    assert taken(v.condition, states[len(expected)-1][1]) == match
    return expected, new_nzcv


def one(args, directory, elf, syms, isa, case, single):
    seed = directory/'seed'
    data = bytes([0x41, vector(isa, case).seed])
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
    if args.pre_cmn or case in REJECT:
        assert raw['status'] == 'unsupported' and 'candidate_hex' not in raw, raw
        return outcome
    assert raw['branch_pc'] == syms['selected'] and raw['taken'], raw
    assert raw['compare_pc'] == syms.get('overwrite', syms['compare'])
    assert raw['observed_next'] == syms['matched'] == raw['target'] and raw['fallthrough'] == syms['different']
    if case == 'fixed':
        assert raw['status'] == 'no_input_dependency' and raw['reason'] == 'fixed_condition', raw
        assert raw['taint_offsets'] == [] and 'candidate_hex' not in raw
        return outcome
    assert raw['status'] == 'boundary_witness' and raw['taint_offsets'] == [1], raw
    changed = bytes.fromhex(raw['candidate_hex'])
    assert len(changed) == 2 and changed[0] == data[0] and changed[1] != data[1]
    candidate = directory/'candidate'
    candidate.write_bytes(changed)
    after, other = plain(args.qemu_arm, elf, candidate, syms, isa, case, False)
    assert before == after
    if case != 'overwrite':
        assert nzcv != other
    return dict(outcome, replay=True, replay_nzcv=other)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--fixtures', type=Path)
    source.add_argument('--write-fixtures', type=Path)
    parser.add_argument('--qemu-arm', type=Path)
    parser.add_argument('--plugin', type=Path)
    parser.add_argument('--arm-prefix', default='arm-linux-gnueabihf-')
    parser.add_argument('--pre-cmn', action='store_true')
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
    with tempfile.TemporaryDirectory(prefix='tf-arm-cmn-') as td:
        folder = args.fixtures or Path(td)/'guests'
        if not args.fixtures:
            build(folder, args.arm_prefix)
        index = json.loads((folder/'index.json').read_text())
        assert len(index) == len(VECTORS)*2
        for isa in ('a32', 'thumb'):
            for case in VECTORS:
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
