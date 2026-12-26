#!/usr/bin/env python3
"""Check A32 STR and Thumb LDRD against QEMU register traces and an independent replay."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile


ACCEPT = dict(a32=('spill', 'overwrite', 'byte', 'stack', 'same', 'negative', 'flags'),
              thumb=('first', 'second', 'partial', 'stack', 'same', 'negative', 'flags'))
REJECT = dict(a32=('overlap', 'unaligned', 'writeback', 'indexed', 'predicated', 'dynamic'),
              thumb=('store', 'postindex', 'writeback', 'literal', 'predicated', 'dynamic'))
CASES = [(isa, case) for isa in ACCEPT for case in ACCEPT[isa] + REJECT[isa]]


def assembly(isa, case):
    arm = isa == 'a32'
    length = 1 if case == 'partial' else 4 if arm or case == 'dynamic' else 8
    value = {'partial': '0x41000000', 'second': '0x48474645'}.get(case, '0x44434241')
    setup = [f'ldr r6, ={value}']
    if case == 'stack':
        setup += ['sub sp, sp, #8']
    if arm:
        setup += ['ldr r5, =table' + ('+16' if case == 'negative' else ''), 'mov r4, #8']
    else:
        setup += ['ldr r4, =table' + ('+88' if case == 'negative' else '')]
    setup += ['movs r0, #0', 'mov r1, sp' if not arm and case == 'stack' else
              'ldr r1, =buffer' + ('+3' if case == 'partial' else ''),
              f'movs r2, #{length}', 'movs r7, #3', 'svc #0']
    preserve = case in ('predicated', 'flags')
    if arm:
        mem = {'negative': '[r5, #-8]', 'stack': '[sp]', 'overlap': '[r1]', 'indexed': '[r5, r4]',
               'unaligned': '[r5, #9]', 'writeback': '[r5, #8]!'}.get(case, '[r5, #8]')
        body = ['ldr r2, [r1]']
        if case == 'overwrite':
            body += ['str r4, [r5, #8]']
        if case == 'dynamic':
            body += ['mov r5, r2']
        if preserve:
            body += ['cmp r2, r6']
        op = 'streq' if case == 'predicated' else 'str'
        body += ['transfer:', f"{op} {'r5' if case == 'same' else 'r2'}, {mem}"]
        if not preserve:
            if case == 'byte':
                body += ['ldrb r3, [r5, #9]', 'cmp r3, #66']
            elif case == 'same' or case in REJECT[isa]:
                body += ['cmp r2, r2' if case == 'dynamic' else 'cmp r2, r6']
            else:
                body += [f'ldr r3, {mem}', 'cmp r3, r6']
    else:
        body = []
        if preserve:
            body += ['ldr r3, [r1]', 'cmp r3, r6']
        if case == 'predicated':
            body += ['it eq']
        if case == 'dynamic':
            body += ['ldr r4, [r1]']
        mem = {'negative': '[r4, #-8]', 'stack': '[sp]', 'literal': 'literal',
               'postindex': '[r4], #8', 'writeback': '[r4, #80]!'}.get(case, '[r4, #80]')
        op = {'predicated': 'ldrdeq', 'store': 'strd'}.get(case, 'ldrd')
        dest = 'r4' if case == 'same' else 'r3'
        body += ['transfer:', f'{op} {dest}, r1, {mem}']
        if not preserve:
            body += ['cmp r3, r3' if case in REJECT[isa] else
                     f"cmp {'r1' if case == 'second' else dest}, r6"]
    return '\n'.join(['.syntax unified', '.arch armv7-a', '.text', '.global _start',
                      '.arm' if arm else '.thumb\n.thumb_func', '_start:', *setup, 'first:', *body,
                      'selected:', 'beq matched', 'different:', 'movs r0, #1', 'movs r7, #1', 'svc #0',
                      'matched:', 'movs r0, #0', 'movs r7, #1', 'svc #0', '.balign 8', 'literal: .word 65, 66',
                      '.ltorg', '.data', '.balign 16', 'table: .space 80', 'buffer: .word 0, 0',
                      '.section .note.GNU-stack,"",%progbits', '']).encode()


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def build(folder, prefix):
    folder.mkdir(parents=True, exist_ok=True)
    records = {}
    with tempfile.TemporaryDirectory() as td:
        obj = Path(td)/'guest.o'
        for isa, case in CASES:
            key = isa + '-' + case
            text = assembly(isa, case)
            elf = folder/(key + '.elf')
            subprocess.run([prefix+'as', '-o', obj, '-'], input=text, check=True, timeout=15)
            subprocess.run([prefix+'ld', '-o', elf, obj], check=True, timeout=15)
            raw = subprocess.check_output([prefix+'nm', elf], text=True, timeout=15)
            syms = {s[2]: int(s[0], 16) for line in raw.splitlines() if len(s := line.split()) == 3}
            required = ['first', 'transfer', 'selected', 'matched', 'different', 'literal', 'table', 'buffer']
            records[key] = dict(source=digest(text), elf=digest(elf.read_bytes()),
                                syms={k: syms[k] for k in required})
    (folder/'index.json').write_text(json.dumps(records, indent=2, sort_keys=True)+'\n')


def plain(qemu, elf, src, syms, isa, case, match):
    log = src.with_suffix('.log')
    data = src.read_bytes()
    with src.open('rb') as f:
        p = subprocess.run([qemu, '-one-insn-per-tb', '-d', 'exec,cpu,nochain,strace', '-D', log, elf],
                           stdin=f, cwd=src.parent, capture_output=True, timeout=30)
    assert p.returncode == int(not match), (p.returncode, p.stderr[-250:])
    raw = log.read_bytes()
    boundary = re.search(rb'\bread\(0,0x[0-9a-fA-F]+,(\d+)\)\s+=\s+(\d+)\b', raw)
    assert boundary and int(boundary[1]) == int(boundary[2]) == len(data)
    states = []
    for line in raw[boundary.end():].split(b'Trace 0:')[1:]:
        regs = {int(i): int(v, 16) for i, v in re.findall(rb'\bR(\d\d)=([0-9a-fA-F]+)', line)}
        flags = int(re.search(rb'PSR=([0-9a-fA-F]+)', line)[1], 16)
        states.append((regs, flags))
    pcs = [r[15] for r, _ in states]
    assert pcs[0] == syms['first'] and pcs.count(syms['selected']) == 1
    end = pcs.index(syms['selected'])+1
    assert pcs[end] == syms['matched' if match else 'different']
    i = pcs.index(syms['transfer'])
    before, psr = states[i]
    after, next_psr = states[i+1]
    arm = isa == 'a32'
    assert psr >> 28 == next_psr >> 28
    assert bool(psr & 32) == bool(next_psr & 32) == (not arm)
    assert after[13] == before[13] and after[15] == before[15]+4
    if case not in ACCEPT[isa]:
        return pcs[:end], None, None
    address = before[13] if case == 'stack' else syms['table'] + (8 if arm else 80)
    if case != 'stack':
        displacement = -8 if case == 'negative' else 8 if arm else 80
        assert before[5 if arm else 4] + displacement == address
    if arm:
        value = before[5] if case == 'same' else int.from_bytes(data, 'little')
        assert before[5 if case == 'same' else 2] == value
        assert all(before[r] == after[r] for r in range(15))
        if case not in ('same', 'flags'):
            assert states[end-1][0][3] == (data[1] if case == 'byte' else value)
    else:
        value = int.from_bytes(data, 'little') << (24 if case == 'partial' else 0)
        assert after[4 if case == 'same' else 3] == (value & 0xffffffff)
        assert after[1] == value >> 32
        if case != 'same':
            assert before[4] == after[4]
    return pcs[:end], address, value


def one(args, directory, elf, syms, isa, case, single):
    arm = isa == 'a32'
    seed = directory/'seed'
    data = b'ABCD' if arm else b'ABCDEFGH'
    if case == 'dynamic':
        data = syms['table'].to_bytes(4, 'little')
    if case == 'partial':
        data = b'A'
    seed.write_bytes(data)
    before, address, value = plain(args.qemu_arm, elf, seed, syms, isa, case, True)
    report = directory/'plugin.json'
    options = f"{args.plugin},tf-arm-branch={report},pc={syms['selected']:#x},isa={isa}"
    with seed.open('rb') as f:
        cmd = [args.qemu_arm, *(['-one-insn-per-tb'] if single else []), '-plugin', options, elf]
        proc = subprocess.run(cmd, stdin=f, capture_output=True, cwd=directory, timeout=30)
    assert proc.returncode == 0 and report.is_file(), (proc.returncode, proc.stderr[-250:])
    raw = json.loads(report.read_bytes())
    outcome = dict(isa=isa, case=case, single=single, status=raw['status'], reason=raw['reason'],
                   steps=raw['steps'], word_stores=raw.get('word_stores', 0),
                   double_loads=raw.get('double_loads', 0), replay=False)
    assert raw['stdin_hex'] == data.hex() and raw['first_pc'] == syms['first']
    if args.baseline or case in REJECT[isa]:
        assert raw['status'] == 'unsupported' and 'candidate_hex' not in raw and not raw.get('solver_checks'), raw
        if not args.baseline and case == 'dynamic':
            assert raw['reason'] == ('input_dependent_store' if arm else 'input_dependent_address'), raw
        return outcome
    offsets = [0] if case == 'partial' else list(range(4, 8)) if case == 'second' else list(range(4))
    assert raw['status'] == 'boundary_witness' and raw['taken'], raw
    assert raw['steps'] == len(before) and raw['branch_pc'] == syms['selected']
    assert raw['observed_next'] == syms['matched'] and raw['fallthrough'] == syms['different']
    assert raw['taint_offsets'] == offsets or (case == 'byte' and raw['taint_offsets'] == [1]), raw
    assert outcome['word_stores'] == (int(arm) + int(case == 'overwrite'))
    assert outcome['double_loads'] == int(not arm)
    events = [r for r in raw['stores' if arm else 'loads'] if r['pc'] == syms['transfer']]
    if case == 'stack':
        # The guest stack may be located differently when instrumentation is active.
        address = events[0]['address']
        assert address % 4 == 0
    position = 0
    for event in events:
        width = event['width']
        assert width in (4, 8) and event['address'] == address + position
        assert event['value'] == (value >> (8*position)) & ((1 << (8*width))-1)
        position += width
    assert position == (4 if arm else 8)
    changed = bytes.fromhex(raw['candidate_hex'])
    assert len(changed) == len(data) and changed != data
    assert all(i in offsets for i, (x, y) in enumerate(zip(data, changed)) if x != y)
    candidate = directory/'candidate'
    candidate.write_bytes(changed)
    after, _, _ = plain(args.qemu_arm, elf, candidate, syms, isa, case, False)
    assert before == after, 'guest path diverged before the selected branch'
    return dict(outcome, replay=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--fixtures', type=Path)
    source.add_argument('--write-fixtures', type=Path)
    parser.add_argument('--qemu-arm', type=Path)
    parser.add_argument('--plugin', type=Path)
    parser.add_argument('--arm-prefix', default='arm-linux-gnueabihf-')
    parser.add_argument('--baseline', action='store_true')
    parser.add_argument('--results', type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error('run without -O')
    if args.write_fixtures:
        build(args.write_fixtures, args.arm_prefix)
        return
    if args.qemu_arm is None or args.plugin is None:
        parser.error('supply --qemu-arm and --plugin')
    args.qemu_arm = args.qemu_arm.resolve(strict=True)
    args.plugin = args.plugin.resolve(strict=True)
    records = []
    with tempfile.TemporaryDirectory(prefix='tf-arm-pair-') as td:
        folder = args.fixtures or Path(td)/'guests'
        if not args.fixtures:
            build(folder,args.arm_prefix)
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
                    except (AssertionError, KeyError, ValueError, IndexError) as ex:
                        raise AssertionError(f"{key} single={single}: {ex}") from ex
    if args.results:
        args.results.write_text(json.dumps(records, indent=2)+'\n')
    print(f"PASS {len(records)} controls, {sum(r['replay'] for r in records)} independent candidate replays, "
          f"{sum(r['status']=='unsupported' for r in records)} expected refusals")


if __name__ == '__main__':
    main()
