#!/usr/bin/env python3
"""Compare A32 and Thumb literal loads and PUSH with one-instruction QEMU traces."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile


LITERALS = ('literal_forward', 'literal_back', 'literal_high', 'literal_pointer', 'literal_flags')
PUSHES = ('push_single', 'push_wide', 'push_multi', 'push_high', 'push_flags', 'push_spill', 'push_byte',
          'push_pop', 'push_chain')
ACCEPT = LITERALS + PUSHES + ('combined',)
REJECT = ('literal_unaligned', 'literal_predicated', 'push_predicated', 'push_overlap', 'push_other_base')
CASES = [(isa, case) for isa in ('a32', 'thumb') for case in ACCEPT + REJECT]


def groups(case):
    if case.startswith('literal_'):
        return ()
    return {
        'push_single': ((4,),), 'push_wide': ((11,),), 'push_multi': ((4, 5, 6, 14),), 'push_high': ((4, 8, 11, 14),),
        'push_spill': ((4, 5, 6, 14),), 'push_byte': ((4, 5, 6, 14),), 'push_pop': ((4, 7, 14),),
        'push_chain': ((4, 14), (5, 6)), 'combined': ((3, 5, 14),),
    }.get(case, ((4, 14),))


def assembly(isa, case):
    thumb = isa == 'thumb'
    wide = '.w' if thumb and case in ('literal_back', 'literal_high', 'literal_unaligned') else ''
    span = 4 if case in ('push_spill', 'push_byte') else 1
    setup = ['movs r4, #65', 'movs r5, #53', 'ldr r6, =0x44434241', 'mov r8, #33',
             'mov r11, #65', 'mov lr, #83', 'movs r0, #0', 'ldr r1, =buffer']
    if case == 'push_overlap':
        setup += ['mov r1, sp', 'sub r1, r1, #8']
    if case == 'push_other_base':
        setup += ['mov r6, sp']
    setup += [f'movs r2, #{span}', 'movs r7, #3', '.balign 4']
    # Force T1 loads at both halfword alignments, independent of setup width.
    if thumb and case == 'literal_pointer':
        setup += ['nop']
    setup += ['svc #0']
    preserve = case.endswith(('_flags', '_predicated')) or case in REJECT
    body = []
    if preserve:
        body += ['ldrb r2, [r1]', 'cmp r2, #65']
    if case.endswith('_predicated') and thumb:
        body += ['it eq']
    if case.startswith('literal_') or case == 'combined':
        target = {'literal_back': 'earlier', 'literal_pointer': 'pointer',
                  'literal_unaligned': 'odd'}.get(case, 'literal')
        dest = 'r10' if case == 'literal_high' else 'r3'
        condition = 'eq' if case == 'literal_predicated' else ''
        body += ['load:', f'ldr{condition}{wide} {dest}, {target}']
        if case == 'literal_pointer':
            body += ['ldrb r2, [r3]', 'cmp r2, #65']
        elif case != 'combined' and not preserve:
            body += ['ldrb r2, [r1]', f'cmp r2, {dest}']
    if case in ('push_spill', 'push_byte'):
        body += ['ldr r5, [r1]']
    if case == 'push_pop':
        body += ['ldrb r4, [r1]']
    for i, group in enumerate(groups(case)):
        op = {'push_predicated': 'pusheq', 'push_other_base': 'stmdb r6!,'}.get(case, 'push')
        if case == 'push_wide' and thumb:
            op = 'push.w'
        names = ', '.join('lr' if n == 14 else f'r{n}' for n in group)
        body += [f'save{i}:', op + ' {' + names + '}']
    if groups(case) and not preserve:
        if case == 'push_pop':
            body += ['reload:', 'pop {r2, r5, r7}', 'cmp r2, #65']
        elif case == 'push_spill':
            body += ['reload:', 'ldr r3, [sp, #4]', 'cmp r3, r6']
        elif case == 'push_byte':
            body += ['reload:', 'ldrb r3, [sp, #5]', 'cmp r3, #66']
        else:
            offset = 8 if case in ('push_chain', 'push_high') else 0
            body += ['reload:', f'ldr r3, [sp, #{offset}]', 'ldrb r2, [r1]', 'cmp r2, r3']
    return '\n'.join(['.syntax unified', '.arch armv7-a', '.text', '.global _start',
                      '.balign 4', 'earlier: .word 65', '.thumb\n.thumb_func' if thumb else '.arm',
                      '_start:', *setup, 'first:', *body, 'selected:', 'beq matched',
                      'different:', 'movs r0, #1', 'movs r7, #1', 'svc #0',
                      'matched:', 'movs r0, #0', 'movs r7, #1', 'svc #0',
                      '.balign 4', 'literal: .word 65', 'pointer: .word buffer', '.byte 0xab',
                      'odd: .word 65', '.balign 4', '.ltorg', '.data', '.balign 16', 'buffer: .space 8',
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
            required = ['first', 'selected', 'matched', 'different', 'buffer']
            if case.startswith('literal_') or case == 'combined':
                required += ['load', 'literal', 'earlier', 'pointer', 'odd']
            required += [f'save{i}' for i in range(len(groups(case)))]
            if groups(case) and case in ACCEPT and case != 'push_flags':
                required.append('reload')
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
    thumb = isa == 'thumb'

    def transfer(pc):
        i = pcs.index(pc)
        before, psr = states[i]
        after, next_psr = states[i+1]
        assert psr >> 28 == next_psr >> 28
        assert bool(psr & 32) == bool(next_psr & 32) == thumb
        width = after[15] - before[15]
        assert width in ((2, 4) if thumb else (4,))
        return before, after, width

    loads, stores = [], []
    if 'load' in syms:
        pc = syms['load']
        before, after, size = transfer(pc)
        if thumb and case in ('literal_pointer', 'literal_forward'):
            assert pc % 4 == (0 if case == 'literal_pointer' else 2) and size == 2
        if case in ('literal_back', 'literal_high'):
            assert size == 4
        target = {'literal_back': 'earlier', 'literal_pointer': 'pointer',
                  'literal_unaligned': 'odd'}.get(case, 'literal')
        addr = syms[target]
        assert (addr < pc) == (case == 'literal_back')
        assert (addr % 4 != 0) == (case == 'literal_unaligned')
        value = syms['buffer'] if case == 'literal_pointer' else 65
        dest = 10 if case == 'literal_high' else 3
        assert after[dest] == value
        assert all(before[r] == after[r] for r in range(15) if r != dest)
        loads.append((pc, addr, value))
    for j, regs in enumerate(groups(case)):
        pc = syms[f'save{j}']
        before, after, size = transfer(pc)
        if case == 'push_wide':
            assert size == 4
        if thumb and case == 'push_single':
            assert size == 2
        base = 6 if case == 'push_other_base' else 13
        assert before[base] - after[base] == 4 * len(regs)
        assert all(before[r] == after[r] for r in range(15) if r != base)
        if case == 'push_overlap':
            assert after[base] == before[1]
        stores.extend((pc, after[base] + 4*i, before[r]) for i, r in enumerate(regs))
    if 'reload' in syms:
        before, after, _ = transfer(syms['reload'])
        if case == 'push_pop':
            assert after[13] == before[13] + 12
            assert [after[r] for r in (2, 5, 7)] == [value for _, _, value in stores]
        else:
            expected = (data[1] if case == 'push_byte' else int.from_bytes(data, 'little')
                        if case == 'push_spill' else 65)
            assert after[13] == before[13] and after[3] == expected
    return pcs[:end], loads, stores


def one(args, directory, elf, syms, isa, case, single):
    seed = directory/'seed'
    data = b'ABCD' if case in ('push_spill', 'push_byte') else b'A'
    seed.write_bytes(data)
    before, loads, stores = plain(args.qemu_arm, elf, seed, syms, isa, case, True)
    report = directory/'plugin.json'
    options = f"{args.plugin},tf-arm-branch={report},pc={syms['selected']:#x},isa={isa}"
    with seed.open('rb') as f:
        cmd = [args.qemu_arm, *(['-one-insn-per-tb'] if single else []), '-plugin', options, elf]
        proc = subprocess.run(cmd, stdin=f, capture_output=True, cwd=directory, timeout=30)
    assert proc.returncode == 0 and report.is_file(), (proc.returncode, proc.stderr[-250:])
    raw = json.loads(report.read_bytes())
    outcome = dict(isa=isa, case=case, single=single, status=raw['status'], reason=raw['reason'],
                   steps=raw['steps'], word_loads=raw.get('word_loads', 0),
                   literal_loads=raw.get('literal_loads', 0), stack_pushes=raw.get('stack_pushes', 0),
                   stack_pops=raw.get('stack_pops', 0), replay=False)
    assert raw['stdin_hex'] == data.hex() and raw['first_pc'] == syms['first']
    if args.baseline or case in REJECT:
        assert raw['status'] == 'unsupported' and 'candidate_hex' not in raw and not raw.get('solver_checks'), raw
        return outcome
    assert raw['status'] == 'boundary_witness' and raw['taken'], raw
    assert raw['steps'] == len(before) and raw['branch_pc'] == syms['selected']
    assert raw['observed_next'] == syms['matched'] and raw['fallthrough'] == syms['different']
    assert outcome['literal_loads'] == len(loads)
    assert outcome['stack_pushes'] == len(groups(case))
    assert outcome['stack_pops'] == int(case == 'push_pop')
    assert outcome['word_loads'] == len(loads) + int('reload' in syms and case not in ('push_pop', 'push_byte')) + int(len(data) == 4)
    if loads:
        assert [(e['pc'], e['address'], e['value']) for e in raw['loads']
                if e['pc'] == syms['load'] and e.get('width') == 4] == loads
    if stores:
        # Stack positions may differ between the ordinary and instrumented guests.
        def relative(words):
            return [(pc, address-words[0][1], value) for pc, address, value in words]
        seen = [(e['pc'], e['address'], e['value']) for e in raw['stores']]
        assert all(e['width'] == 4 and e['address'] % 4 == 0 for e in raw['stores'])
        assert relative(seen) == relative(stores), (seen, stores)
        if 'reload' in syms:
            addr = min(e[1] for e in seen)
            offset = {'push_high': 8, 'push_chain': 8, 'push_spill': 4, 'push_byte': 5}.get(case, 0)
            addresses = [e['address'] for e in raw['loads'] if e['pc'] == syms['reload']]
            assert addresses == ([addr, addr+4, addr+8] if case == 'push_pop' else [addr+offset])
    offsets = list(range(len(data)))
    assert raw['taint_offsets'] == offsets or (case == 'push_byte' and raw['taint_offsets'] == [1]), raw
    changed = bytes.fromhex(raw['candidate_hex'])
    assert len(changed) == len(data) and changed != data
    assert all(i in raw['taint_offsets'] for i, (x, y) in enumerate(zip(data, changed)) if x != y)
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
    with tempfile.TemporaryDirectory(prefix='tf-arm-push-') as td:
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
