#!/usr/bin/env python3
"""Compare A32 and Thumb LDRB memory events and side effects with plain QEMU."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from typing import NamedTuple


DATA = bytes([255, 1])
TABLE = bytes([255, 1, 0])
WRITEBACK = {'post_inc': 1, 'post_dec': -1, 'pre_inc': 1, 'pre_dec': -1}
REJECT = ('input_base', 'input_index', 'signed', 'predicated')
CASES = ('direct', 'alias', 'high', 'indexed', 'negative', 'flags',
         *WRITEBACK, 'post_external', 'fixed', *REJECT)


class Load(NamedTuple):
    dst: int
    base: int
    offset: int = 0
    index: int = -1
    writeback: str = ''
    mnemonic: str = 'ldrb'

    def asm(self):
        addr = f'[r{self.base}'
        if self.writeback == 'post':
            addr += f'], #{self.offset}'
        else:
            if self.index >= 0:
                addr += f', r{self.index}'
            elif self.offset:
                addr += f', #{self.offset}'
            addr += ']!' if self.writeback == 'pre' else ']'
        return f'{self.mnemonic} r{self.dst}, {addr}'


def sequence(isa, case):
    if case in WRITEBACK:
        step = WRITEBACK[case]
        rn = 1 if step == 1 else 6
        # The second load must use the updated base in both addressing modes.
        return [Load(2, rn, step, writeback=case.split('_')[0]), Load(4, rn),
                f'cmp r4, #{DATA[int(step == 1)]}']
    if case in ('input_base', 'input_index'):
        # The concrete index is one. A data-dependent address must still be rejected.
        return [Load(2, 1, 1), *(['add r3, r3, r2', Load(4, 3)] if case == 'input_base'
                                else [Load(4, 3, index=2)]), 'cmp r4, #1']
    if case == 'signed':
        return [Load(2, 1, 1, mnemonic='ldrsb'), 'cmp r2, #1']
    initial = Load(2, 1)
    if case == 'direct':
        return [initial, 'cmp r2, #255']
    if case == 'flags':
        return [initial, 'cmp r2, #255', Load(4, 3)]
    if case == 'predicated':
        return [initial, 'cmp r2, #255', *(['it eq'] if isa == 'thumb' else []),
                Load(4, 3, mnemonic='ldrbeq')]
    if case == 'fixed':
        # Same concrete value. The second load must clear the first load's input label.
        return [initial, Load(2, 3), 'cmp r2, #255']
    if case == 'post_external':
        # Consume both the byte from the original address and its successor.
        return [initial, Load(4, 3, 2, writeback='post'), Load(5, 3),
                'sub r4, r4, r5', 'cmp r2, r4']
    other = {'alias': Load(3, 3), 'high': Load(14, 3),
             'indexed': Load(4, 3, index=5), 'negative': Load(4, 8, -1)}[case]
    return [Load(2, 1, int(case == 'indexed')), other, f'cmp r2, r{other.dst}']


def assembly(isa, case):
    lines = ['.syntax unified', '.arch armv7-a', '.text', '.global _start',
             *(['.thumb', '.thumb_func'] if isa == 'thumb' else ['.arm']),
             '_start:', 'movs r0, #0', 'ldr r1, =buffer', f'movs r2, #{len(DATA)}',
             'ldr r3, =table', 'movs r5, #1', 'ldr r6, =buffer+1', 'ldr r8, =table+1',
             'movs r7, #3', 'svc #0', 'first:']
    for i, insn in enumerate(sequence(isa, case)):
        lines.extend([f'op{i}:', insn.asm() if isinstance(insn, Load) else insn])
    lines.extend(['selected:', 'beq matched', 'different:', 'movs r0, #1', 'movs r7, #1',
                  'svc #0', 'matched:', 'movs r0, #0', 'movs r7, #1', 'svc #0',
                  '.balign 4', '.ltorg', '.section .rodata', 'table:',
                  '.byte ' + ', '.join(map(str, TABLE)), '.data', f'buffer: .space {len(DATA)}',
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
            for case in CASES:
                key = isa + '-' + case
                source = assembly(isa, case)
                elf = folder/(key + '.elf')
                subprocess.run([prefix+'as', '-o', obj, '-'], input=source, check=True, timeout=15)
                subprocess.run([prefix+'ld', '-o', elf, obj], check=True, timeout=15)
                raw = subprocess.check_output([prefix+'nm', elf], text=True, timeout=15)
                syms = {s[2]: int(s[0], 16) for line in raw.splitlines() if len(s := line.split()) == 3}
                names = ['first', 'selected', 'matched', 'different', 'table', 'buffer']
                names.extend(f'op{i}' for i in range(len(sequence(isa, case))))
                records[key] = dict(source=digest(source), elf=digest(elf.read_bytes()),
                                    syms={k: syms[k] for k in names})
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
    assert int(boundary[2]) == int(boundary[3]) == len(data) == len(DATA)
    states = []
    for line in raw[boundary.end():].split(b'Trace 0:')[1:]:
        regs = {int(i): int(v, 16) for i, v in re.findall(rb'\bR(\d\d)=([0-9a-fA-F]+)', line)}
        psr = int(re.search(rb'PSR=([0-9a-fA-F]+)', line)[1], 16)
        assert len(regs) == 16 and bool(psr & 32) == (isa == 'thumb')
        states.append((regs, psr >> 28))
    body = sequence(isa, case)
    pcs = [regs[15] for regs, _ in states]
    assert pcs[:len(body)] == [syms[f'op{i}'] for i in range(len(body))]
    assert pcs[len(body):len(body)+2] == [syms['selected'], syms['matched' if match else 'different']]
    memory = {syms[k]+i: value for k, region in [('buffer', data), ('table', TABLE)]
              for i, value in enumerate(region)}
    events = []
    for i, insn in enumerate(body):
        if not isinstance(insn, Load):
            continue
        before, flags = states[i]
        after, updated_flags = states[i+1]
        advance = insn.offset if insn.index < 0 else before[insn.index]
        updated = (before[insn.base] + advance) & 0xffffffff
        address = before[insn.base] if insn.writeback == 'post' else updated
        value = memory[address]
        expected = dict(before)
        if insn.writeback:
            expected[insn.base] = updated
        expected[insn.dst] = value
        expected[15] = pcs[i+1]
        widths = (4,) if isa == 'a32' or insn.writeback else (2, 4)
        assert after[15] - before[15] in widths
        assert expected == after and updated_flags == flags, (i, insn, before, after)
        events.append((before[15], address, value))
    return pcs[:len(body)+1], events


def one(args, directory, elf, syms, isa, case, single):
    seed = directory/'seed'
    seed.write_bytes(DATA)
    before, events = plain(args.qemu_arm, elf, seed, syms, isa, case, True)
    report = directory/'plugin.json'
    options = f"{args.plugin},tf-arm-branch={report},pc={syms['selected']:#x},isa={isa}"
    with seed.open('rb') as f:
        cmd = [args.qemu_arm, *(['-one-insn-per-tb'] if single else []), '-plugin', options, elf]
        proc = subprocess.run(cmd, stdin=f, capture_output=True, cwd=directory, timeout=30)
    assert proc.returncode == 0 and report.is_file(), (proc.returncode, proc.stderr[-250:])
    raw = json.loads(report.read_bytes())
    outcome = dict(isa=isa, case=case, single=single, status=raw['status'], reason=raw['reason'],
                   steps=raw['steps'], replay=False, loads=len(events))
    assert raw['stdin_hex'] == DATA.hex() and raw['stdin_address'] == syms['buffer'], raw
    assert raw['first_pc'] == syms['first'] and raw['last_pc'] == syms['selected']
    assert raw['steps'] == len(before), raw
    assert [(x['pc'], x['address'], x['value']) for x in raw['loads']] == events, raw
    if (args.pre_ldrb and case != 'direct') or case in REJECT:
        assert raw['status'] == 'unsupported' and 'candidate_hex' not in raw, raw
        if case in ('input_index', 'input_base'):
            assert raw['reason'] == 'input_dependent_address', raw
        return outcome
    assert raw['branch_pc'] == syms['selected'] and raw['taken'], raw
    assert raw['observed_next'] == syms['matched'] == raw['target'] and raw['fallthrough'] == syms['different']
    if case == 'fixed':
        assert raw['status'] == 'no_input_dependency' and raw['reason'] == 'fixed_condition', raw
        assert raw['taint_offsets'] == [] and 'candidate_hex' not in raw
        return outcome
    pos = int(case in ('pre_inc', 'post_inc', 'indexed'))
    assert raw['status'] == 'boundary_witness' and raw['taint_offsets'] == [pos], raw
    changed = bytes.fromhex(raw['candidate_hex'])
    assert len(changed) == len(DATA) and [i for i in range(len(DATA)) if DATA[i] != changed[i]] == [pos]
    candidate = directory/'candidate'
    candidate.write_bytes(changed)
    after, _ = plain(args.qemu_arm, elf, candidate, syms, isa, case, False)
    assert before == after
    return dict(outcome, replay=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--fixtures', type=Path)
    source.add_argument('--write-fixtures', type=Path)
    parser.add_argument('--qemu-arm', type=Path)
    parser.add_argument('--plugin', type=Path)
    parser.add_argument('--arm-prefix', default='arm-linux-gnueabihf-')
    parser.add_argument('--pre-ldrb', action='store_true')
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
    with tempfile.TemporaryDirectory(prefix='tf-arm-ldrb-') as td:
        folder = args.fixtures or Path(td)/'guests'
        if not args.fixtures:
            build(folder, args.arm_prefix)
        index = json.loads((folder/'index.json').read_text())
        assert len(index) == len(CASES)*2
        for isa in ('a32', 'thumb'):
            for case in CASES:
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
