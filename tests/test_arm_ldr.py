#!/usr/bin/env python3
"""Check ordinary ARM32 word loads against QEMU register traces and an independent replay."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile


ACCEPT = ('direct', 'immediate', 'high', 'same', 'negative', 'stack', 'flags', 'word', 'partial', 'literal')
REJECT = ('unaligned', 'indexed', 'writeback', 'predicated', 'dynamic')
CASES = [(isa, case) for isa in ('a32', 'thumb') for case in ACCEPT + REJECT]


def assembly(isa, case):
    thumb = isa == 'thumb'
    dest = {'same': 4, 'high': 8}.get(case, 2)
    base = 'r5' if isa == 'a32' and case == 'immediate' else 'r4'
    setup = [f"ldr {base}, =table{' + 16' if case == 'negative' else ''}"]
    if case == 'indexed':
        setup.append('movs r5, #8')
    if case == 'stack':
        setup += ['movs r6, #65', 'push {r6}']
    if case in ('word', 'partial'):
        setup += ['ldr r6, =' + ('0x44434241' if case == 'word' else '0x44334111')]
    setup += ['movs r0, #0', 'ldr r1, =buffer' + ('+1' if case == 'partial' else ''),
              'movs r2, #' + str({'word': 8, 'dynamic': 4}.get(case, 1)), 'movs r7, #3', 'svc #0']
    mem = {'negative': '[r4, #-8]', 'stack': '[sp]', 'word': '[r1, #4]', 'partial': '[r4]',
           'unaligned': '[r4, #9]', 'indexed': '[r4, r5]', 'writeback': '[r4, #8]!',
           'literal': 'literal'}.get(case, f'[{base}, #8]')
    body = []
    if case in ('flags', 'predicated', 'unaligned', 'direct'):
        body += ['ldrb r3, [r1]', 'cmp r3, #65']
    if case == 'predicated' and thumb:
        body.append('it eq')
    if case == 'dynamic':
        body += ['address:', 'ldr r4, [r1]']
    body += ['load:']
    if case != 'direct':
        op = 'ldreq' if case == 'predicated' else 'ldr'
        body += [f'{op} r{dest}, {mem}']
    if case in ('word', 'partial'):
        body += ['cmp r2, r6']
    elif case == 'dynamic':
        body += ['cmp r2, #65']
    elif case not in ('direct', 'flags', 'predicated', 'unaligned'):
        body += ['ldrb r3, [r1]', f'cmp r3, r{dest}']
    return '\n'.join(['.syntax unified', '.arch armv7-a', '.text', '.global _start',
                      '.thumb\n.thumb_func' if thumb else '.arm', '_start:', *setup, 'first:', *body,
                      'selected:', 'beq matched', 'different:', 'movs r0, #1', 'movs r7, #1', 'svc #0',
                      'matched:', 'movs r0, #0', 'movs r7, #1', 'svc #0', '.balign 4', 'literal: .word 65',
                      '.ltorg', '.data', '.balign 16', 'table:', 'buffer: .word 0x44330011, 0, 65, 0, 0',
                      '.section .note.GNU-stack,"",%progbits', ''])


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def build(folder, prefix):
    folder.mkdir(parents=True, exist_ok=True)
    records = {}
    with tempfile.TemporaryDirectory() as td:
        obj = Path(td)/'guest.o'
        for isa, case in CASES:
            key = isa + '-' + case
            text = assembly(isa, case).encode()
            elf = folder/(key + '.elf')
            subprocess.run([prefix+'as', '-o', obj, '-'], input=text, check=True, timeout=15)
            subprocess.run([prefix+'ld', '-o', elf, obj], check=True, timeout=15)
            raw = subprocess.check_output([prefix+'nm', elf], text=True, timeout=15)
            syms = {s[2]: int(s[0], 16) for line in raw.splitlines() if len(s := line.split()) == 3}
            required = ['first', 'load', 'selected', 'matched', 'different', 'literal', 'table', 'buffer']
            if case == 'dynamic':
                required.append('address')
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
    words = []
    if case != 'direct':
        pc = syms['load']
        i = pcs.index(pc)
        before, psr = states[i]
        after, next_psr = states[i+1]
        assert psr >> 28 == next_psr >> 28
        assert bool(psr & 32) == bool(next_psr & 32) == (isa == 'thumb')
        assert after[13] == before[13]
        dest = {'same': 4, 'high': 8}.get(case, 2)
        address, value = syms['table']+8, 65
        if case == 'word':
            address, value = syms['buffer']+4, int.from_bytes(data[4:], 'little')
        elif case == 'partial':
            address, value = syms['buffer'], 0x44330011 | data[0] << 8
        elif case == 'stack':
            address = before[13]
        elif case == 'literal':
            address = syms['literal']
        elif case == 'unaligned':
            address, value = syms['table']+9, 0
        elif case == 'dynamic':
            assert before[4] == syms['table']
            words.append((syms['address'], syms['buffer'], before[4]))
        assert after[dest] == value, (after[dest], value)
        if case != 'literal':
            base = {'stack': 13, 'word': 1}.get(case, 5 if case == 'immediate' and isa == 'a32' else 4)
            offset = {'stack': 0, 'word': 4, 'partial': 0, 'unaligned': 9,
                      'indexed': before[5], 'negative': -8}.get(case, 8)
            assert before[base] + offset == address
            if dest != base and case != 'writeback':
                assert before[base] == after[base]
        if case == 'writeback':
            assert after[4] == before[4]+8
        words.append((pc, address, value))
    return pcs[:end], words


def one(args, directory, elf, syms, isa, case, single, records):
    seed = directory/'seed'
    data = {'word': b'pad!ABCD', 'dynamic': syms['table'].to_bytes(4, 'little')}.get(case, b'A')
    seed.write_bytes(data)
    before, words = plain(args.qemu_arm, elf, seed, syms, isa, case, True)
    report = directory/'plugin.json'
    options = f"{args.plugin},tf-arm-branch={report},pc={syms['selected']:#x},isa={isa}"
    with seed.open('rb') as f:
        cmd = [args.qemu_arm, *(['-one-insn-per-tb'] if single else []), '-plugin', options, elf]
        proc = subprocess.run(cmd, stdin=f, capture_output=True, cwd=directory, timeout=30)
    assert proc.returncode == 0 and report.is_file(), (proc.returncode, proc.stderr[-250:])
    raw = json.loads(report.read_bytes())
    outcome = dict(isa=isa, case=case, single=single, status=raw['status'], reason=raw['reason'],
                   steps=raw['steps'], word_loads=raw.get('word_loads', 0), replay=False)
    records.append(outcome)
    assert raw['stdin_hex'] == data.hex() and raw['first_pc'] == syms['first']
    if ((args.baseline and case != 'direct') or (args.pre_literal and case == 'literal') or
            case in REJECT):
        assert raw['status'] == 'unsupported' and 'candidate_hex' not in raw and not raw.get('solver_checks'), raw
        reasons = ('unsupported_memory_access',)
        if not args.baseline:
            if case == 'dynamic':
                reasons = ('input_dependent_address',)
            elif case == 'unaligned':
                reasons = ('word_load_range',)
            elif case == 'predicated' and isa == 'thumb':
                # QEMU may only expose the IT state when the model decodes the trace.
                reasons = ('predicated_word_load', 'unsupported_it_slot')
        assert raw['reason'] in reasons, raw
        return
    offsets = [4, 5, 6, 7] if case == 'word' else [0]
    assert raw['status'] == 'boundary_witness' and raw['taken'] and raw['taint_offsets'] == offsets, raw
    assert raw['steps'] == len(before) and raw['branch_pc'] == syms['selected']
    assert raw['observed_next'] == syms['matched'] and raw['fallthrough'] == syms['different']
    loads = [(r['pc'], r['address'], r['value']) for r in raw['loads'] if r.get('width') == 4]
    assert outcome['word_loads'] == len(words) == len(loads), raw
    assert raw.get('literal_loads', 0) == int(case == 'literal'), raw
    if case == 'stack':
        # The guest stack may be located differently when instrumentation is active.
        assert loads[0][1] % 4 == 0 and loads[0][::2] == words[0][::2]
    else:
        assert loads == words, (loads, words)
    candidate = directory/'candidate'
    changed = bytes.fromhex(raw['candidate_hex'])
    assert len(changed) == len(data) and changed != data
    assert all(i in offsets for i, (x, y) in enumerate(zip(data, changed)) if x != y)
    candidate.write_bytes(changed)
    after, _ = plain(args.qemu_arm, elf, candidate, syms, isa, case, False)
    assert before == after, 'guest path diverged before the selected branch'
    outcome['replay'] = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--fixtures', type=Path)
    source.add_argument('--write-fixtures', type=Path)
    parser.add_argument('--qemu-arm', type=Path)
    parser.add_argument('--plugin', type=Path)
    parser.add_argument('--arm-prefix', default='arm-linux-gnueabihf-')
    profile = parser.add_mutually_exclusive_group()
    profile.add_argument('--baseline', action='store_true', help='check the unmodified pre-LDR baseline')
    profile.add_argument('--pre-literal', action='store_true', help='check register-base LDR only')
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
    with tempfile.TemporaryDirectory(prefix='tf-arm-ldr-') as td:
        folder = args.fixtures or Path(td)/'guests'
        if not args.fixtures:
            build(folder,args.arm_prefix)
        index = json.loads((folder/'index.json').read_text())
        assert len(index) == len(CASES)
        for isa, case in CASES:
            key = isa+'-'+case
            meta = index[key]
            assert meta['source'] == digest(assembly(isa,case).encode())
            payload = (folder/(key+'.elf')).read_bytes()
            assert meta['elf'] == digest(payload)
            elf = Path(td)/'guest'
            elf.write_bytes(payload)
            elf.chmod(0o700)
            for single in (False, True):
                with tempfile.TemporaryDirectory(dir=td) as work:
                    try:
                        one(args, Path(work), elf, meta['syms'], isa, case, single, records)
                    except (AssertionError, KeyError, ValueError, IndexError) as ex:
                        raise AssertionError(f"{key} single={single}: {ex}") from ex
    if args.results:
        args.results.write_text(json.dumps(records, indent=2)+'\n')
    print(f"PASS {len(records)} controls, {sum(r['replay'] for r in records)} independent candidate replays, "
          f"{sum(r['status']=='unsupported' for r in records)} expected refusals")


if __name__ == '__main__':
    main()
