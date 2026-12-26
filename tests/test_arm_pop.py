#!/usr/bin/env python3
"""Compare A32/Thumb POP handling with ordinary QEMU instruction and register traces.

Use --fixtures DIR for the prebuilt test guests. Omit it to assemble them locally,
or use --write-fixtures DIR once to package the same small, fixed programs.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile


COMMON = ('direct', 'return', 'chained', 'flags', 'linear', 'single', 'overlap', 'switch')
CASES = [(isa, case) for isa in ('a32', 'thumb') for case in COMMON] + [('thumb', 'wide')]
NEGATIVE = ('overlap', 'switch')
SAVED = {4: 17, 5: 34, 6: 51, 7: 65}


def lists(isa, case):
    if case == 'direct':
        return []
    if case == 'linear':
        return [(4, 7)]
    if case == 'single':
        return [(7,)]
    if case == 'chained':
        return [(4, 5), (7, 15)]
    if case == 'overlap':
        return [(4, 7, 15)]
    if case == 'wide' or (isa == 'a32' and case == 'return'):
        return [(4, 5, 6, 7, 15)]
    return [(7, 15)]


def assembly(isa, case):
    pops = lists(isa, case)
    with_return = any(15 in group for group in pops)
    caller_thumb = (isa == 'thumb') != (case == 'switch')

    def mode(thumb):
        return '.thumb\n.thumb_func' if thumb else '.arm'

    def regs(group, saving=False):
        names = ['lr' if saving else 'pc'] if 15 in group else []
        return '{' + ','.join([f'r{r}' for r in group if r != 15] + names) + '}'

    def read_body():
        result = []
        for group in reversed(pops):
            result.append('push ' + regs(group, True))
        if isa == 'a32' and case == 'return':
            result.append('sub sp, sp, #20')
        result += ['movs r0, #0', 'mov r1, sp' if case == 'overlap' else 'ldr r1, =buffer',
                   'movs r2, #1', 'movs r7, #3', 'svc #0', 'first:']
        if isa == 'a32' and case == 'return':
            result.append('add sp, sp, #20')
        if case == 'flags':
            result += ['ldrb r2, [r1]', 'cmp r2, #65']
        for i, group in enumerate(pops):
            result.extend([f'restore{i}:', ('pop.w ' if case == 'wide' else 'pop ') + regs(group)])
        return result

    lines = ['.syntax unified', '.arch armv7-a', '.text', '.global _start',
             mode(caller_thumb), '_start:']
    lines.extend(f'movs r{reg}, #{value}' for reg, value in SAVED.items())
    if with_return:
        lines.append('blx reader' if case == 'switch' else 'bl reader')
    else:
        lines.extend(read_body())
    lines.append('after:')
    if case != 'flags':
        lines += ['ldrb r2, [r1]', 'cmp r2, #65' if case == 'direct' else 'cmp r2, r7']
    lines += ['selected:', 'beq matched', 'different:', 'movs r0, #1', 'movs r7, #1', 'svc #0',
              'matched:', 'movs r0, #0', 'movs r7, #1', 'svc #0']
    if with_return:
        lines += ['.balign 4', '.type reader, %function', mode(isa == 'thumb'), 'reader:']
        lines.extend(read_body())
    lines += ['.ltorg', '.bss', '.balign 16', 'buffer: .space 16',
              '.section .note.GNU-stack,"",%progbits', '']
    return '\n'.join(lines)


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
            required = ['first', 'after', 'selected', 'matched', 'different', 'buffer']
            required += [f'restore{i}' for i in range(len(lists(isa, case)))]
            records[key] = dict(source=digest(text), elf=digest(elf.read_bytes()),
                                syms={k: syms[k] for k in required})
    (folder/'index.json').write_text(json.dumps(records, indent=2, sort_keys=True)+'\n')


def plain(qemu, elf, src, syms, isa, case):
    """Read the actual post-read path and the register state after every POP."""
    log = src.with_suffix('.log')
    with src.open('rb') as f:
        p = subprocess.run([qemu, '-one-insn-per-tb', '-d', 'exec,cpu,nochain,strace', '-D', log, elf],
                           stdin=f, cwd=src.parent, capture_output=True, timeout=30)
    byte, = src.read_bytes()
    assert p.returncode == int(byte != 65), (p.returncode, p.stderr[-250:])
    raw = log.read_bytes()
    boundary = re.search(rb'\bread\(0,0x[0-9a-fA-F]+,1\)\s+=\s+1\b', raw)
    assert boundary, 'missing read'
    states = []
    for line in raw[boundary.end():].split(b'Trace 0:')[1:]:
        regs = {int(i):int(v,16) for i,v in re.findall(rb'\bR(\d\d)=([0-9a-fA-F]+)', line)}
        flags = int(re.search(rb'PSR=([0-9a-fA-F]+)', line)[1], 16)
        states.append((regs, flags))
    pcs = [r[15] for r,_ in states]
    assert pcs[0] == syms['first'] and pcs.count(syms['selected']) == 1
    end = pcs.index(syms['selected'])+1
    assert pcs[end] == syms['matched' if byte == 65 else 'different']
    words = []
    for i, group in enumerate(lists(isa, case)):
        pc = syms[f'restore{i}']
        index = pcs.index(pc)
        before, psr = states[index]
        after, next_psr = states[index+1]
        assert after[13] == before[13] + 4*len(group)
        assert psr >> 28 == next_psr >> 28
        assert bool(psr & 32) == (isa == 'thumb')
        assert bool(next_psr & 32) == ((isa == 'thumb') != (case == 'switch'))
        for offset, reg in enumerate(group):
            expected = syms['after'] if reg == 15 else SAVED[reg]
            if case == 'overlap' and reg == 4:
                expected = byte
            assert after[reg] == expected, (reg, after[reg], expected)
            words.append((pc, before[13]+offset*4, expected | int(reg == 15 and bool(next_psr & 32))))
    return pcs[:end], words


def one(args, directory, elf, syms, isa, case, single, records):
    seed = directory/'seed'
    seed.write_bytes(b'A')
    before, words = plain(args.qemu_arm, elf, seed, syms, isa, case)
    report = directory/'plugin.json'
    options = f"{args.plugin},tf-arm-branch={report},pc={syms['selected']:#x},isa={isa}"
    with seed.open('rb') as f:
        cmd = [args.qemu_arm, *(['-one-insn-per-tb'] if single else []), '-plugin', options, elf]
        proc = subprocess.run(cmd, stdin=f, capture_output=True, cwd=directory, timeout=30)
    assert proc.returncode == 0 and report.is_file(), (proc.returncode, proc.stderr[-250:])
    raw = json.loads(report.read_bytes())
    outcome = dict(isa=isa, case=case, single=single, status=raw['status'], reason=raw['reason'],
                   steps=raw['steps'], plain_words=len(words), replay=False)
    records.append(outcome)
    assert raw['stdin_hex'] == '41' and raw['first_pc'] == syms['first']
    if args.baseline and case != 'direct':
        assert raw['status'] == 'unsupported' and raw['reason'] == 'unsupported_memory_access'
        assert 'candidate_hex' not in raw
        return
    if case in NEGATIVE:
        reason = ('stack_pop_overlaps_stdin' if case == 'overlap' else 'requires_little_endian_'+isa)
        assert raw['status'] == 'unsupported' and raw['reason'] == reason, raw
        assert 'candidate_hex' not in raw and not raw.get('solver_checks')
        return
    assert raw['status']=='boundary_witness' and raw['taken'] and raw['taint_offsets']==[0], raw
    assert raw['steps'] == len(before) and raw['branch_pc'] == syms['selected']
    assert raw['observed_next'] == syms['matched'] and raw['fallthrough'] == syms['different']
    assert raw.get('stack_pops', 0) == len(lists(isa, case)), raw
    # Compare stack offsets, since plain and instrumented guest stacks may be relocated.
    loads = [(r['pc'],r['address'],r['value']) for r in raw['loads'] if r.get('width') == 4]
    def relative(items):
        return [(pc, addr-items[0][1], value) for pc, addr, value in items]
    assert relative(loads)==relative(words), (loads,words)
    candidate = directory/'candidate'
    candidate.write_bytes(bytes.fromhex(raw['candidate_hex']))
    assert candidate.read_bytes() != seed.read_bytes()
    after, _ = plain(args.qemu_arm, elf, candidate, syms, isa, case)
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
    parser.add_argument('--baseline', action='store_true', help='check the unmodified pre-POP baseline')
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
    with tempfile.TemporaryDirectory(prefix='tf-arm-pop-') as td:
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
