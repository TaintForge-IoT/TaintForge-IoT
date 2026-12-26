#!/usr/bin/env python3
"""Check direct BL and Thumb MOVS T1 against single-step QEMU register traces."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile


CALLS = ('bl_forward', 'bl_backward', 'bl_lr', 'bl_next', 'bl_return', 'bl_nested')
REJECT_CALLS = ('bl_predicated', 'blx_register')
# Register and imm8 for each MOVS T1 in execution order.
WRITES = {
    'movs_zero': [(0, 0)], 'movs_ff': [(7, 255)], 'movs_overwrite': [(2, 5)],
    'movs_bl': [(1, 58), (2, 8)], 'movs_eq': [(4, 0)], 'movs_ne': [(4, 5)],
    'movs_mi': [(4, 255)], 'movs_pl': [(4, 255)], 'movs_cv': [(4, 0)],
    'movs_hi': [(4, 7)],
}
FIXED = {'movs_eq': 'eq', 'movs_ne': 'ne', 'movs_mi': 'mi', 'movs_pl': 'pl', 'movs_cv': 'eq'}
REJECT = REJECT_CALLS + ('movs_hi', 'movs_wide', 'movs_register')
CASES = ([(isa, case) for isa in ('a32', 'thumb') for case in CALLS + REJECT_CALLS] +
         [('thumb', case) for case in (*WRITES, 'movs_wide', 'movs_register')])


def seed_bytes(case):
    return {'movs_zero': b'\0', 'movs_ff': b'\xff', 'movs_overwrite': b'A\x05',
            'movs_bl': b':'}.get(case, b'A')


def assembly(isa, case):
    thumb = isa == 'thumb'
    tag = int(thumb)
    init = ['movs r0, #0', 'ldr r1, =buffer', f'movs r2, #{len(seed_bytes(case))}', 'movs r7, #3']
    if case in ('bl_lr', 'bl_next'):
        init += [f'ldr r5, =ret+{tag}-65']
    if case == 'blx_register':
        init += [f'ldr r6, =callee+{tag}']
    if case == 'movs_cv':
        init += ['ldr r5, =0x80000000']
    init += ['.balign 4']
    if thumb and case == 'bl_backward':
        init += ['nop']
    init += ['svc #0', 'first:']
    body = ['ldrb r2, [r1]', 'cmp r2, #65']
    early, tail = [], []
    if case in CALLS + REJECT_CALLS:
        if case in ('bl_lr', 'bl_next'):
            # Replace an input-derived LR. The result must be exactly 65,
            # including the return-state bit, regardless of the input.
            body += ['mov lr, r2']
        if case == 'bl_predicated' and thumb:
            body += ['it eq']
        op = {'bl_predicated': 'bleq callee', 'blx_register': 'blx r6'}.get(case, 'bl callee')
        body += ['call:', op, 'ret:']
        if case in ('bl_return', 'bl_nested'):
            tail = ['callee:', 'push {r4, lr}']
            if case == 'bl_nested':
                tail += ['call2:', 'bl callee2', 'ret2:']
            tail += ['pop {r4, pc}']
            if case == 'bl_nested':
                tail += ['callee2:', 'push {r4, lr}', 'pop {r4, pc}']
        else:
            if case != 'bl_next':
                body += ['nop', 'nop']
            if case == 'bl_backward':
                early = ['callee:', 'b selected']
            else:
                body += ['callee:']
            if case in ('bl_lr', 'bl_next'):
                body += ['sub r5, lr, r5', 'cmp r2, r5']
    elif case == 'movs_wide':
        body += ['movs.w r3, #65', 'cmp r2, r3']
    elif case == 'movs_register':
        body += ['movs r3, r2', 'cmp r3, #65']
    else:
        if case == 'movs_bl':
            body = ['mov r0, r1']
        if case == 'movs_eq':
            body[-1] = 'cmp r2, #66'
        if case == 'movs_cv':
            body[-1] = 'cmp r5, #1'
        for i, (rd, imm) in enumerate(WRITES[case]):
            body += [f'put{i}:', f'movs r{rd}, #{imm}']
        if case == 'movs_bl':
            body += ['call:', 'bl callee', 'ret:', 'nop', 'callee:', 'ldrb r3, [r0]', 'cmp r3, r1']
        elif case == 'movs_overwrite':
            body += ['ldrb r3, [r1, #1]', 'cmp r3, r2']
        elif case in ('movs_zero', 'movs_ff'):
            body += [f'cmp r2, r{WRITES[case][0][0]}']
    cc = 'hi' if case == 'movs_hi' else FIXED.get(case, 'eq')
    return '\n'.join(['.syntax unified', '.arch armv7-a', '.text', '.global _start',
                      '.thumb' if thumb else '.arm', *early, '.thumb_func' if thumb else '',
                      '_start:', *init, *body, 'selected:', f'b{cc} matched',
                      'different:', 'movs r0, #1', 'movs r7, #1', 'svc #0',
                      'matched:', 'movs r0, #0', 'movs r7, #1', 'svc #0', *tail,
                      '.balign 4', '.ltorg', '.data', 'buffer: .space 2',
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
            source = assembly(isa, case)
            elf = folder/(key + '.elf')
            subprocess.run([prefix+'as', '-o', obj, '-'], input=source, check=True, timeout=15)
            subprocess.run([prefix+'ld', '-o', elf, obj], check=True, timeout=15)
            raw = subprocess.check_output([prefix+'nm', elf], text=True, timeout=15)
            syms = {s[2]: int(s[0], 16) for line in raw.splitlines() if len(s := line.split()) == 3}
            names = ['first', 'selected', 'matched', 'different']
            if case in CALLS + REJECT_CALLS + ('movs_bl',):
                names += ['call', 'ret', 'callee']
            if case == 'bl_nested':
                names += ['call2', 'ret2', 'callee2']
            names += [f'put{i}' for i in range(len(WRITES.get(case, ())))]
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
    boundary = re.search(rb'\bread\(0,0x[0-9a-fA-F]+,(\d+)\)\s+=\s+(\d+)\b', raw)
    assert boundary and int(boundary[1]) == int(boundary[2]) == src.stat().st_size
    states = []
    for line in raw[boundary.end():].split(b'Trace 0:')[1:]:
        regs = {int(i): int(v, 16) for i, v in re.findall(rb'\bR(\d\d)=([0-9a-fA-F]+)', line)}
        psr = int(re.search(rb'PSR=([0-9a-fA-F]+)', line)[1], 16)
        assert len(regs) == 16 and bool(psr & 32) == (isa == 'thumb')
        states.append((regs, psr >> 28))
    pcs = [r[15] for r, _ in states]
    assert pcs[0] == syms['first'] and pcs.count(syms['selected']) == 1
    end = pcs.index(syms['selected']) + 1
    assert pcs[end] == syms['matched' if match else 'different']
    for suffix in ('', '2'):
        if 'call'+suffix not in syms:
            continue
        pc, ret, dest = (syms[k+suffix] for k in ('call', 'ret', 'callee'))
        i = pcs.index(pc)
        before, flags = states[i]
        after, new_flags = states[i+1]
        assert dest == after[15] and ret == pc + (2 if case == 'blx_register' and isa == 'thumb' else 4)
        assert after[14] == ret | int(isa == 'thumb') and flags == new_flags
        assert all(after[r] == before[r] for r in range(14))
        assert (dest < pc) == (case == 'bl_backward')
        if case in ('bl_return', 'bl_nested'):
            assert ret in pcs[i+1:end] and states[pcs.index(ret)][0][13] == before[13]
        if isa == 'thumb' and case in ('bl_forward', 'bl_backward'):
            assert pc % 4 == (2 if case == 'bl_forward' else 0)
    for j, (rd, imm) in enumerate(WRITES.get(case, ())):
        i = pcs.index(syms[f'put{j}'])
        before, flags = states[i]
        after, new_flags = states[i+1]
        assert after[15] == before[15]+2 and after[rd] == imm
        assert all(after[r] == before[r] for r in range(15) if r != rd)
        assert new_flags == (flags & 3) | (4 if imm == 0 else 0)
        if case == 'movs_cv':
            assert new_flags == 7
    return pcs[:end]


def one(args, directory, elf, syms, isa, case, single):
    seed = directory/'seed'
    data = seed_bytes(case)
    seed.write_bytes(data)
    match = case != 'movs_mi'
    before = plain(args.qemu_arm, elf, seed, syms, isa, case, match)
    report = directory/'plugin.json'
    options = f"{args.plugin},tf-arm-branch={report},pc={syms['selected']:#x},isa={isa}"
    with seed.open('rb') as f:
        cmd = [args.qemu_arm, *(['-one-insn-per-tb'] if single else []), '-plugin', options, elf]
        proc = subprocess.run(cmd, stdin=f, capture_output=True, cwd=directory, timeout=30)
    assert proc.returncode == int(not match) and report.is_file(), (proc.returncode, proc.stderr[-250:])
    raw = json.loads(report.read_bytes())
    outcome = dict(isa=isa, case=case, single=single, status=raw['status'], reason=raw['reason'],
                   steps=raw['steps'], replay=False)
    assert raw['stdin_hex'] == data.hex() and raw['first_pc'] == syms['first'], raw
    assert raw['steps'] == len(before) and raw['last_pc'] == syms['selected'], raw
    if args.pre_bl or case in REJECT:
        assert raw['status'] == 'unsupported' and 'candidate_hex' not in raw, raw
        return outcome
    assert raw['branch_pc'] == syms['selected'] and raw['taken'] == match, raw
    assert raw['observed_next'] == syms['matched' if match else 'different'], raw
    assert raw['fallthrough'] == syms['different'] and raw['target'] == syms['matched'], raw
    if case in FIXED:
        assert raw['status'] == 'no_input_dependency' and raw['reason'] == 'fixed_condition', raw
        assert raw['taint_offsets'] == [] and 'candidate_hex' not in raw, raw
        return outcome
    assert raw['status'] == 'boundary_witness', raw
    if case in ('bl_return', 'bl_nested'):
        assert raw['stack_pushes'] == raw['stack_pops'] == (2 if case == 'bl_nested' else 1), raw
        tags = [syms['ret'+s] | int(isa == 'thumb') for s in ('', '2') if 'ret'+s in syms]
        assert [s['value'] for s in raw['stores'][1::2]] == tags, raw
    pos = int(case == 'movs_overwrite')
    assert raw['taint_offsets'] == [pos], raw
    changed = bytes.fromhex(raw['candidate_hex'])
    assert len(changed) == len(data) and [i for i in range(len(data)) if data[i] != changed[i]] == [pos]
    candidate = directory/'candidate'
    candidate.write_bytes(changed)
    after = plain(args.qemu_arm, elf, candidate, syms, isa, case, not match)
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
    parser.add_argument('--pre-bl', action='store_true')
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
    with tempfile.TemporaryDirectory(prefix='tf-arm-bl-') as td:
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
                    except (AssertionError, KeyError, ValueError, IndexError) as ex:
                        raise AssertionError(f"{key} single={single}: {ex}") from ex
    if args.results:
        args.results.write_text(json.dumps(records, indent=2)+'\n')
    print(f"PASS {len(records)} controls, {sum(r['replay'] for r in records)} independent candidate replays, "
          f"{sum(r['status']=='no_input_dependency' for r in records)} fixed conditions, "
          f"{sum(r['status']=='unsupported' for r in records)} expected refusals")


if __name__ == '__main__':
    main()
