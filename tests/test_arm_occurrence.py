"""One loop, three visits to the same BEQ and a deliberately absent fourth visit."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def fixture(isa):
    mode = ".thumb\n.thumb_func" if isa == "thumb" else ".arm"
    add = "adds r4, #1" if isa == "thumb" else "add r4, r4, #1"
    return f""".syntax unified
.arch armv7-a
.text
.global _start
{mode}
_start:
    movs r4, #0
    movs r5, #2
    movs r0, #0
    ldr r1, =buffer
    movs r2, #1
    movs r7, #3
    svc #0
again:
    cmp r4, r5
selected:
    beq finished
more:
    {add}
    b again
finished:
    movs r7, #1
    movs r0, #0
    svc #0
.ltorg
.data
buffer: .byte 0
.section .note.GNU-stack,"",%progbits
""".encode()


def digest(b):
    return hashlib.sha256(b).hexdigest()


def build(path, prefix):
    path.mkdir(exist_ok=True, parents=True)
    records = {}
    with tempfile.TemporaryDirectory() as work:
        obj = Path(work)/'loop.o'
        for isa in ('a32','thumb'):
            elf = path/(isa+'.elf')
            subprocess.run([prefix+'as','-o',obj,'-'],input=fixture(isa),check=True,timeout=30)
            subprocess.run([prefix+'ld','-o',elf,obj],check=True,timeout=30)
            syms = subprocess.check_output([prefix+'nm',elf],text=True,timeout=30).splitlines()
            table = {p[2]:int(p[0],16) for line in syms if len(p:=line.split())==3}
            records[isa] = dict(source=digest(fixture(isa)),elf=digest(elf.read_bytes()),
                                syms={k:table[k] for k in ('selected','more','finished')})
    (path/'index.json').write_text(json.dumps(records,indent=2,sort_keys=True)+'\n')


def test(args, path):
    records = json.loads((path/'index.json').read_text())
    rows = []
    for isa in ('a32','thumb'):
        elf = path/(isa+'.elf')
        assert records[isa]['source']==digest(fixture(isa))
        assert records[isa]['elf']==digest(elf.read_bytes())
        syms = records[isa]['syms']
        for single in (False,True):
            for visit in (1,2,3,4):
                with tempfile.TemporaryDirectory() as work:
                    log = Path(work)/'loop.json'
                    opts = f"{args.plugin},tf-arm-branch={log},pc={syms['selected']},isa={isa},occurrence={visit}"
                    cmd = [args.qemu_arm, *(['-one-insn-per-tb'] if single else []),'-plugin',opts,elf]
                    subprocess.run(cmd, input=b'A', check=True, timeout=30)
                    r = json.loads(log.read_bytes())
                if visit == 4:
                    assert r['occurrences_seen']==3 and r['status']=='unsupported' and not r.get('branch_pc'), r
                else:
                    assert r['status']=='no_input_dependency' and r['reason']=='fixed_condition', r
                    assert r['steps']==4*visit-2 and r['prefix_branches']==visit-1, r
                    assert r['branch_pc']==r['last_pc']==syms['selected'], r
                    assert r['taken']==(visit==3) and r['observed_next']==syms['finished' if visit==3 else 'more'], r
                rows.append(dict(isa=isa,single=single,visit=visit,report=r))
    if args.results:
        args.results.write_text(json.dumps(rows,indent=2,sort_keys=True)+'\n')
    print('PASS 16 ARM loop controls, including absent visits')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plugin',type=Path,required=True)
    parser.add_argument('--qemu-arm',type=Path,required=True)
    parser.add_argument('--fixtures',type=Path)
    parser.add_argument('--results',type=Path)
    parser.add_argument('--arm-prefix',default='arm-linux-gnueabihf-')
    args=parser.parse_args()
    args.plugin=args.plugin.resolve(strict=True)
    with tempfile.TemporaryDirectory() as work:
        folder=args.fixtures or Path(work)
        if args.fixtures is None:
            build(folder,args.arm_prefix)
        test(args, folder)


if __name__=='__main__':
    main()
