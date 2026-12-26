#!/usr/bin/env python3
"""Check i386 TLS memory reads using a synthetic data cell and known byte values."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


# The descriptor refers to this guest's own data section. Its first 28 bytes are
# padding. Use an ordinary, nonzero value at a displacement distinct from BusyBox.
def program(case):
    if case == "fs":
        return program("direct").replace("%gs", "%fs")
    load, address, operation = "movzbl (%ecx), %edx", "buffer", "subl %gs:28, %edx"
    if case == "flat":
        operation = "subl cell, %edx"
    elif case == "mov":
        operation = "movl %gs:28, %ebx\n    subl %ebx, %edx"
    elif case == "cmp":
        operation = "cmpl %gs:28, %edx"
    elif case == "indexed":
        load += "\n    mov $4, %esi\n    mov $3, %edi"
        operation = "subl %gs:12(%esi,%edi,4), %edx"
    elif case == "tls_byte":
        address, load = "cell", "mov $65, %edx"
    elif case == "same_byte":
        address = "cell"
    elif case == "store":
        operation = "subl %edx, %gs:28"
    elif case == "duplicate":
        operation = ".byte 0x65\n    " + operation
    return f"""
.text
.global _start, load_byte, selected, matched, different, operation
_start:
    mov $243, %eax
    mov $descriptor, %ebx
    int $0x80
    test %eax, %eax
    jnz failed
    mov descriptor, %eax
    shl $3, %eax
    or $3, %eax
    mov %ax, %gs
    xor %ebx, %ebx
    mov ${address}, %ecx
    mov $1, %edx
    mov $3, %eax
    int $0x80
load_byte:
    {load}
operation:
    {operation}
selected:
    je matched
different:
    mov $1, %ebx
    jmp done
matched:
    xor %ebx, %ebx
    jmp done
failed:
    mov $2, %ebx
done:
    mov $1, %eax
    int $0x80
.data
.balign 16
descriptor: .long -1, tls, 0xfffff, 0x51
tls: .space 28
cell: .long 65
buffer: .long 0
.section .note.GNU-stack,"",%progbits
"""


def build(d, case):
    d.mkdir()
    obj, elf = d / "guest.o", d / "guest"
    subprocess.run(["as", "--32", "-o", obj, "-"], text=True, input=program(case), check=True)
    subprocess.run(["ld", "-m", "elf_i386", "-o", elf, obj], check=True)
    lines = subprocess.check_output(["nm", elf], text=True).splitlines()
    return elf, {s[2]: int(s[0], 16) for line in lines if len(s := line.split()) == 3}


def check(args, elf, symbols, case, single, seed):
    from taintforge_env.concolic_stdin import (
        validate_stdin_observation, verify_stdin_rerun, verify_stdin_sequence_rerun,
    )
    sequence = case == "sequence"
    profile = "concolic-stdin-reads" if sequence else "concolic-stdin"
    verify = verify_stdin_sequence_rerun if sequence else verify_stdin_rerun
    pc = symbols["selected"]
    steps = 2 if case == "mov" else 1
    d = elf.parent
    source = d / "input"
    q = [args.qemu_i386, *(["-one-insn-per-tb"] if single else [])]

    def execute(command, raw):
        source.write_bytes(raw)
        with source.open("rb") as f:
            p = subprocess.run([*command, elf], cwd=d, stdin=f, capture_output=True, timeout=30)
        expected = 0 if raw == b"A" or case == "same_byte" else 1
        assert p.returncode == expected, (case, raw, p.returncode, p.stderr[-280:])
        return expected

    def plain(raw):
        log = d / "trace.log"
        rc = execute([args.qemu_i386, "-one-insn-per-tb", "-d", "exec,nochain,strace",
                      "-D", log], raw)
        text = log.read_bytes()
        assert re.search(rb"\bset_thread_area\(.*?\) = 0", text)
        reads = re.findall(rb"\bread\(0,0x([\da-fA-F]+),1\) = 1", text)
        addr = symbols["cell" if case in ("tls_byte", "same_byte") else "buffer"]
        assert [int(r, 16) for r in reads] == [addr]
        pcs = [int(x, 16) for x in re.findall(
            rb"^Trace \d+: \S+ \[[\da-fA-F]+/([\da-fA-F]+)/", text, re.M)]
        assert pcs.count(pc) == 1
        idx = pcs.index(pc)
        assert pcs[idx-steps] == symbols["operation"]
        assert pcs[idx+1] == symbols["different" if rc else "matched"]
        return pcs[:idx+1]

    def instrument(mode, raw):
        out = d / f"{mode}.json"
        out.unlink(missing_ok=True)
        opts = [str(args.plugin), "ir-check=on", "ir-flat-memory=on", "ir-ssa=on",
                "runtime-log=summary", f"ir-report={d}/{mode}.jsonl",
                f"x86-flags-receipt={args.flags_receipt}", f"concolic-report={out}",
                f"concolic-branch={pc}", "concolic-occurrence=1", "concolic-max-steps=256",
                f"concolic-mode={mode}", f"{profile}={source}", "concolic-offsets=0"]
        execute([*q, "-plugin", ",".join(opts)], raw)
        report = json.loads(out.read_bytes())
        assert report["startup"]["calls"] == 1
        assert report["branch_pc"] == pc and report["schema"] == (4 if sequence else 3)
        assert (report["reads"][0] if sequence else report)["read_size"] == 1
        assert report["taken"] == (raw == b"A" or case == "same_byte")
        assert report["trace"][-1-steps]["instruction"]["pc"] == symbols["operation"]
        return report

    prefix = plain(seed)
    baseline = instrument("solve", seed)
    if case in ("store", "duplicate", "fs") or (args.baseline and case != "flat"):
        assert baseline["status"] == "UNKNOWN" and baseline["reason"] == "replay_incomplete"
        assert baseline["replay_build"]["stopped_origin"]["pc"] == symbols["operation"]
        assert baseline["phase_profile"]["solver_checks"] == 0
        return "refused"
    if case == "same_byte":
        # Both operands read exactly the same input byte. Their difference must be zero.
        assert baseline["status"] == "UNSAT", (case, baseline["status"], baseline["reason"])
        validate_stdin_observation(baseline, seed, [0], pc, 1, 256)
        assert prefix == plain(b"B")
        return "unsat"
    assert baseline["status"] == "BOUNDARY_WITNESS", (case, baseline["status"], baseline["reason"])
    candidate = bytes([baseline["bindings"][0]["candidate"]])
    assert (candidate == b"A") != (seed == b"A")
    assert prefix == plain(candidate)
    replay = instrument("observe", candidate)
    verify(baseline, replay, seed, candidate, [0], pc, 1, 256)
    return "verified"


def main():
    if not __debug__:
        raise SystemExit("Use Python without -O")
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("plugin", "qemu-i386", "flags-receipt"):
        parser.add_argument("--"+name, type=lambda s: Path(s).resolve(strict=True), required=True)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--baseline", action="store_true", help="expect the old GS refusals")
    args = parser.parse_args()
    sys.path.insert(0, str(args.repo.resolve()))
    with tempfile.TemporaryDirectory(prefix="tf-gs-") as work:
        for case in ("flat", "direct", "indexed", "mov", "cmp", "sequence", "tls_byte",
                     "same_byte", "store", "duplicate", "fs"):
            elf, syms = build(Path(work) / case, case)
            seeds = [b"A"] if case in ("same_byte", "store", "duplicate", "fs") else [b"A", b"B"]
            outcomes = [check(args, elf, syms, case, single, raw)
                        for single in (False, True) for raw in seeds]
            assert len(set(outcomes)) == 1
            print("PASS", case, len(outcomes), outcomes[0], flush=True)


if __name__ == "__main__":
    main()
