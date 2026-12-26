#!/usr/bin/env python3
"""Check an i386 table read that disappears when two input indices coincide."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def build(folder, second):
    source = f"""
.text
.global _start, selected
_start:
    xor %ebx,%ebx
    mov $buffer,%ecx
    mov $2,%edx
    mov $3,%eax
    int $0x80
    movzbl (%ecx),%eax
    and $1,%eax
    movzbl table(,%eax),%edx
    movzbl 1(%ecx),%eax
    and $1,%eax
    movzbl table(,%eax),%esi
    movb $99,table+1
    cmp %edx,%esi
selected:
    je matched
    nop
matched:
    xor %ebx,%ebx
    mov $1,%eax
    int $0x80
.data
buffer: .space 2
table: .byte 17,{second}
.section .note.GNU-stack,"",%progbits
"""
    folder.mkdir()
    obj, elf = folder / "test.o", folder / "target"
    subprocess.run(["as", "--32", "-o", obj, "-"], text=True, input=source, check=True, timeout=15)
    subprocess.run(["ld", "-m", "elf_i386", "-o", elf, obj], check=True, timeout=15)
    lines = subprocess.check_output(["nm", elf], text=True, timeout=15).splitlines()
    return elf, {s[2]: int(s[0], 16) for line in lines if len(s := line.split()) == 3}


def check(args, folder):
    from taintforge_env.concolic_stdin import (
        ConcolicError, run_stdin_inversion, stdin_qemu_args, stdin_ram_args, verify_stdin_rerun,
    )
    guest, symbols = build(folder / "one", 34)
    altered, other = build(folder / "two", 35)
    assert symbols == other
    pc, table, buf = (symbols[key] for key in ("selected", "table", "buffer"))
    seed = b"\x00\x01"
    source, output = folder / "input", folder / "run"
    source.write_bytes(seed)
    result = run_stdin_inversion(qemu=args.qemu_i386, plugin=args.plugin, binary=guest,
                                 input_file=source, flags_receipt=args.flags_receipt,
                                 offsets=[1], branch_pc=pc, output=output)
    assert result["status"] == "VERIFIED", result["reason"]
    first, replay = [json.loads((output / mode / "concolic.json").read_bytes())
                     for mode in ("solve", "observe")]
    candidate = (output / "candidate.bin").read_bytes()
    assert candidate[0] == 0 and candidate[1] & 1 == 0
    assert not first["taken"] and replay["taken"]
    assert set(first["stdin_ram"]) == {buf, buf + 1, table, table + 1}
    assert first["bindings"][0]["input_id"] == replay["bindings"][0]["input_id"]
    assert first["fixed_inputs_sha256"] == replay["fixed_inputs_sha256"]
    assert replay["stdin_ram_restored"] == 1

    def observe(label, target, data, options):
        d = folder / label
        d.mkdir()
        inp, report = d / "input", d / "observe.json"
        inp.write_bytes(data)
        opts = [str(args.plugin), "ir-check=on", "ir-flat-memory=on", "ir-ssa=on",
                f"ir-report={d}/ir.jsonl", "runtime-log=summary", f"x86-flags-receipt={args.flags_receipt}",
                f"concolic-report={report}", f"concolic-branch={pc}", "concolic-occurrence=1",
                "concolic-max-steps=256", "concolic-mode=observe", f"concolic-stdin={inp}",
                "concolic-offsets=1", *options]
        with inp.open("rb") as stream:
            subprocess.run([args.qemu_i386, *stdin_qemu_args(), "-plugin", ",".join(opts), target],
                           stdin=stream, cwd=d, capture_output=True, check=True, timeout=30)
        return json.loads(report.read_bytes())

    unpinned = observe("raw", guest, candidate, [])
    assert set(unpinned["stdin_ram"]) == {buf, buf + 1, table}
    fixed = stdin_ram_args(first)
    assert fixed
    # The candidate never reads table[1]. Both guests overwrite it with 99
    # before the branch, so only a snapshot at the read boundary can tell them apart.
    changed = observe("changed", altered, candidate, fixed)
    assert changed["stdin_ram_restored"] == 1
    for rejected in (unpinned, changed):
        assert rejected["status"] == "OBSERVED" and rejected["taken"]
        assert rejected["fixed_inputs_sha256"] != first["fixed_inputs_sha256"]
        try:
            verify_stdin_rerun(first, rejected, seed, candidate, [1], pc, 1, 256)
        except ConcolicError as exc:
            assert str(exc) in ("stdin boundary catalogue changed", "fixed boundary inputs diverged"), str(exc)
        else:
            raise AssertionError("accepted different boundary inputs")
    novel = observe("novel", guest, seed, stdin_ram_args(unpinned))
    assert novel["status"] == "UNKNOWN", novel["reason"]
    print("PASS i386 indexed loads, unpinned drift, restored snapshot, changed byte and novel read")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("plugin", "qemu-i386", "flags-receipt"):
        parser.add_argument("--" + arg, type=lambda s: Path(s).resolve(strict=True), required=True)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    if not __debug__:
        parser.error("run without -O")
    sys.path.insert(0, str(args.repo.resolve()))
    with tempfile.TemporaryDirectory(prefix="tf-stdin-catalogue-") as work:
        check(args, Path(work))
