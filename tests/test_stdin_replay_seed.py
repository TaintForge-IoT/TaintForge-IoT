#!/usr/bin/env python3
"""Check reproducible i386 stdin replay with a harmless, seed-dependent startup sample."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def guest(directory, sequence):
    # This static guest gets argv[0] only. Skip envp, then scan its own auxiliary vector.
    # A dummy load after read makes startup variation observable without changing the branch.
    read = "mov $3,%eax\nint $0x80\n"
    text = f"""
.text
.globl _start, selected
_start:
    lea 12(%esp),%esi
env:
    lodsl
    test %eax,%eax
    jne env
aux:
    lodsl
    test %eax,%eax
    je fail
    mov (%esi),%edi
    add $4,%esi
    cmp $25,%eax
    jne aux
    mov (%edi),%eax
    mov %eax,sample
    xor %edi,%edi
    xor %esi,%esi
    xor %ebx,%ebx
    mov $buffer,%ecx
    mov $1,%edx
    {read * (2 if sequence else 1)}
    mov sample,%edi
    movzbl (%ecx),%eax
    cmp $65,%eax
selected:
    je matched
    nop
matched:
    xor %ebx,%ebx
    mov $1,%eax
    int $0x80
fail:
    mov $1,%ebx
    mov $1,%eax
    int $0x80
.bss
sample: .space 4
buffer: .space 1
.section .note.GNU-stack,"",%progbits
"""
    obj, elf = directory / "guest.o", directory / "guest"
    subprocess.run(["as", "--32", "-o", obj, "-"], text=True, input=text, check=True, timeout=15)
    subprocess.run(["ld", "-m", "elf_i386", "-o", elf, obj], check=True, timeout=15)
    symbols = subprocess.check_output(["nm", elf], text=True, timeout=15)
    pc = next(int(line.split()[0], 16) for line in symbols.splitlines() if line.endswith(" selected"))
    return elf, pc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("plugin", "qemu-i386", "flags-receipt"):
        parser.add_argument("--" + name, type=lambda s: Path(s).resolve(strict=True), required=True)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    if not __debug__:
        parser.error("run without -O")
    sys.path.insert(0, str(args.repo.resolve()))
    from taintforge_env.concolic_stdin import (
        ConcolicError, run_stdin_inversion, stdin_qemu_args, verify_stdin_rerun,
        verify_stdin_sequence_rerun,
    )

    for value in (0, 0xffffffff):
        assert stdin_qemu_args(value) == ["-seed", str(value)]
    for invalid in (-1, 1 << 32, True, 17.0, "17"):
        try:
            stdin_qemu_args(invalid)
        except ConcolicError:
            continue
        raise AssertionError("invalid QEMU seed accepted")

    for sequence in (False, True):
        with tempfile.TemporaryDirectory(prefix="tf-seed-") as work:
            folder = Path(work)
            elf, pc = guest(folder, sequence)
            src = folder / "stdin"
            data = b"AB" if sequence else b"B"
            src.write_bytes(data)
            offsets = [len(data) - 1]
            verify = verify_stdin_sequence_rerun if sequence else verify_stdin_rerun
            observations = []
            for name, value in (("default", 17), ("changed", 29), ("omitted", None)):
                out = folder / name
                result = run_stdin_inversion(
                    plugin=args.plugin, qemu=args.qemu_i386, flags_receipt=args.flags_receipt,
                    binary=elf, input_file=src, offsets=offsets, branch_pc=pc, output=out,
                    read_sequence=sequence, single_step=sequence,
                    **({} if name == "default" else {"qemu_seed": value}))
                assert result["qemu_seed"] == value
                assert json.loads((out / "result.json").read_text())["qemu_seed"] == value
                reports = []
                for mode in ("solve", "observe"):
                    cmd = json.loads((out / mode / "command.json").read_text())
                    assert cmd.count("-seed") == int(value is not None)
                    if value is not None:
                        assert cmd[cmd.index("-seed") + 1] == str(value)
                    reports.append(json.loads((out / mode / "concolic.json").read_text()))
                baseline, replay = reports
                same = baseline["fixed_inputs_sha256"] == replay["fixed_inputs_sha256"]
                if value is None and not same:
                    assert result["status"] == "UNKNOWN" and result["reason"] == "fixed boundary inputs diverged"
                    assert not (out / "dcfg_observed_delta.json").exists()
                    continue
                assert same and result["status"] == "VERIFIED", result["reason"]
                assert result["observed_edge"]["qemu_seed"] == value
                assert (out / "candidate.bin").read_bytes() == data[:-1] + b"A"
                observations.append(reports)
            original, other = observations[0][0], observations[1][1]
            assert original["fixed_inputs_sha256"] != other["fixed_inputs_sha256"]
            try:
                verify(original, other, data, data[:-1] + b"A", offsets, pc, 1, 256)
            except ConcolicError as exc:
                assert str(exc) == "fixed boundary inputs diverged", str(exc)
            else:
                raise AssertionError("different fixed inputs accepted")
            print("PASS", len(data), "stdin read(s), default, override, omitted and cross-seed rejection")


if __name__ == "__main__":
    main()
