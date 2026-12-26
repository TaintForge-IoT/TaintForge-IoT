#!/usr/bin/env python3
"""Check stdin collection windows with small static Linux programs in both TB modes.

Run this script directly with a calibrated i386 emulator, its flags receipt,
qemu-arm and the plugin. Requires GNU as, ld and nm for both target families.
Use regular files to check short reads, oversized returns and missing input.
"""
import argparse
import copy
import sys
import json
import re
from pathlib import Path
import subprocess
import tempfile


ACCEPT = ("direct", "startup", "short_read", "large_request")
REQUESTS = {"short_read": 4096, "large_request": 8192, "large_return": 8192, "empty_read": 0}
REJECT = ("seek", "after_syscall", "late", "empty_read", "eof", "no_read", "large_return")
PADDING = ".rept 520\nnop\n.endr"


def assembly(isa, case):
    x86 = isa == "i386"
    lines = [".text", ".global _start, load_byte, selected, matched, different"]
    if not x86:
        lines.extend([".syntax unified", ".arch armv7-a"])
        lines.extend([".arm"] if isa == "a32" else [".thumb", ".thumb_func"])
    lines.append("_start:")

    def emit(i386, arm):
        lines.append(i386 if x86 else arm)

    def syscall(nr):
        emit(f"mov ${nr},%eax\nint $0x80", f"movs r7,#{nr}\nsvc #0")

    if case == "startup":
        lines.append(PADDING)
        emit("xor %ebx,%ebx", "movs r0,#0")
        syscall(45)  # brk(0)
        syscall(20)  # getpid()
    elif case == "seek":
        emit("xor %ebx,%ebx\nxor %ecx,%ecx\nxor %edx,%edx",
             "movs r0,#0\nmovs r1,#0\nmovs r2,#0")
        syscall(19)  # lseek(0, 0, SEEK_SET) leaves the position unchanged.
    emit("mov $buffer,%ecx", "ldr r1,=buffer")
    if case != "no_read":
        requested = REQUESTS.get(case, 1)
        emit("xor %ebx,%ebx", "movs r0,#0")
        emit(f"mov ${requested},%edx", f"movw r2,#{requested}")
        syscall(3)
    if case == "after_syscall":
        syscall(20)
    if case == "late":
        lines.append(PADDING)
    lines.append("load_byte:")
    emit("movzbl (%ecx),%eax\ncmp $65,%eax", "ldrb r2,[r1]\ncmp r2,#65")
    lines.append("selected:")
    emit("je matched", "beq matched")
    for label, code in (("different", 1), ("matched", 0)):
        lines.append(label + ":")
        emit(f"mov ${code},%ebx", f"movs r0,#{code}")
        syscall(1)
    if not x86:
        lines.append(".ltorg")
    lines.extend([".bss", ".balign 16", "buffer: .space 8192",
                  '.section .note.GNU-stack,"",%progbits', ""])
    return "\n".join(lines)


def build(directory, isa, case, arm_prefix):
    obj = directory / "guest.o"
    elf = directory / "guest"
    x86 = isa == "i386"
    prefix = "" if x86 else arm_prefix
    subprocess.run([prefix + "as", *(["--32"] if x86 else []), "-o", obj, "-"],
                   input=assembly(isa, case), text=True, timeout=15, check=True)
    subprocess.run([prefix + "ld", *(["-m", "elf_i386"] if x86 else []), "-o", elf, obj],
                   timeout=15, check=True)
    symbols = subprocess.check_output([prefix + "nm", elf], text=True, timeout=15)
    return elf, {s[2]: int(s[0], 16) for line in symbols.splitlines()
                 if len(s := line.split()) == 3}


def check_positive(raw, isa, case, symbols):
    if (raw["status"].upper() != "BOUNDARY_WITNESS" or raw["branch_pc"] != symbols["selected"]
            or raw["taken"] is not True):
        raise AssertionError("missing witness at the selected branch")
    if case == "startup":
        # 520 NOPs, five steps for brk and getpid, then four read arguments.
        if raw["startup"]["calls"] != 2 or raw["startup"]["steps"] != 529:
            raise AssertionError("startup must account for both syscalls and all pre-read steps")
    if isa == "i386":
        events = raw["syscalls"]
        req = REQUESTS.get(case, 1)
        if (len(events) != 1 or events[0]["number"] != 3 or events[0]["result"] != 1
                or events[0]["args"][:3] != [0, symbols["buffer"], req]
                or raw["requested"] != req or raw["read_size"] != 1
                or raw["host_identity_verified"] is not True
                or raw["successor"]["pc"] != symbols["matched"]):
            raise AssertionError("expected a single, identified stdin byte")
        trace = [step["instruction"] for step in raw["trace"]]
        if ((case == "startup" and len(trace) != 4) or len(trace) > 256
                or trace[-3]["pc"] != symbols["load_byte"]
                or [step["seq"] for step in trace if step["bytes"] == "cd80"] != [raw["read_seq"]]):
            raise AssertionError("collector included a pre-read syscall or lost the read")
        binding, = raw["bindings"]
        if binding["offset"] != 0 or binding["byte"] != 65 or not 0 <= binding["candidate"] < 256:
            raise AssertionError("wrong byte binding")
        value = binding["candidate"]
    else:
        if (raw["steps"] != 3 or raw["first_pc"] != symbols["load_byte"]
                or raw["observed_next"] != symbols["matched"] or raw["taint_offsets"] != [0]
                or raw["stdin_address"] != symbols["buffer"] or raw["stdin_hex"] != "41"):
            raise AssertionError("expected the load, compare and branch after one stdin byte")
        value, = bytes.fromhex(raw["candidate_hex"])
    if value == 65:
        raise AssertionError("witness did not change the equality result")
    return bytes([value])


def check_negative(raw, isa, case):
    expected = "UNKNOWN" if isa == "i386" else "UNSUPPORTED"
    if (raw["status"].upper() != expected or not raw.get("reason")
            or "candidate_hex" in raw or "bindings" in raw
            or raw.get("solver_checks") or raw.get("phase_profile", {}).get("solver_checks")):
        raise AssertionError("invalid input history should stop before inversion")
    if isa == "i386":
        reason = {"late": "instruction_budget", "eof": "stdin_resource_identity"}.get(
            case, "unsupported_syscall_prefix")
        last = {"seek": 19, "after_syscall": 20, "late": 3, "empty_read": 3, "eof": 3,
                "no_read": 1, "large_return": 3}
        if raw["collector"]["last_syscall"]["number"] != last[case]:
            raise AssertionError("unexpected syscall at rejection")
    else:
        reason = {"late": "trace_limit", "empty_read": "stdin_read_outside_profile",
                  "eof": "stdin_read_outside_profile", "large_return": "stdin_read_outside_profile"}.get(
                      case, "requires_one_stdin_read")
    if isa != "i386" and case in ("empty_read", "eof", "large_return"):
        if raw["startup"]["steps"] != 4:
            raise AssertionError("read SVC counted in startup on refusal")
    if raw["reason"] != reason:
        raise AssertionError(f"expected rejection reason {reason}")
    if case in ("no_read", "empty_read", "eof", "seek", "large_return"):
        if isa == "i386" and raw["collector"]["armed"]:
            raise AssertionError("unexpectedly armed before a valid read")
        if isa != "i386" and (raw["steps"] or raw["stdin_hex"]):
            raise AssertionError("unexpected ARM trace before a valid read")


def execute(command, data, case):
    with data.open("rb") as source:
        if case == "eof":
            # Use the same nonempty regular file at EOF. The i386 profile also
            # requires initial position zero and must reject before arming.
            source.seek(0, 2)
        return subprocess.run(command, cwd=data.parent, stdin=source, capture_output=True, timeout=30)


def plain(qemu, elf, data, case, syms, single, matches):
    """Check the read result, branch successor and exit code without the plugin."""
    log = data.with_suffix(".trace")
    proc = execute([*qemu, "-d", "exec,nochain,strace", "-D", log, elf], data, case)
    trace = log.read_bytes()
    reads = re.findall(rb"\bread\(0,0x([\da-fA-F]+),(\d+)\)\s+=\s+(-?\d+)", trace)
    requested = REQUESTS.get(case, 1)
    if [(int(a, 16), int(n), int(r)) for a, n, r in reads] != [
            (syms["buffer"], requested, int(case != "eof"))]:
        raise AssertionError("plain guest read differs")
    pcs = [int(pc, 16) for pc in re.findall(
        rb"^Trace \d+: \S+ \[[\da-fA-F]+/([\da-fA-F]+)/", trace, re.M)]
    # For normal TBs the load starts the block ending at the conditional jump.
    boundary = syms["selected" if single else "load_byte"]
    target = syms["matched" if matches else "different"]
    if pcs.count(boundary) != 1:
        raise AssertionError("expected exactly one plain branch visit")
    cut = pcs.index(boundary) + 1
    if pcs[cut:cut + 1] != [target] or proc.returncode != int(not matches):
        raise AssertionError("plain branch or exit code differs")
    return pcs[:cut]


def run_case(args, directory, isa, case):
    directory.mkdir()
    elf, syms = build(directory, isa, case, args.arm_prefix)
    x86 = isa == "i386"
    exe = args.qemu_i386 if x86 else args.qemu_arm
    data = directory / "seed"
    data.write_bytes(b"A" * (4097 if case == "large_return" else 1))
    pc = syms["selected"]
    fingerprint = None
    for single in (False, True):
        mode = "single" if single else "normal"
        report = directory / (mode + ".json")
        if x86:
            options = ["ir-check=on", "ir-flat-memory=on", "ir-ssa=on", "runtime-log=summary",
                       f"ir-report={directory}/{mode}.jsonl", f"x86-flags-receipt={args.flags_receipt}",
                       f"concolic-report={report}", f"concolic-branch={pc}", "concolic-occurrence=1",
                       "concolic-max-steps=256", "concolic-mode=solve", f"concolic-stdin={data}",
                       "concolic-offsets=0"]
        else:
            options = [f"tf-arm-branch={report}", f"pc={pc:#x}", f"isa={isa}"]
        plugin = ",".join([str(args.plugin), *options])
        qemu = [exe, *(["-one-insn-per-tb"] if single else [])]
        proc = execute([*qemu, "-plugin", plugin, elf], data, case)
        if proc.returncode != int(case in ("empty_read", "eof", "no_read")) or not report.is_file():
            raise AssertionError(f"{isa} {case} {mode} guest {proc.returncode}: {proc.stderr[-500:]!r}")
        raw = json.loads(report.read_bytes())
        try:
            if case in ACCEPT:
                candidate = directory / "candidate"
                candidate.write_bytes(check_positive(raw, isa, case, syms))
                before = plain(qemu, elf, data, case, syms, single, True)
                after = plain(qemu, elf, candidate, case, syms, single, False)
                if before != after:
                    raise AssertionError("plain execution diverged before the selected branch")
                if x86 and case == "startup":
                    path = bytes.fromhex(raw["startup"]["path_sha256"])
                    if len(path) != 32 or (single and fingerprint != path):
                        raise AssertionError("startup identity changed across TB modes")
                    fingerprint = path
            else:
                check_negative(raw, isa, case)
                if case == "eof":
                    plain(qemu, elf, data, case, syms, single, False)
        except (AssertionError, KeyError, ValueError, IndexError) as error:
            raise AssertionError(f"{isa} {case} {mode}: {error}, {raw['status']} {raw.get('reason')}") from error


def check_rerun(args):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from taintforge_env.concolic_stdin import (
        ConcolicError, verify_stdin_rerun, verify_stdin_sequence_rerun,
    )

    def trial(d, sequence):
        text = assembly("i386", "startup")
        if sequence:
            text = text.replace("load_byte:", "mov $3,%eax\nint $0x80\nload_byte:")
        elf = d / "guest"
        obj = d / "guest.o"
        subprocess.run(["as", "--32", "-o", obj, "-"], text=True, input=text, check=True)
        subprocess.run(["ld", "-m", "elf_i386", "-o", elf, obj], check=True)
        symbols = subprocess.check_output(["nm", elf], text=True)
        pc = next(int(line.split()[0], 16) for line in symbols.splitlines() if line.endswith(" selected"))
        profile = "concolic-stdin-reads" if sequence else "concolic-stdin"
        seed = b"BA" if sequence else b"A"
        offset = len(seed) - 1
        verify = verify_stdin_sequence_rerun if sequence else verify_stdin_rerun

        def run(mode, data, budget=256):
            output = d / f"{mode}-{budget}.json"
            source = d / "source"
            source.write_bytes(data)
            opts = [str(args.plugin), "ir-check=on", "ir-flat-memory=on", "ir-ssa=on",
                    "runtime-log=summary", f"ir-report={d}/{mode}-{budget}.jsonl",
                    f"x86-flags-receipt={args.flags_receipt}", f"concolic-report={output}",
                    f"concolic-branch={pc}", "concolic-occurrence=1", f"concolic-max-steps={budget}",
                    f"concolic-mode={mode}", f"{profile}={source}", f"concolic-offsets={offset}"]
            with source.open("rb") as f:
                pr = subprocess.run([args.qemu_i386, "-plugin", ",".join(opts), elf], cwd=d,
                                    stdin=f, capture_output=True, timeout=30)
            assert pr.returncode == int(data != seed), pr.stderr[-300:]
            return json.loads(output.read_bytes())

        original = run("solve", seed)
        assert original["status"] == "BOUNDARY_WITNESS", str(original)[:400]
        assert original["startup"]["calls"] == 2 and original["startup"]["steps"] == 529
        assert original["read_seq"] == 530
        assert len(original["syscalls"]) == len(seed)
        assert len(original["trace"]) == (6 if sequence else 4)
        candidate = seed[:-1] + bytes([original["bindings"][0]["candidate"]])
        replay = run("observe", candidate)
        verify(original, replay, seed, candidate, [offset], pc, 1, 256)
        for field, value in (("path_sha256", "0" * 64), ("steps", 527), ("calls", 65), ("missing", None)):
            broken = copy.deepcopy(replay)
            if field == "missing":
                del broken["startup"]
            else:
                broken["startup"][field] = value
            try:
                verify(original, broken, seed, candidate, [offset], pc, 1, 256)
            except ConcolicError as exc:
                assert "startup" in str(exc), exc
            else:
                raise AssertionError(f"unverified {field} was accepted")
        if sequence:
            assert run("solve", seed, 5)["reason"] == "instruction_budget"
        print(f"PASS {profile} solve/observe, startup identity, {len(seed)} read(s)")

    for sequence in (False, True):
        with tempfile.TemporaryDirectory() as td:
            trial(Path(td), sequence)


def main():
    if not __debug__:
        raise ValueError("Use python without -O")
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("qemu-arm", "qemu-i386", "flags-receipt", "plugin"):
        parser.add_argument("--" + name, type=lambda s: Path(s).resolve(strict=True), required=True)
    parser.add_argument("--arm-prefix", default="arm-linux-gnueabihf-")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="tf-stdin-") as work:
        for isa in ("i386", "a32", "thumb"):
            for case in (*ACCEPT, *REJECT):
                run_case(args, Path(work) / (isa + "-" + case), isa, case)
            print(f"PASS {isa} normal + single TB, {len(ACCEPT)} positive and {len(REJECT)} negative cases each")
    check_rerun(args)


if __name__ == "__main__":
    main()
