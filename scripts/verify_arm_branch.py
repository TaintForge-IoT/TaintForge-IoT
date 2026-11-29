#!/usr/bin/env python3
"""Check the ARM packet parser with the plugin and an independent QEMU PC trace."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from taintforge_env.elf_runtime import ElfImage


SEED = bytes.fromhex("54 46 01 01 01 02 03 05")
TRACE_PC = re.compile(rb"^Trace \d+: \S+ \[[0-9a-fA-F]+/([0-9a-fA-F]+)/")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def save(path, obj):
    path.write_text(json.dumps(obj, indent=2) + "\n")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def guest(qemu, elf, data, options=()):
    return subprocess.run([qemu, *options, elf], input=data, capture_output=True, timeout=15)


def analyze(args, elf, data, pc, root, qemu_options=()):
    root.mkdir()
    (root / "seed.bin").write_bytes(data)
    report = root / "analysis.json"
    opt = (str(args.plugin).replace(",", ",,") + ",tf-arm-branch=" +
           str(report).replace(",", ",,") + f",pc={pc:#x}")
    if args.isa == "thumb":
        opt += ",isa=thumb"
    run = guest(args.qemu, elf, data, [*qemu_options, "-plugin", opt])
    if not report.is_file():
        raise ValueError(f"missing {report}: {run.stderr!r}")
    return run, json.loads(report.read_bytes())


def independent(qemu, elf, data, log, isa):
    run = guest(qemu, elf, data, ["-one-insn-per-tb", "-d", "exec,cpu,nochain", "-D", log])
    pcs = []
    tb_pc = reg_pc = None
    for line in log.read_bytes().splitlines():
        if line.startswith(b"Trace "):
            match = TRACE_PC.match(line)
            require(match and tb_pc is None, f"incomplete QEMU trace in {log}")
            tb_pc = int(match[1], 16)
        elif line.startswith(b"R12="):
            match = re.search(rb"\bR15=([0-9a-fA-F]+)", line)
            require(match and tb_pc is not None, f"missing R15 in {log}")
            reg_pc = int(match[1], 16)
        elif line.startswith(b"PSR="):
            match = re.match(rb"PSR=([0-9a-fA-F]+)\s", line)
            require(match and reg_pc is not None and tb_pc == reg_pc, f"PC mismatch in {log}")
            require(bool(int(match[1], 16) & 0x20) == (isa == "thumb"), f"unexpected CPSR.T in {log}")
            pcs.append(tb_pc)
            tb_pc = reg_pc = None
    require(pcs and tb_pc is None, f"empty or incomplete QEMU trace in {log}")
    return run, pcs


def encoding(image, pc, isa):
    offset = image.offset_for(pc, 2)
    halfword = int.from_bytes(image.data[offset:offset+2], "little")
    size = 4 if isa == "a32" or halfword >> 11 >= 0b11101 else 2
    offset = image.offset_for(pc, size)
    return image.data[offset:offset+size]


def same_output(a, b):
    return (a.returncode, a.stdout, a.stderr) == (b.returncode, b.stdout, b.stderr)


def parse_result(data):
    # Independent oracle for the two valid single-record packets used here.
    require(data[:4] == b"TF\x01\x01" and len(data) == 8 and data[5] == 2,
            "unexpected fixture record")
    first, second = data[6:]
    if data[4] == 1:
        return f"bytes=2 sum={first + second} xor=0\n".encode()
    require(data[4] == 2, "solver left the legal record types")
    return f"bytes=2 sum=0 xor={first ^ second}\n".encode()


def replay_witness(args, elf, pc, seed, root, offsets):
    instrumented, r = analyze(args, elf, seed, pc, root)
    require(r["status"] == "boundary_witness" and r["stdin_hex"] == seed.hex(), str(r))
    require(r["taint_offsets"] == offsets and r["branch_pc"] == pc and
            r["profile"] == args.isa + "-stdin", "wrong source, ISA or branch")
    for offset in offsets:
        require(any(load["address"] - r["stdin_address"] == offset and load["value"] == seed[offset]
                    for load in r["loads"]), "no matching guest load from the read")
    candidate = bytes.fromhex(r["candidate_hex"])
    changed = [i for i, (a, b) in enumerate(zip(seed, candidate)) if a != b]
    require(len(seed) == len(candidate) and changed and set(changed) <= set(offsets),
            "candidate changed an unrelated byte")
    (root / "candidate.bin").write_bytes(candidate)
    before, left = independent(args.qemu, elf, seed, root / "baseline-pcs.log", args.isa)
    after, right = independent(args.qemu, elf, candidate, root / "candidate-pcs.log", args.isa)
    require(same_output(instrumented, before), "instrumented execution disagrees with plain QEMU")
    require(left.count(pc) == right.count(pc) == 1, "branch occurrence is ambiguous")
    i, j = left.index(pc), right.index(pc)
    require(left[:i+1] == right[:j+1], "execution diverged before the selected branch")
    image = ElfImage(elf)
    start = i + 1 - r["steps"]
    require(start > 0 and left[start] == r["first_pc"], "wrong start of modeled prefix")
    svc = "00df" if args.isa == "thumb" else "000000ef"
    require(encoding(image, left[start-1], args.isa).hex() == svc, "prefix did not start after SVC")
    code = [encoding(image, addr, args.isa) for addr in left[start:i+1]]
    narrow = sum(len(op) == 2 for op in code)
    require((narrow, len(code) - narrow, code[-1].hex(), len(code[-1])) ==
            (r["steps_16"], r["steps_32"], r["branch_hex"], r["branch_size"]),
            "instruction widths or bytes differ from the executable")
    before_pc, after_pc = left[i+1], right[j+1]
    require(r["fallthrough"] == pc + len(code[-1]) and before_pc == r["observed_next"] and
            before_pc == (r["target"] if r["taken"] else r["fallthrough"]) and
            after_pc == (r["fallthrough"] if r["taken"] else r["target"]) and before_pc != after_pc,
            "plain QEMU did not take the opposite edge")
    result = {"seed": seed.hex(), "candidate": candidate.hex(), "offsets": offsets,
              "changed_offsets": changed, "isa": args.isa, "branch_hex": r["branch_hex"], "branch_size": r["branch_size"],
              "steps_16": narrow, "steps_32": len(code) - narrow,
              "compare_pc": hex(r["compare_pc"]), "branch_pc": hex(pc),
              "before_pc": hex(before_pc), "after_pc": hex(after_pc),
              "before_stdout": before.stdout.decode().rstrip(), "after_stdout": after.stdout.decode().rstrip(),
              "returncodes": [before.returncode, after.returncode],
              "stderr": [before.stderr.decode(), after.stderr.decode()],
              "earlier_conditional_branches": r["prefix_branches"], "identical_prefix_pcs": i+1}
    save(root / "verified.json", result)
    return before, after, candidate, result


def flip(args, elf, seed, root):
    before, after, candidate, result = replay_witness(args, elf, args.pc, seed, root, [4])
    for run, data in ((before, seed), (after, candidate)):
        require((run.returncode, run.stdout, run.stderr) == (0, parse_result(data), b""),
                f"unexpected parser result for {data.hex()}: {run.stdout!r} {run.stderr!r}")
    if args.isa == "thumb":
        require(result["steps_16"] and result["steps_32"], "expected a mixed-width Thumb-2 prefix")
    print(f"{args.isa}/{root.parent.name}/{root.name}: stdin[4] {seed[4]:02x} -> {candidate[4]:02x}; "
          f"BNE {args.pc:#x}: {result['before_pc']} -> {result['after_pc']}")
    return candidate, result


def controls(args, elf, root):
    root.mkdir()
    # nm needs the control fixture's symbols only. Payload analysis uses the supplied PC.
    out = subprocess.check_output(["nm", "-n", "--defined-only", args.controls], text=True)
    symbols = {name: int(addr, 16) & ~1 for addr, _, name in
               (line.split() for line in out.splitlines() if len(line.split()) == 3)}
    expected = (
        ("guarded", b"\0F", "unsat", "no_witness_preserving_prefix", [1]),
        ("fixed_reg", b"\0F", "no_input_dependency", "fixed_condition", []),
        ("fixed_flags", b"\0F", "no_input_dependency", "fixed_condition", []),
        ("opaque", b"\0F", "unsupported", "unsupported_instruction", []),
        ("stored", b"\1F", "unsupported", "unsupported_memory_access", []),
        ("indexed", b"\3\2F", "unsupported", "input_dependent_address", []),
        ("empty-read", b"", "unsupported", "stdin_read_outside_profile", []),
    )
    if args.isa == "thumb":
        expected += (
            ("arm_entry", b"\4F", "unsupported", "requires_little_endian_thumb", []),
            ("flag_writer", b"\5F", "unsupported", "unsupported_side_effect", []),
        )
    else:
        expected += (("thumb_entry", b"\2F", "unsupported", "requires_little_endian_a32", []),)
    aliases = {"empty-read": "guarded"}
    result = {}
    for name, seed, status, reason, offsets in expected:
        pc = symbols[aliases.get(name, name)]
        run, r = analyze(args, args.controls, seed, pc, root / name)
        require(run.returncode == 0 and (r["status"], r["reason"], r["taint_offsets"]) ==
                (status, reason, offsets) and "candidate_hex" not in r, f"{name}: {r}")
        result[name] = {"status": status, "reason": reason, "offsets": offsets}
    if args.isa == "thumb":
        for name, byte, executed in (("it-taken", 1, 1), ("it-skipped", 0, 0)):
            check = root / name
            before, after, _, row = replay_witness(args, args.controls, symbols["it_end"],
                                                   bytes([2, byte]), check, [1])
            r = json.loads((check / "analysis.json").read_bytes())
            require(same_output(before, after) and before.returncode == 0 and
                    (r["it_blocks"], r["it_slots"], r["it_executed"]) == (1, 1, executed)
                    and r["observed_taint_offsets"] == [1], f"{name}: IT accounting")
            result[name] = row
        for name, seed, width, codes in (("direct_cbz", b"\6\0", 2, (11, 10)),
                                         ("direct_cbnz", b"\7\1", 2, (11, 10)),
                                         ("wide_branch", b"\x08\x01", 4, (10, 11))):
            pc = symbols[name]
            before, after, _, row = replay_witness(args, args.controls, pc, seed, root / name, [1])
            require((before.returncode, after.returncode) == codes and
                    not (before.stdout or before.stderr or after.stdout or after.stderr) and
                    row["branch_size"] == width, f"{name}: opposite status or width mismatch")
            if name == "wide_branch":
                require(pc % 4 == 2, "wide control must start at a halfword-only alignment")
            else:
                require(row["compare_pc"] == hex(pc), "CBZ/CBNZ must test a register directly")
            result[name] = row
    seed = SEED[:6] + b"\x09\x05"
    run, r = analyze(args, elf, seed, args.pc, root / "payload-only")
    require(run.stdout == parse_result(seed) and r["taint_offsets"] == [4] and
            r["status"] == "boundary_witness", "payload-only control lost provenance")
    plain, pcs = independent(args.qemu, elf, seed, root / "payload-only" / "pcs.log", args.isa)
    require(same_output(plain, run) and pcs.count(args.pc) == 1 and
            pcs[pcs.index(args.pc)+1] == r["fallthrough"], "payload-only edge changed")
    result["payload-only"] = {"stdout": run.stdout.decode().rstrip(), "offsets": r["taint_offsets"]}
    seed = b"X" + SEED[1:]
    run, r = analyze(args, elf, seed, args.pc, root / "bad-header")
    plain, pcs = independent(args.qemu, elf, seed, root / "bad-header" / "pcs.log", args.isa)
    require(same_output(run, plain) and run.returncode == 2 and run.stdout == b"ERR\n" and
            args.pc not in pcs and "candidate_hex" not in r, "unreached branch produced a witness")
    result["bad-header"] = {"returncode": run.returncode, "branch_reached": False}
    return result


def capture_parser(args, root):
    rebuilt = root / "rebuilt.elf"
    capture = root / "capture.json"
    opt = ",".join(str(item).replace(",", ",,") for item in
                   [args.plugin, f"tf-arm-oep={capture}", f"tf-arm-image={rebuilt}"])
    packed = guest(args.qemu, args.packed, SEED, ["-plugin", opt])
    require(packed.returncode == 0 and packed.stdout == parse_result(SEED) and not packed.stderr,
            f"capture run failed: {packed.stderr!r}")
    image = json.loads(capture.read_bytes())
    require(image["image_status"] == "rebuilt" and image["status"] == "selected", str(image))
    entry = int(image["selected_oep"], 16)
    require(image["isa"] == ("thumb" if args.isa == "thumb" else "arm") and
            bool(entry & 1) == (args.isa == "thumb") and
            all(ElfImage(path).target.entry_point == entry for path in (rebuilt, args.packet)),
            "OEP/ISA disagrees with the original or rebuilt ELF")
    return rebuilt, image["selected_oep"]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("qemu", "plugin", "packet", "packed", "controls", "output"):
        p.add_argument("--" + key, type=Path, required=True)
    p.add_argument("--pc", required=True, type=lambda v: int(v, 0))
    p.add_argument("--isa", choices=("a32", "thumb"), default="a32")
    args = p.parse_args()
    for key in ("qemu", "plugin", "packet", "packed", "controls", "output"):
        setattr(args, key, getattr(args, key).resolve())
    root = args.output
    root.mkdir(parents=True, exist_ok=False)
    rebuilt, entry = capture_parser(args, root)
    evidence = {"isa": args.isa, "qemu": sha(args.qemu), "plugin": sha(args.plugin), "packet": sha(args.packet),
                "packed": sha(args.packed), "rebuilt": sha(rebuilt), "oep": entry,
                "forms": {}}
    for name, elf in (("rebuilt", rebuilt), ("original", args.packet)):
        group = root / name
        group.mkdir()
        next_seed, forward = flip(args, elf, SEED, group / "forward")
        round_trip, reverse = flip(args, elf, next_seed, group / "reverse")
        require(round_trip == SEED, "reverse did not restore the only other valid record type")
        evidence["forms"][name] = [forward, reverse]
    require(evidence["forms"]["original"] == evidence["forms"]["rebuilt"], "original/rebuilt mismatch")
    evidence["controls"] = controls(args, rebuilt, root / "controls")
    evidence["status"] = "PASS"
    save(root / "evidence.json", evidence)
    print(f"PASS: 4 externally verified inversions, {len(evidence['controls'])} controls. "
          f"Evidence: {root / 'evidence.json'}")


if __name__ == "__main__":
    main()
