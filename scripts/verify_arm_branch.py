#!/usr/bin/env python3
"""Check the ARM packet parser with the plugin and an independent QEMU PC trace."""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path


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


def analyze(args, elf, data, pc, root):
    root.mkdir()
    (root / "seed.bin").write_bytes(data)
    report = root / "analysis.json"
    opt = (str(args.plugin).replace(",", ",,") + ",tf-arm-branch=" +
           str(report).replace(",", ",,") + f",pc={pc:#x}")
    run = guest(args.qemu, elf, data, ["-plugin", opt])
    if not report.is_file():
        raise ValueError(f"missing {report}: {run.stderr!r}")
    return run, json.loads(report.read_bytes())


def independent(qemu, elf, data, log):
    run = guest(qemu, elf, data, ["-one-insn-per-tb", "-d", "exec,nochain", "-D", log])
    pcs = []
    for line in log.read_bytes().splitlines():
        if line.startswith(b"Trace "):
            match = TRACE_PC.match(line)
            require(match, f"unrecognized QEMU trace in {log}")
            pcs.append(int(match[1], 16))
    require(pcs, f"empty QEMU trace in {log}")
    return run, pcs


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


def flip(args, elf, seed, root):
    instrumented, r = analyze(args, elf, seed, args.pc, root)
    require(r["status"] == "boundary_witness" and r["stdin_hex"] == seed.hex(), str(r))
    require(r["taint_offsets"] == [4] and r["branch_pc"] == args.pc, "wrong source or branch")
    require(any(load["address"] - r["stdin_address"] == 4 and load["value"] == seed[4]
                for load in r["loads"]), "no matching guest load from the read")
    candidate = bytes.fromhex(r["candidate_hex"])
    require(len(seed) == len(candidate) and
            [i for i, (a, b) in enumerate(zip(seed, candidate)) if a != b] == r["taint_offsets"],
            "candidate changed an unrelated byte")
    (root / "candidate.bin").write_bytes(candidate)
    before, left = independent(args.qemu, elf, seed, root / "baseline-pcs.log")
    after, right = independent(args.qemu, elf, candidate, root / "candidate-pcs.log")
    require(same_output(instrumented, before), "instrumented execution disagrees with plain QEMU")
    for run, data in ((before, seed), (after, candidate)):
        require((run.returncode, run.stdout, run.stderr) == (0, parse_result(data), b""),
                f"unexpected parser result for {data.hex()}: {run.stdout!r} {run.stderr!r}")
    require(left.count(args.pc) == right.count(args.pc) == 1, "branch occurrence is ambiguous")
    i, j = left.index(args.pc), right.index(args.pc)
    require(left[:i+1] == right[:j+1], "execution diverged before the selected branch")
    before_pc, after_pc = left[i+1], right[j+1]
    require(before_pc == r["observed_next"] and
            before_pc == (r["target"] if r["taken"] else r["fallthrough"]) and
            after_pc == (r["fallthrough"] if r["taken"] else r["target"]) and before_pc != after_pc,
            "plain QEMU did not take the opposite edge")
    result = {"seed": seed.hex(), "candidate": candidate.hex(), "offsets": r["taint_offsets"],
              "compare_pc": hex(r["compare_pc"]), "branch_pc": hex(args.pc),
              "before_pc": hex(before_pc), "after_pc": hex(after_pc),
              "before_stdout": before.stdout.decode().rstrip(), "after_stdout": after.stdout.decode().rstrip(),
              "returncodes": [before.returncode, after.returncode], "stderr": ["", ""],
              "earlier_conditional_branches": r["prefix_branches"], "identical_prefix_pcs": i+1}
    save(root / "verified.json", result)
    print(f"{root.parent.name}/{root.name}: stdin[4] {seed[4]:02x} -> {candidate[4]:02x}; "
          f"BNE {args.pc:#x}: {before_pc:#x} -> {after_pc:#x}")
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
        ("thumb_entry", b"\2F", "unsupported", "requires_little_endian_a32", []),
        ("empty-read", b"", "unsupported", "stdin_read_outside_profile", []),
    )
    result = {}
    for name, seed, status, reason, offsets in expected:
        pc = symbols["guarded" if name == "empty-read" else name]
        run, r = analyze(args, args.controls, seed, pc, root / name)
        require(run.returncode == 0 and (r["status"], r["reason"], r["taint_offsets"]) ==
                (status, reason, offsets) and "candidate_hex" not in r, f"{name}: {r}")
        result[name] = {"status": status, "reason": reason, "offsets": offsets}
    seed = SEED[:6] + b"\x09\x05"
    run, r = analyze(args, elf, seed, args.pc, root / "payload-only")
    require(run.stdout == parse_result(seed) and r["taint_offsets"] == [4] and
            r["status"] == "boundary_witness", "payload-only control lost provenance")
    plain, pcs = independent(args.qemu, elf, seed, root / "payload-only" / "pcs.log")
    require(same_output(plain, run) and pcs.count(args.pc) == 1 and
            pcs[pcs.index(args.pc)+1] == r["fallthrough"], "payload-only edge changed")
    result["payload-only"] = {"stdout": run.stdout.decode().rstrip(), "offsets": r["taint_offsets"]}
    seed = b"X" + SEED[1:]
    run, r = analyze(args, elf, seed, args.pc, root / "bad-header")
    plain, pcs = independent(args.qemu, elf, seed, root / "bad-header" / "pcs.log")
    require(same_output(run, plain) and run.returncode == 2 and run.stdout == b"ERR\n" and
            args.pc not in pcs and "candidate_hex" not in r, "unreached branch produced a witness")
    result["bad-header"] = {"returncode": run.returncode, "branch_reached": False}
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("qemu", "plugin", "packet", "packed", "controls", "output"):
        p.add_argument("--" + key, type=Path, required=True)
    p.add_argument("--pc", required=True, type=lambda v: int(v, 0))
    args = p.parse_args()
    for key in ("qemu", "plugin", "packet", "packed", "controls", "output"):
        setattr(args, key, getattr(args, key).resolve())
    root = args.output
    root.mkdir(parents=True, exist_ok=False)
    rebuilt = root / "rebuilt.elf"
    capture = root / "capture.json"
    opt = ",".join(str(item).replace(",", ",,") for item in
                   [args.plugin, f"tf-arm-oep={capture}", f"tf-arm-image={rebuilt}"])
    packed = guest(args.qemu, args.packed, SEED, ["-plugin", opt])
    require(packed.returncode == 0 and packed.stdout == parse_result(SEED) and not packed.stderr,
            f"capture run failed: {packed.stderr!r}")
    image = json.loads(capture.read_bytes())
    require(image["image_status"] == "rebuilt" and image["status"] == "selected", str(image))
    evidence = {"qemu": sha(args.qemu), "plugin": sha(args.plugin), "packet": sha(args.packet),
                "packed": sha(args.packed), "rebuilt": sha(rebuilt), "oep": image["selected_oep"],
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
