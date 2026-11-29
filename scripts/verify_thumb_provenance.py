#!/usr/bin/env python3
"""Compare the Thumb packet parser's observed data, predicate and address sources with its input records."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_arm_branch import ElfImage, capture_parser, encoding, guest, independent, require, save, sha
from verify_thumb_it import SIZE_SITES, check_text, snapshots

END_PC = 0x110D0  # successful length check, before formatting the output
CASES = {
    "sum": ((1, b"\x03\x05"),), "xor": ((2, b"\x03\x05"),),
    "carry": ((1, b"\xff\x01"),), "xor-cancellation": ((2, b"\x80\x80"),),
    "zero-sum": ((1, b"\0\0"),), "zero-xor": ((2, b"\0\0"),),
    "no-records": (), "empty-record": ((1, b""),),
    "mixed": ((1, b"\x03\x05"), (2, b"\x62")),
    "three-records": ((1, b"\x07"), (2, b"\x07"), (1, b"\x07")),
    "empty-middle": ((2, b"\xaa"), (1, b""), (2, b"\xaa")),
    "length-zero": ((1, b""), (1, b"\x01\x05")),
    "length-one": ((1, b"\x01"), (2, b"\x05")),
}


def reference(records):
    packet = bytearray(b"TF\x01" + bytes([len(records)]))
    values, offsets = {"r5": 0, "r6": 0}, {"r5": [], "r6": []}
    selectors, addressed, lengths, visits = set(), set(), [], []
    total = 0
    for kind, payload in records:
        require(kind in (1, 2), "invalid reference record")
        tag = len(packet)
        packet.extend([kind, len(payload)])
        for byte in payload:
            reg = "r6" if kind == 1 else "r5"
            before = (values["r6"], values["r5"])
            offsets[reg].append(len(packet))
            packet.append(byte)
            if kind == 1:
                values[reg] += byte
            else:
                values[reg] ^= byte
            selectors.add(tag)
            addressed.update(lengths)
            visits.append((tag, list(lengths), kind, byte, before, (values["r6"], values["r5"])))
        total += len(payload)
        lengths.append(tag + 1)
    regs = {r: {"value": values[r], "data_offsets": offsets[r], "predicate_offsets": sorted(selectors),
                "address_offsets": sorted(addressed)} for r in values}
    return bytes(packet), f"bytes={total} sum={values['r6']} xor={values['r5']}\n".encode(), regs, visits


def observe(args, elf, data, report, pc=END_PC, split=False):
    options = ["-one-insn-per-tb"] if split else []
    plugin = str(args.plugin).replace(",", ",,")
    path = str(report).replace(",", ",,")
    run = guest(args.qemu, elf, data, [*options, "-plugin", f"{plugin},tf-thumb-observe={path},pc={pc:#x}"])
    require(report.is_file(), f"missing {report}: {run.stderr!r}")
    return run, json.loads(report.read_bytes())


def check_output(run, expected, code=0):
    require((run.returncode, run.stdout, run.stderr) == (code, expected, b""),
            f"unexpected result: {run.returncode}, {run.stdout!r}, {run.stderr!r}")


def sources(report, data, regs, visits):
    require(report["profile"] == "thumb-registers" and report["status"] == "observed_registers"
            and report["reason"] == "concrete_prefix_verified" and report["stdin_hex"] == data.hex()
            and report["requested_pc"] == END_PC and "candidate_hex" not in report, str(report))
    require(set(report["registers"]) == {f"r{i}" for i in range(15)}, "incomplete GPR observation")
    require(all(report["registers"][reg] == row for reg, row in regs.items()), "incorrect sum/XOR provenance")
    predicates = [{"pc": SIZE_SITES[0], "compare_pc": 0x11140, "z": kind == 1, "data_offsets": [tag],
                   "predicate_offsets": [], "address_offsets": lengths} for tag, lengths, kind, _, _, _ in visits]
    require(report["it_predicates"] == predicates, "incorrect IT selector")
    base = report["stdin_address"]
    reads = [(l["address"] - base, l["value"]) for l in report["loads"] if l["width"] == 1]
    require(sorted(reads) == list(enumerate(data)), "byte loads disagree with the completed read")


def inspect_case(args, elf, image, records, root):
    root.mkdir()
    data, expected, regs, visits = reference(records)
    run, report = observe(args, elf, data, root / "observation.json")
    check_output(run, expected)
    sources(report, data, regs, visits)
    split_run, split = observe(args, elf, data, root / "one-insn.json", split=True)
    check_output(split_run, expected)
    sources(split, data, regs, visits)
    words = [v for v in report["loads"] if v["width"] == 4]
    require(len(words) == 1, "wrong literal-pool load count")
    w = words[0]
    loc = image.offset_for(w["address"], 4)
    require(w["pc"] == 0x110a6 and w["address"] == 0x11154 and
            w["value"] == int.from_bytes(image.data[loc:loc+4], "little") == report["stdin_address"],
            "literal pool differs from the ELF")
    log = root / "cpu.log"
    plain, pcs = independent(args.qemu, elf, data, log, "thumb")
    check_output(plain, expected)
    require(pcs.count(END_PC) == 1, "ambiguous observation point")
    end = pcs.index(END_PC)
    start = end - report["steps"]
    require(start > 0 and pcs[start] == report["first_pc"] and pcs[end-1] == report["last_pc"] and
            encoding(image, pcs[start-1], "thumb") == b"\0\xdf", "incorrect modeled prefix after read")
    frames = snapshots(log, SIZE_SITES, len(visits))
    for i, (_, _, kind, byte, before, after) in enumerate(visits):
        visit = frames[4*i:4*i+4]
        middle = after if kind == 1 else before
        require(all(z == (kind == 1) and r[8] == kind and r[9] == byte for _, _, z, r in visit),
                "predicate or operand differs from the independent CPU trace")
        require([(r[6], r[5]) for _, _, _, r in visit] == [before, before, middle, after],
                "conditional register update differs from plain QEMU")
    return {"stdin": data.hex(), "stdout": plain.stdout.decode().strip(), "steps": report["steps"],
            "sum": report["registers"]["r6"], "xor": report["registers"]["r5"], "it_predicates": report["it_predicates"]}


def reject_cases(args, elf, root):
    root.mkdir()
    good, expected, _, _ = reference(CASES["sum"])
    long_input, long_output, _, _ = reference(((1, b"\x01"*59),))
    long_trace, trace_output, _, _ = reference(((1, b"\x01"*30),))
    definitions = (
        ("bad-magic", elf, b"X"+good[1:], END_PC, 2, b"ERR\n", None),
        ("truncated", elf, good[:-1], END_PC, 2, b"ERR\n", None),
        ("inside-it", elf, good, SIZE_SITES[1], 0, expected, "observation_inside_it"),
        ("read-limit", elf, long_input, END_PC, 0, long_output, "stdin_read_outside_profile"),
        ("step-limit", elf, long_trace, END_PC, 0, trace_output, "trace_limit"),
        ("store", args.controls, b"\x01F", 0x100f6, 0, b"", "unsupported_memory_access"),
        ("overwritten-flags", args.controls, b"\x05\0", 0x100e6, 0, b"", "unsupported_flags_or_condition"),
        ("outside-read", args.controls, b"\x03\x20F", 0x10100, 0, b"", "load_outside_stdin_snapshot"),
    )
    rows = {}
    for name, target, data, pc, code, stdout, reason in definitions:
        run, report = observe(args, target, data, root / (name+".json"), pc)
        plain, pcs = independent(args.qemu, target, data, root / (name+".log"), "thumb")
        check_output(run, stdout, code)
        check_output(plain, stdout, code)
        require(report["status"] == "unsupported" and not {"registers", "it_predicates", "candidate_hex"} &
                report.keys(), f"false observation: {name}")
        if reason:
            require(pc in pcs and report["reason"] == reason, f"{name}: {report['reason']}")
        else:
            require(pc not in pcs, f"{name}: unexpectedly reached success path")
        rows[name] = report["reason"]
    return rows


def matrix(args, forms, root):
    root.mkdir()
    raw = root / "observations"
    raw.mkdir()
    payloads = sorted({bytes([b, 5]) for b in range(256)} | {bytes([3, b]) for b in range(256)})
    cases = [(kind, p) for kind in (1, 2) for p in payloads]

    def check(case):
        data, expected, regs, visits = reference((case,))
        results = {}
        for name, elf in forms.items():
            report_path = raw / (name+"-"+data.hex()+".json")
            run, report = observe(args, elf, data, report_path)
            sources(report, data, regs, visits)
            check_output(run, expected)
            plain = guest(args.qemu, elf, data)
            check_output(plain, expected)
            results[name] = {"stdout": plain.stdout.decode().strip(), "exit": plain.returncode,
                             "sum": report["registers"]["r6"], "xor": report["registers"]["r5"]}
            report_path.unlink()
        require(results["original"] == results["rebuilt"], data.hex())
        return {"stdin": data.hex(), **results}

    with (root / "replays.jsonl").open("x") as log, ThreadPoolExecutor(min(4, len(os.sched_getaffinity(0)))) as pool:
        for row in pool.map(check, cases):
            log.write(json.dumps(row, separators=(",", ":"))+"\n")
    raw.rmdir()
    return {"unique_packets": len(cases), "forms": len(forms), "instrumented": len(cases)*len(forms),
            "plain": len(cases)*len(forms), "sha256_jsonl": sha(root / "replays.jsonl")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("qemu", "plugin", "packet", "packed", "controls", "output"):
        parser.add_argument("--"+key, required=True, type=Path)
    args = parser.parse_args()
    for k, v in vars(args).items():
        setattr(args, k, v.resolve())
    args.isa = "thumb"
    root = args.output
    root.mkdir(parents=True)
    rebuilt, entry = capture_parser(args, root)
    forms, groups = {"original": args.packet, "rebuilt": rebuilt}, {}
    for form, elf in forms.items():
        group = root / form
        group.mkdir()
        image = ElfImage(elf)
        check_text(elf, (*SIZE_SITES, END_PC), ["0cbf", "4e44", "85ea0905", "efe7", "2148"])
        groups[form] = {name: inspect_case(args, elf, image, records, group/name) for name, records in CASES.items()}
    require(groups["original"] == groups["rebuilt"], "original/rebuilt provenance differs")
    rows = groups["rebuilt"]
    a, b = (bytes.fromhex(rows[k]["stdin"]) for k in ("length-zero", "length-one"))
    require([i for i,(x,y) in enumerate(zip(a,b,strict=True)) if x != y] == [5], "length control changed")
    require(rows["zero-sum"]["stdout"] == rows["zero-xor"]["stdout"] and
            rows["zero-sum"]["sum"]["data_offsets"] != rows["zero-xor"]["sum"]["data_offsets"],
            "equal-output control lost its data-flow distinction")
    neg = reject_cases(args, rebuilt, root / "negative")
    print(f"{len(CASES)} detailed cases per ELF; {len(neg)} rejection controls passed.", flush=True)
    counts = matrix(args, forms, root / "matrix")
    save(root / "evidence.json", {"status": "PASS", "cases": groups, "controls": neg, "matrix": counts,
         "oep": entry, "end_pc": hex(END_PC), "qemu_sha256": sha(args.qemu), "plugin_sha256": sha(args.plugin),
         "packed_sha256": sha(args.packed), "elf_sha256": {n: sha(f) for n,f in forms.items()}})
    print(f"PASS: {counts['unique_packets']} unique packets; {counts['instrumented']} DTA runs; "
          f"{counts['plain']} plain QEMU replays.", flush=True)


if __name__ == "__main__":
    main()
