#!/usr/bin/env python3
"""Compare predicated register writes in two fixed builds of the benign packet.c fixture."""
import argparse
import json
from pathlib import Path
import re
import sys
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_arm_branch import (ElfImage, SEED, TRACE_PC, analyze, capture_parser, encoding,
                               flip, independent, parse_result, replay_witness, require, save, sha)

# The sites and the ELF bytes identify the two GCC 14.2 test builds.
TAG_PC = 0x1114A
TAG_SITES = (0x11132, 0x11134, 0x11136, 0x1113A)
SIZE_SITES = (0x11148, 0x1114A, 0x1114C, 0x11150)
REG = re.compile(rb"R(\d\d)=([0-9a-fA-F]{8})")


def read(path):
    return json.loads(path.read_bytes())


def check_text(elf, sites, words):
    image = ElfImage(elf)
    actual = [encoding(image, pc, "thumb").hex() for pc in sites]
    require(actual == words, f"unexpected code at IT fixture sites: {actual}")


def snapshots(log, sites, visits):
    """Read architectural register snapshots immediately before and after each IT slot."""
    rows = []
    regs = {}
    pc = None
    for line in log.read_bytes().splitlines():
        if line.startswith(b"Trace "):
            match = TRACE_PC.match(line)
            require(match and pc is None, "partial register frame")
            pc = int(match[1], 16)
            regs = {}
        elif line.startswith(b"R") and pc in sites:
            regs.update((int(k), int(v, 16)) for k, v in REG.findall(line))
        elif line.startswith(b"PSR="):
            if pc in sites:
                psr = int(line[4:12], 16)
                require(len(regs) == 16 and regs[15] == pc and psr & 0x20, "invalid Thumb register frame")
                rows.append((pc, (psr >> 8 & 0xfc) | (psr >> 25 & 3), bool(psr & (1 << 30)), regs))
            pc = None
    require(pc is None and [r[0] for r in rows] == list(sites) * visits, "unexpected IT visits")
    require([r[1] for r in rows] == [0, 0x0c, 0x18, 0] * visits, "CPSR.IT disagrees with ITE EQ")
    return rows


def packet_output(run, data):
    require((run.returncode, run.stdout, run.stderr) == (0, parse_result(data), b""), "packet output mismatch")


def check_tag(args, old_plugin, root):
    root.mkdir()
    rebuilt, entry = capture_parser(args, root)
    old = SimpleNamespace(**{**vars(args), "plugin": old_plugin})
    forms = {}
    for form, elf in (("original", args.packet), ("rebuilt", rebuilt)):
        group = root / form
        group.mkdir()
        check_text(elf, (*TAG_SITES[:3], TAG_PC), ["0cbf", "0725", "4ff00905", "02d1"])
        seed = SEED
        rows = []
        for label in ("forward", "reverse"):
            check = group / label
            run, rejected = analyze(old, elf, seed, TAG_PC, group / ("old-" + label))
            packet_output(run, seed)
            require(rejected["status"] == "unsupported" and rejected["reason"] == "thumb_it_block"
                    and "candidate_hex" not in rejected, "old implementation accepted the IT fixture")
            candidate, result = flip(args, elf, seed, check)
            require(candidate[4] == 3 - seed[4], "wrong type")
            report = read(check / "analysis.json")
            require((report["it_blocks"], report["it_slots"], report["it_executed"]) == (1, 2, 1)
                    and report["observed_taint_offsets"] == [4], "IT provenance or slot count")
            for logname, data in (("baseline-pcs.log", seed), ("candidate-pcs.log", candidate)):
                frames = snapshots(check / logname, TAG_SITES, 1)
                kind = data[4]
                require(all(z == (kind == 1) for _, _, z, _ in frames), "incorrect tag predicate")
                expected = [1, 1, 7, 7] if kind == 1 else [2, 2, 2, 9]
                require([regs[5] for _, _, _, regs in frames] == expected, "unexpected r5 writes")
            rows.append(result)
            seed = candidate
        require(seed == SEED, "tag round trip")
        forms[form] = rows
    require(forms["original"] == forms["rebuilt"], "tag witnesses differ between forms")
    return {"oep": entry, "old_rejections": 4, "inversions": 4, "forms": forms}


def check_size(args, root, data_by_type):
    root.mkdir()
    rebuilt, entry = capture_parser(args, root)
    forms = {}
    for form, elf in (("original", args.packet), ("rebuilt", rebuilt)):
        group = root / form
        group.mkdir()
        check_text(elf, SIZE_SITES, ["0cbf", "4e44", "85ea0905", "efe7"])
        checks = []
        for seed in data_by_type:
            kind = seed[4]
            for payload in (seed[6:], b"\xff\x01", b"\x80\x80"):
                data = seed[:6] + payload
                log = group / (data.hex() + ".log")
                run, _ = independent(args.qemu, elf, data, log, "thumb")
                packet_output(run, data)
                frames = snapshots(log, SIZE_SITES, 2)
                total = checksum = 0
                for i, byte in enumerate(payload):
                    before = (total, checksum)
                    if kind == 1:
                        total += byte
                    middle = (total, checksum)
                    if kind == 2:
                        checksum ^= byte
                    visit = frames[i * 4:(i + 1) * 4]
                    require(all(z == (kind == 1) and regs[8] == kind and regs[9] == byte
                                for _, _, z, regs in visit), "wrong type, payload or Z at IT")
                    require([(regs[6], regs[5]) for _, _, _, regs in visit] ==
                            [before, before, middle, (total, checksum)], "sum/XOR register mismatch")
                checks.append({"stdin": data.hex(), "visits": len(payload), "sum": total, "xor": checksum,
                               "stdout": run.stdout.decode().strip(), "exit": run.returncode})
        forms[form] = checks
    require(forms["original"] == forms["rebuilt"], "size-optimized packet registers differ")
    return {"oep": entry, "replays": sum(len(v) for v in forms.values()), "forms": forms}


def check_controls(args, elf, root):
    root.mkdir()
    checks = {}
    # predicate byte, old source byte and alternative new source byte are distinct.
    cases = (
        ("overwrite", bytes([0, 1, 6, 7]), 0x100e2, [1, 2, 3], [1, 3], 1, 1, 11),
        ("preserve", bytes([0, 0, 7, 6]), 0x100e2, [1, 2, 3], [1, 2], 1, 0, 11),
        ("fixed-skip", bytes([2, 1, 7, 8]), 0x100f2, [2], [2], 1, 0, 11),
        ("ittee-ne", bytes([1, 0, 0, 0]), 0x1010c, [1], [1], 4, 2, 10),
        ("ittee-eq", bytes([1, 1, 0, 0]), 0x1010c, [1], [1], 4, 2, 11),
    )
    for name, data, pc, offsets, live, slots, executed, status in cases:
        directory = root / name
        before, after, _, row = replay_witness(args, elf, pc, data, directory, offsets)
        require((before.returncode, after.returncode) == (status, 21 - status) and
                not (before.stdout or before.stderr or after.stdout or after.stderr), f"{name}: exit status")
        default = read(directory / "analysis.json")
        split_run, split = analyze(args, elf, data, pc, directory / "single-insn-tbs", ["-one-insn-per-tb"])
        require(split_run.returncode == status, "single-instruction TB status")
        for report in (default, split):
            require(report["status"] == "boundary_witness" and report["taint_offsets"] == offsets and
                    (report["observed_taint_offsets"], report["it_blocks"], report["it_slots"],
                     report["it_executed"]) == (live, 1, slots, executed), f"{name}: live sources or mask")
        checks[name] = {"branch": row, "live_sources": live, "symbolic_sources": offsets}
    for name, mode, value, reason in (("load-executed", 3, 1, "unsupported_it_slot"),
                                      ("load-skipped", 3, 0, "unsupported_it_slot"),
                                      ("explicit-flags", 4, 1, "unsupported_it_flags"),
                                      ("unsigned-hi", 5, 1, "unsupported_it_header")):
        data = bytes([mode, value, 0, 0])
        _, report = analyze(args, elf, data, 0x100d6, root / name)
        require((report["status"], report["reason"]) == ("unsupported", reason) and
                "candidate_hex" not in report, f"{name}: incorrect rejection")
        checks[name] = {"status": "unsupported", "reason": reason}
    return checks


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("fixtures", "qemu", "plugin", "old-plugin", "output"):
        p.add_argument("--" + arg, required=True, type=Path)
    options = p.parse_args()
    root = options.output.resolve()
    root.mkdir(parents=True)
    fixtures = options.fixtures.resolve()
    def parser_args(name):
        return SimpleNamespace(isa="thumb", qemu=options.qemu.resolve(), plugin=options.plugin.resolve(),
                               pc=TAG_PC, packet=fixtures / (name + ".thumb"),
                               packed=fixtures / (name + ".thumb.upx"))
    tag_args = parser_args("tag")
    tag = check_tag(tag_args, options.old_plugin.resolve(), root / "tag")
    witnesses = [bytes.fromhex(row["candidate"]) for row in tag["forms"]["original"]]
    size = check_size(parser_args("size"), root / "size", witnesses)
    controls = check_controls(tag_args, fixtures / "it-controls.thumb", root / "controls")
    save(root / "evidence.json", {"status": "PASS", "qemu": sha(tag_args.qemu), "plugin": sha(tag_args.plugin),
                                  "previous_plugin": sha(options.old_plugin.resolve()), "tag": tag,
                                  "size": size, "controls": controls})
    print(f"PASS: {tag['inversions']} verified IT-to-BNE inversions, {tag['old_rejections']} old-plugin "
          f"rejections, {size['replays']} natural GCC -Os register replays, {len(controls)} IT controls.")


if __name__ == "__main__":
    main()
