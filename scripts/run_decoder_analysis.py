"""Compare decoder behavior and byte provenance on ready Linux ELF files."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import select
import statistics
import subprocess
import tempfile
import time

from scripts import i386_base64
from taintforge_env.elf_target import inspect_elf_target


CASES = {
    "base64": (
        ("quartet", (b"QUJD",)),
        ("split_quartet", (b"QU", b"JD")),
        ("equal_values", (b"AAAA",)),
        ("all_ones", (b"////",)),
        ("two_quartets", (b"AAE", b"CA/", b"7/")),
    ),
    "xxd": (
        ("pairs", (b"41 42\n",)),
        ("split_pair", (b"4", b"1 42\n")),
        ("mixed_case", (b"aA0", b"00f\nFf")),
        ("equal_values", (b"414141",)),
        ("whitespace", (b"  00\t", b" fF\n", b"c3")),
    ),
}
# Each probe replaces one symbol in the input shared by the first two layouts.
INFLUENCE_PROBES = {
    "base64": (b"RUJD", b"QFJD", b"QUYD", b"QUJC"),
    "xxd": (b"51 42\n", b"40 42\n", b"41\t42\n", b"41 52\n", b"41 43\n"),
}
SITES = {
    "base64": (0xAF2F8, 0xAF27E, 0xB8ACE),
    "xxd": (0x150AF8, 0x150B06, 0x158492),
}
PROFILE_ELFS = {
    "base64": {
        "0a58280553462be5d8064f510a8abceef2610fb549d82f52027bcfc9cbdf9d1d",
        "84df97c493399eec5c45681c202b4ce6551782dd806000c52a4730373f90466a",
    },
    "xxd": {
        "5cc7b0c5187d5156f2034aa836d7d38ea14262acf98f4312ca0031abdd311695",
        "9ae041730aec162bc24ae511e17618b0e1a61e677828da88e18326a8fdd8bd76",
    },
}
BASE64_STORES = (0x114F34, 0x114F3C, 0x114F32)
ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
HEX_DIGITS = b"0123456789abcdefABCDEF"
STDIN_READ = re.compile(rb"^\s*\d+ read\(0,[^,]*,\d+\)\s*=\s*(-?\d+)\b", re.MULTILINE)
TIME_LIMIT = 30


def sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def expected_result(decoder, data):
    if decoder == "base64":
        stdout = base64.b64decode(data, validate=True)
        offsets = [[pos + lane, pos + lane + 1] for pos in range(0, len(data), 4) for lane in range(3)]
    else:
        stdout = bytes.fromhex(data.decode("ascii"))
        digits = [index for index, value in enumerate(data) if value in HEX_DIGITS]
        offsets = [digits[index:index + 2] for index in range(0, len(digits), 2)]
    if len(stdout) != len(offsets):
        raise ValueError("The fixed input does not match the decoder profile")
    return stdout, offsets


def guest_command(qemu, elf, decoder, options):
    command = [qemu, "-seed", "17", *options]
    if decoder == "base64":
        return [*command, "-0", "busybox", elf, "base64", "-d"]
    return [*command, elf, "-r", "-p"]


def run_guest(command, packets, cwd=None):
    # Packet-mode stdin preserves the write boundaries across guest read calls.
    read_fd, write_fd = os.pipe2(os.O_DIRECT | os.O_CLOEXEC)
    start = time.perf_counter_ns()
    deadline = time.monotonic() + TIME_LIMIT
    with os.fdopen(read_fd, "rb", buffering=0) as source, os.fdopen(write_fd, "wb", buffering=0) as writer:
        with subprocess.Popen(command, cwd=cwd, stdin=source, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as guest:
            source.close()
            try:
                os.set_blocking(write_fd, False)
                for packet in packets:
                    writable = select.select([], [write_fd], [], max(0, deadline - time.monotonic()))[1]
                    if not writable:
                        raise TimeoutError("Guest did not consume stdin packets")
                    if os.write(write_fd, packet) != len(packet):
                        raise OSError("Short write to packet-mode stdin")
                writer.close()
                stdout, stderr = guest.communicate(timeout=max(0.01, deadline - time.monotonic()))
            except BaseException:
                guest.kill()
                guest.communicate()
                raise
    return (guest.returncode, stdout, stderr), time.perf_counter_ns() - start


def plugin_arguments(plugin, decoder, data, receipt):
    pc, resume, refill = SITES[decoder]
    args = [str(plugin), f"tf-thumb-observe={receipt}", f"pc={pc:#x}", f"resume={resume:#x}",
            "visits=eof", f"refill={refill:#x}", "offsets=absolute"]
    if decoder == "base64":
        args += ["after-eof=0x114f08", "stop=0x114f3e", f"stops={len(data) // 4}",
                 f"byte-map=0x114f12:0x114f26:6:{ALPHABET.hex()}"]
    return ["-plugin", ",".join(arg.replace(",", ",,") for arg in args)]


def unsupported_reason(target, decoder, plugin):
    if target.arch == "i386" and decoder == "base64":
        images = i386_base64.IMAGES.values()
    elif target.arch == "arm" and target.entry_point & 1:
        images = PROFILE_ELFS[decoder]
    else:
        return "decoder_profile_requires_thumb"
    if target.sha256 not in images:
        return "no_verified_sites_for_elf"
    if plugin is None:
        return "plugin_not_provided"
    return None


def read_layout(log, sizes):
    reads = [int(size) for size in STDIN_READ.findall(log.read_bytes())]
    eof = reads[len(sizes):]
    return reads, reads[:len(sizes)] == sizes and bool(eof) and all(size == 0 for size in eof)


def run_plain(qemu, elf, decoder, packets, log):
    execution, _ = run_guest(guest_command(qemu, elf, decoder, ["-d", "strace", "-D", log]), packets)
    reads, partition = read_layout(log, [len(packet) for packet in packets])
    return execution, reads, partition


def receipt_bytes(receipt, decoder, data, sizes, count):
    pc, resume, refill = SITES[decoder]
    reason = "after_eof_prefix_verified" if decoder == "base64" else "stdin_eof_and_exit_verified"
    header = (receipt["schema"], receipt["profile"], receipt["status"], receipt["reason"],
              receipt["requested_pc"], receipt["resume_pc"], receipt["refill_pc"], receipt["stdin_hex"],
              receipt["offset_mode"], receipt["eof"]["offset"])
    if header != (1, "thumb-stream-registers", "observed_windows", reason, pc, resume, refill,
                  data.hex(), "absolute", len(data)):
        raise ValueError("Observer did not verify the expected input, sites and completion")
    start = 0
    reads = []
    for size in sizes:
        reads.append((start, size))
        start += size
    if [(row["offset"], row["length"]) for row in receipt["reads"]] != reads:
        raise ValueError("Observer read layout differs from the plain QEMU trace")

    if decoder == "xxd":
        rows = [visit["registers"]["r0"] for visit in receipt["visits"]]
        if receipt["completed_visits"] != count or receipt["guest_exit_code"] != 0:
            raise ValueError("xxd observation did not reach EOF and exit")
    else:
        consumer = receipt["after_eof"]
        rows = sorted((row for row in consumer["byte_accesses"] if row["store"]),
                      key=lambda row: row["address"])
        if (receipt["completed_visits"] != len(data) or consumer["byte_map_matches"] != len(data)
                or (consumer["entry_pc"], consumer["stop_pc"]) != (0x114F08, 0x114F3E)):
            raise ValueError("Base64 observation missed classifier inputs")
        if rows and any(row["address"] != rows[0]["address"] + index or row["pc"] != BASE64_STORES[index % 3]
                        for index, row in enumerate(rows)):
            raise ValueError("Base64 output stores are incomplete or out of order")
    if len(rows) != count:
        raise ValueError("The observer byte count differs from the concrete output")
    return rows


def byte_details(rows, packets, stdout, expected_offsets):
    membership = [index for index, packet in enumerate(packets, 1) for _ in packet]
    details = []
    for index, (row, value, expected) in enumerate(zip(rows, stdout, expected_offsets, strict=True)):
        offsets = row.get("data_offsets")
        valid = isinstance(offsets, list) and all(type(pos) is int and 0 <= pos < len(membership) for pos in offsets)
        exact = (valid and type(row.get("value")) is int and row["value"] == value and offsets == expected
                 and row.get("external_data") is False
                 and not (row.get("predicate_offsets") or row.get("address_offsets")))
        details.append({"output_offset": index, "value": row.get("value"), "data_offsets": offsets,
                        "expected_offsets": expected,
                        "source_reads": [membership[pos] for pos in offsets] if valid else [],
                        "exact": exact})
    return details


def check_provenance(receipt, decoder, data, packets, stdout, expected_offsets):
    result = {"status": "unsupported", "reason": receipt["reason"], "last_pc": receipt.get("last_pc"),
              "bytes": []}
    if receipt["status"] == "unsupported":
        return result
    try:
        rows = receipt_bytes(receipt, decoder, data, [len(packet) for packet in packets], len(stdout))
        details = byte_details(rows, packets, stdout, expected_offsets)
    except (KeyError, TypeError, ValueError) as error:
        return {**result, "status": "mismatch", "reason": str(error)}
    if not all(row["exact"] for row in details):
        return {**result, "status": "mismatch", "reason": "output_byte_or_sources_differ", "bytes": details}
    sink = "decoder_byte_store" if decoder == "base64" else "decoder_register_r0"
    return {**result, "status": "verified", "observation_point": sink, "bytes": details}


def observe_case(qemu, plugin, target, decoder, packets, directory, plain, expected_offsets):
    data = b"".join(packets)
    directory = directory.resolve()
    native = target.arch == "i386"
    receipt = directory / ("observer.jsonl" if native else "observer.json")
    options = (i386_base64.plugin_options(plugin, directory) if native else
               plugin_arguments(plugin, decoder, data, receipt))
    command = guest_command(qemu, Path(target.path), decoder, options)
    if native:
        # The general-purpose plugin also writes its own unpacker artifacts.
        with tempfile.TemporaryDirectory(dir=directory) as work:
            observed, elapsed = run_guest(command, packets, cwd=work)
    else:
        observed, elapsed = run_guest(command, packets)
    matched = observed == plain
    try:
        if native:
            # The native plugin shares the host stderr stream with QEMU. The
            # syscall trace identifies guest writes to fd 2 in this invocation.
            (directory / "observer.stderr").write_bytes(observed[2])
            trace = (directory / "observer.strace").read_bytes()
            matched = observed[:2] == plain[:2] and plain[2] == b"" and not i386_base64.STDERR_WRITE.search(trace)
        if not matched or not receipt.is_file():
            raise ValueError("observer_execution_differs_or_no_receipt")
        if native:
            stores, writes = i386_base64.receipt_rows(receipt, trace, target.sha256, packets, plain[1])
            stored = byte_details(stores, packets, plain[1], expected_offsets)
            written = byte_details(writes, packets, plain[1], expected_offsets)
            exact = all(row["exact"] for row in stored + written)
            provenance = {"status": "verified" if exact else "mismatch", "observation_point": "stdout_write",
                          "reason": "stdout_verified" if exact else "output_byte_or_sources_differ",
                          "bytes": written, "store_bytes": stored}
        else:
            provenance = check_provenance(json.loads(receipt.read_bytes()), decoder, data, packets,
                                          plain[1], expected_offsets)
    except (OSError, KeyError, TypeError, ValueError) as error:
        provenance = {"status": "mismatch", "reason": str(error), "bytes": []}
    return matched, provenance, elapsed


def run_case(qemu, plugin, target, decoder, name, packets, directory):
    directory.mkdir()
    elf = Path(target.path)
    data = b"".join(packets)
    stdout, expected_offsets = expected_result(decoder, data)
    plain, reads, partition = run_plain(qemu, elf, decoder, packets, directory / "plain.strace")
    case = {"name": name, "input_hex": data.hex(), "packet_sizes": [len(packet) for packet in packets],
            "read_returns": reads, "plain": {"exit_code": plain[0], "stdout_hex": plain[1].hex(),
                                           "stderr_hex": plain[2].hex()},
            "expected_stdout_hex": stdout.hex(),
            "concrete_match": plain == (0, stdout, b"") and partition,
            "observed_execution_match": None}
    reason = unsupported_reason(target, decoder, plugin)
    if reason:
        case["provenance"] = {"status": "unsupported", "reason": reason, "bytes": []}
    elif case["concrete_match"]:
        case["observed_execution_match"], case["provenance"], _ = observe_case(
            qemu, plugin, target, decoder, packets, directory, plain, expected_offsets)
    else:
        case["provenance"] = {"status": "mismatch", "reason": "plain_execution_or_read_layout_differs", "bytes": []}
    return case


def check_influence(qemu, elf, decoder, baseline, directory):
    data = bytes.fromhex(baseline["input_hex"])
    _, expectations = expected_result(decoder, data)
    result = {"case": baseline["name"], "status": "baseline_failed", "expected_sources": expectations,
              "observed_sources": [], "labels_match": None, "trials": []}
    if not baseline["concrete_match"]:
        return result

    directory.mkdir()
    before = bytes.fromhex(baseline["plain"]["stdout_hex"])
    sizes = baseline["packet_sizes"]
    sources = [set() for _ in before]
    for probe in INFLUENCE_PROBES[decoder]:
        (changed_at,) = (i for i, (a, b) in enumerate(zip(data, probe, strict=True)) if a != b)
        packets, start = [], 0
        for size in sizes:
            packets.append(probe[start:start + size])
            start += size

        expected, _ = expected_result(decoder, probe)
        run, reads, partition = run_plain(qemu, elf, decoder, packets, directory / f"{changed_at}.strace")
        matched = run == (0, expected, b"") and partition and len(run[1]) == len(before)
        changes = None
        if matched:
            changes = [i for i, (a, b) in enumerate(zip(before, run[1], strict=True)) if a != b]
            for index in changes:
                sources[index].add(changed_at)
        result["trials"].append({"input_hex": probe.hex(), "changed_input_offset": changed_at,
                                 "changed_output_offsets": changes, "read_returns": reads,
                                 "exit_code": run[0], "stdout_hex": run[1].hex(), "stderr_hex": run[2].hex(),
                                 "concrete_match": matched})

    observed = [sorted(offsets) for offsets in sources]
    provenance = baseline["provenance"]
    labels_match = None
    if provenance["status"] == "verified":
        labels_match = observed == [row["data_offsets"] for row in provenance["bytes"]]
    passed = observed == expectations and labels_match is not False and all(
        trial["concrete_match"] for trial in result["trials"])
    return {**result, "status": "verified" if passed else "mismatch", "observed_sources": observed,
            "labels_match": labels_match}


def summarize_influence(forms):
    layouts = [row for form in forms.values() for row in form["influence"]]
    trials = [trial for row in layouts for trial in row["trials"]]
    confirmed = sum(len(set(expected) & set(observed)) for row in layouts
                    for expected, observed in zip(row["expected_sources"], row["observed_sources"]))
    return {"layouts": len(layouts), "verified_layouts": sum(row["status"] == "verified" for row in layouts),
            "trials": len(trials), "expected_edges": sum(len(offsets) for row in layouts
                                                       for offsets in row["expected_sources"]),
            "confirmed_edges": confirmed, "observer_agreements": sum(row["labels_match"] is True for row in layouts),
            "unchanged_controls": sum(trial["changed_output_offsets"] == [] for trial in trials)}


def time_runs(qemu, plugin, elf, decoder, packets, repeats, directory):
    target = inspect_elf_target(elf)
    stdout, expected_offsets = expected_result(decoder, b"".join(packets))
    expected_run = (0, stdout, b"")
    plain_command = guest_command(qemu, Path(target.path), decoder, [])
    samples = {"plain": []}
    if plugin is not None:
        samples["observer"] = []
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        for index in range(repeats):
            modes = list(samples) if index % 2 == 0 else list(reversed(samples))
            for mode in modes:
                if mode == "observer":
                    run_dir = Path(tmp) / str(index)
                    run_dir.mkdir()
                    matched, provenance, elapsed = observe_case(qemu, plugin, target, decoder, packets, run_dir,
                                                                expected_run, expected_offsets)
                    matched = matched and provenance["status"] == "verified"
                else:
                    observed, elapsed = run_guest(plain_command, packets)
                    matched = observed == expected_run
                if not matched:
                    raise ValueError("Timing run disagrees with the verified run")
                samples[mode].append(elapsed)
    medians = {mode: statistics.median(values) / 1e6 for mode, values in samples.items()}
    timing = {"repeats": repeats, "scope": "process_launch_to_exit", "median_ms": medians, "samples_ns": samples}
    if plugin is not None and target.arch == "i386":
        timing["observer_includes_guest_strace"] = True
    return timing


def summarize(cases):
    statuses = [case["provenance"]["status"] for case in cases]
    rows = [row for case in cases for row in case["provenance"]["bytes"]]
    exact = sum(row["exact"] for row in rows)
    summary = {"cases": len(cases), "concrete_matches": sum(case["concrete_match"] for case in cases),
               "verified_cases": statuses.count("verified"), "unsupported_cases": statuses.count("unsupported"),
               "mismatches": statuses.count("mismatch"),
               "expected_bytes": sum(len(bytes.fromhex(case["expected_stdout_hex"])) for case in cases),
               "observed_bytes": len(rows), "exact_bytes": exact,
               "exact_label_rate": exact / len(rows) if rows else None,
               "cross_read_exact_bytes": sum(row["exact"] and len(set(row["source_reads"])) > 1 for row in rows)}
    if any("store_bytes" in case["provenance"] for case in cases):
        stored = [row for case in cases for row in case["provenance"].get("store_bytes", [])]
        summary.update(observed_store_bytes=len(stored), exact_store_bytes=sum(row["exact"] for row in stored))
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--decoder", required=True, choices=tuple(CASES))
    for name in ("qemu", "original", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--rebuilt", type=Path, help="Ready rebuilt ELF for the same decoder")
    parser.add_argument("--plugin", type=Path)
    parser.add_argument("--repeats", type=int, default=9)
    parser.add_argument("--verify-influence", action="store_true",
                        help="Check byte influence using fixed single-symbol substitutions under plain QEMU")
    args = parser.parse_args()
    targets = {"original": inspect_elf_target(args.original)}
    if args.rebuilt:
        targets["rebuilt"] = inspect_elf_target(args.rebuilt)
    arch = targets["original"].arch
    if arch not in {"arm", "i386"} or any(target.arch != arch or not target.static or target.elf_class != 32
                                          or target.endianness != "little" for target in targets.values()):
        parser.error("Provide static little-endian ELF files for the same ARM32 or i386 architecture")
    if not 0 <= args.repeats <= 31:
        parser.error("--repeats must be between 0 and 31")
    qemu = args.qemu.resolve(strict=True)
    plugin = args.plugin.resolve(strict=True) if args.plugin else None
    version = subprocess.check_output([qemu, "--version"], text=True, timeout=TIME_LIMIT).splitlines()[0]
    if version.split()[0] not in {f"qemu-{arch}", f"qemu-{arch}-static"}:
        parser.error(f"Expected qemu-{arch}, found {version}")
    output = args.output.resolve()
    output.mkdir(parents=True)
    forms = {}
    for name, target in targets.items():
        directory = output / name
        directory.mkdir()
        cases = [run_case(qemu, plugin, target, args.decoder, case, packets, directory / case)
                 for case, packets in CASES[args.decoder]]
        timing = None
        if args.repeats and cases[0]["concrete_match"] and cases[0]["provenance"]["status"] != "mismatch":
            selected = plugin if cases[0]["provenance"]["status"] == "verified" else None
            timing = time_runs(qemu, selected, Path(target.path), args.decoder, CASES[args.decoder][0][1],
                               args.repeats, directory)
        isa = "thumb" if arch == "arm" and target.entry_point & 1 else arch
        forms[name] = {"elf_sha256": target.sha256, "entry": target.entry_point, "isa": isa, "cases": cases,
                       "timing": timing}
        if args.verify_influence:
            influence = directory / "influence"
            influence.mkdir()
            forms[name]["influence"] = [check_influence(qemu, Path(target.path), args.decoder, case,
                                                        influence / case["name"]) for case in cases[:2]]
    summary = summarize([case for form in forms.values() for case in form["cases"]])
    failed = summary["mismatches"] or summary["concrete_matches"] != summary["cases"]
    if args.verify_influence:
        summary["influence"] = influence = summarize_influence(forms)
        failed = failed or influence["verified_layouts"] != influence["layouts"]
    status = "failed" if failed else "unsupported" if summary["unsupported_cases"] else "verified"
    report = {"schema": 1, "profile": "decoder-behavior", "status": status, "architecture": arch,
              "decoder": args.decoder, "qemu_version": version, "qemu_sha256": sha256(qemu),
              "plugin_sha256": sha256(plugin) if plugin else None, "forms": forms, "summary": summary}
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"{arch}/{args.decoder}: {status}; {summary['concrete_matches']}/{summary['cases']} plain cases, "
          f"{summary['exact_bytes']}/{summary['expected_bytes']} exact byte labels. {output / 'report.json'}")
    if "exact_store_bytes" in summary:
        print(f"i386 Base64: {summary['exact_store_bytes']}/{summary['expected_bytes']} exact decoder-store labels, "
              f"{summary['exact_bytes']}/{summary['expected_bytes']} exact stdout labels.")
    if args.verify_influence:
        print(f"Influence: {influence['verified_layouts']}/{influence['layouts']} verified layouts; "
              f"{influence['confirmed_edges']}/{influence['expected_edges']} confirmed edges in "
              f"{influence['trials']} plain QEMU probes.")
    return int(bool(failed))


if __name__ == "__main__":
    raise SystemExit(main())
