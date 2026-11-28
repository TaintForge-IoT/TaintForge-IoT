"""Run the ARM32 detector on a packed ELF, then check its saved report against a static reference."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess

from taintforge_env.elf_runtime import ElfImage


def check_reference(report: dict, reference: Path) -> dict:
    image = ElfImage(reference)
    target = image.target
    if (target.arch, target.elf_class, target.endianness, target.file_type_id, target.static) != (
        "arm", 32, "little", 2, True
    ):
        raise ValueError("the reference must be a static little-endian ARM32 ET_EXEC")
    if report.get("status") != "selected":
        raise ValueError(f"detector status: {report.get('status')}")
    entry = target.entry_point
    pc = int(report["runtime_pc"], 16)
    thumb = bool(int(report["cpsr"], 16) & 32)
    if (int(report["selected_oep"], 16) != entry or (pc | int(thumb)) != entry or
            pc & 1 or report["isa"] != ("thumb" if thumb else "arm")):
        raise ValueError("selected entry or instruction-set state differs from the reference")
    evidence = report["entry_bytes"]
    size = len(evidence)
    if size not in ((2, 4) if thumb else (4,)):
        raise ValueError("invalid instruction width")
    loads = [s for s in image.segments if s.kind == 1 and s.flags & 1 and
             s.address <= pc and pc + size <= s.address + s.file_size]
    if len(loads) != 1:
        raise ValueError("entry is outside a unique executable file range")
    offset = loads[0].offset + pc - loads[0].address
    actual = bytes(b["value"] for b in evidence)
    if image.data[offset:offset + size] != actual:
        raise ValueError("written instruction bytes differ from the reference")
    if thumb and size != (4 if int.from_bytes(actual[:2], "little") >> 11 >= 29 else 2):
        raise ValueError("Thumb instruction width differs from the reference")
    lo, hi = (int(x, 16) for x in report["writer_range"])
    if not all(lo <= int(b["writer_pc"], 16) < hi and
               0 < b["write_seq"] < report["writer_unmap_seq"] <= report["unmap_seq"] < report["exec_seq"]
               for b in evidence):
        raise ValueError("missing ordered store, stage retirement and execution evidence")
    return {"reference_sha256": target.sha256, "reference_entry": hex(entry),
            "instruction_hex": actual.hex(), "exact": True}


def verify(qemu: Path, plugin: Path, packed: Path, reference: Path, output: Path,
           guest_args: list[str]) -> dict:
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    guest = output / "guest"
    guest.mkdir()
    # UPX may open /proc/self/exe. The working directory contains only its packed input.
    sample = Path(shutil.copy2(packed, guest / packed.name))
    sample.chmod(0o700)
    qemu = qemu.resolve(strict=True)
    plugin = plugin.resolve(strict=True)
    report = output / "detected.json"
    # QEMU's key/value options escape literal commas as double commas.
    option = str(plugin).replace(",", ",,") + ",tf-arm-oep=" + str(report).replace(",", ",,")
    with (output / "stdout").open("wb") as stdout, (output / "stderr").open("wb") as stderr:
        result = subprocess.run([str(qemu), "-plugin", option, str(sample), *guest_args],
                                cwd=guest, stdout=stdout, stderr=stderr, timeout=90)
    if result.returncode < 0 or not report.is_file():
        raise ValueError(f"QEMU exited {result.returncode} without a completed run; inspect {output / 'stderr'}")
    # The detector process has exited and the report is closed before the first oracle read.
    detection = json.loads(report.read_text())
    checked = check_reference(detection, reference)
    receipt = {**checked, "selected_oep": detection["selected_oep"], "isa": detection["isa"],
               "guest_exit_code": result.returncode}
    (output / "verified.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("qemu", "plugin", "packed", "reference", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("guest_args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    try:
        argv = args.guest_args[1:] if args.guest_args[:1] == ["--"] else args.guest_args
        checked = verify(args.qemu, args.plugin, args.packed, args.reference, args.output, argv)
    except (ValueError, OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, f"ARM OEP verification failed: {exc}\n")
    print(json.dumps(checked))


if __name__ == "__main__":
    main()
