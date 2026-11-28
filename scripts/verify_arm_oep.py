"""Run the ARM32 detector, optionally replay its rebuilt ELF, then verify against a static reference."""
from __future__ import annotations

import argparse
from contextlib import nullcontext
import filecmp
import json
import os
from pathlib import Path
import shutil
import subprocess

from unpacker.arm_image import check_image, check_reference


def run_guest(command: list[str], cwd: Path, stdout: Path, stderr: Path, stdin_file: Path | None):
    with (stdin_file.open("rb") if stdin_file is not None else nullcontext()) as source, \
            stdout.open("wb") as out, stderr.open("wb") as err:
        return subprocess.run(command, cwd=cwd, stdin=source, stdout=out, stderr=err, timeout=90)


def verify(qemu: Path, plugin: Path, packed: Path, reference: Path, output: Path,
           guest_args: list[str], rebuild: bool = False, stdin_file: Path | None = None) -> dict:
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
    command = [str(qemu)]
    replay = output / "standalone"
    image = replay / "rebuilt.elf"
    if rebuild:
        replay.mkdir()
        option += ",tf-arm-image=" + str(image).replace(",", ",,")
        command.extend(["-0", sample.name])
        if stdin_file is None:
            stdin_file = Path(os.devnull)
    result = run_guest([*command, "-plugin", option, str(sample), *guest_args],
                       guest, output / "stdout", output / "stderr", stdin_file)
    if result.returncode < 0 or not report.is_file():
        raise ValueError(f"QEMU exited {result.returncode} without a completed run; inspect {output / 'stderr'}")
    detection = json.loads(report.read_text())
    if rebuild:
        if detection.get("image_status") != "rebuilt":
            raise ValueError(f"image capture failed: {detection.get('image_status')}")
        launched = run_guest([*command, "./rebuilt.elf", *guest_args], replay,
                             output / "replay.stdout", output / "replay.stderr", stdin_file)
        if (launched.returncode != result.returncode or
                any(not filecmp.cmp(output / name, output / ("replay." + name), shallow=False)
                    for name in ("stdout", "stderr"))):
            raise ValueError("standalone replay differs from packed output or exit code")
    # All guest processes have exited before the first reference read.
    checked = check_reference(detection, reference)
    receipt = {**checked, "selected_oep": detection["selected_oep"], "isa": detection["isa"],
               "guest_exit_code": result.returncode}
    if rebuild:
        receipt.update(check_image(image, reference, detection), replay_exit_code=launched.returncode,
                       replay_stdout_stderr_match=True)
    (output / "verified.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("qemu", "plugin", "packed", "reference", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--rebuild", action="store_true", help="capture and independently execute the ELF")
    parser.add_argument("--stdin-file", type=Path, help="read the same guest input afresh for each execution")
    parser.add_argument("guest_args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    try:
        argv = args.guest_args[1:] if args.guest_args[:1] == ["--"] else args.guest_args
        checked = verify(args.qemu, args.plugin, args.packed, args.reference, args.output, argv,
                         args.rebuild, args.stdin_file)
    except (ValueError, OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, f"ARM OEP verification failed: {exc}\n")
    print(json.dumps(checked))


if __name__ == "__main__":
    main()
