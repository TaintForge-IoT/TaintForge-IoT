"""Validate the ARM32 entry trace and the static ELF captured at that instruction."""
from pathlib import Path

from taintforge_env.elf_runtime import ElfImage
from taintforge_env.phase1_runtime import read_json
from unpacker.unpack_process import UnpackError, compare_results, run_process, save


OUTPUT_LIMIT = 1024**2


# UPX writes its unpacked image to a memfd subject to RLIMIT_FSIZE.
def run_guest(command, case, directory, **limits):
    result = run_process(command, case, directory, file_limit=64 * 1024**2, **limits)
    sizes = [result["stdout_bytes"], result["stderr_bytes"]]
    sizes.extend(item["bytes"] for item in result["output_files"].values())
    if max(sizes) >= OUTPUT_LIMIT and not result["output_limit_exceeded"]:
        result["output_limit_exceeded"] = True
        save(directory / "result.json", result)
    return result


def check_entry(report: dict, image: ElfImage) -> bytes:
    target = image.target
    if (target.arch, target.elf_class, target.endianness, target.file_type_id, target.static) != (
        "arm", 32, "little", 2, True
    ):
        raise ValueError("expected a static little-endian ARM32 ET_EXEC")
    if report.get("status") != "selected":
        raise ValueError(f"detector status: {report.get('status')}")
    entry = target.entry_point
    pc = int(report["runtime_pc"], 16)
    thumb = bool(int(report["cpsr"], 16) & 32)
    if (int(report["selected_oep"], 16) != entry or (pc | int(thumb)) != entry or
            pc & 1 or report["isa"] != ("thumb" if thumb else "arm")):
        raise ValueError("selected entry or instruction-set state differs from the ELF")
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
        raise ValueError("Thumb instruction width differs from the ELF")
    lo, hi = (int(x, 16) for x in report["writer_range"])
    if not all(lo <= int(b["writer_pc"], 16) < hi and
               0 < b["write_seq"] < report["writer_unmap_seq"] <= report["unmap_seq"] < report["exec_seq"]
               for b in evidence):
        raise ValueError("missing ordered store, stage retirement and execution evidence")
    return actual


def check_reference(report: dict, reference: Path) -> dict:
    image = ElfImage(reference)
    actual = check_entry(report, image)
    return {"reference_sha256": image.target.sha256, "reference_entry": hex(image.target.entry_point),
            "instruction_hex": actual.hex(), "exact": True}


def check_image(path: Path, reference: Path, detection: dict) -> dict:
    image, original = ElfImage(path), ElfImage(reference)
    if image.header[6] or any(image.header[11:14]):
        raise ValueError("rebuilt ELF refers to a section table")
    # The section table need not be mapped at runtime. These four fields
    # are the only allowed differences inside the original PT_LOAD bytes.
    expected = bytearray(original.data)
    expected[32:36] = bytes(4)
    expected[46:52] = bytes(6)
    phdrs = slice(original.phoff, original.phoff + original.phnum * original.phsize)
    if (image.data[:52] != expected[:52] or image.segments != original.segments or
            image.data[phdrs] != original.data[phdrs]):
        raise ValueError("rebuilt ELF header or program headers differ from the reference")
    loads = [s for s in original.segments if s.kind == 1]
    bss = sum(s.memory_size - s.file_size for s in loads)
    if (detection["bss_bytes"] != bss or detection["load_count"] != len(loads) or
            len(image.data) != detection["image_size"] or
            len(image.data) != max(s.offset + s.file_size for s in loads if s.file_size)):
        raise ValueError("rebuilt file length, load count or BSS extent differs")
    for s in loads:
        region = slice(s.offset, s.offset + s.file_size)
        if image.data[region] != expected[region]:
            raise ValueError(f"rebuilt PT_LOAD differs at guest address {s.address:#x}")
    return {"rebuilt_sha256": image.target.sha256, "elf_flags": hex(image.header[7]),
            "load_count": len(loads), "bss_bytes": bss, "file_size": len(image.data),
            "normalized_load_bytes_match": True}


def capture(packed, output, qemu, plugin, argv0, case, budget, **limits):
    directory = output / "capture"
    directory.mkdir()
    report_path = directory / "arm-oep.json"
    rebuilt = output / "rebuilt.elf"
    options = [str(plugin), "tf-arm-oep=" + str(report_path), "tf-arm-image=" + str(rebuilt)]
    if budget != 64 * 1024**2:
        options.append(f"tf-max-capture-bytes={budget}")
    argument = ",".join(part.replace(",", ",,") for part in options)
    command = [str(qemu), "-plugin", argument, "-0", argv0, str(packed), *case["argv"]]
    result = run_guest(command, case, output / "capture-process", **limits)
    save(output / "capture-process.json", result)
    if not compare_results([result]) or not report_path.is_file():
        raise UnpackError("ARM_CAPTURE_FAILED", "Capture failed; inspect capture-process/stderr and capture-process.json")
    report = read_json(report_path, 64 * 1024)
    if report.get("status") != "selected":
        raise UnpackError("ARM_OEP_UNAVAILABLE", f"ARM detector status: {report.get('status')}")
    if report.get("image_status") != "rebuilt":
        raise UnpackError("ARM_IMAGE_UNAVAILABLE", f"ARM capture status: {report.get('image_status')}")
    if rebuilt.is_symlink() or not rebuilt.is_file() or not 0 < rebuilt.stat().st_size <= budget:
        raise UnpackError("INVALID_ARM_IMAGE", "Missing or oversized rebuilt ELF")
    image = ElfImage(rebuilt)
    first = check_entry(report, image)
    loads = [s for s in image.segments if s.kind == 1]
    file_bytes = sum(s.file_size for s in loads)
    memory_bytes = sum(s.memory_size for s in loads)
    if (image.header[6] or any(image.header[11:14]) or report.get("load_count") != len(loads) or
            report.get("image_size") != len(image.data) or memory_bytes > budget or
            report.get("bss_bytes") != memory_bytes - file_bytes or
            len(image.data) != max(s.offset + s.file_size for s in loads if s.file_size)):
        raise UnpackError("INVALID_ARM_IMAGE", "Rebuilt ELF disagrees with the captured PT_LOAD extents")
    verification = dict(isa=report["isa"], entry_bytes=first.hex(), runtime_pc=report["runtime_pc"],
                        successor_pc=report["successor_pc"], write_before_execution=True)
    reconstruction = dict(elf_sha256=image.target.sha256, elf_flags=hex(image.header[7]),
                          load_count=len(loads), observed_bytes=memory_bytes, file_bytes=file_bytes,
                          bss_bytes=memory_bytes - file_bytes)
    save(output / "capture-verification.json", verification)
    save(output / "rebuild.json", reconstruction)
    first_dir = output / "runs" / "case-000" / "rebuilt" / "0"
    replay = run_guest([str(qemu), "-0", argv0, str(rebuilt), *case["argv"]], case, first_dir, **limits)
    if not compare_results([result, replay]):
        raise UnpackError("SELECTED_CASE_MISMATCH", "Capture and first standalone replay differ on " + case["id"])
    return report, reconstruction, report_path, replay
