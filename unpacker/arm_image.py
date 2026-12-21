"""Validate the ARM32 entry trace and the static ELF captured at that instruction."""
import hashlib
import os
from pathlib import Path

from taintforge_env.elf_runtime import ElfImage
from taintforge_env.phase1_runtime import read_json
from unpacker.phase_timing import PhaseTiming
from unpacker.unpack_process import (UnpackError, compare_results, run_fork_replay, run_observed_process,
                                    run_process, save)


OUTPUT_LIMIT = 1024**2


# UPX writes its unpacked image to a memfd subject to RLIMIT_FSIZE.
def run_guest(command, case, directory, **limits):
    return run_process(command, case, directory, file_limit=64 * 1024**2, output_limit=OUTPUT_LIMIT, **limits)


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
            pc & (1 if thumb else 3) or report["isa"] != ("thumb" if thumb else "arm")):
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
    backing = report.get("backing")
    if backing in ("initial_elf_text", "initial_elf_write_span"):
        start, end = (int(x, 16) for x in report["rewritten_range"])
        before = bytes.fromhex(report["entry_before"])
        load = loads[0]
        successor = int(report["successor_pc"], 16)
        if not (load.address <= start <= pc and pc + size <= end <= load.address + load.file_size and
                0 <= lo <= int(report["branch_pc"], 16) < hi <= 2**32 and
                start <= successor < end and
                report["verified_store_bytes"] == end - start and len(before) == size and before != actual and
                sum(a != b for a, b in zip(before, actual)) <= report["changed_bytes"] <= end - start and
                all(lo <= int(b["writer_pc"], 16) < hi and 0 < b["write_seq"] < report["exec_seq"]
                    for b in evidence)):
            raise ValueError("missing initial text rewrite or observed handoff evidence")
        if backing == "initial_elf_text":
            if any(lo < s.address + s.memory_size and s.address < hi for s in image.segments if s.kind == 1):
                raise ValueError("entry stub overlaps an original LOAD")
        else:
            changed_lo, changed_hi = (int(x, 16) for x in report["changed_range"])
            width = report["successor_size"]
            if not (load.address + load.memory_size <= lo and
                    successor != pc and successor % 2 == 0 and width in (2, 4) and successor + width <= end and
                    start <= changed_lo < changed_hi <= end and report["changed_bytes"] <= changed_hi - changed_lo and
                    all(changed_lo <= pc + i < changed_hi for i in range(size) if before[i] != actual[i])):
                raise ValueError("inconsistent sectionless write or successor range")
            span_offset = load.offset + start - load.address
            span = memoryview(image.data)[span_offset:span_offset + (end - start)]
            if hashlib.sha256(span).hexdigest() != report["rewritten_sha256"]:
                raise ValueError("observed write span differs from the reference")
    elif not all(lo <= int(b["writer_pc"], 16) < hi and
                 0 < b["write_seq"] < report["writer_unmap_seq"] <= report["unmap_seq"] < report["exec_seq"]
                 for b in evidence):
        raise ValueError("missing ordered store, stage retirement and execution evidence")
    return actual


def check_reference(report: dict, reference: Path) -> dict:
    image = ElfImage(reference)
    actual = check_entry(report, image)
    return {"reference_sha256": image.target.sha256, "reference_entry": hex(image.target.entry_point),
            "instruction_hex": actual.hex(), "exact": True}


def check_packed_layout(report: dict, packed: ElfImage, rebuilt: ElfImage) -> dict:
    if (report.get("layout_source") != "packed_program_headers" or packed.header[6] or
            packed.header[11] not in (0, 40) or any(packed.header[12:14])):
        raise ValueError("expected a sectionless packed ELF layout")
    expected = bytearray(packed.data[:packed.header_size])
    expected[24:28] = int(report["selected_oep"], 16).to_bytes(4, "little")
    expected[46:52] = bytes(6)
    phdrs = slice(packed.phoff, packed.phoff + packed.phsize * packed.phnum)
    table = packed.data[phdrs]
    if rebuilt.data[:len(expected)] != expected or rebuilt.data[phdrs] != table:
        raise ValueError("rebuilt ELF does not preserve the packed program headers")
    start, end = (int(x, 16) for x in report["writer_range"])
    packed_pc = packed.target.entry_point & ~1
    if not any(s.kind == 1 and s.flags == 7 and s.address == start and s.address + s.file_size == end and
               start <= packed_pc < end for s in packed.segments):
        raise ValueError("writer range differs from the packed startup LOAD")
    before = bytes.fromhex(report["entry_before"])
    offset = packed.offset_for(int(report["runtime_pc"], 16), len(before))
    if packed.data[offset:offset + len(before)] != before:
        raise ValueError("initial entry bytes differ from the packed ELF")
    return {"layout_source": "packed_program_headers", "packed_entry": hex(packed.target.entry_point),
            "program_headers_sha256": hashlib.sha256(table).hexdigest()}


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


def _select_process(report_path, image_path, result):
    exits = result.get('process_exits', {})
    if 'process_exit_error' in result:
        error = result['process_exit_error']
        raise UnpackError(error['reason'], error['detail'])
    if 'parent' not in exits or exits['parent']['pid'] != result['root_pid']:
        raise UnpackError('ARM_CAPTURE_FAILED', 'Missing capture process identity')
    root = result['root_pid']
    child = exits.get('child', {}).get('pid', 0)
    selected = []
    states = {}
    paths = []
    fork = None
    for role, process in exits.items():
        suffix = '.child' if role == 'child' else ''
        path = report_path.with_name(report_path.name + suffix)
        if path.is_symlink() or not path.is_file():
            raise UnpackError('ARM_CAPTURE_FAILED', f'Missing report for {role}')
        item = read_json(path, 64 * 1024)
        if (item.get('pid'), item.get('root_pid'), item.get('child_pid')) != (process['pid'], root, child):
            raise UnpackError('ARM_CAPTURE_FAILED', 'Detector and observed process identity differ')
        paths.append(path)
        boundary = item['fork_seq']
        if child:
            current = dict(parent_pid=root, child_pid=child, syscall_nr=item['fork_syscall'], fork_trace_seq=boundary)
            if (boundary <= 0 or current['syscall_nr'] not in (2, 120) or
                    (fork is not None and current != fork)):
                raise UnpackError('ARM_CAPTURE_FAILED', 'Inconsistent process boundary')
            fork = current
        elif boundary or item['fork_syscall']:
            raise UnpackError('ARM_CAPTURE_FAILED', 'Unexpected fork boundary in the root process')
        states[role] = dict(pid=process['pid'], status=item['status'], report=str(path.relative_to(report_path.parent.parent)))
        if item['status'] == 'selected' and item['exec_seq'] > boundary:
            selected.append((role, item, image_path.with_name(image_path.name + suffix)))
        elif item['status'] != 'no_candidate':
            raise UnpackError('ARM_OEP_UNAVAILABLE', f"{role}: {item['status']}")
    if len(selected) != 1:
        raise UnpackError('ARM_OEP_UNAVAILABLE', f'Expected one process with an OEP, observed {len(selected)}')
    role, report, observed = selected[0]
    family = dict(selected_role=role, fork=fork, processes=states)
    return report, observed, family, paths


def capture_metadata(report, image, packed, budget):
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
    if report.get("backing") == "initial_elf_write_span":
        try:
            reconstruction.update(check_packed_layout(report, ElfImage(packed), image))
        except ValueError as exc:
            raise UnpackError("INVALID_ARM_IMAGE", str(exc)) from exc
    return verification, reconstruction


def capture(packed, output, qemu, plugin, argv0, case, budget, *, follow_fork=False, timing=None, **limits):
    timing = timing or PhaseTiming()
    directory = output / "capture"
    directory.mkdir()
    report_path = directory / "arm-oep.json"
    rebuilt = output / "rebuilt.elf"
    observed = directory / 'observed.elf' if follow_fork else rebuilt
    options = [str(plugin), "tf-arm-oep=" + str(report_path), "tf-arm-image=" + str(observed)]
    if budget != 64 * 1024**2:
        options.append(f"tf-max-capture-bytes={budget}")
    argument = ",".join(part.replace(",", ",,") for part in options)
    command = [str(qemu), "-0", argv0, str(packed), *case["argv"]]
    family = None
    timing.enter('capture')
    evidence_paths = [report_path]
    if follow_fork:
        result = run_observed_process(command, case, output / 'capture-process',
            plugin_option=argument + ',tf-arm-follow-fork=', file_limit=64 * 1024**2,
            output_limit=OUTPUT_LIMIT, **limits)
        timing.captured(result)
        save(output / 'capture-process.json', result)
        report, observed, family, evidence_paths = _select_process(report_path, observed, result)
        result['payload_role'] = family['selected_role']
        save(output / 'process-capture.json', family)
    else:
        command[1:1] = ['-plugin', argument]
        result = run_guest(command, case, output / "capture-process", **limits)
        timing.captured(result)
    save(output / "capture-process.json", result)
    if not compare_results([result]) or not report_path.is_file():
        raise UnpackError("ARM_CAPTURE_FAILED", "Capture failed; inspect capture-process/stderr and capture-process.json")
    timing.enter('verify_capture')
    if not follow_fork:
        report = read_json(report_path, 64 * 1024)
    timing.arm(report)
    if report.get("status") != "selected":
        raise UnpackError("ARM_OEP_UNAVAILABLE", f"ARM detector status: {report.get('status')}")
    if report.get("image_status") != "rebuilt":
        raise UnpackError("ARM_IMAGE_UNAVAILABLE", f"ARM capture status: {report.get('image_status')}")
    if observed.is_symlink() or not observed.is_file() or not 0 < observed.stat().st_size <= budget:
        raise UnpackError("INVALID_ARM_IMAGE", "Missing or oversized rebuilt ELF")
    verification, reconstruction = capture_metadata(report, ElfImage(observed), packed, budget)
    save(output / "capture-verification.json", verification)
    save(output / "rebuild.json", reconstruction)
    if follow_fork:
        os.link(observed, rebuilt)
    timing.enter('replay')
    first_dir = output / "runs" / "case-000" / "rebuilt" / "0"
    command = [str(qemu), "-0", argv0, str(rebuilt), *case["argv"]]
    if follow_fork:
        replay = run_fork_replay(command, case, first_dir, plugin=plugin, payload_role='parent',
                                 file_limit=64 * 1024**2, output_limit=OUTPUT_LIMIT, **limits)
    else:
        replay = run_guest(command, case, first_dir, **limits)
    timing.replay('rebuilt', replay)
    if not compare_results([result, replay]):
        raise UnpackError("SELECTED_CASE_MISMATCH", "Capture and first standalone replay differ on " + case["id"])
    timing.enter('verify_image')
    return report, reconstruction, evidence_paths, replay, family
