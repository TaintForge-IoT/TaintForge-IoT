"""Bind a single observed function to an offline, byte-checked replay."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import stat

from unpacker.unpack_process import validate_cases
from .elf_runtime import ElfImage, canonical_hash
from .flow_event import FlowSpec, MAX_EVENT_BYTES, parse_event

LOG = "logs/tf-flow.jsonl"


def _read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("invalid or oversized tf-flow file")
        data = stream.read(limit + 1)
        if len(data) != info.st_size:
            raise ValueError("tf-flow file changed while reading")
        return data


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate key in tf-flow configuration")
    return result


def checked_spec(raw, binary):
    try:
        spec = FlowSpec(**raw)
    except TypeError as exc:
        raise ValueError("invalid tf-flow specification") from exc
    image = ElfImage(binary)
    t = image.target
    if (t.arch != spec.arch or t.file_type_id != 2 or t.elf_class != 32
            or t.endianness != "little" or not t.static):
        raise ValueError("tf-flow requires a matching static little-endian ELF32 ET_EXEC")
    exit_site = (spec.pc, 2 if spec.arch == "arm" else 1, None)
    for addr, length, digest in (*spec.code_regions(), exit_site):
        start = image.offset_for(addr, length)
        if not any(s.kind == 1 and s.flags & 1 and s.address <= addr and
                   addr + length <= s.address + s.file_size for s in image.segments):
            raise ValueError("tf-flow address outside executable segment")
        if digest is not None and hashlib.sha256(image.data[start:start+length]).hexdigest() != digest:
            raise ValueError("tf-flow code digest differs from the ELF")
    if spec.table_length:
        addr, length = spec.table_base, spec.table_length
        start = image.offset_for(addr, length)
        if not any(s.kind == 1 and s.flags == 4 and s.address <= addr and
                   addr + length <= s.address + s.file_size for s in image.segments):
            raise ValueError("tf-flow table outside read-only data segment")
        if hashlib.sha256(image.data[start:start+length]).hexdigest() != spec.table_sha256:
            raise ValueError("tf-flow table digest differs from the ELF")
    return spec


def configure(path, binary, rebuilt):
    """Only import_rebuilt may supply a replay for --rebuilt-from."""
    try:
        raw = json.loads(_read(path, 16 * 1024**2), object_pairs_hook=_unique)
    except RecursionError as exc:
        raise ValueError("invalid tf-flow JSON") from exc
    keys = {"spec"} if rebuilt is not None else {"spec", "case", "argv0"}
    if not isinstance(raw, dict) or raw.keys() != keys:
        raise ValueError("expected tf-flow fields " + ", ".join(sorted(keys)))
    spec = checked_spec(raw["spec"], binary)
    if rebuilt is not None:
        if "replay" not in rebuilt or rebuilt["architecture"] != spec.arch:
            raise ValueError("tf-flow needs a verified cold replay (select --rebuilt-case for i386)")
        return spec, None

    case = validate_cases([raw["case"]])[0]
    argv0 = raw["argv0"]
    if not isinstance(argv0, str) or not argv0 or "\0" in argv0 or len(argv0.encode()) > 4096:
        raise ValueError("invalid tf-flow argv0")
    expected = case.pop("expected", {})
    if case["output_files"] or expected.keys() != {"returncode", "stdout_base64", "stderr_base64"}:
        raise ValueError("original tf-flow case requires exit, stdout and stderr expectations and no output files")
    hashes = {k + "_sha256": hashlib.sha256(base64.b64decode(expected[k + "_base64"], validate=True)).hexdigest()
              for k in ("stdout", "stderr")}
    replay = {"argv0": argv0, "case": case,
              "expected": dict(hashes, returncode=expected["returncode"], output_files={})}
    return spec, {"source": "original_elf", "architecture": spec.arch,
                  "binary_sha256": ElfImage(binary).target.sha256, "replay": replay}


def plugin_argument(plugin, spec, fd=4):
    if not 3 <= fd <= 1023 or "," in str(plugin):
        raise ValueError("invalid tf-flow transport")
    return f"{plugin},tf-flow-fd={fd},{spec.option()}"


def summarize(data, spec, *, replay, plugin_sha256, binary_sha256):
    event = parse_event(data, spec)
    matched = replay["matched"] is True
    transfer = event["status"] == "observed_write"
    if transfer:
        matched = matched and event["input"] == replay.get("stdin_sha256") == replay.get("observed", {}).get("stdout_sha256")
    verified = matched and (transfer or event["status"] == "verified")
    result = {"schema_version": 1, "status": event["status"] if matched else "replay_mismatch",
              "verified": verified, "scope": "direct_write" if spec.stdout_write else "single_call",
              "spec": spec.as_dict(),
              "binary_sha256": binary_sha256, "plugin_sha256": plugin_sha256,
              "case_sha256": replay["case_sha256"], "qemu_sha256": replay["qemu_sha256"],
              "event": LOG, "event_sha256": hashlib.sha256(data).hexdigest(),
              "protected_diagnostic_channel": False}
    if verified:
        if transfer:
            result["accepted"] = event["accepted"]
        for name in ("input", "output", "value", "steps", "exhaustive", "data", "address", "control"):
            if name in event:
                result[name] = event[name]
        if "edges" in event:
            result["edges"] = len(event["edges"])
            result["return_edges"] = sum(row[2] == -1 for row in event["edges"])
        if "witnesses" in event:
            result["witnesses"] = len(event["witnesses"])
    return result


def collect(directory, binding, replay, binary_sha256):
    spec = FlowSpec(**binding["tf_flow"])
    try:
        raw = _read(directory / LOG, MAX_EVENT_BYTES)
        return summarize(raw, spec, replay=replay, plugin_sha256=binding["plugin_sha256"],
                         binary_sha256=binary_sha256)
    except (ValueError, OSError) as exc:
        return {"schema_version": 1, "status": "invalid_event", "verified": False,
                "error": str(exc)[:240], "event": LOG}


def verify_result(session, index, runtime, binding):
    """Re-read the retained event independently of the summary and guest stderr."""
    from .arm_cold import _observed_file
    arch = binding["target_arch"]
    config = runtime[arch + "_cold"]
    source = runtime.get("flow_input") or runtime["rebuilt_input"]
    directory = session / f"iterations/{index:04d}/run"
    execution = json.loads(_read(directory / "config/prebuilt_execution.json", 4 * 1024**2))
    case = source["replay"]
    replay = execution["cold_replay"]
    expected = case["expected"]
    stdin = _observed_file(directory / f"config/{arch}-stdin.bin")["sha256"]
    if (stdin != replay.get("stdin_sha256") or
            stdin != hashlib.sha256(base64.b64decode(case["case"]["stdin_base64"], validate=True)).hexdigest()):
        raise ValueError("tf-flow replay input changed")
    if (replay.get("matched") is not True or replay.get("timed_out") is not False
            or replay.get("qemu_sha256") != binding["qemu_host_sha256"]
            or replay.get("case_sha256") != canonical_hash({"case": case["case"], "argv0": case["argv0"]})
            or replay.get("observed") != expected or replay.get("expected") != expected
            or execution.get("guest_exit_code") != expected["returncode"]):
        raise ValueError("tf-flow replay mismatch")
    for channel in ("stdout", "stderr"):
        if _observed_file(directory / "logs" / f"{arch}-{channel}")["sha256"] != expected[channel + "_sha256"]:
            raise ValueError("tf-flow replay output changed")
    result = collect(directory, config, replay, binding["target_elf_sha256"])
    if not result["verified"] or result != execution.get("tf_flow"):
        raise ValueError("tf-flow event missing, incomplete or changed")
    # Imported cases can carry a different ID and an optional expected field.
    inputs = {k: v for k, v in case["case"].items() if k not in ("expected", "id")}
    return dict(result, source=source["source"], observed=expected,
                launch_sha256=canonical_hash({"case": inputs, "argv0": case["argv0"]}))


def compare(left, right):
    """Strict comparison of two successful, independently verified calls."""
    if not (left and right and left.get("verified") is True and right.get("verified") is True):
        raise ValueError("two completed tf-flow sessions are required")
    fields = ("spec", "plugin_sha256", "qemu_sha256", "launch_sha256", "observed", "event_sha256")
    differences = [key for key in fields if left[key] != right[key]]
    return {"schema_version": 1, "matched": not differences, "differences": differences,
            "scope": left.get("scope", "single_call"), "same_binary": left["binary_sha256"] == right["binary_sha256"],
            "left": left, "right": right}
