"""Verify the fixed UPX archive without running guest code on the host."""
import json
from pathlib import Path
import tempfile

from taintforge_env.network_acceptance import require
from taintforge_env.phase1_runtime import Phase1Run, Phase1Runtime
from taintforge_env.rebuilt_input import import_rebuilt
from unpacker import unpack
from unpacker.mvp import ct_elf
from .fork_case import PACKED_SHA256, PROBE_CASE, PROBE_REPLY, REBUILT_SHA256, digest
from .fork_evidence import PLUGIN, QEMU, save_file
from .output import report_text


RECORDS = ("cases.json", "summary.json", "rebuild.json", "comparisons.json", "runtime.json",
           "runtime-manifest.json", "capture-verification.json", "capture/capture_manifest.json",
           "capture/unpacked.json", "capture/unpacked.bin", "capture/events.jsonl", "inputs/packed.elf",
           "rebuilt.elf", "capture-process.json")
PROCESS_FILES = ("command.json", "result.json", "stdin.bin", "stdout", "stderr")


def archive_files():
    yield from RECORDS
    for folder in ("capture-process", "runs/case-000/packed/0", "runs/case-000/packed/1",
                   "runs/case-000/rebuilt/0", "runs/case-000/rebuilt/1"):
        for name in PROCESS_FILES:
            yield f"{folder}/{name}"


def verify_process(local, recorded, folder, case, argv, result, *, capture=False):
    directory = local / folder
    command = json.loads((directory / "command.json").read_bytes())
    require(command["cwd"] == str(recorded / folder) and command["case"] == case and command["argv"] == argv,
            f"wrong unpack command in {folder}")
    require(result == json.loads((directory / "result.json").read_bytes()) and type(result["returncode"]) is int
            and result["returncode"] == 0 and all(result[name] is False for name in
            ("timed_out", "rss_limit_hit", "output_limit_exceeded")), f"incomplete unpack process in {folder}")
    require((directory / "stdin.bin").read_bytes() == b"", "unexpected probe input")
    for name in ("stdout", "stderr"):
        data = (directory / name).read_bytes()
        require(digest(data) == result[name + "_sha256"] and len(data) == result[name + "_bytes"],
                f"unpack {folder}/{name} differs from its receipt")
        if name == "stdout" or not capture:
            require(data == (PROBE_REPLY if name == "stdout" else b""), f"unexpected unpack {folder}/{name}")


def verify_archive(local, recorded, writer, plugin, qemu_sha):
    def read(name):
        return json.loads((local / name).read_bytes())

    case, = unpack.validate_cases([PROBE_CASE])
    require(read("cases.json") == [case] and digest((local / "inputs/packed.elf").read_bytes()) == PACKED_SHA256[writer]
            and digest((local / "rebuilt.elf").read_bytes()) == REBUILT_SHA256[writer], "wrong fixed unpack inputs")
    runtime = read("runtime.json")
    require(runtime["qemu"]["path"] == QEMU and runtime["qemu"]["sha256"] == qemu_sha
            and runtime["plugin_path"] == PLUGIN and runtime["plugin_sha256"] == plugin.plugin_sha256
            and runtime["plugin_manifest_sha256"] == plugin.manifest_sha256
            and digest((local / "runtime-manifest.json").read_bytes()) == plugin.manifest_sha256,
            "wrong unpack runtime")
    manifest = read("capture/capture_manifest.json")
    run = Phase1Run(plugin, manifest["session_id"], manifest["attempt_id"], manifest["analysis_instance_id"],
                    local / "capture")
    verified = run.verify(recorded_directory=recorded / "capture")
    require(verified == read("capture-verification.json") and verified["runtime_observed"] is True
            and verified["capture_status"] == "success"
            and verified["artifact_integrity"] == "verified", "capture does not reproduce from recorded events")
    capture_options = [PLUGIN, f"tf-session-id={run.session_id}", f"tf-attempt-id={run.attempt_id}",
                       f"tf-instance-id={run.analysis_instance_id}", "tf-require-flags=off"]
    for key, file in run.paths.items():
        option = "ir-report" if key == "ir" else key
        capture_options.append(f"tf-{option}={recorded / 'capture' / file.name}")
    capture_options.extend(("ir-check=off", *unpack.CAPTURE_EXTRAS))
    packed_argv = ["-0", "target.elf", str(recorded / "inputs/packed.elf"), *case["argv"]]
    verify_process(local, recorded, "capture-process", case, [QEMU, "-plugin", ",".join(capture_options), *packed_argv],
                   read("capture-process.json"), capture=True)

    summary = read("summary.json")
    require(summary["status"] == unpack.STATUS and summary["compared_artifacts"] == ["packed", "rebuilt"]
            and summary["capture_case_id"] == case["id"] and summary["capture_guest_executions"] == 1
            and summary["original_used_as_reconstruction_input"] is False and summary["original_sha256"] is None,
            "wrong unpack case or capture scope")
    comparison, = read("comparisons.json")
    require(comparison["id"] == case["id"], "wrong unpack comparison")
    for artifact, filename in (("packed", "inputs/packed.elf"), ("rebuilt", "rebuilt.elf")):
        executions = comparison["executions"][artifact]
        require(len(executions) == 2, "expected two unpack comparisons per ELF")
        for repeat, result in enumerate(executions):
            folder = Path("runs/case-000") / artifact / str(repeat)
            verify_process(local, recorded, folder, case, [QEMU, "-0", "target.elf", str(recorded / filename),
                                                          *case["argv"]], result)
    with tempfile.TemporaryDirectory() as tmp:
        decoded = Path(tmp) / "from-dump.elf"
        reconstruction = ct_elf.rebuild(local / "capture/unpacked.json", local / "capture/unpacked.bin", decoded)
        require(reconstruction == read("rebuild.json") and decoded.read_bytes() == (local / "rebuilt.elf").read_bytes(),
                "archived ELF differs from the host reconstruction")
        receipt = import_rebuilt(local, Path(tmp) / "imported.elf")
    return receipt, {"archive": local.name, "capture_session_id": report_text(run.session_id),
                     "packed_sha256": receipt["packed_sha256"], "rebuilt_sha256": receipt["rebuilt_sha256"],
                     "observed_dump_sha256": receipt["dump_sha256"], "reconstructed_from_dump": True,
                     "probe_replays": 4}


def collect_archives(reader, boot, destination, writers, runtime):
    tools = destination / "unpack-runtime"
    for suffix in ("", ".runtime.json"):
        save_file(reader, Path(PLUGIN).parent, tools, Path(PLUGIN).name + suffix, "plugin")
    plugin = Phase1Runtime.load(tools / Path(PLUGIN).name)
    require(plugin.plugin_sha256 == runtime[PLUGIN], "unpack plugin differs from Phase 2")
    archives = {}
    for writer in writers:
        folder = "unpack-" + writer
        recorded, local = boot / folder, destination / folder
        for name in archive_files():
            save_file(reader, recorded, local, name)
        archives[writer] = verify_archive(local, recorded, writer, plugin, runtime[QEMU])
    return archives


def verify_rejection(reader, boot, destination, exit_code):
    good = destination / "unpack-child"
    image = (good / "rebuilt.elf").read_bytes()
    damaged = save_file(reader, boot, destination, "damaged/rebuilt.elf")
    require(damaged == image[:-1] + bytes([image[-1] ^ 1]), "unexpected damaged-image control")
    for name in archive_files():
        if name != "rebuilt.elf":
            require(reader.read(boot / "damaged" / name) == (good / name).read_bytes(),
                    "damaged control changed another archive member")
    message = save_file(reader, boot, destination, "rejection.log", "rejection")
    require(type(exit_code) is int and exit_code == 1
            and b"rebuilt ELF identity, entry or size differs from the receipts" in message,
            "unrelated import failure")
    reader.read(boot / "rejected", missing=True)
    return {"exit_code": 1, "attempt_created": False, "damaged_sha256": digest(damaged)}
