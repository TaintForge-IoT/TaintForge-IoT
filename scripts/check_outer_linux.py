#!/usr/bin/env python3
"""Run fixed TaintForge acceptances in disposable offline Linux guests."""
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))
from experiments.outer_vm.linux.build_image import build
from experiments.outer_vm.linux.packages import sha
from experiments.outer_vm.linux.fork_case import FORK_JOBS, PROFILES as FORK_PROFILES, REBUILT_JOBS
from experiments.outer_vm.linux.lifecycle import FAULTS, await_fault, fault_marker, run_owned
from experiments.outer_vm.linux.output import (CASE_BYTES, EXTRACT_SECONDS, FILE_LIMITS, FORK_LIMITS,
                                               HASH_LIMITS, LOG_LIMITS, TCP_STDOUT, OutputLimit, extract, report_text)
from experiments.outer_vm.linux.recovery import guarded, recover
from scripts.check_outer_vm import inspect_machine, readable
from taintforge_env.network_acceptance import require, write_json

STDOUT = b"NET6_OK\n"
FIXTURE_SHA256 = "8628f715831b9ae4cb0f51b93128659bb745ceabd4311739e2f562233476a2eb"
DEADLINE = 900
PIPELINE_SHA256 = "3a184c787b92cb468c96a3209f8387a89b3f8956de2178a72940828f60087710"
LIFECYCLE_CASES = ("guest_timeout", "first", "controller_loss", "cold_restart", "pipeline")
LIMIT_CASES = {"serial_limit": ("boot", "console.log", LOG_LIMITS["console.log"]),
               "artifact_limit": ("extract", "/tf-result.json", FILE_LIMITS["/tf-result.json"])}


def command(qemu, accel, image, disk, nonce, job="tcp", virtual_clock=False):
    block = {"driver": "raw", "node-name": "rootdisk",
             "file": {"driver": "file", "filename": str(disk)}}
    timing = ["-icount", "shift=0,sleep=off", "-rtc", "clock=vm"] if virtual_clock else []
    accelerator = "tcg,thread=single" if virtual_clock else accel
    return [qemu, "-no-user-config", "-nodefaults", "-machine", "pc", "-accel", accelerator, *timing,
            "-cpu", "host" if accel == "kvm" else "max", "-smp", "3", "-m", "4096M" if job == "pipeline" else "2304M",
            "-L", str(image / "firmware"), "-bios", "bios-256k.bin",
            "-display", "none", "-parallel", "none", "-serial", "chardev:console", "-nic", "none",
            "-no-reboot", "-S", "-qmp", "stdio", "-kernel", str(image / "vmlinuz"),
            "-initrd", str(image / "initramfs"), "-append",
            "console=ttyS0,115200 root=/dev/vda rw rdinit=/init systemd.unit=tf-capsule.service "
            "systemd.firstboot=off systemd.show_status=false " + ("panic=0" if job == "guest_timeout" else "panic=-1")
            + f" tf_boot={nonce} tf_job={job}", "-blockdev", json.dumps(block),
            "-device", "virtio-blk-pci,drive=rootdisk"]


def pci_network(devices):
    names = []
    for device in devices:
        if device["class_info"]["class"] >> 8 == 2:
            names.append(device["qdev_id"])
        names.extend(pci_network(device.get("pci_bridge", {}).get("devices", [])))
    return names


def boot(row, destination, disk, image, qemu, accel, *, checkpoint=None, notice=None):
    job = row.get("job") or (row["case"] if row["case"] in (*FAULTS, *LIMIT_CASES, "pipeline") else "tcp")
    virtual_clock = row["guest_clock"] == "icount"
    argv = command(qemu, accel, image, disk, row["nonce"], job, virtual_clock)
    # A host without offline chroot support also compiles warm QEMU in this boot.
    deadline = 5400 if job == "pipeline" else DEADLINE
    if accel == "tcg" and job in FORK_JOBS:
        # Each boot verifies four fresh execution trees under software emulation.
        deadline = 3600

    def drive(monitor, vmfd):
        if checkpoint:
            checkpoint()
        require("QMP" in monitor.message(), "missing QMP greeting")
        monitor.run("qmp_capabilities")
        row["machine"] = inspect_machine(monitor, accel, disk, console_device="isa-serial")
        nics = [name for bus in monitor.run("query-pci") for name in pci_network(bus["devices"])]
        require(not nics, f"external PCI network adapters: {nics}")
        row["machine"]["pci_network_adapters"] = nics
        monitor.run("cont")
        if job in FAULTS:
            await_fault(row, destination / "console.log", vmfd)
            if job == "supervisor_loss":
                row.update(supervisor_pid=os.getpid(), disk_directory=disk.parent.name)
                notice.send(json.dumps(row).encode())
                if readable(vmfd, 30):
                    raise RuntimeError("QEMU exited before supervisor loss")
                raise TimeoutError("supervisor loss was not injected")
            return "deadline" if job == "guest_timeout" else "controller_loss"
        return "finish" if readable(vmfd, deadline) else "deadline"

    run_owned(row, destination, argv, drive, deadline, serial=True)


def report_runtime(data):
    runtime = data["runtime_sha256"]
    require(isinstance(runtime, dict) and 1 <= len(runtime) <= 3, "invalid runtime inventory")
    return {report_text(path): report_text(digest) for path, digest in runtime.items()}


def validate_guest(data, nonce, stdout):
    require(data.get("status") == "completed", "guest: " + str(data.get("error", data.get("status")))[:512])
    require(data["arch"] == "x86_64" and data["nonce"] == nonce and data["fresh_work_directory"] is True,
            "stale or unexpected Linux guest")
    require(data["interfaces_before"] == data["interfaces_after"] == ["lo"], "guest retained a network device")
    require(data["shared_mounts_before"] == data["shared_mounts_after"] == [], "shared guest mount")
    require(data["returncode"] == data["inner_qemu_exit"] == 0 and stdout == STDOUT
            and bytes.fromhex(data["stdout_hex"]) == stdout, "capsule exit or fixture stdout differs")
    native = data["native"]
    require(native["scope"] == "native_phase1_retirement_capsule_network" and native["status"] == "passed"
            and native["runtime_sha256"] == data["runtime_sha256"] and native["plugin_api"] == 6
            and all(native[k] is True for k in ("phase1_executed", "capsule_executed", "namespace_executed"))
            and native["guest_executions"] == native["qemu_launch_attempts"] == 1, "wrong native execution")
    case, = native["cases"]
    attempt, = case["attempts"]
    require(case["case"] == "tcp" and case["status"] == "passed" and case["guest_executions"] == 1
            and case["store_unchanged"] is True and case["resume_blocked"] is False, "wrong NET-6 case")
    require(all(attempt.get(k) is True for k in ("phase1_executed", "phase1_retired", "capsule_executed",
                "namespace_executed", "goal_reached", "namespace_removed", "veth_removed", "capsule_tree_empty"))
            and attempt["observer"]["status"] == "correlated" and attempt["network_cleanup"] == "cleaned"
            and attempt["termination_reason"] is None, "incomplete capsule/tcp evidence")
    require(data["fixture_build"]["definitions"]["NET6_PORT"] == 4444
            and attempt["input_sha256"] == data["fixture_build"]["binary_sha256"] == data["fixture_sha256"] == FIXTURE_SHA256,
            "the executed ELF differs from the fixed-port build")
    uuid.UUID(report_text(data["boot_id"]))
    uuid.UUID(report_text(attempt["lifecycle_attempt"]))
    return {"boot_id": data["boot_id"], "attempt_id": report_text(attempt["attempt_id"]),
            "lifecycle_attempt": attempt["lifecycle_attempt"], "kernel": report_text(data["kernel"]),
            "fixture_sha256": data["fixture_sha256"], "stdout": stdout.decode(), "inner_qemu_exit": 0,
            "runtime_sha256": report_runtime(data)}


def validate_fault(data, row):
    require(data["arch"] == "x86_64" and data["nonce"] == row["nonce"]
            and data["boot_id"] == row["boot_id"] and data["job"] == row["case"]
            and data["fresh_work_directory"] is True and data["interfaces_before"] == ["lo"]
            and data["shared_mounts_before"] == [], "fault receipt differs from this offline boot")
    uuid.UUID(report_text(data["boot_id"]))


def validate_pipeline(data, row, acceptance, manifest, executable_sha256, stats, recipe):
    require(data["job"] == "pipeline" and data["nonce"] == row["nonce"] and data["arch"] == "x86_64"
            and data["fresh_work_directory"] is True and data["returncode"] == 0
            and data["interfaces_before"] == data["interfaces_after"] == ["lo"]
            and data["shared_mounts_before"] == data["shared_mounts_after"] == [], "wrong pipeline guest")
    uuid.UUID(report_text(data["boot_id"]))
    binary = manifest["launch"]["binary_path"]
    require(executable_sha256 == manifest["assets"][binary] == PIPELINE_SHA256,
            "three-phase campaign executed a different ELF")
    runtime = report_runtime(data)
    require(runtime["/usr/bin/afl-fuzz"] == recipe["afl_fuzz_sha256"]
            and data["built_warm_in_guest"] is (recipe["warm_build"] == "inside_pipeline_guest")
            and (data["built_warm_in_guest"] or runtime["/opt/tf-warm/qemu-i386"] == recipe["warm_qemu_sha256"]),
            "pipeline tools differ from image recipe")
    require(acceptance["scope"] == "real_m5_capsule_afl_per_child_phase2" and acceptance["status"] == "passed"
            and acceptance["fault_fixture"] is False and manifest["status"] == "completed"
            and manifest["evidence_complete"] is True and manifest["afl_exit"] == 0
            and manifest["completed_cases"] == manifest["cases"] and not manifest["executor_errors"]
            and acceptance["phase1_runs"] == manifest["phase1_runs"] == 1
            and acceptance["children"] == acceptance["phase2_cases"] == manifest["cases"] >= 2
            and acceptance["phase2_completed_during_afl"] > 0 and acceptance["queue_entries"] > 1
            and all(acceptance[k] is True for k in ("retirement_verified", "service_cleanup_verified",
                                                    "control_guard_verified")), "incomplete three-phase acceptance")
    counters = {}
    for line in stats.decode().splitlines():
        key, sep, value = line.partition(":")
        if sep:
            counters[key.strip()] = value.strip()
    require(int(counters["execs_done"]) > 0 and "afl-fuzz" in counters["command_line"],
            "AFL statistics contain no executions")
    return {"boot_id": data["boot_id"], "kernel": report_text(data["kernel"]), "fixture_sha256": PIPELINE_SHA256,
            "runtime_sha256": runtime, "phase1_runs": acceptance["phase1_runs"], "phase1_retired": True,
            "phase2_cases": acceptance["phase2_cases"], "afl_execs": int(counters["execs_done"]),
            "queue_entries": acceptance["queue_entries"], "afl_exit": manifest["afl_exit"]}


def read_record(row, disk, path, target):
    raw = extract(disk, path, row)
    record = json.loads(raw)
    require(isinstance(record, dict), f"expected a JSON object in {path}")
    # Only publish a complete file. Re-indenting nested guest JSON can expand it.
    target.write_bytes(raw)
    return record


def collect_fault(row, destination, disk):
    fault = read_record(row, disk, "/tf-fault.json", destination / "fault.json")
    validate_fault(fault, row)
    row["kernel"] = report_text(fault["kernel"])


def collect_case(row, destination, disk, recipe):
    if row["case"] in FAULTS:
        return collect_fault(row, destination, disk)
    data = read_record(row, disk, "/tf-result.json", destination / "guest.json")
    if row["case"] == "pipeline":
        try:
            accept = read_record(row, disk, "/n/p/acceptance.json", destination / "acceptance.json")
        except OutputLimit:
            raise
        except ValueError:
            if data.get("status") == "completed":
                raise
    require(data.get("status") == "completed", "guest: " + str(data.get("error"))[:512])
    if row["case"] == "pipeline":
        manifest = read_record(row, disk, "/n/p/campaign/campaign.json", destination / "campaign.json")
        elf_sha256 = extract(disk, "/n/p/fixture/guest-i386", row)
        stats = extract(disk, "/n/p/campaign/afl/default/fuzzer_stats", row)
        for path in ("/opt/tf-warm/qemu-i386", "/usr/bin/afl-fuzz"):
            require(extract(disk, path, row) == data["runtime_sha256"][path],
                    "executed tool differs from the private disk")
        (destination / "fuzzer_stats").write_bytes(stats)
        row.update(validate_pipeline(data, row, accept, manifest, elf_sha256, stats, recipe))
        return
    if row.get("job") in FORK_JOBS:
        from experiments.outer_vm.linux.fork_evidence import collect_boot
        try:
            row.update(collect_boot(disk, destination, data, row))
        except (TypeError, AttributeError, IndexError) as exc:
            raise ValueError(f"malformed fork-file evidence: {exc}") from exc
        return
    stdout = extract(disk, TCP_STDOUT, row)
    (destination / "fixture.stdout").write_bytes(stdout)
    require(extract(disk, "/n/net/tcp/input/client.elf", row) == FIXTURE_SHA256, "unexpected ELF bytes on disk")
    row.update(validate_guest(data, row["nonce"], stdout))


def verify_limit(row, destination, disk):
    stage, source, limit = LIMIT_CASES[row["case"]]
    details = row["output_limit"]
    require(details["scope"] == "stream" and details["stage"] == stage and details["source"] == source
            and details["limit_bytes"] == row["output_bytes"][source] == limit
            and details["observed_bytes"] == limit + 1, "unexpected output limit")
    require(row["qemu_reaped"] and row["controller_returncode"] == 0, "missing exit evidence")
    if stage == "boot":
        require(row["qemu_returncode"] == -signal.SIGKILL, "serial overrun did not stop QEMU")
    else:
        require(row["qemu_returncode"] == 0 and row.get("shutdown") == {"guest": True, "reason": "guest-shutdown"}
                and details["reader_returncode"] in (0, -signal.SIGKILL) and not (destination / "guest.json").exists(),
                "incomplete cleanup after artifact overrun")
    with (destination / "console.log").open("rb") as stream:
        console = stream.read(LOG_LIMITS["console.log"] + 1)
    require(len(console) == row["output_bytes"]["console.log"] and fault_marker(row, console),
            "missing output fault marker")
    collect_fault(row, destination, disk)


def run_case(row, out, image, qemu, accel, base_sha, recipe=None, *, workspace=None, **boot_hooks):
    destination = out / row["case"]
    destination.mkdir()
    scratch = tempfile.TemporaryDirectory(prefix="disk-", dir=workspace or image)
    disk = Path(scratch.name) / "root.raw"
    try:
        with scratch:
            subprocess.run(["cp", "--reflink=auto", "--sparse=always", image / "base.raw", disk], check=True)
            disk.chmod(0o600)
            row["disk_created"] = True
            row["initial_disk_sha256"] = sha(disk)
            require(row["initial_disk_sha256"] == base_sha, "unclean initial disk")
            row["guest_clock"] = "icount" if recipe is not None and accel == "tcg" else "default"
            try:
                boot(row, destination, disk, image, qemu, accel, **boot_hooks)
                collect_case(row, destination, disk, recipe)
            except OutputLimit:
                row["workload_status"] = "failed"
                if row["case"] not in LIMIT_CASES:
                    raise
                verify_limit(row, destination, disk)
            else:
                require(row["case"] not in LIMIT_CASES, "expected output limit was not enforced")
    finally:
        row["private_disk_removed"] = not disk.exists()
        row["disk_directory_removed"] = not disk.parent.exists()
    require(row["private_disk_removed"] and row["disk_directory_removed"], "private disk survived cleanup")


def validate_repeat(runs, image_runtime):
    a, b = runs
    require(all(row["status"] == "passed" for row in runs), "one or both Linux boots failed")
    require(a["runtime_sha256"] == b["runtime_sha256"] and all(
        a["runtime_sha256"].get(path) == digest for path, digest in image_runtime.items()),
        "native runtime differs between disks or from the image recipe")
    # AttemptContract derives attempt_id from the fixed inputs. The lifecycle
    # nonce identifies the execution of that contract.
    require(a["boot_id"] != b["boot_id"] and a["fixture_sha256"] == b["fixture_sha256"],
            "cold boots or ELF identities differ")
    if a.get("job") in FORK_JOBS:
        jobs = [r.get("job") for r in runs]
        require(any(jobs == list(profile.values()) for profile in FORK_PROFILES.values()) and a["nonce"] != b["nonce"],
                "missing a fork-file control or reused outer nonce")
        if a["job"] in REBUILT_JOBS.values():
            left, right = (r["positive"]["handoff"] for r in runs)
            require(left["packed_sha256"] == right["packed_sha256"] and left["rebuilt_sha256"] == right["rebuilt_sha256"]
                    and left["capture_session_id"] != right["capture_session_id"], "foreign or reused reconstruction")
    else:
        require(a["lifecycle_attempt"] != b["lifecycle_attempt"], "reused capsule lifecycle attempt")


def supervisor_loss(row, out, image, qemu, accel, base_sha, recipe):
    # The acceptance harness keeps a clean reference image. The process being
    # killed owns its own registered workspace and its actual writable disk.
    nested = image / "fault-run"
    destination = out / row["case"]
    initial = {"profile": "outer-linux-supervisor-loss", "status": "running", "stage": row["case"],
               "accelerator": accel, "kvm_verified": False, "runs": [row.copy()]}

    def execute(report, work, notice):
        run_case(report["runs"][0], out, image, qemu, accel, base_sha, recipe, workspace=work, notice=notice)
        raise RuntimeError("fault boot returned without supervisor loss")

    def collect(work, report):
        observed = report["runs"][0]
        name = observed["disk_directory"]
        require(name.startswith("disk-") and Path(name).name == name, "invalid registered disk location")
        # The supervisor may have drained more bytes between its notice and SIGKILL.
        for log in ("console.log", "qemu.stderr"):
            size = (destination / log).stat().st_size
            require(size <= LOG_LIMITS[log], f"oversized {log} after supervisor loss")
            observed["output_bytes"][log] = size
        collect_case(observed, destination, work / name / "root.raw", recipe)

    started = time.monotonic()
    evidence = guarded(nested, initial, execute, after_loss=collect)
    destination.mkdir(exist_ok=True)
    write_json(destination / "interrupted.json", evidence)
    require(evidence["status"] == "interrupted" and evidence["reason"] == "supervisor_lost"
            and evidence["descendants_reaped"] and evidence["workspace_removed"]
            and not evidence["forced_descendants"], f"incomplete supervisor recovery: {evidence.get('error', evidence['status'])}")
    observed, = evidence["runs"]
    require(observed["status"] == "interrupted" and observed["reaped_by"] == "guardian"
            and observed["qemu_reaped"] and observed["private_disk_removed"] and observed["disk_directory_removed"]
            and observed["initial_disk_sha256"] == base_sha and observed["nonce"] == row["nonce"]
            and observed["qemu_returncode"] == observed["controller_returncode"]
            == evidence["supervisor_returncode"] == -signal.SIGKILL, "unexpected supervisor-loss evidence")
    require(recover(nested) == evidence, "second recovery changed the completed record")
    row.update(observed, workload_status=observed["status"], supervisor_returncode=evidence["supervisor_returncode"],
               elapsed_seconds=round(time.monotonic() - started, 2))


def run(out, accel, cache, profile="tcp"):
    # Phase1Run checks that the saved capture directory is canonical. Keep
    # the leaf untouched so guarded() still rejects an existing path or link.
    out = out.parent.resolve() / out.name
    profiles = {"tcp": "outer-linux-capsule-tcp-v1", "lifecycle": "outer-linux-lifecycle-pipeline-v1",
                "recovery": "outer-linux-supervisor-recovery-v1", "limits": "outer-linux-output-limits-v1",
                "fork-file": "outer-linux-fork-file-v1", "rebuilt-fork-file": "outer-linux-rebuilt-fork-file-v1"}
    report = {"profile": profiles[profile], "accelerator": accel, "status": "blocked",
              "stage": "preflight", "kvm_verified": False, "runs": [],
              "output_limits": {"case_bytes": CASE_BYTES, "extract_seconds": EXTRACT_SECONDS,
                                "stream_bytes": {**LOG_LIMITS, **FILE_LIMITS, **HASH_LIMITS}},
              "base_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=PROJECT, text=True).strip()}

    if profile in FORK_PROFILES:
        report.update(fixture_only=True, hostile_sample_ready=False)
        report["output_limits"]["fork_read_bytes"] = FORK_LIMITS

    def execute(report, image, notice):
        check_run(report, out, image, accel, cache, profile)
    return guarded(out, report, execute)


def check_run(report, out, image, accel, cache, profile):
    def checkpoint():
        write_json(out / "report.json", report)

    require(sys.platform == "linux" and platform.machine() == "x86_64", "Linux x86-64 host required")
    if accel == "kvm":
        with open("/dev/kvm", "rb+", buffering=0):
            pass
    for tool in ("qemu-system-x86_64", "bsdtar", "tar", "depmod", "modprobe", "zstd", "mke2fs", "debugfs", "cp"):
        require(shutil.which(tool), f"missing host tool: {tool}")
    qemu = shutil.which("qemu-system-x86_64")
    report.update(qemu_version=subprocess.check_output([qemu, "--version"], text=True).splitlines()[0],
                  qemu_sha256=sha(Path(qemu)), stage="build", status="running")
    checkpoint()
    print("Building the pinned Linux guest", flush=True)
    pipeline = profile in ("lifecycle", "recovery", "limits")
    fork_jobs = FORK_PROFILES.get(profile)
    info = build(image, cache, out, pipeline=pipeline, fork_file=bool(fork_jobs),
                 rebuilt_file=profile == "rebuilt-fork-file")
    base_sha = info["images_sha256"]["base.raw"]
    cases = LIFECYCLE_CASES if pipeline else ("first", "cold_restart")
    if profile in ("recovery", "limits"):
        cases += ("supervisor_loss", "recovery_tcp")
    if profile == "limits":
        cases += ("serial_limit", "serial_recovery_tcp", "artifact_limit", "artifact_recovery_tcp")
    for name in cases:
        row = {"case": name, "nonce": uuid.uuid4().hex, "status": "running", "qemu_reaped": False}
        if fork_jobs:
            row["job"] = fork_jobs[name]
        report["stage"] = name
        report["runs"].append(row)
        checkpoint()
        print(f"Booting {name} ({accel})", flush=True)
        try:
            if name == "supervisor_loss":
                supervisor_loss(row, out, image, qemu, accel, base_sha, info.get("pipeline"))
            else:
                run_case(row, out, image, qemu, accel, base_sha, info.get("pipeline"), checkpoint=checkpoint)
            for log in ("console.log", "qemu.stderr"):
                require((out / name / log).stat().st_size == row["output_bytes"][log], f"incomplete {log}")
            row["status"] = "passed"
        except (OSError, ValueError, RuntimeError, KeyError, TypeError, EOFError, subprocess.SubprocessError) as exc:
            error = f"{type(exc).__name__}: {exc}"[:1024].encode(errors="replace").decode()
            row.update(status="failed", error=error)
        row["output_total_bytes"] = sum(row.get("output_bytes", {}).values())
        checkpoint()
    report["final_base_sha256"] = sha(image / "base.raw")
    require(report["final_base_sha256"] == base_sha, "base disk changed")
    by_name = {r["case"]: r for r in report["runs"]}
    require(all(r["status"] == "passed" and r["output_total_bytes"] <= CASE_BYTES
                and r["qemu_reaped"] and r["private_disk_removed"]
                and r["disk_directory_removed"] for r in by_name.values()), "one or more Linux scenarios failed")
    if fork_jobs:
        validate_repeat([by_name["first"], by_name["cold_restart"]], info["runtime_sha256"])
    else:
        tcp = [by_name[name] for name in cases if name in ("first", "cold_restart") or name.endswith("_tcp")]
        for a, b in zip(tcp, tcp[1:]):
            validate_repeat([a, b], info["runtime_sha256"])
        require(len({r["lifecycle_attempt"] for r in tcp}) == len(tcp), "reused TCP execution")
    require(len({r["boot_id"] for r in by_name.values()}) == len(cases), "reused Linux boot ID")
    report.update(status="passed", kvm_verified=accel == "kvm", stage="completed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--profile", choices=("tcp", "lifecycle", "recovery", "limits", *FORK_PROFILES), default="tcp")
    action.add_argument("--recover", type=Path, help="finish cleanup of one previously registered result directory")
    parser.add_argument("--accel", choices=("kvm", "tcg"), default="kvm")
    parser.add_argument("--out", type=Path, help="new result directory; default: unique workdir/outer-linux-*")
    parser.add_argument("--cache", type=Path, default=Path.home() / ".cache/taintforge/outer-vm-packages")
    args = parser.parse_args()
    if args.recover:
        if args.out:
            parser.error("--recover takes an existing directory and cannot use --out")
        try:
            result = recover(args.recover)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            parser.exit(1, str(exc) + "\n")
        print(json.dumps(result, indent=2))
        return 0
    out = args.out or PROJECT / "workdir" / ("outer-linux-" + uuid.uuid4().hex[:12])
    print("Results:", out.absolute(), flush=True)

    def interrupted(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    try:
        result = run(out, args.accel, args.cache.expanduser(), args.profile)
    except (OSError, ValueError) as exc:
        parser.exit(1, str(exc) + "\n")
    print(json.dumps(result, indent=2))
    return {"blocked": 2, "passed": 0, "interrupted": 130}.get(result["status"], 1)


if __name__ == "__main__":
    sys.exit(main())
