"""Re-read the fixed fork/file attempt records from a powered-off private disk."""
import json
from pathlib import Path
import re
import subprocess
from types import SimpleNamespace
import uuid

from scripts.run_unified_pipeline import _fork_file_history
from taintforge_env import fork_observation
from taintforge_env.attempt import AttemptContract, AttemptStore
from taintforge_env.elf_runtime import canonical_hash
from taintforge_env.network_acceptance import require
from .fork_case import CASE, CONFIG, CONFIG_PATH, ELF_SHA256, INPUT, JOBS, REBUILT_JOBS, REPLY, digest

MIB = 1024 ** 2
QEMU = "/usr/bin/qemu-i386"
PLUGIN = "/opt/tf-runtime/libtaintforge_ir.so"


def disk_file(disk, path, limit, *, missing=False):
    """debugfs exits zero for absent files. Check the inode before reading any bytes."""
    def read(command):
        return subprocess.run(["debugfs", "-R", f"{command} {path}", disk],
                              check=True, capture_output=True, timeout=30)

    stat = read("stat")
    if missing:
        require(not stat.stdout and b"File not found by ext2_lookup" in stat.stderr,
                f"expected a missing file on the initial attempt: {path}")
        return
    size = re.search(rb"\bSize: (\d+)", stat.stdout)
    require(b"Type: regular" in stat.stdout and size and int(size[1]) <= limit,
            f"missing, oversized or nonregular disk evidence: {path}")
    data = read("cat").stdout
    require(len(data) == int(size[1]), f"short disk read: {path}")
    return data


def save_file(disk, guest, local, name, limit=MIB):
    raw = disk_file(disk, guest / name, limit)
    path = local / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return raw


def check_family(family, index, mode, stdout):
    parent, child = (family["processes"][role] for role in ("parent", "child"))
    require(child["parent_pid"] == parent["pid"] and parent["terminal_observed"] is True
            and parent["exit_code"] == 0 and family["input_reader"] == "child", "wrong fork or input reader")
    obs = family["file_observation"]
    require(obs["role"] == "child" and obs["pid"] == child["pid"] and obs["path"] == CONFIG_PATH
            and obs["after_input"] is True and obs["expected_sha256"] == digest(CONFIG),
            "file operation is not bound to the child after the fixed input")
    writer = "parent" if mode == "parent" else ("child" if index else None)
    lost = index == 1 and mode == "terminal"
    require(child["terminal_observed"] is (not lost)
            and child["exit_code"] == (None if lost else (0 if index else 10))
            and family["status"] == ("incomplete" if lost else "complete"),
            "unexpected child terminal or observation status")
    require(family["goal_reached"] is (index == 1 and mode == "positive")
            and family["response_writer"] == writer and stdout == (REPLY if writer else b""),
            "wrong response writer, stdout or goal")
    require((obs["status"], obs["bytes"], obs["sha256"]) ==
            (("read", len(CONFIG), digest(CONFIG)) if index else ("missing", None, None)),
            "wrong file bytes or initial missing observation")
    return {"parent_pid": parent["pid"], "child_pid": child["pid"], "parent_exit": parent["exit_code"],
            "child_exit": child["exit_code"], "child_terminal_observed": child["terminal_observed"],
            "input_reader": family["input_reader"], "file": obs["status"], "response_writer": writer,
            "status": family["status"], "goal_reached": family["goal_reached"]}


def collect_attempt(disk, guest, local, attempt, session_id, index, mode, binary, runtime):
    relative = Path("session/iterations") / f"{index:04d}"
    src, dst = guest / relative, local / relative
    files = ("execution_attempt.json", "run/config/prebuilt_runner_manifest.json",
             "run/config/execution_backend_manifest.json", "run/config/prebuilt_execution.json",
             "run/config/phase1_binding.json", "run/config/analyzer_runtime/bundle.json",
             "run/config/fork.stdin", "run/logs/runtime_stdout.log", "run/logs/fork/namespace",
             "run/logs/phase1/events.jsonl", "run/logs/phase1/child/events.jsonl")
    for name in files:
        save_file(disk, src, dst, name, 8 * MIB if name.endswith("/events.jsonl") else MIB)
    if index == 0 or attempt["repair_plan_sha256"] is not None:
        save_file(disk, src, dst, "artifacts/repair_plan.json")
    if index:
        save_file(disk, src, dst, "repair_application.json")
    run = dst / "run"
    def config(name):
        return json.loads((run / "config" / name).read_bytes())

    claim = json.loads((dst / "execution_attempt.json").read_bytes())
    contracts = AttemptStore(guest / "session/attempts")
    relative_contract = contracts.contract_path(claim["attempt_id"]).relative_to(guest)
    contract = AttemptContract.from_dict(json.loads(save_file(disk, guest, local, relative_contract)))
    require(contract.attempt_index == index and contract.attempt_id == claim["attempt_id"]
            and contract.contract_sha256 == claim["attempt_contract_sha256"] and contract.sample_sha256 == binary,
            "attempt contract does not identify this fixture and iteration")
    manifest = config("prebuilt_runner_manifest.json")
    backend = config("execution_backend_manifest.json")
    execution = config("prebuilt_execution.json")
    bundle = config("analyzer_runtime/bundle.json")
    inventory = {item["path"]: item["sha256"] for item in bundle["files"]}
    bundle_hash = canonical_hash({k: v for k, v in bundle.items() if k != "bundle_sha256"})
    require(bundle_hash == bundle["bundle_sha256"] == backend["analyzer_bundle_sha256"]
            and inventory[bundle["qemu"]] == runtime[QEMU] and inventory[bundle["plugin"]] == runtime[PLUGIN],
            "foreign analyzer or emulator")
    require(claim["session_id"] == manifest["session_id"] == session_id and claim["iteration_index"] == index
            and all(manifest[key] == claim[key] == attempt[key] for key in
                    ("attempt_id", "attempt_contract_sha256", "environment_tree_sha256"))
            and re.fullmatch(r"[a-f0-9]{64}", claim["environment_tree_sha256"]), "foreign attempt or tree")
    rootfs = src / "execution/rootfs"
    executed_sha = digest(disk_file(disk, rootfs / "bin/sample.elf", 65536))
    require(manifest["execution_rootfs"] == str(rootfs) and manifest["network_mode"] == "none"
            and manifest["guest_binary"] == "/bin/sample.elf" and manifest["target_arch"] == "i386"
            and manifest["target_elf_sha256"] == manifest["host_binary_sha256"] == backend["target"]["sha256"] == binary
            and executed_sha == binary, "unexpected executed ELF")
    config_bytes = disk_file(disk, rootfs / CONFIG_PATH.lstrip("/"), 32, missing=index == 0)
    require(not index or config_bytes == CONFIG, "wrong repaired rootfs contents")
    family = execution["process_family"]
    for role in ("parent", "child"):
        pid = family["processes"][role]["pid"]
        require(type(pid) is int and 0 < pid < 2**31, "invalid native PID")
        save_file(disk, src, dst, f"run/logs/fork/native.{pid}")
    require(execution["guest_exit_code"] == 0, "unexpected wrapper exit")
    context = SimpleNamespace(run_dir=run, execution_rootfs=rootfs, session=SimpleNamespace(session_id=session_id),
                              attempt_contract=contract,
                              execution_plan=SimpleNamespace(target=SimpleNamespace(sha256=binary),
                                                             analyzer_bundle_sha256=bundle_hash))
    observed = fork_observation.collect(context, CASE, execution["guest_exit_code"], recorded_run=src / "run")
    require(observed == family == attempt["process_family"], "raw process evidence differs from the unified report")
    if index and mode == "terminal":
        pid = observed["processes"]["child"]["pid"]
        intact = save_file(disk, guest, local, "intact-child.trace")
        require(intact == (run / f"logs/fork/native.{pid}").read_bytes() + b"+++ exited with 0 +++\n",
                "terminal-loss control changed more than the real child exit")
    summary = check_family(observed, index, mode, (run / "logs/runtime_stdout.log").read_bytes())
    return dict(summary, attempt_id=claim["attempt_id"], input_sha256=observed["input_sha256"],
                executed_elf_sha256=executed_sha,
                environment_tree_sha256=claim["environment_tree_sha256"], pid_namespace=observed["pid_namespace"])


def collect_session(disk, boot, destination, name, mode, checks, runtime, *, archive=None):
    guest, local = boot / name, destination / name
    paused = json.loads(save_file(disk, guest, local, "paused.json"))
    final = json.loads(save_file(disk, guest, local, "unified_report.json"))
    if archive is None:
        binary = ELF_SHA256["parent" if mode == "parent" else "child"]
        filename = "input/sample.elf"
    else:
        import_receipt, handoff = archive
        binary = import_receipt["rebuilt_sha256"]
        filename = "input/rebuilt.elf"
        require(all(report.get("launch_source") == "rebuilt_elf" and report.get("rebuilt_input") == import_receipt
                    for report in (paused, final)), "unified session differs from the verified unpack archive")
    require(digest(disk_file(disk, guest / filename, 65536)) == binary, "wrong retained fixture")
    a, b = final["fork_file_attempts"]
    require(paused["fork_file_attempts"] == [a] and paused["outcome"] == "paused"
            and paused["executions_this_invocation"] == final["executions_this_invocation"] == 1
            and paused["session_id"] == final["session_id"] and final["total_iterations"] == 2,
            "run/resume did not preserve the first attempt")
    require(all(a[key] != b[key] for key in ("attempt_id", "attempt_contract_sha256", "environment_tree_sha256")),
            "resume reused the attempt or environment")
    rows = [collect_attempt(disk, guest, local, row, final["session_id"], i, mode, binary, runtime)
            for i, row in enumerate((a, b))]
    history = _fork_file_history(local / "session", final["session_id"], 2, CONFIG_PATH)
    require(history == [a, b], "final report differs from archived claims, finalized plan or application")
    receipt = b["repair_application"]
    decision, = a["repair_plan"]
    action, = receipt["results"]
    require(decision["resource"] == action["resource"] == CONFIG_PATH and decision["action"] == action["action"]
            == "provide_file" and decision["automatic_allowed"] is True and action["status"] == "applied"
            and receipt["dry_run"] is False and receipt["state"] == "completed"
            and receipt["source_attempt_id"] == a["attempt_id"] and receipt["plan_sha256"] == a["repair_plan_sha256"],
            "wrong repair or source plan")
    first = local / "session/iterations/0000"
    hashes = json.loads(save_file(disk, guest, local, "first-sha256.json"))
    pinned = ["execution_attempt.json", "artifacts/repair_plan.json", "run/config/prebuilt_execution.json",
              "run/logs/phase1/events.jsonl", "run/logs/phase1/child/events.jsonl"]
    pinned += [f"run/logs/fork/native.{rows[0][key]}" for key in ("parent_pid", "child_pid")]
    require(hashes == {path: digest((first / path).read_bytes()) for path in pinned},
            "resume changed first-attempt evidence")
    require(checks["run_exit"] == 0 and checks["resume_exit"] == int(mode == "terminal")
            and (final["stop_reason"] == "goal_reached") is (mode == "positive")
            and final["outcome"] == ("intervention_required" if mode == "terminal" else "completed")
            and checks["cleared_after_pause"] == [rows[0]["pid_namespace"]]
            and checks["cleared_pid_namespaces"] == sorted({r["pid_namespace"] for r in rows}),
            "unexpected session outcome or surviving namespace")
    result = {"mode": mode, "fixture_sha256": binary, "input_sha256": digest(INPUT),
              "plan_sha256": receipt["plan_sha256"], "outcome": final["outcome"],
              "stop_reason": final["stop_reason"], "attempts": rows}
    if archive is not None:
        result.update(launch_source="rebuilt_elf", handoff=handoff)
    return result


def collect_boot(disk, destination, data, row):
    nonce = row["nonce"]
    rebuilt = row["job"] in REBUILT_JOBS.values()
    jobs = REBUILT_JOBS if rebuilt else JOBS
    require(re.fullmatch(r"[0-9a-f]{32}", nonce) and data["nonce"] == nonce
            and data["status"] == "completed" and data["job"] == row["job"] == jobs[row["case"]]
            and data["arch"] == "x86_64" and data["fresh_work_directory"] is True
            and data["interfaces_before"] == data["interfaces_after"] == ["lo"]
            and data["shared_mounts_before"] == data["shared_mounts_after"] == [], "wrong offline guest or boot")
    uuid.UUID(data["boot_id"])
    boot = Path("/n") / nonce
    require(json.loads(disk_file(disk, boot / "case.json", 16384)) == CASE
            and disk_file(disk, boot / "supplied.conf", 32) == CONFIG, "wrong input or repair catalog")
    runtime = data["runtime_sha256"]
    for path in (QEMU, PLUGIN, "/usr/bin/strace"):
        require(digest(disk_file(disk, path, 128 * MIB)) == runtime[path], f"wrong runtime on disk: {path}")
    mode = "parent" if row["case"] == "first" else "terminal"
    if rebuilt:
        from .rebuilt_fork_evidence import collect_archives, verify_rejection
        require(digest(disk_file(disk, "/usr/bin/upx", 8 * MIB)) == runtime["/usr/bin/upx"], "wrong UPX on disk")
        writers = ("child", "parent") if mode == "parent" else ("child",)
        archives = collect_archives(disk, boot, destination, writers, runtime)
        rejection = verify_rejection(disk, boot, destination, data["checks"]["damaged_exit"])
    results = {}
    for name, scenario in (("positive", "positive"), ("control", mode)):
        archive = archives["parent" if scenario == "parent" else "child"] if rebuilt else None
        results[name] = collect_session(disk, boot, destination, name, scenario, data["checks"][name], runtime,
                                        archive=archive)
    if rebuilt:
        results["damaged_import"] = rejection
    return {"boot_id": data["boot_id"], "kernel": data["kernel"], "runtime_sha256": runtime,
            "fixture_sha256": results["positive"]["fixture_sha256"], **results}
