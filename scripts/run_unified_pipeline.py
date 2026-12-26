#!/usr/bin/env python3
"""Run i386 analysis, offline i386/ARM32 replay or single-call tf-flow diagnostics."""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import sys
import tempfile

from taintforge_env.elf_runtime import provision_guest
from taintforge_env.attempt_finalization import error_text
from taintforge_env.repair_files import CATALOG, write_catalog
from taintforge_env.network_policy import load_network_policy
from taintforge_env.synthesis_loop import EnvironmentSynthesisLoop, LoopOutcome, SynthesisLoopConfig
from taintforge_env.unified_runtime import build_bundle, check_runtime_inputs, write_json


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def prepare(args) -> dict:
    selected_out = args.out.expanduser().absolute()
    out = selected_out.parent.resolve() / selected_out.name
    if out.exists() or out.is_symlink():
        raise ValueError(f"output directory already exists; use resume or a new --out: {out}")
    coverage = {"coverage": True} if getattr(args, "arm_coverage", False) else {}
    if getattr(args, "arm_coverage_file", None) is not None:
        from taintforge_env.arm_coverage import normalize_file
        coverage = {"coverage": True, "coverage_file": normalize_file(args.arm_coverage_file)}
    if getattr(args, "arm_coverage_threads", False):
        coverage.update(coverage=True, coverage_threads=True)
    if coverage and not args.rebuilt_from:
        raise ValueError("ARM coverage requires an ARM32 --rebuilt-from run")
    fork_case = None
    if getattr(args, "fork_case", None) is not None:
        from taintforge_env.fork_observation import read_case
        if args.capsule_probe or args.capsule_lifecycle or args.capsule_phase1_retirement or args.retire_phase1:
            raise ValueError("--fork-case is a cold execution profile")
        if args.network != "none" or args.target_spec or args.phase1_option:
            raise ValueError("--fork-case binds its own target, Phase 1 options and offline sandbox")
        fork_case = read_case(args.fork_case)
    if args.network != "none" and args.network_policy is None:
        raise ValueError("--network-policy is required for controlled, record and replay")
    if (args.network == "replay") != (args.replay_store is not None):
        raise ValueError("--replay-store is required only with --network replay")
    if min(args.timeout, args.max_iterations, args.max_steps) < 1:
        raise ValueError("timeout and iteration limits must be positive")
    input_config = None
    receipt = getattr(args, 'phase1_flags_receipt', None)
    ir_start = getattr(args, 'retirement_ir_start', None)
    if (receipt is not None or ir_start is not None) and not args.retire_phase1:
        raise ValueError('Bound EFLAGS/IR options require --retire-phase1')
    if args.analysis_policy is not None and not args.retire_phase1:
        raise ValueError('--analysis-policy requires --retire-phase1')
    if args.capsule_control_guard and not (args.retire_phase1 and args.capsule_hardening):
        raise ValueError('--capsule-control-guard requires --retire-phase1 --capsule-hardening')
    if args.retire_phase1:
        from taintforge_env import input_retirement
        from taintforge_env.capsule_resources import preflight
        if not args.binary or args.capsule_probe or args.capsule_lifecycle or args.capsule_phase1_retirement:
            raise ValueError("--retire-phase1 requires --binary and cannot select a built-in capsule fixture")
        if args.phase1_option or args.extra_library or args.library_dir:
            raise ValueError("M3 requires no extra libraries and bound Phase 1 selection settings")
        if (args.capsule_case is not None or args.capsule_owner_mode != "remove" or
            args.capsule_owner_order != "after" or args.capsule_retirement_fault != "none" or
            args.capsule_retirement_trigger != "boundary" or args.capsule_selection_delay != 16):
            raise ValueError("Built-in fixture options cannot be combined with --retire-phase1")
        input_retirement.inspect_input(args.binary.expanduser())
        if ir_start is not None:
            image = input_retirement.ElfImage(args.binary.expanduser())
            if not any(s.kind == 1 and s.flags & 1 and s.address <= ir_start < s.address+s.file_size
                       for s in image.segments):
                raise ValueError('IR start must be in a file-backed executable input segment')
        input_config = input_retirement.settings(hold_ms=args.capsule_hold_ms,
            pause_ms=args.capsule_pause_ms, total_ms=args.capsule_total_ms, timeout=args.timeout,
            memory_mib=args.capsule_memory_mib, selection_delay=args.retirement_selection_delay,
            max_instructions=args.retirement_max_insns)
        if args.capsule_hardening:
            from taintforge_env.capsule_hardening import policy
            input_config = input_retirement.settings(hold_ms=args.capsule_hold_ms,
                pause_ms=args.capsule_pause_ms, total_ms=args.capsule_total_ms, timeout=args.timeout,
                memory_mib=args.capsule_memory_mib, selection_delay=args.retirement_selection_delay,
                max_instructions=args.retirement_max_insns, hardening=policy(analysis_mib=args.analysis_memory_mib,
                    export_mib=args.export_mib, journal_mib=args.journal_mib, uid=args.execution_uid, gid=args.execution_gid))
        if args.capsule_control_guard:
            from taintforge_env.capsule_control import policy as control_policy
            input_config['control_guard'] = control_policy()
            input_retirement.validate_settings(input_config)
        from taintforge_env.analysis_quality import policy as analysis_policy
        input_config['analysis_policy'] = analysis_policy(args.analysis_policy or 'strict')
        input_retirement.validate_settings(input_config)
        from taintforge_env.network_capsule import validate_mode
        validate_mode(args.network, input_config, observer=bool(getattr(args, 'network_observer', None)))
        preflight()
        args.phase1_option = ["tf-selection-delay=" + str(args.retirement_selection_delay)]
        if ir_start is not None:
            args.phase1_option.append('ir-start='+hex(ir_start))
    elif args.retirement_selection_delay != 16 or args.retirement_max_insns != 10000000:
        raise ValueError("M3 retirement settings require --retire-phase1")
    if not args.retire_phase1 and (args.capsule_hardening or args.analysis_memory_mib != 512 or
        args.export_mib != 256 or args.journal_mib != 32 or args.execution_uid != 65534 or args.execution_gid != 65534):
        raise ValueError('M4 hardening requires --retire-phase1')
    if not args.capsule_hardening and (args.analysis_memory_mib != 512 or args.export_mib != 256 or
        args.journal_mib != 32 or args.execution_uid != 65534 or args.execution_gid != 65534):
        raise ValueError('M4 budget and credential options require --capsule-hardening')
    if args.capsule_phase1_retirement:
        if args.capsule_lifecycle:
            raise ValueError("Select real Phase 1 retirement or fixture-owner lifecycle")
        args.capsule_probe = True
    elif (args.capsule_retirement_fault != "none" or args.capsule_retirement_trigger != "boundary" or
          args.capsule_selection_delay != 16):
        raise ValueError("retirement options require --capsule-phase1-retirement")
    if args.capsule_lifecycle:
        args.capsule_probe = True
    elif args.capsule_owner_mode != "remove" or args.capsule_owner_order != "after" or (args.capsule_memory_mib != 1024 and not (args.capsule_phase1_retirement or args.retire_phase1)):
        raise ValueError("owner and resource options require --capsule-lifecycle")
    if sum(bool(item) for item in (args.binary, args.rebuilt_from, args.capsule_probe)) != 1:
        raise ValueError("select exactly one of --binary, --rebuilt-from or a capsule fixture")
    capsule_config = input_config
    if args.capsule_probe:
        from taintforge_env.execution_capsule import settings
        if args.network != "none" or args.max_iterations != 1 or args.max_steps != 1:
            raise ValueError("--capsule-probe requires --network none --max-iterations 1 --max-steps 1")
        capsule_config = settings(args.capsule_case or "phase1-first", hold_ms=args.capsule_hold_ms,
                                  pause_ms=args.capsule_pause_ms, total_ms=args.capsule_total_ms, timeout=args.timeout)
        if args.capsule_phase1_retirement:
            from taintforge_env.phase1_retirement import settings as retirement_settings
            from taintforge_env.capsule_resources import policy, preflight
            if capsule_config["case"] not in {"phase1-first", "capsule-first"}:
                raise ValueError("Phase 1 retirement has its own fault suite")
            if args.phase1_option:
                raise ValueError("The first Phase 1 retirement profile fixes its analysis options")
            capsule_config["phase1_retirement"] = retirement_settings(args.capsule_retirement_fault,
                trigger=args.capsule_retirement_trigger, selection_delay=args.capsule_selection_delay)
            args.phase1_option = ["tf-selection-delay=" + ("100000000" if args.capsule_retirement_fault == "missing-verdict"
                                                         else str(args.capsule_selection_delay))]
            capsule_config["resources"] = policy(args.capsule_memory_mib, args.timeout + 10)
            preflight()
        if args.capsule_lifecycle:
            from taintforge_env.capsule_lifecycle import settings as owner_settings
            from taintforge_env.capsule_resources import policy, preflight
            if args.capsule_owner_mode != "remove" and capsule_config["case"] not in {"phase1-first", "capsule-first"}:
                raise ValueError("owner fault injection cannot be combined with a controller fault")
            capsule_config["lifecycle"] = owner_settings(args.capsule_owner_mode, args.capsule_owner_order)
            capsule_config["resources"] = policy(args.capsule_memory_mib, args.timeout + 10)
            preflight()
    elif args.capsule_case is not None:
        raise ValueError("--capsule-case requires --capsule-probe")
    if getattr(args, "rebuilt_case", None) is not None and not args.rebuilt_from:
        raise ValueError("--rebuilt-case requires --rebuilt-from")
    flow = getattr(args, "tf_flow", None)
    if flow is not None:
        if not args.plugin:
            raise ValueError("--tf-flow requires --plugin")
        if (coverage or args.phase1_option or fork_case or args.network != "none" or capsule_config
                or args.network_observer or args.target_spec or args.network_policy or args.network_repair_policy):
            raise ValueError("--tf-flow requires an offline single-call profile without other observers")
    selected = None if args.rebuilt_from or flow is not None else check_runtime_inputs(PROJECT_ROOT, qemu=args.qemu, plugin=args.plugin)
    if receipt is not None:
        from taintforge_env.capsule_strict import read_receipt
        read_receipt(receipt, selected['qemu']['sha256'])
    observer_option = getattr(args, "network_observer", None)
    if observer_option:
        from taintforge_env.network_observer import validate_observer
        observer_option = observer_option.expanduser().resolve(strict=True)
        validate_observer(observer_option)
    binary = args.binary.expanduser().resolve(strict=True) if args.binary else None
    if capsule_config is not None:
        qemu, plugin = Path(selected["qemu"]["path"]), Path(selected["plugin"])
        from experiments.execution_capsule_probe import controller as probe
        loaded = probe.load_phase1(PROJECT_ROOT, plugin, qemu)
        if args.capsule_phase1_retirement or args.retire_phase1:
            from taintforge_env.phase1_retirement import check_runtime
            _, selected_runtime, _ = loaded
            check_runtime(selected_runtime, trigger="verdict" if args.retire_phase1 else args.capsule_retirement_trigger)
    policy = load_network_policy(args.network_policy) if args.network_policy else None
    repair_option = getattr(args, "network_repair_policy", None)
    if repair_option:
        from taintforge_env.network_repair import NetworkRepairPolicy
        approved = NetworkRepairPolicy.load(repair_option)
        if approved.mode != args.network or policy is None:
            raise ValueError("network repair policy requires its matching offline backend and --network-policy")
        approved.verify_store()
        if approved.mode == "replay" and (args.replay_store is None or approved.store_path.resolve() != args.replay_store.resolve()):
            raise ValueError("network repair policy must authorize the selected replay store")
    dns_server = args.dns_server
    if dns_server is None and policy is not None:
        dns_server = next((s.remote_ip for s in policy.services if s.protocol_hint == "dns" and s.remote_ip), None)
    if dns_server is not None:
        dns_server = str(ipaddress.IPv4Address(dns_server))
        if policy is not None and not any(s.protocol_hint == "dns" and s.remote_ip == dns_server and s.remote_port == 53 for s in policy.services):
            raise ValueError("guest DNS server must match a port-53 DNS endpoint in --network-policy")
    out.parent.mkdir(parents=True, exist_ok=True)
    bundle_options = {}
    if observer_option is not None:
        bundle_options["network_observer"] = observer_option
    if receipt is not None:
        bundle_options["flags_receipt"] = receipt
    with tempfile.TemporaryDirectory(prefix=".tf-prepare-", dir=out.parent) as staging:
        stage = Path(staging)
        launch = _prepare_files(
            args, stage, out, selected, binary, capsule_config, policy, dns_server,
            bundle_options=bundle_options, repair_policy_path=repair_option, fork_case=fork_case, coverage=coverage,
        )
        # Publish the complete tree in one Linux operation, even if a competing
        # run or an unrelated empty directory appeared after the initial check.
        libc = ctypes.CDLL(None, use_errno=True)
        at_fdcwd, rename_noreplace = -100, 1
        if libc.renameat2(at_fdcwd, os.fsencode(stage), at_fdcwd, os.fsencode(out), rename_noreplace) != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error), str(out))
    return launch


def _prepare_files(args, stage, out, selected, binary, capsule_config, policy, dns_server, *,
                   bundle_options, repair_policy_path, coverage, fork_case=None):
    capsule_build = None
    if capsule_config is not None:
        if args.retire_phase1:
            from experiments.retirement_observer.controller import build_plugin
            from taintforge_env import input_retirement
            capsule_build = build_plugin(stage / "capsule_build")
            capsule_build["profile"] = input_retirement.PROFILE
        elif args.capsule_phase1_retirement:
            from taintforge_env.phase1_retirement import build
            capsule_build = build(stage / "capsule_build", trigger=args.capsule_retirement_trigger)
        elif args.capsule_lifecycle:
            from experiments.execution_capsule_lifecycle import controller as lifecycle
            lifecycle.audit(PROJECT_ROOT)
            capsule_build = lifecycle.build(stage / "capsule_build")
        else:
            from experiments.execution_capsule_probe import controller as probe
            capsule_build = probe.build(stage / "capsule_build")
        if not args.retire_phase1:
            binary = Path(capsule_build["guest"])
    rebuilt = None
    if args.rebuilt_from:
        from taintforge_env.rebuilt_input import import_rebuilt
        binary = stage / "input/rebuilt.elf"
        rebuilt = import_rebuilt(args.rebuilt_from, binary, case_id=getattr(args, "rebuilt_case", None))
    cold_arch = rebuilt["architecture"] if rebuilt and "replay" in rebuilt else None
    flow_spec = flow_input = None
    if getattr(args, "tf_flow", None) is not None:
        from taintforge_env.flow_pipeline import configure
        flow_spec, flow_input = configure(args.tf_flow.expanduser(), binary, rebuilt)
        cold_arch = flow_spec.arch
    cold_key = f"{cold_arch}_cold" if cold_arch else None
    if coverage and cold_arch != "arm":
        raise ValueError("ARM coverage requires an ARM32 --rebuilt-from run")
    if cold_arch and (args.network != "none" or fork_case or (args.plugin and not flow_spec) or args.phase1_option or bundle_options):
        raise ValueError("case replay requires --network none and the guest emulator without Phase 1 options")
    if not cold_arch and selected is None:
        selected = check_runtime_inputs(PROJECT_ROOT, qemu=args.qemu, plugin=args.plugin)
    template = stage / "template"
    rootfs = template / "rootfs"
    for name in ("proc", "dev", "tmp", "bin", "etc", "var/tmp", "run", "root"):
        (rootfs / name).mkdir(parents=True, exist_ok=True)
    (rootfs / "tmp").chmod(0o1777)
    (rootfs / "var/tmp").chmod(0o1777)
    guest = "/bin/sample.elf"
    guest_runtime = provision_guest(binary, rootfs, sysroot=args.sysroot.expanduser(),
                                     binary_guest_path=guest, library_dirs=args.library_dir, extra_libraries=args.extra_library)
    if fork_case and (not guest_runtime["target"]["static"] or guest_runtime["target"]["file_type_id"] != 2):
        raise ValueError("--fork-case requires a static i386 ET_EXEC")
    if args.retire_phase1 or flow_input or (fork_case and rebuilt is None):
        # Keep a stable original input for every fresh attempt and later resume.
        # The caller may move the source after preparation; captured memory is
        # never used as the next executable.
        from taintforge_env.elf_runtime import copy_file
        saved_input = stage / "input/sample.elf"
        copy_file(rootfs / guest.lstrip("/"), saved_input,
                  expected=guest_runtime["target"]["sha256"], executable=True)
        binary = saved_input
    if not cold_arch and guest_runtime["target"]["arch"] != "i386":
        raise ValueError("the Phase 1 v1 integration profile supports Linux i386 ELF only")
    config = template / "config"
    if cold_arch:
        from taintforge_env import arm_cold
        bundle_path = config / (cold_arch + "_runtime")
        options = {"flow_plugin": args.plugin} if flow_spec else {}
        bundle = arm_cold.build_bundle(bundle_path, args.qemu, arch=cold_arch, **options)
    else:
        bundle_path = config / "analyzer_runtime"
        qemu, plugin = Path(selected["qemu"]["path"]), Path(selected["plugin"])
        bundle = build_bundle(bundle_path, qemu=qemu, plugin=plugin, capsule_probe=capsule_build, **bundle_options)
    if capsule_config is not None:
        bundled_qemu = next(item for item in bundle["files"] if item["path"] == bundle["qemu"])
        if bundled_qemu["sha256"] != selected["qemu"]["sha256"]:
            raise ValueError("selected QEMU changed while preparing the capsule bundle")
    def published(path):
        path = Path(path)
        return str(out / path.relative_to(stage)) if path.is_relative_to(stage) else str(path)

    if capsule_build is not None:
        build_receipt = stage / "capsule_build/build.json"
        record = dict(capsule_build)
        for key in ("guest", "plugin", "lifecycle_plugin"):
            if key in record:
                record[key] = published(record[key])
        write_json(build_receipt, record)
    guest_runtime["target"]["path"] = published(guest_runtime["target"]["path"])
    for item in guest_runtime["files"]:
        item["source"] = published(item["source"])
    write_json(config / "guest_runtime.json", guest_runtime)
    if args.repair_file:
        write_catalog(config / CATALOG, args.repair_file)
        if fork_case and "required_file" not in fork_case:
            from taintforge_env.fork_selection import catalog_hashes
            from taintforge_env.repair_files import load_catalog
            # Only the bound operator catalog can set these internal candidates.
            fork_case["file_candidates"] = catalog_hashes(load_catalog(config / CATALOG))
    if policy is not None:
        write_json(config / "network_policy.json", policy.to_dict())
    (rootfs / "etc/resolv.conf").write_text(f"nameserver {dns_server}\noptions timeout:2 attempts:1\n" if dns_server else "# No DNS endpoint configured\n")
    (rootfs / "etc/nsswitch.conf").write_text("hosts: files dns\n")
    (rootfs / "etc/hosts").write_text("127.0.0.1 localhost\n")
    # Bind paths in the final session tree, including a retained rebuilt executable.
    runtime = {"schema_version": 1, "arch": guest_runtime["target"]["arch"], "rootfs": published(rootfs),
               "host_binary": published(binary), "host_binary_path": published(binary),
               "guest_binary": guest, "guest_binary_path": guest, "qemu_required": True,
               "guest_library_path": guest_runtime["library_path"],
               "network_mode": args.network, "allow_internet": False}
    binding = {"bundle_path": published(bundle_path), "bundle_sha256": bundle["bundle_sha256"]}
    if cold_arch:
        arm_cold.seed_files(rootfs, (flow_input or rebuilt)["replay"]["case"])
        if flow_spec:
            binding.update(tf_flow=flow_spec.as_dict(), plugin_sha256=bundle["flow_plugin"]["sha256"])
        if flow_input:
            runtime["flow_input"] = flow_input
        binding.update(coverage)
        runtime[cold_key] = binding
    else:
        runtime["phase1"] = dict(binding, options=args.phase1_option)
    target_spec = args.target_spec.expanduser().resolve() if args.target_spec else None
    if cold_arch and target_spec is None:
        target_spec = config / (cold_key + "_goal.json")
        goal = arm_cold.TARGET
        if flow_spec:
            goal = dict(goal, goal_id="tf_flow", description="Match replay and verify the selected call",
                        rules=[*goal["rules"], {"id": "verified", "type": "json_field_equals",
                               "source": "execution", "field": "tf_flow.verified", "equals": True}])
        write_json(target_spec, goal)
    if fork_case:
        from taintforge_env.fork_observation import TARGET
        runtime["fork_case"] = fork_case
        target_spec = config / "fork_goal.json"
        write_json(target_spec, TARGET)
    if rebuilt is not None:
        runtime["rebuilt_input"] = rebuilt
    if capsule_config is not None:
        runtime["capsule"] = capsule_config
    write_json(config / "runtime.json", runtime)
    launch = {"schema_version": 1, "session_dir": str(out / "session"), "template_run_dir": published(template),
              "project_root": str(PROJECT_ROOT), "snapshot_store": str(out / "snapshots"), "seed_rootfs": published(rootfs),
              "binary_path": published(binary), "network_mode": args.network,
              "target_spec_path": published(target_spec) if target_spec else None,
              "replay_store_path": str(args.replay_store.expanduser().resolve()) if args.replay_store else None,
              "network_repair_policy_path": str(repair_policy_path.absolute()) if repair_policy_path else None,
              "timeout_seconds": args.timeout, "max_iterations": args.max_iterations}
    write_json(stage / "unified_launch.json", launch)
    return launch


def _fork_file_history(session_dir: Path, session_id: str, count: int, path: str | None) -> list[dict]:
    def relevant(row):
        return row.get("resource") == path if path is not None else row.get("action") == "provide_file"

    history = []
    for index in range(count):
        directory = session_dir / f"iterations/{index:04d}"
        claim = _saved_result(directory / "execution_attempt.json")
        records = directory / "artifacts" if path is None and (directory / "artifacts").is_dir() else directory / "run"
        execution = _saved_result(records / "config/prebuilt_execution.json")
        family = execution.get("process_family")
        attempt = {"iteration_index": index, "attempt_id": claim.get("attempt_id"),
                   "attempt_contract_sha256": claim.get("attempt_contract_sha256"),
                   "environment_tree_sha256": claim.get("environment_tree_sha256")}
        if not (isinstance(family, dict) and claim.get("session_id") == session_id
                and claim.get("iteration_index") == index and family.get("session_id") == session_id
                and all(attempt[key] and family.get(key) == attempt[key]
                        for key in ("attempt_id", "attempt_contract_sha256"))):
            family = {"status": "unavailable", "reason": "missing or mismatched attempt evidence"}
        attempt.update(process_family=family, target_sha256=family.get("target_sha256"),
                       input_sha256=family.get("input_sha256"), repair_plan=None, repair_plan_sha256=None)
        # Use the finalized plan that the iteration controller consumes on the next step.
        plan_path = directory / "artifacts/repair_plan.json"
        try:
            raw = plan_path.read_bytes()
            decisions = json.loads(raw)["decisions"]
            if isinstance(decisions, list) and all(isinstance(item, dict) for item in decisions):
                attempt["repair_plan"] = [item for item in decisions if relevant(item)]
                attempt["repair_plan_sha256"] = hashlib.sha256(raw).hexdigest()
        except (OSError, ValueError, TypeError, KeyError):
            pass  # An interrupted iteration may have no finalized plan.
        if index:
            previous = history[-1]
            receipt = _saved_result(directory / "repair_application.json")
            results = receipt.get("results")
            if (previous["repair_plan_sha256"] and previous["repair_plan_sha256"] == receipt.get("plan_sha256")
                    and isinstance(results, list) and all(isinstance(item, dict) for item in results)):
                attempt["repair_application"] = {
                    "source_attempt_id": previous["attempt_id"], "plan_sha256": receipt["plan_sha256"],
                    "state": receipt.get("state"), "dry_run": receipt.get("dry_run"),
                    "results": [item for item in results if relevant(item)]}
            else:
                attempt["repair_application"] = {"status": "unavailable", "reason": "missing or mismatched repair receipt"}
        history.append(attempt)
    return history


def run_session(out: Path, launch: dict, *, max_steps: int, initialize_only=False, runner_factory=None) -> tuple[dict, int]:
    if launch.get("schema_version") != 1:
        raise ValueError("unsupported unified launch manifest")
    kwargs = {key: value for key, value in launch.items() if key != "schema_version"}
    session_dir = Path(launch["session_dir"])
    before = _saved_result(session_dir / "synthesis_loop.json")
    try:
        loop = EnvironmentSynthesisLoop(SynthesisLoopConfig(**kwargs, max_steps=max_steps,
                                                          initialize_only=initialize_only))
        if runner_factory is not None:
            loop.runner_factory = runner_factory
        result = loop.run()
        result_data = result.to_dict()
        error = None
    except (OSError, ValueError, RuntimeError) as exc:
        # The loop retains its failed claim and does not complete/retry it.
        # Reporting that state is independent of returning a successful result.
        error = error_text(exc)
        binding = _saved_result(session_dir / "synthesis_loop.json")
        session = _saved_result(session_dir / "session.json")
        iterations = session.get("iterations", [])
        if not isinstance(iterations, list) or not all(isinstance(item, dict) for item in iterations):
            iterations = []
        previous_invocations = before.get("invocations", 0)
        if not isinstance(previous_invocations, int):
            previous_invocations = 0
        current_invocation_saved = (isinstance(binding.get("invocations"), int)
            and binding["invocations"] > previous_invocations)
        result_data = {
            "session_id": session.get("session_id"), "outcome": "intervention_required",
            "stop_reason": binding.get("stop_reason") if current_invocation_saved else "invocation_failed",
            "executions_this_invocation": binding.get("executions_last_invocation") if current_invocation_saved else None,
            "total_iterations": len(iterations),
            "last_iteration_index": iterations[-1].get("index") if iterations else None,
            "report_json": str(session_dir / "synthesis_report.json"),
            "report_markdown": str(session_dir / "synthesis_report.md"),
            "event_log": str(session_dir / "synthesis_events.jsonl"),
        }
    runtime = _saved_result(Path(launch["template_run_dir"]) / "config/runtime.json")
    rebuilt = runtime.get("rebuilt_input")
    launch_source = "rebuilt_elf" if rebuilt is not None else "original_elf"
    if runtime.get("status") == "unavailable":
        launch_source = "unavailable"
    report = {"schema_version": 1, **result_data, "execution_model": "one_qemu_process_per_attempt",
              "launch_source": launch_source, "memory_isolation": "not_implemented", "fuzzing_ready": False}
    case = runtime.get("fork_case", {})
    if case:
        report["execution_model"] = "one_private_guest_fork_per_attempt"
    if "required_file" in case or "file_candidates" in case:
        report["fork_file_attempts"] = _fork_file_history(
            session_dir, result_data["session_id"], result_data["total_iterations"],
            case.get("required_file", {}).get("path"))
    if rebuilt is not None:
        report["rebuilt_input"] = {key: value for key, value in rebuilt.items() if key != "replay"}
        if "arm_cold" in runtime or "i386_cold" in runtime:
            report["rebuilt_input"]["case_id"] = rebuilt["replay"]["case"]["id"]
            report["rebuilt_input"]["guest_argv0"] = rebuilt["replay"]["argv0"]
    index = result_data["last_iteration_index"]
    if isinstance(index, int) and index >= 0:
        directory = session_dir / f"iterations/{index:04d}/run"
        for name, relative in (("phase1", "config/phase1_result.json"), ("execution", "config/prebuilt_execution.json"),
                               ("finalization", "config/finalization_status.json")):
            report[name] = _saved_result(directory / relative)
        if "arm_cold" in runtime or "i386_cold" in runtime:
            report["phase1"] = ({"status": "imported", "unpack_status": rebuilt["unpack_status"]}
                                if rebuilt else {"status": "not_requested"})
            if "tf_flow" in report["execution"]:
                report["tf_flow"] = report["execution"]["tf_flow"]
        if (directory / "config/capsule_binding.json").is_file():
            report["capsule"] = _saved_result(directory / "config/capsule_result.json")
            if 'analysis_quality' in report['capsule']:
                report['analysis_quality'] = report['capsule']['analysis_quality']
            if (directory / "logs/capsule/service.json").is_file():
                report["capsule_resources"] = _saved_result(directory / "logs/capsule/service.json")
        report["run_dir"] = str(directory)
    if report["outcome"] == LoopOutcome.INTERVENTION_REQUIRED:
        binding = _saved_result(session_dir / "synthesis_loop.json")
        report["error"] = error or binding.get("last_error")
    write_json(out / "unified_report.json", report)
    failed = report["outcome"] == LoopOutcome.INTERVENTION_REQUIRED
    if ("arm_cold" in runtime or "i386_cold" in runtime) and report["outcome"] == LoopOutcome.COMPLETED:
        execution = report.get("execution", {})
        replay = execution.get("cold_replay", execution.get("arm_cold", {}))
        failed |= replay.get("matched") is not True
        if runtime.get("arm_cold", {}).get("coverage"):
            failed |= replay.get("coverage", {}).get("status") != "complete"
    if not initialize_only and any("tf_flow" in runtime.get(k, {}) for k in ("arm_cold", "i386_cold")):
        failed |= report["outcome"] != LoopOutcome.COMPLETED or report.get("tf_flow", {}).get("verified") is not True
    return report, int(failed)


def _saved_result(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            raise ValueError("saved result must be a JSON object")
        return value
    except (OSError, ValueError) as exc:
        return {"status": "unavailable", "error": error_text(exc), "path": str(path)}


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    commands = result.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="prepare a fresh environment and run the selected ELF")
    run.add_argument("--binary", type=Path)
    run.add_argument("--rebuilt-from", type=Path, metavar="UNPACK_DIR",
                     help="cold-start a verified i386 or ARM32 ELF from unpacker.unpack")
    run.add_argument("--rebuilt-case", help="offline i386 or ARM32 case ID from the unpack run (default on ARM32: first case)")
    run.add_argument("--tf-flow", type=Path, metavar="JSON",
                     help="observe one i386/Thumb function with --plugin; supply spec and, for --binary, argv0 and case")
    run.add_argument("--arm-coverage", action="store_true",
                     help="report ARM32 payload TB addresses and edges after the first successful stdin read")
    run.add_argument("--arm-coverage-threads", action="store_true",
                     help="measure ARM32 threads created after the leader reads the selected input")
    run.add_argument("--arm-coverage-file", metavar="GUEST_PATH",
                     help="enable ARM32 coverage after the first successful read of this guest file (initial cwd is /)")
    run.add_argument("--retire-phase1", action="store_true",
        help="M3: static i386 input, current heuristic verdict, independent observer and fresh repair attempts")
    run.add_argument("--retirement-selection-delay", type=int, default=16)
    run.add_argument("--retirement-max-insns", type=int, default=10000000)
    run.add_argument('--retirement-ir-start', type=lambda value: int(value, 0))
    run.add_argument('--phase1-flags-receipt', type=Path)
    run.add_argument('--analysis-policy', choices=('strict', 'research'),
                     help='retirement analysis admission; new retirement runs default to strict')
    run.add_argument("--capsule-probe", action="store_true", help="experimental handoff with the built-in controlled i386 ELF")
    run.add_argument("--capsule-lifecycle", action="store_true", help="run the controlled ELF with verified owner retirement and cgroup limits")
    run.add_argument("--capsule-phase1-retirement", action="store_true", help="retire the real Phase 1 after a verified export, on the controlled ELF")
    run.add_argument("--capsule-retirement-trigger", choices=("boundary", "verdict"), default="boundary",
                     help="v1 fixed fixture boundary or v2 next instruction after live OEP selection")
    run.add_argument("--capsule-selection-delay", type=int, default=16,
                     help="controlled verdict fixture selection delay (1..256)")
    run.add_argument("--capsule-retirement-fault", choices=("none", "deny", "stale-permit", "bad-digest", "disconnect", "timeout", "missing-verdict"), default="none")
    run.add_argument("--capsule-owner-mode", choices=("remove", "keep", "leak-arena", "bad-export"), default="remove")
    run.add_argument("--capsule-owner-order", choices=("before", "after"), default="after")
    run.add_argument("--capsule-memory-mib", type=int, default=1024)
    run.add_argument('--capsule-hardening', action='store_true')
    run.add_argument('--capsule-control-guard', action='store_true',
                     help='abort guest syscalls outside the strict M5 FD/path profile')
    run.add_argument('--analysis-memory-mib', type=int, default=512)
    run.add_argument('--export-mib', type=int, default=256)
    run.add_argument('--journal-mib', type=int, default=32)
    run.add_argument('--execution-uid', type=int, default=65534)
    run.add_argument('--execution-gid', type=int, default=65534)
    run.add_argument("--capsule-case", choices=("phase1-first", "capsule-first", "timeout-1", "timeout-2",
        "disconnect-1", "disconnect-2", "kill-controller-1", "kill-controller-2", "bad-command", "slow-command", "total-timeout"))
    run.add_argument("--capsule-hold-ms", type=int, default=200)
    run.add_argument("--capsule-pause-ms", type=int, default=5000)
    run.add_argument("--capsule-total-ms", type=int, default=30000)
    run.add_argument("--out", type=Path, required=True)
    run.add_argument("--plugin", type=Path, help="plugin for --tf-flow or Phase 1 (Phase 1 defaults to TAINTFORGE_QEMU_PLUGIN or build/libtaintforge_ir.so)")
    run.add_argument("--qemu", help="QEMU user emulator for the selected architecture; plugins require dynamic QEMU")
    run.add_argument("--sysroot", type=Path, default=Path("/"), help="source of matching guest loader/libraries; never executed")
    run.add_argument("--library-dir", action="append", default=[], help="additional absolute search path inside --sysroot")
    run.add_argument("--repair-file", action="append", default=[], metavar="/GUEST/PATH=HOST_FILE",
                     help="supply exact bytes for a subsequently observed missing read-only file")
    run.add_argument("--extra-library", action="append", default=[], help="explicit dlopen dependency, e.g. libvendor.so")
    run.add_argument("--network", choices=("none", "controlled", "record", "replay"), default="none")
    run.add_argument("--network-policy", type=Path)
    run.add_argument("--replay-store", type=Path)
    run.add_argument("--dns-server", help="guest IPv4 resolver; defaults to first DNS endpoint in policy")
    run.add_argument("--fork-case", type=Path, metavar="JSON",
                     help="observe one i386 fork with stdin_base64 and expected_stdout_base64. "
                          "Without required_file, --repair-file entries form a child-only selection pool")
    run.add_argument("--target-spec", type=Path)
    run.add_argument("--timeout", type=int, default=60)
    run.add_argument("--max-iterations", type=int, default=5)
    run.add_argument("--max-steps", type=int, default=1)
    run.add_argument("--phase1-option", action="append", default=[], help="repeatable Phase 1 v1 key=value analysis option")
    run.add_argument("--network-observer", type=Path,
                     help="verified Phase 2 endpoint observer .so built by build_network_observer.py")
    run.add_argument("--network-repair-policy", type=Path,
                     help="Explicit NET-3 offline replay or DNS repair authorizations")
    run.add_argument("--prepare-only", action="store_true", help="bind the session without executing the guest")
    resume = commands.add_parser("resume", help="advance using the bound settings and hashes")
    resume.add_argument("--out", type=Path, required=True)
    resume.add_argument("--max-steps", type=int, default=1)
    compare = commands.add_parser("compare-flow", help="compare two completed tf-flow observations")
    compare.add_argument("--left", type=Path, required=True)
    compare.add_argument("--right", type=Path, required=True)
    for name in ("status", "verify"):
        commands.add_parser(name).add_argument("--out", type=Path, required=True)
    check = commands.add_parser("check-runtime", help="verify QEMU/plugin input files without executing the guest or creating a session")
    check.add_argument("--plugin", type=Path)
    check.add_argument("--qemu")
    return result


def main():
    args = parser().parse_args()
    os.umask(0o077)
    try:
        if args.command == "check-runtime":
            print(json.dumps(check_runtime_inputs(PROJECT_ROOT, qemu=args.qemu, plugin=args.plugin), indent=2))
            return 0
        if args.command == "compare-flow":
            from taintforge_env.flow_pipeline import compare
            sessions = [EnvironmentSynthesisLoop.verify_session(path.expanduser() / "session")
                    for path in (args.left, args.right)]
            report = compare(*(v.get("tf_flow") for v in sessions))
            print(json.dumps(report, indent=2))
            return int(not report["matched"])
        out = args.out.expanduser().resolve()
        if args.command in {"status", "verify"}:
            action = EnvironmentSynthesisLoop.status if args.command == "status" else EnvironmentSynthesisLoop.verify_session
            report, status = action(out / "session"), 0
        else:
            launch = prepare(args) if args.command == "run" else json.loads((out / "unified_launch.json").read_text())
            report, status = run_session(out, launch, max_steps=args.max_steps,
                                         initialize_only=getattr(args, "prepare_only", False))
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return status
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Unified pipeline failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
