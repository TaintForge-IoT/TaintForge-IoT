import argparse
from pathlib import Path

from taintforge_env.c2_record_policy import (
    C2RecordPolicyError,
    load_c2_record_policy,
)
from taintforge_env.egress_policy import (
    EgressPolicyError,
    load_egress_policy,
)
from taintforge_env.network_modes import (
    NetworkMode,
    normalize_network_mode,
    requires_egress_policy,
    requires_record_policy,
)
from taintforge_env.orchestrator import (
    OrchestratorConfig,
    OrchestratorError,
    Phase2Orchestrator,
)
from taintforge_env.parser import load_taint_log


def main():
    parser = argparse.ArgumentParser(
        description="Run TaintForge-IoT Phase 2 pipeline"
    )

    parser.add_argument("--taint", required=True)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--sysroot", default=None, help="Optional base sysroot. If omitted, TaintForge creates a minimal one automatically.")
    parser.add_argument("--out", type=Path, help="New run directory (default: workdir/phase2-RUN_ID).")

    parser.add_argument("--timeout", type=int, default=60)

    parser.add_argument(
        "--network",
        choices=[
            "auto",
            "controlled",
            "none",
            "emulated",
            "replay",
            "brokered_fetch",
            "brokered_relay",
            "brokered_record",
        ],
        default="auto",
        help=(
            "Network mode. 'controlled' is an alias for 'emulated'. "
            "fetch/relay modes require --egress-policy; "
            "brokered_record requires --record-policy."
        ),
    )
    parser.add_argument(
        "--egress-policy",
        default=None,
        help="Path to a validated brokered-egress policy JSON.",
    )
    parser.add_argument(
        "--record-policy",
        default=None,
        help="Path to a strict brokered-record policy JSON.",
    )

    parser.add_argument("--bind-ip", default="10.10.0.1")
    parser.add_argument("--namespace", default="tf-iot-ns")

    parser.add_argument("--catch-all-port", type=int, default=40000)
    parser.add_argument("--udp-catch-all-port", type=int, default=40001)

    parser.add_argument("--build-only", action="store_true")
    parser.add_argument("--keep-namespace", action="store_true")
    parser.add_argument(
        "--keep-workdir", action="store_true",
        help="If --out contains a previous Phase 2 run, create a fresh sibling directory.",
    )
    parser.add_argument("--allow-missing-libraries", action="store_true")
    parser.add_argument("--self-test-network", action="store_true")

    args = parser.parse_args()

    try:
        taint = load_taint_log(args.taint)
        effective_network_mode = normalize_network_mode(
            args.network,
            has_network_dependencies=bool(taint.network_dependencies or taint.network_events),
        )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    egress_policy_path: Path | None = None
    record_policy_path: Path | None = None

    if requires_record_policy(effective_network_mode):
        if not args.record_policy:
            parser.error(
                "--network brokered_record requires --record-policy"
            )
        if args.egress_policy:
            parser.error(
                "--egress-policy cannot be combined with brokered_record"
            )

        record_policy_path = Path(args.record_policy).resolve()
        try:
            load_c2_record_policy(record_policy_path)
        except C2RecordPolicyError as exc:
            parser.error(f"Invalid record policy: {exc}")

    elif args.record_policy:
        parser.error(
            "--record-policy is only valid with brokered_record"
        )

    if requires_egress_policy(effective_network_mode):
        if not args.egress_policy:
            parser.error(
                f"--network {effective_network_mode.value} requires "
                "--egress-policy"
            )

        egress_policy_path = Path(args.egress_policy).resolve()

        try:
            policy = load_egress_policy(egress_policy_path)
        except EgressPolicyError as exc:
            parser.error(f"Invalid egress policy: {exc}")

        if policy.mode != effective_network_mode:
            parser.error(
                "Egress policy mode does not match --network: "
                f"policy={policy.mode.value}, "
                f"network={effective_network_mode.value}"
            )
    elif args.egress_policy:
        parser.error(
            "--egress-policy is only valid with "
            "brokered_fetch or brokered_relay"
        )

    config = OrchestratorConfig(
        taint_path=Path(args.taint),
        binary_path=Path(args.binary),
        sysroot_path=Path(args.sysroot).resolve() if args.sysroot else None,
        out_dir=args.out,
        timeout_seconds=args.timeout,
        network_mode=effective_network_mode,
        egress_policy_path=egress_policy_path,
        record_policy_path=record_policy_path,
        bind_ip=args.bind_ip,
        namespace=args.namespace,
        catch_all_port=args.catch_all_port,
        udp_catch_all_port=args.udp_catch_all_port,
        build_only=args.build_only,
        keep_namespace=args.keep_namespace,
        keep_workdir=args.keep_workdir,
        allow_missing_libraries=args.allow_missing_libraries,
        self_test_network=args.self_test_network)

    try:
        Phase2Orchestrator(config).run(taint_log=taint)
    except (OrchestratorError, OSError, ValueError) as e:
        print(f"[-] Orchestrator failed: {e}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
