from __future__ import annotations

import base64
import hashlib
import tempfile
import unittest
from pathlib import Path

from taintforge_env.observations import (
    ObservationBundle,
    ObservationLoadError,
    load_observation_bundle,
)
from taintforge_env.repair_files import SuppliedFile
from taintforge_env.repair_planner import RepairPlanner
from taintforge_env.requirement_extractor import RequirementExtractor
from taintforge_env.requirements import (
    BlockingAssessment,
    RequirementKind,
    RequirementReport,
    RequirementStatus,
)


class RequirementExtractorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.extractor = RequirementExtractor()

    def test_missing_file_followed_by_nonzero_exit_is_likely_blocking(self) -> None:
        bundle = self.bundle(
            syscall_events=(
                self.syscall(
                    syscall="openat",
                    path="/etc/device.conf",
                    errno="ENOENT",
                    args='AT_FDCWD, "/etc/device.conf", O_RDONLY',
                    raw='openat(AT_FDCWD, "/etc/device.conf", O_RDONLY) = -1 ENOENT',
                ),
                {
                    "event": "process_exit",
                    "syscall": "exit",
                    "execution_context": "guest",
                    "return_value": 10,
                    "result": "10",
                },
            )
        )

        report = self.extractor.extract(bundle)
        requirement = self.only_requirement(report)

        self.assertEqual(requirement.kind, RequirementKind.FILESYSTEM)
        self.assertEqual(requirement.resource, "/etc/device.conf")
        self.assertEqual(requirement.operation, "path_exists")
        self.assertEqual(requirement.status, RequirementStatus.UNMET)
        self.assertEqual(requirement.blocking, BlockingAssessment.LIKELY)
        self.assertTrue(requirement.repairable)

    def test_terminal_window_is_local_to_the_process(self) -> None:
        opened = self.syscall(syscall="open", args='"/config", O_RDONLY', path="/config", errno="ENOENT")
        exited = {"event": "process_exit", "execution_context": "guest"}
        signal = {"event": "signal", "execution_context": "guest", "result": "SIGTERM"}
        parent = dict(exited, pid=21, return_value=0)
        child = dict(exited, pid=27, return_value=10)
        sibling_noise = [dict(self.syscall(syscall="getpid"), pid=31)] * 12
        cases = [
            ([dict(opened, pid=27), parent, *sibling_noise, child], BlockingAssessment.LIKELY),
            ([dict(opened, pid=21), dict(signal, pid=27), parent], BlockingAssessment.POSSIBLE),
            ([dict(opened, pid=21), child], BlockingAssessment.UNKNOWN),
            ([dict(opened, pid=21), dict(exited, return_value=9)], BlockingAssessment.UNKNOWN),
            ([opened, parent, dict(exited, return_value=9)], BlockingAssessment.UNKNOWN),
            ([opened, dict(exited, return_value=9)], BlockingAssessment.LIKELY),
            ([dict(opened, pid=21), *[dict(self.syscall(syscall="getpid"), pid=21)] * 6,
              dict(exited, pid=21, return_value=9)], BlockingAssessment.UNKNOWN),
        ]
        for events, expected in cases:
            with self.subTest(events=events):
                report = self.extractor.extract(self.bundle(syscall_events=tuple(events)))
                item = next(r for r in report.requirements if r.resource == "/config")
                self.assertEqual(item.blocking, expected)
                self.assertEqual(item.evidence[0].pid, events[0].get("pid"))

    def test_merged_requirement_keeps_each_process_identity(self) -> None:
        event = self.syscall(syscall="open", args='"/config", O_RDONLY', path="/config", errno="ENOENT")
        events = (dict(event, pid=21),) * 12 + (dict(event, pid=27),)
        requirements = self.extractor.extract(self.bundle(syscall_events=events))
        persisted = RequirementReport.from_dict(requirements.to_dict())
        evidence = self.only_requirement(persisted).evidence
        self.assertEqual({e.pid for e in evidence}, {21, 27})
        self.assertEqual(len(evidence), self.extractor.config.maximum_evidence_per_requirement)

    def test_only_confirmed_missing_child_file_can_use_supplied_bytes(self) -> None:
        correct = SuppliedFile(b"fixture config\n")
        required = {"path": "/etc/config", "sha256": correct.sha256}
        binding = {"session_id": "session", "attempt_id": "attempt", "attempt_contract_sha256": "a" * 64}
        parent = {"pid": 21, "terminal_observed": True, "returncode": 0, "exit_code": 0, "signal": None}
        child = {"pid": 27, "parent_pid": 21, "terminal_observed": True, "returncode": 10, "exit_code": 10, "signal": None}
        observation = {"status": "missing", "role": "child", "pid": 27, "path": required["path"],
                       "expected_sha256": correct.sha256, "bytes": None, "sha256": None, "after_input": True}
        family = {**binding, "status": "complete", "goal_reached": False, "file_observation": observation,
                  "processes": {"parent": parent, "child": child}, "input_reader": "child",
                  "input_sha256": hashlib.sha256(b"request").hexdigest()}
        config = {"fork_case": {"required_file": required, "stdin_base64": base64.b64encode(b"request").decode()}, "prebuilt_environment": binding}
        paths = (required["path"], "/etc/unrelated")
        # A saturated merged trace claims the parent needs both supplied files.
        # Neither it nor a foreign receipt may become a file repair authority.
        events = tuple(dict(self.syscall(syscall="open", args=f'"{p}", O_RDONLY', path=p, errno="ENOENT"), pid=21)
                       for _ in range(10) for p in paths)
        events += (dict(self.syscall(syscall="mkdir", args='"/spurious/dir", 0755',
                                     path="/spurious/dir", errno="ENOENT"), pid=21),
                   {"event": "process_exit", "execution_context": "guest", "pid": 21, "return_value": 1})
        cases = [
            (family, correct, True),
            (family, SuppliedFile(b"foreign"), False),
            (dict(family, status="incomplete"), correct, False),
            (dict(family, attempt_id="foreign"), correct, False),
            (dict(family, file_observation=None), correct, False),
            (dict(family, file_observation=dict(observation, after_input=False)), correct, False),
            (dict(family, input_reader="parent"), correct, False),
            (dict(family, input_sha256="b" * 64), correct, False),
            (dict(family, processes={"parent": parent, "child": dict(child, signal=11, exit_code=None, returncode=-11)}), correct, False),
            (dict(family, processes={"parent": dict(parent, returncode=1, exit_code=1), "child": child}), correct, False),
            (dict(family, processes={"parent": parent, "child": dict(child, exit_code=0, returncode=0)}), correct, False),
            (dict(family, file_observation=dict(observation, status="read")), correct, False),
            (dict(family, file_observation=dict(observation, role="parent")), correct, False),
            (dict(family, file_observation=dict(observation, pid=21)), correct, False),
            (dict(family, file_observation=dict(observation, path=paths[1])), correct, False),
            (dict(family, file_observation=dict(observation, expected_sha256="b" * 64)), correct, False),
            (dict(family, processes={"parent": parent, "child": dict(child, terminal_observed=False)}), correct, False),
        ]
        for evidence, supplied, eligible in cases:
            with self.subTest(family=evidence, digest=supplied.sha256):
                report = self.extractor.extract(ObservationBundle(
                    run_dir=Path("/fixture"), runtime_config=config, syscall_events=events,
                    runtime_status={"process_family": evidence}))
                persisted = RequirementReport.from_dict(report.to_dict())
                plan = RepairPlanner(supplied_files={p: supplied for p in paths}).plan(
                    persisted, source_requirements="runtime_requirements.json", source_sha256="f" * 64)
                self.assertEqual([d.resource for d in plan.decisions if d.automatic_allowed],
                                 [required["path"]] if eligible else [])
                if eligible:
                    item = next(r for r in persisted.requirements if r.resource == required["path"])
                    self.assertEqual((item.evidence[0].source, item.evidence[0].pid), ("fork_file", 27))
                    self.assertEqual(item.blocking, BlockingAssessment.LIKELY)

    def test_open_with_o_creat_reports_missing_parent_not_missing_file(self) -> None:
        bundle = self.bundle(
            syscall_events=(
                self.syscall(
                    syscall="openat",
                    path="/var/run/mirai/mirai.pid",
                    errno="ENOENT",
                    args=(
                        'AT_FDCWD, "/var/run/mirai/mirai.pid", '
                        "O_WRONLY|O_CREAT|O_TRUNC, 0644"
                    ),
                ),
            )
        )

        report = self.extractor.extract(bundle)
        requirement = self.only_requirement(report)

        self.assertEqual(requirement.resource, "/var/run/mirai")
        self.assertEqual(requirement.operation, "directory_exists")
        self.assertEqual(dict(requirement.details)["trigger_path"], "/var/run/mirai/mirai.pid")

    def test_permission_failure_is_not_misclassified_as_missing_path(self) -> None:
        bundle = self.bundle(
            syscall_events=(
                self.syscall(
                    syscall="openat",
                    path="/etc/shadow",
                    errno="EACCES",
                    args='AT_FDCWD, "/etc/shadow", O_RDONLY',
                ),
            )
        )

        requirement = self.only_requirement(self.extractor.extract(bundle))
        self.assertEqual(requirement.operation, "path_access")
        self.assertEqual(requirement.errno, "EACCES")

    def test_network_connect_failure_creates_unmet_endpoint_requirement(self) -> None:
        event = self.syscall(
            syscall="connect",
            errno="ECONNREFUSED",
            args="3, {sa_family=AF_INET, sin_port=htons(48101)}, 16",
        )
        event["remote_ip"] = "185.62.190.0"
        event["remote_port"] = 48101
        event["transport"] = "tcp"
        bundle = self.bundle(syscall_events=(event,))

        requirement = self.only_requirement(self.extractor.extract(bundle))
        self.assertEqual(requirement.kind, RequirementKind.NETWORK)
        self.assertEqual(requirement.resource, "tcp://185.62.190.0:48101")
        self.assertEqual(requirement.status, RequirementStatus.UNMET)

    def test_intercepted_tcp_request_with_response_is_provided(self) -> None:
        bundle = self.bundle(
            network_events=(
                {
                    "event": "tcp_connection_open",
                    "listener_type": "catch_all_transparent",
                    "connection_id": 7,
                    "original_remote_ip": "91.200.10.5",
                    "original_remote_port": 5555,
                },
                {
                    "event": "tcp_response",
                    "listener_type": "catch_all_transparent",
                    "connection_id": 7,
                    "original_remote_ip": "91.200.10.5",
                    "original_remote_port": 5555,
                },
            )
        )

        requirement = self.only_requirement(self.extractor.extract(bundle))
        self.assertEqual(requirement.status, RequirementStatus.PROVIDED)
        self.assertEqual(dict(requirement.details)["response_observed"], "true")

    def test_tcp_response_from_another_listener_does_not_match_by_id_only(self) -> None:
        bundle = self.bundle(
            network_events=(
                {
                    "event": "tcp_connection_open",
                    "listener_type": "catch_all_transparent",
                    "connection_id": 1,
                    "original_remote_ip": "91.200.10.5",
                    "original_remote_port": 5555,
                },
                {
                    "event": "tcp_response",
                    "listener_type": "known",
                    "connection_id": 1,
                    "original_remote_ip": "185.62.190.0",
                    "original_remote_port": 48101,
                },
            )
        )

        requirement = self.only_requirement(self.extractor.extract(bundle))
        self.assertEqual(requirement.status, RequirementStatus.UNKNOWN)
        self.assertEqual(dict(requirement.details)["response_observed"], "false")

    def test_loader_error_creates_library_requirement(self) -> None:
        bundle = self.bundle(
            stderr_text=(
                "/bin/unpacked.elf: error while loading shared libraries: "
                "libcrypto.so.1.0.0: cannot open shared object file: "
                "No such file or directory\n"
            )
        )

        requirement = self.only_requirement(self.extractor.extract(bundle))
        self.assertEqual(requirement.kind, RequirementKind.LIBRARY)
        self.assertEqual(requirement.resource, "libcrypto.so.1.0.0")
        self.assertEqual(requirement.blocking, BlockingAssessment.LIKELY)

    def test_rootfs_diff_records_observed_write_requirement(self) -> None:
        bundle = self.bundle(
            rootfs_diff={
                "created": [
                    {
                        "path": "/var/run/mirai.pid",
                        "type": "file",
                    }
                ],
                "modified": [],
            }
        )

        requirement = self.only_requirement(self.extractor.extract(bundle))
        self.assertEqual(requirement.operation, "path_writable")
        self.assertEqual(requirement.status, RequirementStatus.PROVIDED)

    def test_host_wrapper_syscalls_are_ignored(self) -> None:
        bundle = self.bundle(
            syscall_events=(
                {
                    **self.syscall(
                        syscall="openat",
                        path="/host/file",
                        errno="ENOENT",
                    ),
                    "execution_context": "host_wrapper",
                },
            )
        )

        report = self.extractor.extract(bundle)
        self.assertEqual(report.requirements, ())

    def test_invalid_jsonl_is_rejected_with_line_number(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            logs_dir = run_dir / "logs"
            logs_dir.mkdir()
            (logs_dir / "syscall_events.jsonl").write_text(
                '{"event":"syscall"}\nnot-json\n',
                encoding="utf-8",
            )

            with self.assertRaisesRegex(ObservationLoadError, r":2:"):
                load_observation_bundle(run_dir)

    @staticmethod
    def bundle(
        *,
        syscall_events: tuple[dict, ...] = (),
        network_events: tuple[dict, ...] = (),
        stderr_text: str = "",
        rootfs_diff: dict | None = None,
    ) -> ObservationBundle:
        return ObservationBundle(
            run_dir=Path("/tmp/test-run"),
            syscall_events=syscall_events,
            network_events=network_events,
            stderr_text=stderr_text,
            rootfs_diff=rootfs_diff,
        )

    @staticmethod
    def syscall(
        *,
        syscall: str,
        path: str | None = None,
        errno: str | None = None,
        args: str = "",
        raw: str | None = None,
        return_value: int | None = None,
    ) -> dict:
        return {
            "event": "syscall",
            "syscall": syscall,
            "category": "filesystem",
            "execution_context": "guest",
            "path": path,
            "paths": [path] if path is not None else [],
            "errno": errno,
            "args": args,
            "raw": raw or f"{syscall}({args})",
            "return_value": return_value,
        }

    @staticmethod
    def only_requirement(report):
        if len(report.requirements) != 1:
            raise AssertionError(
                f"expected exactly one requirement, got {len(report.requirements)}: "
                f"{report.to_dict()}"
            )
        return report.requirements[0]


if __name__ == "__main__":
    unittest.main()
