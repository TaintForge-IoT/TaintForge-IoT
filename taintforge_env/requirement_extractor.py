from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Iterable

from .fork_selection import authorized_file
from .guest_paths import open_flags, regular_read_flags
from .observations import ObservationBundle
from .network_events import network_flow_key, normalize_network_event
from .network_endpoints import OUTBOUND
from .requirements import (
    BlockingAssessment,
    RequirementEvidence,
    RequirementKind,
    RequirementReport,
    RequirementStatus,
    RuntimeRequirement,
    make_requirement_id,
)


OPEN_WRITE_FLAGS = {
    "O_WRONLY",
    "O_RDWR",
    "O_CREAT",
    "O_TRUNC",
    "O_APPEND",
    "O_TMPFILE",
}

PATH_EXISTS_SYSCALLS = {
    "open",
    "openat",
    "creat",
    "stat",
    "lstat",
    "newfstatat",
    "stat64",
    "lstat64",
    "fstatat64",
    "faccessat2",
    "access",
    "faccessat",
    "readlink",
    "readlinkat",
    "chdir",
    "unlink",
    "unlinkat",
    "rmdir",
}

DIRECTORY_CREATE_SYSCALLS = {"mkdir", "mkdirat"}
EXEC_SYSCALLS = {"execve", "execveat"}
NETWORK_FAILURE_ERRNOS = {
    "ECONNREFUSED",
    "ETIMEDOUT",
    "ENETUNREACH",
    "EHOSTUNREACH",
    "EADDRNOTAVAIL",
}
TERMINAL_EVENTS = {"process_exit", "signal"}
LIBRARY_PATTERNS = (
    re.compile(
        r"error while loading shared libraries:\s*"
        r"(?P<name>[^:\s]+):\s*cannot open shared object file",
        re.IGNORECASE,
    ),
    re.compile(
        r"Could not open ['\"](?P<name>/[^'\"]*(?:ld[^/'\"]*\.so[^/'\"]*))['\"]",
        re.IGNORECASE,
    ),
)


@dataclass(slots=True, frozen=True)
class ExtractionConfig:
    guest_only: bool = True
    terminal_failure_window: int = 6
    maximum_evidence_per_requirement: int = 8


@dataclass(slots=True)
class _MutableRequirement:
    kind: RequirementKind
    resource: str
    operation: str
    status: RequirementStatus
    blocking: BlockingAssessment
    confidence: float
    repairable: bool
    errno: str | None
    evidence: list[RequirementEvidence]
    details: dict[str, str]


class RequirementExtractor:
    """Infer Phase 2 runtime requirements from execution evidence.

    The extractor only consumes Phase 2-owned artifacts.  It intentionally
    does not import TaintLog, MemoryRegion, or any Phase 1 JSON model.
    """

    def __init__(self, config: ExtractionConfig | None = None):
        self.config = config or ExtractionConfig()
        self._requirements: dict[
            tuple[RequirementKind, str, str], _MutableRequirement
        ] = {}

    def extract(self, bundle: ObservationBundle) -> RequirementReport:
        self._requirements.clear()
        syscall_events = self._select_syscall_events(bundle.syscall_events)

        self._extract_syscall_requirements(syscall_events)
        self._extract_network_requirements(bundle.network_events)
        self._extract_loader_requirements(bundle.iter_stderr_lines())
        self._extract_rootfs_requirements(bundle.rootfs_diff)
        self._apply_fork_file_evidence(bundle)

        requirements = tuple(
            self._freeze(requirement)
            for requirement in sorted(
                self._requirements.values(),
                key=lambda item: (
                    item.kind.value,
                    item.resource,
                    item.operation,
                ),
            )
        )
        return RequirementReport(
            requirements=requirements,
            warnings=bundle.warnings,
        )

    def _select_syscall_events(
        self,
        events: Iterable[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        selected: list[dict[str, Any]] = []
        for event in events:
            if self.config.guest_only and event.get("execution_context") != "guest":
                continue
            selected.append(event)
        return selected

    def _extract_syscall_requirements(
        self,
        events: list[dict[str, Any]],
    ) -> None:
        blocking = self._blocking_assessments(events)
        for index, event in enumerate(events):
            if event.get("event") == "signal":
                signal_name = str(event.get("result") or "unknown")
                self._add(
                    kind=RequirementKind.EXECUTION,
                    resource=signal_name,
                    operation="avoid_fatal_signal",
                    status=RequirementStatus.UNMET,
                    blocking=BlockingAssessment.LIKELY,
                    confidence=1.0,
                    repairable=False,
                    errno=None,
                    evidence=self._syscall_evidence(event, index),
                    details={"diagnostic": "true"},
                )
                continue

            if event.get("event") != "syscall":
                continue

            syscall = str(event.get("syscall") or "")
            errno = self._optional_string(event.get("errno"))
            path = self._optional_string(event.get("resolved_path")) or self._optional_string(event.get("path"))
            return_value = self._optional_int(event.get("return_value"))

            if errno == "ENOSYS":
                self._add(
                    kind=RequirementKind.SYSCALL,
                    resource=syscall or "unknown",
                    operation="kernel_or_qemu_support",
                    status=RequirementStatus.UNMET,
                    blocking=blocking[index],
                    confidence=1.0,
                    repairable=False,
                    errno=errno,
                    evidence=self._syscall_evidence(event, index),
                    details={},
                )

            if path is not None:
                self._extract_path_event(
                    blocking=blocking[index],
                    index=index,
                    event=event,
                    syscall=syscall,
                    path=path,
                    errno=errno,
                    return_value=return_value,
                )

            if syscall in OUTBOUND and errno in NETWORK_FAILURE_ERRNOS:
                remote_ip = self._optional_string(event.get("remote_ip"))
                remote_port = self._optional_int(event.get("remote_port"))
                transport = event.get("transport")
                transport = transport if transport in ("tcp", "udp") else "unknown"
                complete = remote_ip is not None and remote_port is not None and 1 <= remote_port <= 65535
                if complete and transport != "unknown":
                    self._add(
                        kind=RequirementKind.NETWORK,
                        resource=f"{transport}://{remote_ip}:{remote_port}",
                        operation="connect" if syscall == "connect" else "datagram_exchange" if transport == "udp" else "send",
                        status=RequirementStatus.UNMET,
                        blocking=blocking[index],
                        confidence=1.0,
                        repairable=True,
                        errno=errno,
                        evidence=self._syscall_evidence(event, index),
                        details={"transport": transport, "endpoint_resolution": "observed",
                                 "endpoint_source": str(event.get("endpoint_source") or "observed")},
                    )
                else:
                    # QEMU may print only a sockaddr pointer. Keep the failure
                    # without inventing a destination or assuming TCP: connect
                    # is also used with datagram and Unix-domain sockets.
                    details = {
                        "endpoint_resolution": "unresolved",
                        "transport": transport,
                        "missing_endpoint_fields": ",".join(
                            key for key, value in (("remote_ip", remote_ip), ("remote_port", remote_port))
                            if value is None
                        ),
                    }
                    for key, value in (("remote_ip", remote_ip), ("remote_port", remote_port)):
                        if value is not None:
                            details[key] = str(value)
                    for key in ("pid", "source_file", "line_number", "socket_fd", "endpoint_source",
                                "endpoint_reason", "endpoint_observer_status", "endpoint_observation_seq"):
                        value = self._optional_string(event.get(key))
                        if value is not None:
                            details[key] = value
                    self._add(
                        kind=RequirementKind.NETWORK,
                        # This identifies an observation, not a network address.
                        # Do not merge unknown destinations across calls/PIDs.
                        resource=f"unresolved-{syscall}-event-{index}",
                        operation=syscall,
                        status=RequirementStatus.UNMET,
                        blocking=blocking[index],
                        confidence=1.0,
                        repairable=False,
                        errno=errno,
                        evidence=self._syscall_evidence(event, index),
                        details=details,
                    )

    def _extract_path_event(
        self,
        *,
        blocking: BlockingAssessment,
        index: int,
        event: dict[str, Any],
        syscall: str,
        path: str,
        errno: str | None,
        return_value: int | None,
    ) -> None:
        args = str(event.get("args") or "")
        flags = open_flags(syscall, args)
        evidence = self._syscall_evidence(event, index)

        if errno == "ENOENT":
            if syscall in DIRECTORY_CREATE_SYSCALLS or (
                syscall in {"open", "openat", "creat"} and "O_CREAT" in flags
            ):
                parent = self._parent_directory(path)
                self._add(
                    kind=RequirementKind.FILESYSTEM,
                    resource=parent,
                    operation="directory_exists",
                    status=RequirementStatus.UNMET,
                    blocking=blocking,
                    confidence=1.0,
                    repairable=True,
                    errno=errno,
                    evidence=evidence,
                    details={"trigger_path": path, "syscall": syscall},
                )
                return

            if syscall in EXEC_SYSCALLS:
                self._add(
                    kind=RequirementKind.EXECUTION,
                    resource=path,
                    operation="executable_available",
                    status=RequirementStatus.UNMET,
                    blocking=BlockingAssessment.LIKELY,
                    confidence=1.0,
                    repairable=True,
                    errno=errno,
                    evidence=evidence,
                    details={"syscall": syscall},
                )
                return

            if syscall in PATH_EXISTS_SYSCALLS:
                details = {"syscall": syscall}
                observed = event.get("path") or ""
                if event.get("path_resolution"):
                    details.update(observed_path=observed, path_resolution=event["path_resolution"])
                if (regular_read_flags(flags) and observed and event.get("path_resolution") != "unresolved"
                        and observed.rsplit("/", 1)[-1] not in {"", ".", ".."}):
                    details["read_only_file"] = "true"
                kind = (
                    RequirementKind.DEVICE
                    if path == "/dev" or path.startswith("/dev/")
                    else RequirementKind.FILESYSTEM
                )
                self._add(
                    kind=kind,
                    resource=path,
                    operation="path_exists",
                    status=RequirementStatus.UNMET,
                    blocking=blocking,
                    confidence=1.0,
                    repairable=True,
                    errno=errno,
                    evidence=evidence,
                    details=details,
                )
                return

        if errno in {"EACCES", "EPERM"}:
            self._add(
                kind=RequirementKind.FILESYSTEM,
                resource=path,
                operation="path_access",
                status=RequirementStatus.UNMET,
                blocking=blocking,
                confidence=1.0,
                repairable=True,
                errno=errno,
                evidence=evidence,
                details={
                    "syscall": syscall,
                    "requested_flags": "|".join(sorted(flags)),
                },
            )
            return

        if errno == "EROFS":
            self._add(
                kind=RequirementKind.FILESYSTEM,
                resource=path,
                operation="path_writable",
                status=RequirementStatus.UNMET,
                blocking=blocking,
                confidence=1.0,
                repairable=True,
                errno=errno,
                evidence=evidence,
                details={"syscall": syscall},
            )
            return

        if errno == "ENOTDIR":
            self._add(
                kind=RequirementKind.FILESYSTEM,
                resource=path,
                operation="valid_path_layout",
                status=RequirementStatus.UNMET,
                blocking=blocking,
                confidence=1.0,
                repairable=True,
                errno=errno,
                evidence=evidence,
                details={"syscall": syscall},
            )
            return

        if errno in {"ENODEV", "ENXIO"}:
            kind = (
                RequirementKind.DEVICE
                if path == "/dev" or path.startswith("/dev/")
                else RequirementKind.FILESYSTEM
            )
            self._add(
                kind=kind,
                resource=path,
                operation="device_or_backend_available",
                status=RequirementStatus.UNMET,
                blocking=blocking,
                confidence=1.0,
                repairable=kind == RequirementKind.DEVICE,
                errno=errno,
                evidence=evidence,
                details={"syscall": syscall},
            )
            return

        if (
            return_value is not None
            and return_value >= 0
            and syscall in {"open", "openat", "creat"}
            and flags.intersection(OPEN_WRITE_FLAGS)
        ):
            self._add(
                kind=RequirementKind.FILESYSTEM,
                resource=path,
                operation="path_writable",
                status=RequirementStatus.PROVIDED,
                blocking=BlockingAssessment.UNKNOWN,
                confidence=1.0,
                repairable=True,
                errno=None,
                evidence=evidence,
                details={
                    "syscall": syscall,
                    "requested_flags": "|".join(sorted(flags)),
                },
            )

    def _extract_network_requirements(
        self,
        events: Iterable[dict[str, Any]],
    ) -> None:
        raw = list(events)
        normalized = [normalize_network_event(event) for event in raw]
        anchors = {
            "tcp_connection_open", "tcp_connection_error", "broker_session_started", "broker_session_finished",
            "udp_datagram", "udp_record", "dns_record", "dns_emulated",
            "replay_hit", "replay_miss", "dns_replay_hit", "dns_replay_miss",
            "network_response_sent", "network_response_failed",
        }
        flows: dict[tuple, list[int]] = defaultdict(list)
        anchored: set[tuple] = set()
        for index, event in enumerate(raw):
            key = network_flow_key(event) or ("unscoped", index)
            flows[key].append(index)
            if normalized[index]["event"] in anchors:
                anchored.add(key)

        endpoints: dict[tuple, list[list[int]]] = defaultdict(list)
        for key, indices in flows.items():
            if key not in anchored:
                continue
            first = normalized[indices[0]]
            transport, ip, port = first["transport"], first["original_remote_ip"], first["original_remote_port"]
            if transport in {"tcp", "udp"} and ip is not None and port is not None:
                endpoints[(transport, ip, port)].append(indices)

        for (transport, ip, port), groups in endpoints.items():
            indices = sorted(index for group in groups for index in group)
            facts = [normalized[index] for index in indices]
            failed = any(item["failure"] for item in facts)
            all_answered = all(any(normalized[index]["response_observed"] for index in group) for group in groups)
            status = (RequirementStatus.UNMET if failed else RequirementStatus.PROVIDED
                      if all_answered else RequirementStatus.UNKNOWN)
            details = {
                "transport": transport,
                "listener_type": ",".join(sorted({item["listener_type"] or "unknown" for item in facts})),
                "response_prepared": str(any(item["response_prepared"] for item in facts)).lower(),
                "response_observed": str(any(item["response_observed"] for item in facts)).lower(),
                "failure_observed": str(failed).lower(),
                "semantic_satisfaction": "unknown",
            }
            if transport == "udp":
                details["role"] = ",".join(sorted({str(raw[index].get("udp_role") or
                    raw[index].get("service_role") or "udp") for index in indices}))
            replay = {item["replay_status"] for item in facts}
            if replay & {"hit", "miss"}:
                details["replay_status"] = "miss" if "miss" in replay else "hit"
            if any(item["protocol_hint"] == "dns" for item in facts):
                details["protocol_hint"] = "dns"
            # Keep decisive evidence when a chatty connection exceeds the cap.
            evidence_indices = sorted(indices, key=lambda index: (
                not normalized[index]["failure"], not normalized[index]["response_observed"], index))
            for index in evidence_indices:
                self._add(
                    kind=RequirementKind.NETWORK,
                    resource=f"{transport}://{ip}:{port}",
                    operation="connect" if transport == "tcp" else "datagram_exchange",
                    status=status, blocking=BlockingAssessment.UNKNOWN,
                    confidence=1.0, repairable=True, errno=None,
                    evidence=RequirementEvidence(source="network", summary=normalized[index]["event"],
                                                 raw=None, event_index=index),
                    details=details,
                )

    def _extract_loader_requirements(self, stderr_lines: Iterable[str]) -> None:
        for line_index, line in enumerate(stderr_lines):
            line = line.rstrip("\r\n")
            for pattern in LIBRARY_PATTERNS:
                match = pattern.search(line)
                if match is None:
                    continue
                name = match.group("name")
                operation = (
                    "interpreter_available"
                    if name.startswith("/") and "ld" in PurePosixPath(name).name
                    else "library_available"
                )
                self._add(
                    kind=RequirementKind.LIBRARY,
                    resource=name,
                    operation=operation,
                    status=RequirementStatus.UNMET,
                    blocking=BlockingAssessment.LIKELY,
                    confidence=1.0,
                    repairable=True,
                    errno="ENOENT",
                    evidence=RequirementEvidence(
                        source="stderr",
                        summary="dynamic loader reported a missing object",
                        raw=line,
                        event_index=line_index,
                    ),
                    details={},
                )
                break

    def _extract_rootfs_requirements(
        self,
        rootfs_diff: dict[str, Any] | None,
    ) -> None:
        if rootfs_diff is None:
            return

        for section in ("created", "modified"):
            raw_entries = rootfs_diff.get(section, [])
            if not isinstance(raw_entries, list):
                continue
            for index, entry in enumerate(raw_entries):
                if not isinstance(entry, dict):
                    continue

                if (
                    section == "modified"
                    and self._is_directory_mtime_only_change(entry)
                ):
                    continue

                path = self._optional_string(entry.get("path"))
                if path is None:
                    continue
                self._add(
                    kind=RequirementKind.FILESYSTEM,
                    resource=path,
                    operation="path_writable",
                    status=RequirementStatus.PROVIDED,
                    blocking=BlockingAssessment.UNKNOWN,
                    confidence=1.0,
                    repairable=True,
                    errno=None,
                    evidence=RequirementEvidence(
                        source="rootfs_diff",
                        summary=(
                            "path was created during execution"
                            if section == "created"
                            else "path was modified during execution"
                        ),
                        raw=None,
                        event_index=index,
                    ),
                    details={
                        "change_type": (
                            "created" if section == "created" else "modified"
                        )
                    },
                )

    @staticmethod
    def _is_directory_mtime_only_change(
        entry: dict[str, Any],
    ) -> bool:
        """Ignore parent-directory timestamp noise caused by child changes.

        Creating, deleting, or renaming a child updates the parent directory's
        mtime. That does not prove that the malware requires the directory inode
        itself to be writable as a separate environment resource; the child
        change already provides the relevant evidence.
        """
        type_before = entry.get("type_before")
        type_after = entry.get("type_after")
        changes = entry.get("changes")

        if type_before != "dir" or type_after != "dir":
            return False

        if not isinstance(changes, dict):
            return False

        return set(changes) == {"mtime_ns"}

    def _blocking_assessments(self, events: list[dict[str, Any]]) -> list[BlockingAssessment]:
        # The window is measured in events of the process that made the call.
        # Older single-process traces have no PID on either record.
        window = self.config.terminal_failure_window
        assessments = [BlockingAssessment.UNKNOWN] * len(events)
        remaining: dict[int | None, tuple[int, BlockingAssessment]] = {}
        has_process_ids = any(event.get("pid") is not None for event in events)
        for index in reversed(range(len(events))):
            event = events[index]
            pid = event.get("pid")
            if has_process_ids and (type(pid) is not int or pid <= 0):
                continue
            if pid in remaining:
                distance, assessment = remaining[pid]
                assessments[index] = assessment
                if distance == 1:
                    del remaining[pid]
                else:
                    remaining[pid] = distance - 1, assessment
            if event.get("event") in TERMINAL_EVENTS and window > 0:
                code = self._optional_int(event.get("return_value"))
                if code is None:
                    code = self._optional_int(event.get("result"))
                failed = event["event"] == "signal" or code not in {None, 0}
                remaining[pid] = window, BlockingAssessment.LIKELY if failed else BlockingAssessment.POSSIBLE
        return assessments

    def _apply_fork_file_evidence(self, bundle: ObservationBundle) -> None:
        case = bundle.runtime_config.get("fork_case")
        if not isinstance(case, dict):
            return

        # The combined guest trace can contain interleaved writes by both
        # processes. Only the per-process observer can authorize supplied bytes.
        file_mode = "required_file" in case or "file_candidates" in case
        for item in self._requirements.values():
            if file_mode or item.operation == "path_exists":
                item.repairable = False
        family = bundle.runtime_status.get("process_family")
        binding = bundle.runtime_config.get("prebuilt_environment")
        required = authorized_file(family, case, binding)
        if required is None:
            return
        child = family["processes"]["child"]
        key = (RequirementKind.FILESYSTEM, "path_exists", required["path"])
        # Preserve the authoritative observation even when raw events already
        # exhaust the report's bounded list of examples for this resource.
        raw = self._requirements.pop(key, None)
        self._add(kind=key[0], operation=key[1], resource=key[2],
                  status=RequirementStatus.UNMET, blocking=BlockingAssessment.LIKELY,
                  confidence=1.0, repairable=True, errno="ENOENT",
                  evidence=RequirementEvidence(source="fork_file", pid=child["pid"],
                                               summary="Child read-only open failed with ENOENT"),
                  details={"read_only_file": "true", "process_role": "child",
                           "attempt_id": family["attempt_id"], "required_file_sha256": required["sha256"]})
        if raw:
            limit = max(0, self.config.maximum_evidence_per_requirement - 1)
            self._requirements[key].evidence.extend(raw.evidence[:limit])

    def _add(
        self,
        *,
        kind: RequirementKind,
        resource: str,
        operation: str,
        status: RequirementStatus,
        blocking: BlockingAssessment,
        confidence: float,
        repairable: bool,
        errno: str | None,
        evidence: RequirementEvidence,
        details: dict[str, str],
    ) -> None:
        key = (kind, operation, resource)
        existing = self._requirements.get(key)
        if existing is None:
            self._requirements[key] = _MutableRequirement(
                kind=kind,
                resource=resource,
                operation=operation,
                status=status,
                blocking=blocking,
                confidence=self._bounded_confidence(confidence),
                repairable=repairable,
                errno=errno,
                evidence=[evidence],
                details=dict(details),
            )
            return

        existing.status = self._merge_status(existing.status, status)
        existing.blocking = self._merge_blocking(existing.blocking, blocking)
        existing.confidence = max(
            existing.confidence,
            self._bounded_confidence(confidence),
        )
        existing.repairable = existing.repairable or repairable
        if existing.errno is None:
            existing.errno = errno
        existing.details.update(details)
        if evidence in existing.evidence:
            return
        if len(existing.evidence) < self.config.maximum_evidence_per_requirement:
            existing.evidence.append(evidence)
        elif evidence.pid is not None:
            # A noisy parent must not evict the only evidence for its child.
            pids = [item.pid for item in existing.evidence]
            if evidence.pid not in pids:
                for index in reversed(range(len(pids))):
                    if pids[index] is None or pids.count(pids[index]) > 1:
                        existing.evidence.pop(index)
                        existing.evidence.append(evidence)
                        break

    @staticmethod
    def _merge_status(
        current: RequirementStatus,
        incoming: RequirementStatus,
    ) -> RequirementStatus:
        precedence = {
            RequirementStatus.UNKNOWN: 0,
            RequirementStatus.PROVIDED: 1,
            RequirementStatus.UNMET: 2,
        }
        return current if precedence[current] >= precedence[incoming] else incoming

    @staticmethod
    def _merge_blocking(
        current: BlockingAssessment,
        incoming: BlockingAssessment,
    ) -> BlockingAssessment:
        precedence = {
            BlockingAssessment.UNLIKELY: 0,
            BlockingAssessment.UNKNOWN: 1,
            BlockingAssessment.POSSIBLE: 2,
            BlockingAssessment.LIKELY: 3,
        }
        return current if precedence[current] >= precedence[incoming] else incoming

    def _freeze(self, value: _MutableRequirement) -> RuntimeRequirement:
        return RuntimeRequirement(
            requirement_id=make_requirement_id(
                value.kind,
                value.operation,
                value.resource,
            ),
            kind=value.kind,
            resource=value.resource,
            operation=value.operation,
            status=value.status,
            blocking=value.blocking,
            confidence=value.confidence,
            repairable=value.repairable,
            errno=value.errno,
            evidence=tuple(value.evidence),
            details=tuple(sorted(value.details.items())),
        )

    @staticmethod
    def _syscall_evidence(
        event: dict[str, Any],
        index: int,
    ) -> RequirementEvidence:
        syscall = str(event.get("syscall") or "unknown")
        errno = event.get("errno")
        summary = f"{syscall} failed with {errno}" if errno else syscall
        return RequirementEvidence(
            source="syscall",
            summary=summary,
            raw=RequirementExtractor._optional_string(event.get("raw")),
            event_index=index,
            pid=event["pid"] if type(event.get("pid")) is int and event["pid"] > 0 else None,
        )

    @staticmethod
    def _parent_directory(path: str) -> str:
        pure = PurePosixPath(path)
        return str(pure.parent)

    @staticmethod
    def _optional_string(value: Any) -> str | None:
        if value is None:
            return None
        rendered = str(value)
        return rendered if rendered else None

    @staticmethod
    def _optional_int(value: Any) -> int | None:
        if value is None or isinstance(value, bool):
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _bounded_confidence(value: float) -> float:
        return max(0.0, min(1.0, float(value)))
