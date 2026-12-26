"""One child-owned dependency from an operator-supplied catalog, then one verified retry."""

import hashlib
import json
import os
from pathlib import Path
import re

from . import fork_file
from .repair_files import MAX_FILES


PROFILE = "i386-private-fork-file-selection-v1"


def check(ok, message):
    if not ok:
        raise ValueError(message)


def checked_paths(candidates):
    check(isinstance(candidates, dict) and 0 < len(candidates) <= MAX_FILES, "invalid fork file catalog")
    for path, digest in candidates.items():
        fork_file.validate({"path": path, "sha256": digest})
    return sorted(candidates)


def catalog_hashes(files):
    check(all(len(item.data) <= fork_file.LIMIT for item in files.values()),
          "fork file observation supports up to 4096 bytes per candidate")
    candidates = {path: item.sha256 for path, item in files.items()}
    checked_paths(candidates)
    return candidates


def _partition(lines, paths, rootfs):
    """Split filtered kernel records by path, retaining stdio ordering in each stream."""
    owners = {}
    groups = {path: [] for path in paths}
    for path in paths:
        for name in (os.fsencode(path), os.fsencode(rootfs / path.lstrip("/"))):
            check(name not in owners, "ambiguous guest and rootfs paths")
            owners[name] = path

    active = {}
    opened = []
    for line in lines:
        if isinstance(line, tuple):
            for group in groups.values():
                group.append(line)
            continue
        match = fork_file.NATIVE_OPEN.fullmatch(line)
        if match:
            path = owners.get(fork_file.descriptor_path(match[1]))
            check(path is not None, "unlisted kernel open")
            opened.append(path)
            desc = re.fullmatch(fork_file.FD, match[3])
            if desc:
                fd = int(desc[1])
                check(fd not in active, "file descriptor was reused without close")
                active[fd] = path
        else:
            read = fork_file.NATIVE_READ.fullmatch(line)
            op = read or fork_file.NATIVE_CLOSE.fullmatch(line)
            check(op, "unsupported candidate file operation")
            fd = int(op[1])
            path = active.get(fd)
            check(path and owners.get(fork_file.descriptor_path(op[2])) == path, "unbound candidate descriptor")
            if not read:
                del active[fd]
        groups[path].append(line)
    return groups, opened


def observe(lines, log, role, pid, candidates, rootfs, stdin_size):
    paths = checked_paths(candidates)
    groups, opened = _partition(lines, paths, rootfs)
    # A guest-only ENOENT can veto selection. It never authorizes adding a path.
    prefix = str(pid).encode() + b" "
    guest_opens = []
    unlisted = False
    consumed = 0
    for line in log.splitlines():
        if not line.startswith(prefix):
            continue
        call = line[len(prefix):]
        stdio = fork_file.GUEST_STDIO.fullmatch(call)
        if stdio and stdio[1] == b"read(0":
            consumed += int(stdio[2])
        match = fork_file.GUEST_OPEN.fullmatch(call)
        if match:
            path = os.fsdecode(match[1])
            if path in candidates:
                guest_opens.append(path)
            elif role == "child" and consumed == stdin_size and match[3].startswith(b"-1 errno=2 "):
                unlisted = True
    check(guest_opens == opened, "candidate open order differs between observers")
    rows = []
    for path in paths:
        spec = {"path": path, "sha256": candidates[path]}
        row, before = fork_file.observe(groups[path], log, role, pid, spec, rootfs, stdin_size)
        if row is not None:
            if row["status"] == "missing":
                row["errno"] = "ENOENT"
            rows.append(dict(row, before_response=before))
    return rows, unlisted


def _candidate(family, candidates):
    """Recompute uniqueness at each boundary, including after serialization."""
    rows = family.get("file_dependencies")
    check(isinstance(rows, list) and len(rows) <= 2 * len(candidates), "invalid dependency list")
    seen = set()
    eligible = []
    for row in rows:
        role, path = row["role"], row["path"]
        check(role in ("parent", "child") and path in candidates and (role, path) not in seen
              and row["expected_sha256"] == candidates[path] and type(row["pid"]) is int
              and row["pid"] == family["processes"][role]["pid"] and type(row["after_input"]) is bool
              and row["status"] in ("missing", "read", "unobserved"), "invalid dependency evidence")
        seen.add((role, path))
        if role == "child" and row["after_input"] and row["status"] == "missing":
            eligible.append(row)
    if family.get("unlisted_child_missing") is not False:
        return None, "outside_catalog"
    if not eligible:
        return None, "no_eligible_child_open"
    if len(eligible) != 1:
        return None, "ambiguous_child_files"
    row = eligible[0]
    if ("parent", row["path"]) in seen:
        return None, "shared_path"
    return row, "selected"


def _spec(row):
    return {"path": row["path"], "sha256": row["expected_sha256"]}


def finish(family, case, binding, applied):
    """Decide only after both terminals and the wrapper have been checked."""
    rows = family["file_dependencies"]
    if applied is not None:
        family["applied_file"] = applied
        matches = [row for row in rows if row["path"] == applied["path"]]
        family["file_selection"] = "retry"
        if len(matches) != 1 or matches[0]["role"] != "child":
            return False
        row = matches[0]
        family["file_observation"] = row
        return (not family["unlisted_child_missing"] and row["status"] == "read"
                and row["after_input"] and row["before_response"] and row["sha256"] == applied["sha256"]
                and not any(r["role"] == "child" and r["after_input"] and r["status"] == "missing"
                            for r in rows))

    row, reason = _candidate(family, case["file_candidates"])
    family["file_selection"] = reason
    if row is not None:
        family["file_observation"] = row
        if not fork_file.verified_missing_child_file(family, case, binding, selected=_spec(row)):
            family["file_selection"] = "ineligible_process_outcome"
    return False


def describe(family):
    """Explain exclusions per PID. These display fields never grant permission."""
    for row in family["file_dependencies"]:
        selected = row is family.get("file_observation")
        row["selected_for_repair"] = selected and family["file_selection"] == "selected"
        row["repair_verified"] = selected and family["repair_verified"]
        if family["status"] != "complete":
            reason = "incomplete"
        elif row["role"] != "child":
            reason = "parent_access"
        elif not row["after_input"]:
            reason = "before_input"
        elif row["selected_for_repair"]:
            reason = "verified_child_missing_file"
        elif row["repair_verified"]:
            reason = "verified_child_read_and_reply"
        elif row["status"] != "missing" and not selected:
            reason = "not_missing"
        else:
            reason = family["file_selection"]
        row["reason"] = reason


def authorized_file(family, case, binding):
    """Only a confirmed first attempt may authorize bytes from the catalog."""
    if not isinstance(case, dict) or not isinstance(family, dict) or not isinstance(binding, dict):
        return None
    if "file_candidates" not in case:
        if "required_file" in case and fork_file.verified_missing_child_file(family, case, binding):
            return case["required_file"]
        return None
    if ("required_file" in case or family.get("profile") != PROFILE or "applied_file" in family
            or family.get("file_selection") != "selected" or type(binding.get("iteration_index")) is not int
            or binding["iteration_index"] != 0):
        return None
    try:
        checked_paths(case["file_candidates"])
        row, _ = _candidate(family, case["file_candidates"])
        if (row is not None and row == family.get("file_observation") and row.get("errno") == "ENOENT"
                and family["processes"]["child"]["stdin_sha256"] == family.get("input_sha256")
                and family["processes"]["parent"]["stdin_bytes"] == 0):
            spec = _spec(row)
            if fork_file.verified_missing_child_file(family, case, binding, selected=spec):
                return spec
    except (ValueError, KeyError, TypeError):
        return None
    return None


def _read(path):
    check(not path.is_symlink() and path.is_file(), "missing fork repair evidence")
    record = json.loads(path.read_bytes())
    check(isinstance(record, dict), "invalid fork repair evidence")
    return record


def _previous_selection(session, case):
    """Use the controller-verified artifact copy. The mutable run directory is diagnostic."""
    first = session.iterations[0]
    artifacts = Path(session.session_dir) / first.directory / "artifacts"
    runtime = _read(artifacts / "config/runtime.json")
    family = _read(artifacts / "config/prebuilt_execution.json").get("process_family")
    binding = runtime.get("prebuilt_environment")
    spec = authorized_file(family, case, binding)
    check(spec is not None and runtime.get("fork_case") == case and binding["session_id"] == session.session_id
          and binding["attempt_id"] == first.attempt_id and family.get("target_sha256") == session.sample_sha256,
          "missing or foreign first fork selection")
    plan = (artifacts / "repair_plan.json").read_bytes()
    automatic = [item for item in json.loads(plan)["decisions"] if item["automatic_allowed"]]
    check(len(automatic) == 1 and automatic[0]["action"] == "provide_file"
          and automatic[0]["resource"] == spec["path"] and automatic[0]["parameters"]["sha256"] == spec["sha256"],
          "fork repair plan differs from the selected dependency")
    return spec, automatic[0], hashlib.sha256(plan).hexdigest()


def retry_files(session, case, supplied_files):
    check(len(session.iterations) == 1, "fork file selection supports one retry")
    spec, _, _ = _previous_selection(session, case)
    path = spec["path"]
    check(path in supplied_files and supplied_files[path].sha256 == spec["sha256"],
          "selected fork file differs from the bound catalog")
    return {path: supplied_files[path]}


def applied_file(context, case):
    if context.iteration.index == 0:
        return None
    check(context.iteration.index == 1, "fork file selection supports one retry")
    spec, decision, plan_sha = _previous_selection(context.session, case)
    receipt = _read(context.iteration_dir / "repair_application.json")
    check(context.session.sample_sha256 == context.execution_plan.target.sha256
          and receipt.get("state") == "completed" and receipt.get("dry_run") is False
          and receipt.get("plan_sha256") == plan_sha, "foreign or incomplete fork repair")
    results = receipt.get("results")
    check(isinstance(results, list) and all(isinstance(item, dict) for item in results), "invalid fork receipt")
    applied = [row for row in results if row.get("status") != "not_selected"]
    check(len(applied) == 1 and applied[0]["status"] == "applied"
          and all(applied[0][key] == decision[key] for key in ("resource", "action", "decision_id", "requirement_id")),
          "fork repair receipt differs from the selected dependency")
    return spec
