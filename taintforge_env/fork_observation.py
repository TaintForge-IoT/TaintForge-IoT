"""One private i386 fork, with per-process stdin/stdout and terminal evidence."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import signal
import stat

from unpacker.unpack import private_fork_transition
from . import fork_file
from .phase1_runtime import iter_phase1_events, Phase1RuntimeError

PROFILE = "i386-private-fork-stdio-v1"
LIMIT = fork_file.LIMIT
TARGET = {
    "schema_version": 1, "goal_id": "child_stdio", "description": "Child consumed stdin and wrote the expected response",
    "rules": [{"id": "child_response", "type": "json_field_equals", "source": "execution",
               "field": "process_family.goal_reached", "equals": True}],
}
IO = re.compile(rb'(read|write)\(([012])<(.+?)>, "((?:\\x[0-9a-f]{2})*)", (\d+)\)\s+= (\d+)$')
EXIT = re.compile(rb'\+\+\+ exited with (\d+) \+\+\+')
KILLED = re.compile(rb'\+\+\+ killed by (SIG[A-Z0-9]+)(?: \(core dumped\))? \+\+\+')


class EvidenceError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise EvidenceError(reason)


def _bytes(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_size <= limit, f"invalid evidence file: {path.name}")
        data = stream.read(limit + 1)
        require(len(data) == info.st_size, f"evidence file changed: {path.name}")
        return data


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _case_bytes(case):
    values = []
    for key in ("stdin_base64", "expected_stdout_base64"):
        encoded = case[key]
        require(isinstance(encoded, str) and len(encoded) <= 4 * ((LIMIT + 2) // 3), "invalid case size")
        data = base64.b64decode(encoded, validate=True)
        require(0 < len(data) <= LIMIT, f"{key} must contain 1..{LIMIT} bytes")
        if key == "stdin_base64" and ("required_file" in case or "file_candidates" in case):
            require(base64.b64encode(data).decode("ascii") == encoded, "noncanonical file case stdin_base64")
        values.append(data)
    return values


def read_case(path):
    case = json.loads(_bytes(path, 16384))
    require(isinstance(case, dict) and set(case) - {"required_file"} == {"stdin_base64", "expected_stdout_base64"},
            "fork case requires stdin_base64 and expected_stdout_base64")
    _case_bytes(case)
    if "required_file" in case:
        fork_file.validate(case["required_file"])
    return case


def prepare_stdio(temporary, case):
    stdin, _ = _case_bytes(case)
    (temporary / "logs/fork").mkdir(mode=0o700)
    path = temporary / "config/fork.stdin"
    with path.open("xb") as stream:
        stream.write(stdin)
    path.chmod(0o400)


def tracing_command(run, required_file=None, rootfs=None, *, candidates=None):
    # The tracer stays outside the chroot. Its -f wait includes orphans after
    # the initial QEMU exits; EXITKILL also terminates tracees on tracer loss.
    quote = shlex.quote
    directory = run / "logs/fork"
    options = " -e trace=read,write"
    paths = []
    if candidates is not None:
        from .fork_selection import checked_paths
        require(required_file is None, "conflicting fork file modes")
        paths = checked_paths(candidates)
    elif required_file is not None:
        paths = [fork_file.validate(required_file)["path"]]
    if paths:
        options += ",open,openat,close,lseek"
        # Match a failed open by guest name and a successful read by its resolved descriptor.
        for path in paths:
            options += " -P " + quote(path) + " -P " + quote(str(rootfs / path.lstrip("/")))
    tracer = ("strace --kill-on-exit -ff -xx -y -s " + str(LIMIT)
              + options + " -e trace-fds=0,1,2 -o " + quote(str(directory / "native")) + " -- ")
    stdio = " < " + quote(str(run / "config/fork.stdin")) + " >> " + quote(str(run / "logs/runtime_stdout.log"))
    return tracer, stdio


def _events(logs, binding, role):
    directory = logs / "phase1"
    if role == "child":
        directory = directory / "child"
    require(not directory.is_symlink(), "linked Phase 1 directory")
    identity = {key: binding[key] for key in ("session_id", "attempt_id", "analysis_instance_id")}
    if role == "child":
        identity["analysis_instance_id"] += "-child"
    raw = _bytes(directory / "events.jsonl", 8 * 1024**2)
    require(raw.endswith(b"\n"), "truncated guest observation")
    fork = []
    exits = []
    finished = False
    kind = "process_fork_child" if role == "child" else "process_fork"
    for event in iter_phase1_events(raw.decode().splitlines(keepends=True), identity, final=False):
        name, data = event["event_type"], event["data"]
        require(name not in ("profile_lost", "data_loss"), "guest process observation lost")
        if name == "analysis_started":
            require(isinstance(data, dict) and event["event_seq"] == 1
                    and data.get("profile") == "linux-i386-one-fork-v1"
                    and data.get("build_id") == binding["build_id"], "wrong capture profile or build")
        if name in ("process_fork", "process_fork_child"):
            require(name == kind and isinstance(data, dict) and private_fork_transition(data)
                    and type(data.get("fork_trace_seq")) is int and data["fork_trace_seq"] > 0
                    and event.get("trace_seq") == data["fork_trace_seq"], "unbound guest fork event")
            fork.append(data)
        if name == "process_exit_requested":
            require(len(fork) == 1 and isinstance(data, dict) and type(data.get("pid")) is int
                    and type(data.get("status")) is int and 0 <= data["status"] <= 255,
                    "invalid guest exit record")
            exits.append(data)
        finished = name == "analysis_finished"
    require(len(fork) == 1 and len(exits) <= 1, f"missing or ambiguous {role} process events")
    return fork[0], exits, finished


def _trace(path, stdin_path, stdout_path, expected_input, file_lines=None):
    streams = {"read": bytearray(), "write": bytearray()}
    calls = []
    guest_trace = bytearray()
    terminal = None
    response_after_input = True
    for line in _bytes(path, 1024 * 1024).splitlines():
        require(terminal is None, "data after kernel terminal record")
        exited, killed = EXIT.fullmatch(line), KILLED.fullmatch(line)
        if exited:
            terminal = int(exited[1])
            require(terminal <= 255, "invalid kernel exit code")
        elif killed:
            number = getattr(signal, killed[1].decode(), None)
            require(isinstance(number, int) and number > 0, "unknown kernel terminal signal")
            terminal = -int(number)
        elif file_lines is not None and line.startswith((b"open(", b"openat(", b"close(", b"lseek(")):
            if not re.match(rb"(?:close|lseek)\([012](?:<|[,)])", line):
                file_lines.append(line)
        elif file_lines is not None and re.match(rb"(?:read|write)\((?:[3-9]|[1-9]\d+)[<,]", line):
            file_lines.append(line)
        elif line.startswith((b"read(", b"write(")):
            match = IO.fullmatch(line)
            # Errors transfer no bytes. Other successful unsupported encodings
            # (including truncated strings) cannot substantiate the case.
            if re.search(rb'\)\s+= -1 [A-Z0-9_]+ ', line):
                continue
            require(match is not None, "unrecognized descriptor trace")
            op, fd, raw_path, escaped, requested, actual = match.groups()
            count = int(actual)
            data = bytes.fromhex(escaped.replace(b"\\x", b"").decode())
            require(count <= int(requested) and count <= len(data)
                    and (op != b"read" or count == len(data)), "inconsistent I/O byte count")
            if fd == b"2":
                require(op == b"write" and re.fullmatch(rb"pipe:\[\d+\]", fork_file.descriptor_path(raw_path)),
                        "guest trace descriptor was redirected")
                require(len(guest_trace) + count <= 1024**2, "guest syscall trace exceeds observation budget")
                guest_trace.extend(data[:count])
                continue
            if (op, fd) not in ((b"read", b"0"), (b"write", b"1")):
                require(count == 0, "unexpected access to a case descriptor")
                continue
            require(fork_file.descriptor_path(raw_path) == os.fsencode(stdin_path if op == b"read" else stdout_path),
                    "case descriptor was redirected")
            if count:
                if op == b"write" and streams["read"] != expected_input:
                    response_after_input = False
                if file_lines is not None:
                    file_lines.append(("stdin" if op == b"read" else "stdout", count))
                name = op.decode()
                require(len(streams[name]) + count <= LIMIT, "stdio exceeds observation budget")
                streams[name].extend(data[:count])
                calls.append((name, count))
        else:
            require(line.startswith(b"--- ") and line.endswith(b" ---"), "incomplete native trace record")
    return streams, calls, response_after_input, terminal, guest_trace


def _guest_io(log, pid):
    prefix = str(pid).encode() + b" "
    calls = []
    for line in log.splitlines():
        if line.startswith(prefix):
            match = re.fullmatch(rb'(read\(0|write\(1),[^)]*\)\s*=\s*(\d+)', line[len(prefix):])
            if match and int(match[2]) > 0:
                calls.append(("read" if match[1] == b"read(0" else "write", int(match[2])))
    return calls


def _record_terminal(row, role, code, requested, finished, wrapper_exit):
    require(code is not None, f"missing {role} kernel terminal status")
    if code >= 0:
        require(finished and requested == [{"pid": row["pid"], "status": code}],
                f"{role} guest exit and kernel status disagree")
    else:
        require(wrapper_exit != 124, "attempt deadline expired before guest termination was confirmed")
        require(not requested, f"{role} signaled after a conflicting guest exit request")
    row.update(returncode=code, exit_code=code if code >= 0 else None,
               signal=-code if code < 0 else None, terminal_observed=True)


def collect(context, case, wrapper_exit, *, recorded_run=None):
    """Read evidence locally, matching descriptor paths in the original guest."""
    run = context.run_dir
    recorded_run = run if recorded_run is None else recorded_run
    logs = run / "logs"
    result = {"profile": PROFILE, "session_id": context.session.session_id,
              "attempt_id": context.attempt_contract.attempt_id,
              "attempt_contract_sha256": context.attempt_contract.contract_sha256,
              "target_sha256": context.execution_plan.target.sha256, "input_sha256": None,
              "expected_stdout_sha256": None, "processes": {}, "status": "incomplete",
              "input_reader": None, "response_writer": None, "goal_reached": False}
    try:
        stdin, expected = _case_bytes(case)
        required_file = None
        automatic = "file_candidates" in case
        if automatic:
            from . import fork_selection
            require("required_file" not in case, "conflicting fork file modes")
            candidates = case["file_candidates"]
            fork_selection.checked_paths(candidates)
            result.update(profile=fork_selection.PROFILE, file_dependencies=[], file_selection="incomplete",
                          unlisted_child_missing=False, repair_verified=False)
        if "required_file" in case:
            required_file = fork_file.validate(case["required_file"])
            result["profile"] = "i386-private-fork-file-v1"
            result["file_observation"] = fork_file.empty(required_file)
        result.update(input_sha256=_sha(stdin), expected_stdout_sha256=_sha(expected))
        require(not (logs / "fork").is_symlink(), "linked native trace directory")
        ns = _bytes(logs / "fork/namespace", 64).decode().strip()
        require(re.fullmatch(r"pid:\[\d+\]", ns), "missing attempt PID namespace")
        result["pid_namespace"] = ns
        binding = json.loads(_bytes(run / "config/phase1_binding.json", 65536))
        require(isinstance(binding, dict) and all(binding.get(key) == result[key] for key in ("session_id", "attempt_id", "attempt_contract_sha256")),
                "foreign attempt binding")
        require(_bytes(run / "config/fork.stdin", LIMIT) == stdin, "case input changed")
        stdout = _bytes(logs / "runtime_stdout.log", LIMIT)
        bundle = json.loads(_bytes(run / "config/analyzer_runtime/bundle.json", 1024**2))
        require(isinstance(bundle, dict) and bundle.get("bundle_sha256") == binding.get("bundle_sha256")
                == context.execution_plan.analyzer_bundle_sha256, "foreign analyzer bundle")
        binding["build_id"] = bundle["build_id"]
        parent_fork = None
        role_data = {}
        files = {}
        for role in ("parent", "child"):
            fork, requested, finished = _events(logs, binding, role)
            parent, child = fork.get("parent_pid"), fork.get("child_pid")
            require(type(parent) is int and type(child) is int and parent > 0 and child > 0 and parent != child,
                    "invalid guest process identities")
            if role == "parent":
                parent_fork = fork
            require(fork == parent_fork, "parent and child disagree on the fork")
            pid = parent if role == "parent" else child
            row = {"pid": pid, "parent_pid": None if role == "parent" else parent,
                   "returncode": None, "exit_code": None, "signal": None, "terminal_observed": False}
            result["processes"][role] = row
            try:
                file_lines = [] if required_file is not None or automatic else None
                streams, calls, ordered, code, guest = _trace(logs / f"fork/native.{pid}", recorded_run / "config/fork.stdin",
                                                        recorded_run / "logs/runtime_stdout.log", stdin, file_lines)
                try:
                    _record_terminal(row, role, code, requested, finished, wrapper_exit)
                except EvidenceError as error:
                    row["reason"] = str(error)
                # QEMU writes a syscall line in fragments. Reassemble stderr per PID before matching.
                require(_guest_io(bytes(guest), pid) == calls, "guest and kernel stdio observations disagree")
                for name, channel in (("read", "stdin"), ("write", "stdout")):
                    row[channel + "_bytes"] = len(streams[name])
                    row[channel + "_sha256"] = _sha(streams[name])
                role_data[role] = (streams, ordered)
                input_size = len(stdin) if streams["read"] == stdin else None
                if automatic:
                    rows, unlisted = fork_selection.observe(file_lines, bytes(guest), role, pid, candidates,
                                                            context.execution_rootfs, input_size)
                    result["file_dependencies"].extend(rows)
                    result["unlisted_child_missing"] |= unlisted
                elif required_file is not None:
                    observation, before = fork_file.observe(file_lines, bytes(guest), role, pid,
                                                            required_file, context.execution_rootfs, input_size)
                    if observation is not None:
                        files[role] = (observation, before)
            except (OSError, ValueError) as error:
                row["reason"] = str(error)
        if len(role_data) == 2:
            for role, other in (("parent", "child"), ("child", "parent")):
                observed, sibling = role_data[role][0], role_data[other][0]
                if observed["read"] == stdin and not sibling["read"]:
                    result["input_reader"] = role
                if observed["write"] == expected == stdout and not sibling["write"]:
                    result["response_writer"] = role
        file_goal = required_file is None
        if len(files) == 1:
            role, (observation, before) = next(iter(files.items()))
            result["file_observation"] = observation
            file_goal = (role == "child" and before and observation["after_input"]
                         and observation["status"] == "read"
                         and observation["sha256"] == required_file["sha256"])
        require(len(files) <= 1, "both processes accessed the required file")
        problems = [row["reason"] for row in result["processes"].values() if "reason" in row]
        require(not problems, " / ".join(problems))
        require(wrapper_exit != 124, "attempt deadline expired")
        if required_file is not None or automatic:
            # GNU timeout may return 137 on an escalated kill. This also looks
            # like a SIGKILL exit from the parent, so a file retry is not justified.
            require(wrapper_exit != 137, "attempt termination is ambiguous after SIGKILL")
        parent_code = result["processes"]["parent"]["returncode"]
        require(wrapper_exit == (parent_code if parent_code >= 0 else 128 - parent_code),
                "wrapper and parent status disagree")
        result["status"] = "complete"
        if automatic:
            applied = fork_selection.applied_file(context, case)
            file_goal = fork_selection.finish(result, case, binding, applied)
        result["goal_reached"] = (
            result["input_reader"] == result["response_writer"] == "child" and role_data["child"][1] and file_goal
            and all(row["returncode"] == 0 for row in result["processes"].values()))
        if automatic:
            result["repair_verified"] = result["goal_reached"]
    except (OSError, ValueError, KeyError, TypeError, Phase1RuntimeError) as error:
        result.update(status="incomplete", goal_reached=False, reason=str(error))
    if "file_dependencies" in result:
        fork_selection.describe(result)
    return result
