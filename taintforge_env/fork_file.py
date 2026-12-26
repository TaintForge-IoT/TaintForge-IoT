"""Corroborate one read-only guest file against the same PID's kernel trace."""

import base64
import hashlib
import os
import re

from .repair_files import check_guest_file


LIMIT = 4096
HEX = rb'(?:\\x[0-9a-f]{2})*'
FD = rb'(\d+)<([^>]+)>'
FLAGS = rb'O_RDONLY(?:\|(?:O_CLOEXEC|O_LARGEFILE|O_NOFOLLOW))*'
NATIVE_OPEN = re.compile(rb'open(?:at\((?:AT_FDCWD(?:<[^>]+>)?|-?\d+(?:<[^>]+>)?), |\()'
                         rb'"(' + HEX + rb')", (' + FLAGS + rb')\)\s+= (.+)')
GUEST_OPEN = re.compile(rb'open(?:at\((?:AT_FDCWD|-?\d+),\s*|\()"([^"]+)",\s*('
                        + FLAGS + rb')(?:,\s*(?:0|0x0+))?\)\s*=\s*(.+)')
NATIVE_READ = re.compile(rb'read\(' + FD + rb', "(' + HEX + rb')", (\d+)\)\s+= (\d+)')
NATIVE_CLOSE = re.compile(rb'close\(' + FD + rb'\)\s+= 0')
GUEST_READ = re.compile(rb'read\((\d+),[^,]+,\s*(\d+)\)\s*=\s*(\d+)')
GUEST_CLOSE = re.compile(rb'close\((\d+)\)\s*=\s*0')
GUEST_STDIO = re.compile(rb'(read\(0|write\(1),[^)]*\)\s*=\s*(\d+)')


def validate(spec):
    if not isinstance(spec, dict) or set(spec) != {"path", "sha256"}:
        raise ValueError("required_file requires path and sha256")
    if not isinstance(spec["path"], str):
        raise ValueError("invalid required_file path")
    path = check_guest_file(spec["path"])
    # QEMU does not hex-encode pathnames in the guest syscall stream.
    if not str(path).isascii() or any(char in str(path) for char in ('"', "\\")):
        raise ValueError("required_file path cannot be represented in the fork observation profile")
    if not isinstance(spec["sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", spec["sha256"]):
        raise ValueError("invalid required_file sha256")
    return spec


def empty(spec):
    return dict(path=spec["path"], expected_sha256=spec["sha256"], role=None,
                pid=None, status="unobserved", bytes=None, sha256=None, after_input=False)


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _unhex(value):
    return bytes.fromhex(value.replace(b"\\x", b"").decode())


def descriptor_path(value):
    # strace -xx encodes descriptor paths on some versions.
    return re.sub(rb'\\x([0-9a-fA-F]{2})', lambda m: bytes.fromhex(m[1].decode()), value)


def _native(lines, guest_path, host_path):
    events = []
    data = bytearray()
    for line in lines:
        if isinstance(line, tuple):
            events.append(line)
            continue
        if line.startswith((b"open(", b"openat(")):
            match = NATIVE_OPEN.fullmatch(line)
            _require(match and _unhex(match[1]) in (guest_path, host_path),
                     "unrecognized native file open")
            result = match[3]
            if re.fullmatch(rb'-1 ENOENT \([^)]*\)', result):
                events.append(("missing",))
            else:
                fd = re.fullmatch(FD, result)
                _require(fd and int(fd[1]) > 2 and descriptor_path(fd[2]) == host_path,
                         "native open did not return the required file")
                events.append(("open", int(fd[1])))
            continue
        read = NATIVE_READ.fullmatch(line)
        if read:
            block = _unhex(read[3])
            count = int(read[5])
            _require(descriptor_path(read[2]) == host_path and count == len(block) <= int(read[4])
                     and len(data) + count <= LIMIT, "invalid native file read")
            data.extend(block)
            events.append(("read", int(read[1]), int(read[4]), count))
            continue
        close = NATIVE_CLOSE.fullmatch(line)
        _require(close and descriptor_path(close[2]) == host_path, "unrecognized native file descriptor operation")
        events.append(("close", int(close[1])))
    return events, data


def _guest(log, pid, path):
    events = []
    active = None
    prefix = str(pid).encode() + b" "
    for line in log.splitlines():
        if not line.startswith(prefix):
            continue
        call = line[len(prefix):]
        if call.startswith((b"open(", b"openat(")) and b'"' + path + b'"' in call:
            match = GUEST_OPEN.fullmatch(call)
            _require(match and match[1] == path, "unrecognized guest file open")
            if re.fullmatch(rb'-1 errno=2 \([^)]*\)', match[3]):
                events.append(("missing",))
            else:
                _require(re.fullmatch(rb'[0-9]+', match[3]) and int(match[3]) > 2,
                         "guest open did not return the required file")
                active = int(match[3])
                events.append(("open", active))
            continue
        if active is not None:
            fd = str(active).encode()
            if call.startswith(b"read(" + fd + b","):
                read = GUEST_READ.fullmatch(call)
                _require(read, "unrecognized guest file read")
                events.append(("read", active, int(read[2]), int(read[3])))
            elif call.startswith(b"close(" + fd + b")"):
                _require(GUEST_CLOSE.fullmatch(call), "guest file close failed")
                events.append(("close", active))
                active = None
            elif re.match(rb'(?:write|readv|writev|pread(?:64|v2?)?|pwrite(?:64|v2?)?|lseek|_llseek|'
                          rb'ftruncate(?:64)?|fcntl(?:64)?|dup[23]?)\(' + fd + rb'[,)]', call):
                raise ValueError("unsupported operation on the guest file descriptor")
        stdio = GUEST_STDIO.fullmatch(call)
        if stdio and int(stdio[2]):
            events.append(("stdin" if stdio[1] == b"read(0" else "stdout", int(stdio[2])))
    return events


def observe(lines, log, role, pid, spec, rootfs, stdin_size):
    """Return this role's independent observation, and file-before-response ordering."""
    guest_path = os.fsencode(spec["path"])
    host_path = os.fsencode(rootfs / spec["path"].lstrip("/"))
    events, data = _native(lines, guest_path, host_path)
    _require(events == _guest(log, pid, guest_path), "guest and kernel file observations disagree")
    operations = [event for event in events if event[0] not in ("stdin", "stdout")]
    if not operations:
        return None, False
    before_open = events[:events.index(operations[0])]
    after_input = sum(e[1] for e in before_open if e[0] == "stdin") == stdin_size
    result = dict(empty(spec), role=role, pid=pid, after_input=after_input)
    if operations == [("missing",)]:
        return dict(result, status="missing"), False
    _require(operations[0][0] == "open", "file read without its own open")
    fd = operations[0][1]
    # An observed terminal also ends the lifetime of a still-open file descriptor.
    reads = operations[1:-1] if operations[-1] == ("close", fd) else operations[1:]
    _require(all(e[0:2] == ("read", fd) for e in reads), "ambiguous file descriptor lifetime")
    if not reads:
        return result, False
    result.update(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
    # read(fd, ..., 0) never proves EOF. Require the first real EOF to end the data stream.
    eof = next((i for i, e in enumerate(reads) if e[2] > 0 and e[3] == 0), None)
    if eof is None:
        return result, False
    _require(all(e[3] == 0 for e in reads[eof:]), "data returned after confirmed EOF")
    response = next((i for i, e in enumerate(events) if e[0] == "stdout"), len(events))
    before = all(i < response for i, e in enumerate(events) if e[0] == "read")
    return dict(result, status="read"), before


def verified_missing_child_file(family, case, binding, *, selected=None) -> bool:
    if not all(isinstance(item, dict) for item in (family, case, binding)):
        return False
    if (family.get("status") != "complete" or family.get("goal_reached") is not False
            or family.get("input_reader") != "child"):
        return False
    for key in ("session_id", "attempt_id", "attempt_contract_sha256"):
        if not binding.get(key) or binding[key] != family.get(key):
            return False
    encoded = case.get("stdin_base64")
    if not isinstance(encoded, str) or len(encoded) > 4 * ((LIMIT + 2) // 3):
        return False
    try:
        stdin = base64.b64decode(encoded, validate=True)
        required = validate(case.get("required_file") if selected is None else selected)
    except ValueError:
        return False
    if (not 0 < len(stdin) <= LIMIT or base64.b64encode(stdin).decode("ascii") != encoded
            or family.get("input_sha256") != hashlib.sha256(stdin).hexdigest()):
        return False

    observation = family.get("file_observation")
    processes = family.get("processes")
    if not isinstance(observation, dict) or not isinstance(processes, dict):
        return False
    if (observation.get("status") != "missing" or observation.get("role") != "child"
            or observation.get("after_input") is not True
            or "bytes" not in observation or observation["bytes"] is not None
            or "sha256" not in observation or observation["sha256"] is not None
            or observation.get("path") != required["path"]
            or observation.get("expected_sha256") != required["sha256"]):
        return False

    parent, child = processes.get("parent"), processes.get("child")
    for row in (parent, child):
        if (not isinstance(row, dict) or type(row.get("pid")) is not int or row["pid"] <= 0
                or row.get("terminal_observed") is not True or "signal" not in row or row["signal"] is not None
                or type(row.get("returncode")) is not int or type(row.get("exit_code")) is not int
                or row["exit_code"] != row["returncode"]):
            return False
    return (parent["returncode"] == 0 and 0 < child["returncode"] <= 255
            and parent["pid"] != child["pid"] and child.get("parent_pid") == parent["pid"]
            and type(observation.get("pid")) is int and observation["pid"] == child["pid"])
