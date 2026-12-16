"""Single-process ARM32 QEMU TB coverage after reading a selected guest input."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import os
import re

from .elf_runtime import ElfImage
from .guest_paths import GuestPaths, descriptor_number, resolve_guest_path
from .strace_parser import parse_strace_line
from .unified_runtime import write_json


SCOPE = "executable_file_backed_loads_after_stdin"
FILE_SCOPE = "executable_file_backed_loads_after_file_read"
MAX_LINE = 64 * 1024
MAX_BLOCKS = 64 * 1024
MAX_EDGES = 128 * 1024
TB = re.compile(rb"Trace (\d+): \S+ \[[\da-fA-F]+/([\da-fA-F]{1,16})/[\da-fA-F]+/[\da-fA-F]+\](?: [^\n]*)?\n")
SYSCALL = re.compile(rb"(\d{1,10}) (\w+)\(")
STDIN = re.compile(rb"\d+ (?:read|readv)\(0,[^\n]*\)\s*=\s*(\d+)\s*$")
EXIT = re.compile(rb"\d+ exit(?:_group)?\((-?\d{1,10})\)\s*$")
OTHER_EXEC = {b"fork", b"vfork", b"clone", b"clone3", b"execve", b"execveat"}
FILE_READS = {"read", "readv", "pread64", "preadv", "preadv2"}


def normalize_file(value):
    path = resolve_guest_path("/", value) if isinstance(value, str) else None
    if path in (None, "/"):
        raise ValueError("invalid guest pathname for --arm-coverage-file")
    return path


def _guest_call(line, number):
    try:
        return parse_strace_line(line.decode("utf-8", "surrogateescape").rstrip("\n"),
                                 "qemu_strace.log", number, "guest")
    except ValueError:
        return None


def _sendfile_read(paths, selected, line, number):
    event = _guest_call(line, number)
    if event is None or event.success is not True:
        return None
    # QEMU can append two unused registers after out_fd, in_fd, offset, count.
    args = event.args.split(",", 4)
    if len(args) < 4:
        return None
    fd = descriptor_number(args[1])
    if fd is None or fd < 0:
        return None
    if paths is None:
        if fd != 0:
            return None
    elif paths.descriptor_path(event.pid, fd) != selected:
        return None
    # A zero-byte return indicates EOF only when bytes were requested.
    count = args[3].strip()
    if not re.fullmatch(r"[0-9]{1,10}|0[xX][0-9a-fA-F]{1,8}", count):
        return None
    requested = int(count, 16 if count.lower().startswith("0x") else 10)
    if not 0 < requested <= 0xffffffff or event.return_value > requested:
        return None
    return {"syscall": event.syscall, "fd": fd, "bytes": event.return_value}


def _file_read(paths, selected, line, number):
    event = _guest_call(line, number)
    if event is None:
        paths.lose_context()
        return None
    if event.syscall == "openat2":
        if event.success is not True:
            return None
        # A nonzero resolve mask can change the lookup root. Only reuse openat
        # semantics when QEMU printed a zero mask in struct open_how.
        if not re.search(r",\s*(?:0|0x0+)\s*\},\s*\d+$", event.args):
            paths.lose_context()
            return None
        event.syscall = "openat"
    if event.syscall in {"open", "openat", "creat", "chdir"}:
        # QEMU prints the literal pathname between quotes, without C escape encoding.
        parts = event.args.split('"')
        event.path = parts[1] if len(parts) == 3 else None
    paths.observe(event)
    if event.syscall in FILE_READS and event.success is True:
        fd = descriptor_number(event.args.partition(",")[0])
        if fd is not None and paths.descriptor_path(event.pid, fd) == selected:
            return {"syscall": event.syscall, "fd": fd, "bytes": event.return_value}
    return None


def _records(stream, syscalls):
    while line := stream.readline(MAX_LINE):
        debug = line.startswith((b"Trace ", b"Stopped execution of TB chain", b"Linking TBs "))
        if not debug:
            syscalls.write(line)
        if not line.endswith(b"\n"):
            while line and not line.endswith(b"\n"):
                line = stream.readline(MAX_LINE)
                if not debug:
                    syscalls.write(line)
            line = None
        yield debug, line


def collect(stream, syscalls, entry, ranges, input_file=None):
    entry &= ~1  # ELF encodes Thumb in bit zero. QEMU logs the guest PC.
    blocks, edges = set(), set()
    entered = reading = False
    pid = previous = exit_code = reason = None
    selection = {"scope": SCOPE}
    paths = None
    if input_file is not None:
        input_file = normalize_file(input_file)
        paths = GuestPaths(initial_cwd="/")
        selection = {"scope": FILE_SCOPE, "input_file": input_file}
    first_read = None
    for number, (debug, line) in enumerate(_records(stream, syscalls), 1):
        if reason:
            continue
        if line is None:
            reason = "incomplete_trace_record"
        elif exit_code is not None:
            reason = "events_after_exit"
        elif debug:
            match = TB.fullmatch(line)
            if not match:
                reason = "unrecognized_tb_record"
                continue
            if match[1] != b"0":
                reason = "multiple_execution_contexts"
                continue
            pc = int(match[2], 16)
            entered |= pc == entry
            if not reading:
                continue
            if not any(start <= pc < end for start, end in ranges):
                previous = None
                continue
            blocks.add(pc)
            if previous is not None:
                edges.add((previous, pc))
            previous = pc
            if len(blocks) > MAX_BLOCKS or len(edges) > MAX_EDGES:
                reason = "coverage_limit"
        elif call := SYSCALL.match(line):
            pid = pid or call[1]
            if pid != call[1] or (call[2] in OTHER_EXEC and not re.search(rb"\)\s*=\s*-\d+(?:\s|$)", line)):
                reason = "multiple_execution_contexts"
            elif end := EXIT.fullmatch(line):
                exit_code = int(end[1]) & 255
            elif entered and not reading and call[2] in {b"sendfile", b"sendfile64"}:
                first_read = _sendfile_read(paths, input_file, line, number)
                reading = first_read is not None
            elif paths is not None and not reading:
                observation = _file_read(paths, input_file, line, number)
                if paths.incomplete:
                    reason = "file_context_unknown"
                elif entered and observation is not None:
                    first_read = observation
                    reading = True
            elif paths is None and entered and STDIN.fullmatch(line):
                reading = True
        elif line.startswith(b"--- SIG"):
            reason = "interrupted_control_flow"
        elif paths is not None and not reading and re.match(rb"\d+ |<\.\.\. ", line):
            reason = "file_context_unknown"

    if not reason:
        if not entered:
            reason = "entry_not_seen"
        elif exit_code is None:
            reason = "exit_not_seen"
        elif not reading:
            reason = "stdin_read_not_seen" if paths is None else "file_read_not_seen"
        elif not blocks:
            reason = "no_payload_blocks_after_stdin" if paths is None else "no_payload_blocks_after_file_read"
    if reason:
        return {**selection, "status": "incomplete", "reason": reason}
    if first_read is not None:
        selection["first_read"] = first_read
    return {**selection, "status": "complete", "entry_pc": entry, "exit_code": exit_code,
            "block_count": len(blocks), "edge_count": len(edges),
            "blocks": sorted(blocks), "edges": [list(edge) for edge in sorted(edges)]}


def _consume(stream, syscalls, entry, ranges, input_file):
    try:
        return collect(stream, syscalls, entry, ranges, input_file)
    finally:
        # Drain even after a collector error so the guest cannot block writing to the pipe.
        while stream.read(64 * 1024):
            pass


@contextmanager
def capture(run, binary, input_file=None):
    image = ElfImage(binary)
    ranges = [(s.address, s.address + s.file_size) for s in image.segments if s.kind == 1 and s.flags & 1]
    fifo = run / "logs/arm-trace.fifo"
    os.mkfifo(fifo, 0o600)
    try:
        with (os.fdopen(os.open(fifo, os.O_RDONLY | os.O_NONBLOCK), "rb") as stream,
              (run / "logs/qemu_strace.log").open("xb") as syscalls, ThreadPoolExecutor(1) as pool):
            # Keep a writer open until the wrapper returns, including when sudo fails before launch.
            with fifo.open("wb", buffering=0):
                os.set_blocking(stream.fileno(), True)
                result = pool.submit(_consume, stream, syscalls, image.target.entry_point, ranges, input_file)
                yield
            write_json(run / "config/arm_coverage.json", result.result())
    finally:
        fifo.unlink(missing_ok=True)
