"""Single-process ARM32 QEMU TB coverage after the first completed stdin read."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import os
import re

from .elf_runtime import ElfImage
from .unified_runtime import write_json


SCOPE = "executable_file_backed_loads_after_stdin"
MAX_LINE = 64 * 1024
MAX_BLOCKS = 64 * 1024
MAX_EDGES = 128 * 1024
TB = re.compile(rb"Trace (\d+): \S+ \[[\da-fA-F]+/([\da-fA-F]{1,16})/[\da-fA-F]+/[\da-fA-F]+\](?: [^\n]*)?\n")
SYSCALL = re.compile(rb"(\d+) (\w+)\(")
STDIN = re.compile(rb"\d+ (?:read|readv)\(0,[^\n]*\)\s*=\s*(\d+)\s*$")
EXIT = re.compile(rb"\d+ exit(?:_group)?\((-?\d{1,10})\)\s*$")
OTHER_EXEC = {b"fork", b"vfork", b"clone", b"clone3", b"execve", b"execveat"}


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


def collect(stream, syscalls, entry, ranges):
    entry &= ~1  # ELF encodes Thumb in bit zero. QEMU logs the guest PC.
    blocks, edges = set(), set()
    entered = reading = False
    pid = previous = exit_code = reason = None
    for debug, line in _records(stream, syscalls):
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
            elif entered and STDIN.fullmatch(line):
                reading = True
            elif end := EXIT.fullmatch(line):
                exit_code = int(end[1]) & 255
        elif line.startswith(b"--- SIG"):
            reason = "interrupted_control_flow"

    if not reason:
        if not entered:
            reason = "entry_not_seen"
        elif exit_code is None:
            reason = "exit_not_seen"
        elif not reading:
            reason = "stdin_read_not_seen"
        elif not blocks:
            reason = "no_payload_blocks_after_stdin"
    if reason:
        return {"scope": SCOPE, "status": "incomplete", "reason": reason}
    return {"scope": SCOPE, "status": "complete", "entry_pc": entry, "exit_code": exit_code,
            "block_count": len(blocks), "edge_count": len(edges),
            "blocks": sorted(blocks), "edges": [list(edge) for edge in sorted(edges)]}


def _consume(stream, syscalls, entry, ranges):
    try:
        return collect(stream, syscalls, entry, ranges)
    finally:
        # Drain even after a collector error so the guest cannot block writing to the pipe.
        while stream.read(64 * 1024):
            pass


@contextmanager
def capture(run, binary):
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
                result = pool.submit(_consume, stream, syscalls, image.target.entry_point, ranges)
                yield
            write_json(run / "config/arm_coverage.json", result.result())
    finally:
        fifo.unlink(missing_ok=True)
