"""ARM32 QEMU -d exec,nochain,tid coverage for a leader that reads before cloning.

The shards provide no cross-thread clock. A worker is in the measurement window
only when the leader's selected read precedes all successful thread creation.
Edges are formed inside a single shard, then unioned.
"""

import io
import tarfile
import re
from dataclasses import dataclass, field

from . import arm_coverage as single
from .elf_runtime import canonical_hash
from .guest_paths import GuestPaths

POLICY = "leader_read_before_clone_v1"
MAX_THREADS = 64
MAX_BYTES = 64 * 1024**2
CLONE = re.compile(rb"\d+ clone\(([^,\n)]+)(?:,[^\n]*)?\) = ([1-9]\d{0,9})\n")
FAILED = re.compile(rb"\)\s+= -\d+(?: errno=\d+[^\n]*)?\n$")
UNKNOWN = re.compile(rb"(\d{1,10}) Unknown syscall \d+\n")
# exit_group can terminate a worker inside a futex syscall. The final
# enter record then has neither a result nor a newline. No partial TB is valid.
PENDING = re.compile(
    rb"\d+ futex(?:_time64)?\(0x[0-9a-fA-F]+,(?:FUTEX_(?:PRIVATE_FLAG|CLOCK_REALTIME)\|)*"
    rb"(?:FUTEX_WAIT(?:_BITSET)?|FUTEX_WAKE)(?:,[^,()\n]+){4}\)"
)


class _Incomplete(Exception):
    pass


@dataclass
class _Shard:
    tid: int
    cpu: int
    blocks: set = field(default_factory=set)
    edges: set = field(default_factory=set)
    children: list = field(default_factory=list)
    first_read: dict | None = None
    termination: str | None = None
    code: int | None = None

    def summary(self):
        sets = {"blocks": sorted(self.blocks), "edges": [list(e) for e in sorted(self.edges)]}
        return {
            "tid": self.tid,
            "cpu": self.cpu,
            "termination": self.termination,
            "block_count": len(self.blocks),
            "edge_count": len(self.edges),
            "sets_sha256": canonical_hash(sets),
            "children": self.children,
        }


STOP = re.compile(
    rb"Stopped execution of TB chain before (0x[0-9a-fA-F]+) \[([0-9a-fA-F]{1,16})\](?: [^\n]*)?\n"
)
ANNOUNCE = re.compile(rb"Trace \d+: (0x[0-9a-fA-F]+) \[[0-9a-fA-F]+/([0-9a-fA-F]{1,16})/")


def _records(data):
    # exec logs a TB before dispatch. QEMU can then say that the TB never ran.
    # With nochain the cancellation must refer to the immediately preceding TB.
    stream = io.BytesIO(data)
    pending = None
    while line := stream.readline(single.MAX_LINE):
        if line.startswith(b"Stopped execution"):
            stop = STOP.fullmatch(line)
            trace = ANNOUNCE.match(pending) if pending else None
            if not stop or not trace or stop[1] != trace[1] or int(stop[2], 16) != int(trace[2], 16):
                raise _Incomplete("unmatched_tb_stop")
            pending = None
            if stream.tell() == len(data):
                yield None
            continue
        if pending is not None:
            yield pending
            pending = None
        if line.startswith(b"Trace "):
            if not single.TB.fullmatch(line):
                raise _Incomplete("unrecognized_tb_record")
            pending = line
        else:
            yield line
    if pending is not None:
        yield pending


def _parse(tid, data, entry, ranges, selected, budget):
    paths = GuestPaths(initial_cwd="/") if selected is not None else None
    part = previous = None
    for number, line in enumerate(_records(data), 1):
        if part is not None and part.termination:
            raise _Incomplete("events_after_exit")
        if line is None:
            if not part or part.cpu == 0:
                raise _Incomplete("exit_not_seen")
            part.termination = "stopped_before_tb"
            break
        if not line.endswith(b"\n"):
            if (
                part is not None
                and part.cpu
                and line.startswith(f"{tid} ".encode())
                and PENDING.fullmatch(line)
                and len(line) < single.MAX_LINE
            ):
                part.termination = "pending_futex"
                break
            raise _Incomplete("incomplete_trace_record")
        if line.startswith(b"Trace "):
            m = single.TB.fullmatch(line)
            if len(m[1]) > 10:
                raise _Incomplete("unrecognized_tb_record")
            cpu, pc = int(m[1]), int(m[2], 16)
            if part is None:
                part = _Shard(tid, cpu)
                if cpu == 0 and pc != entry:
                    raise _Incomplete("entry_not_seen")
            if cpu != part.cpu:
                raise _Incomplete("mixed_cpu_shard")
            if cpu == 0 and part.first_read is None:
                continue
            if not any(start <= pc < end for start, end in ranges):
                previous = None
                continue
            if pc not in part.blocks:
                part.blocks.add(pc)
                budget[0] -= 1
            if previous is not None and (previous, pc) not in part.edges:
                part.edges.add((previous, pc))
                budget[1] -= 1
            if min(budget) < 0:
                raise _Incomplete("coverage_limit")
            previous = pc
            continue
        if line.startswith(b"--- SIG"):
            raise _Incomplete("interrupted_control_flow")
        if part is None:
            raise _Incomplete("entry_not_seen")
        call = single.SYSCALL.match(line)
        if not call:
            unknown = UNKNOWN.fullmatch(line)
            if unknown and int(unknown[1]) == tid:
                if not part.cpu and paths is not None and part.first_read is None:
                    raise _Incomplete("file_context_unknown")
                continue
            raise _Incomplete("unrecognized_thread_record")
        if int(call[1]) != tid:
            raise _Incomplete("mixed_tid_shard")
        name = call[2]
        if name in single.OTHER_EXEC:
            if FAILED.search(line):
                continue
            m = CLONE.fullmatch(line)
            if not m or not {b"CLONE_VM", b"CLONE_THREAD", b"CLONE_SIGHAND"} <= set(m[1].split(b"|")):
                raise _Incomplete("unsupported_process_creation")
            if part.cpu != 0:
                raise _Incomplete("nested_thread_creation")
            if part.first_read is None:
                raise _Incomplete("thread_before_input")
            if len(part.children) >= MAX_THREADS - 1:
                raise _Incomplete("thread_limit")
            part.children.append(int(m[2]))
        elif name in (b"exit_group", b"exit"):
            end = single.EXIT.fullmatch(line)
            if not end or (part.cpu == 0) != (name == b"exit_group"):
                raise _Incomplete("unsupported_thread_exit")
            part.termination = name.decode()
            part.code = int(end[1]) & 255
        elif part.cpu == 0 and part.first_read is None:
            if name in {b"sendfile", b"sendfile64"}:
                part.first_read = single._sendfile_read(paths, selected, line, number)
            elif paths is not None:
                part.first_read = single._file_read(paths, selected, line, number)
                if paths.incomplete:
                    raise _Incomplete("file_context_unknown")
            elif m := single.STDIN.fullmatch(line):
                if len(m[1]) > 10:
                    raise _Incomplete("invalid_read_size")
                part.first_read = {"syscall": name.decode(), "fd": 0, "bytes": int(m[1])}
    if not part or part.termination is None:
        raise _Incomplete("exit_not_seen")
    return part


def collect_threads(shards, entry, ranges, *, returncode, input_file=None):
    """Check {TID: log_bytes} from one completed invocation, retaining no partial sets."""
    selected = None if input_file is None else single.normalize_file(input_file)
    result = {"scope": single.FILE_SCOPE if selected else single.SCOPE, "thread_policy": POLICY}
    if selected:
        result["input_file"] = selected
    try:
        if not shards or len(shards) > MAX_THREADS:
            raise _Incomplete("thread_limit" if shards else "missing_thread_logs")
        if any(type(tid) is not int or not 0 < tid < 2**31 for tid in shards):
            raise _Incomplete("invalid_thread_id")
        if sum(map(len, shards.values())) > MAX_BYTES:
            raise _Incomplete("thread_log_limit")
        budget = [single.MAX_BLOCKS, single.MAX_EDGES]
        parts = {
            tid: _parse(tid, data, entry & ~1, ranges, selected, budget) for tid, data in shards.items()
        }
        roots = [t for t in parts.values() if t.cpu == 0]
        if len(roots) != 1:
            raise _Incomplete("ambiguous_leader")
        leader = roots[0]
        if type(returncode) is not int or leader.code != returncode:
            raise _Incomplete("exit_mismatch")
        if len(leader.children) != len(parts) - 1 or set(leader.children) != set(parts) - {leader.tid}:
            raise _Incomplete("thread_inventory_mismatch")
        if leader.first_read is None:
            raise _Incomplete("file_read_not_seen" if selected else "stdin_read_not_seen")
        ordered = [leader] + [parts[tid] for tid in leader.children]
        if any(not t.blocks for t in ordered):
            raise _Incomplete("empty_thread_window")
        blocks = set().union(*(t.blocks for t in ordered))
        edges = set().union(*(t.edges for t in ordered))
        return {
            **result,
            "status": "complete",
            "entry_pc": entry & ~1,
            "exit_code": leader.code,
            "first_read": leader.first_read,
            "thread_count": len(ordered),
            "threads": [t.summary() for t in ordered],
            "block_count": len(blocks),
            "edge_count": len(edges),
            "blocks": sorted(blocks),
            "edges": [list(e) for e in sorted(edges)],
        }
    except _Incomplete as error:
        return {**result, "status": "incomplete", "reason": str(error)}


def sandbox_logs(run):
    """Keep shards on a bounded private mount. No writable host directory enters the guest."""
    import shlex

    dest = shlex.quote(str(run / "logs/arm-threads.tar"))
    mount = "/__tf_arm_threads"
    setup = f"""TF_THREADS="$ROOTFS{mount}"
mkdir -m 0700 -- "$TF_THREADS"
TF_THREADS_CREATED=1
mount -t tmpfs -o size={MAX_BYTES},nr_inodes={MAX_THREADS + 2},mode=0700,noexec,nodev,nosuid tmpfs "$TF_THREADS"
TF_THREADS_MOUNTED=1"""
    cleanup = """if [[ ${TF_THREADS_MOUNTED:-0} == 1 ]]; then
    umount -l "$TF_THREADS" >/dev/null 2>&1 || true
fi
if [[ ${TF_THREADS_CREATED:-0} == 1 ]]; then
    rmdir "$TF_THREADS" >/dev/null 2>&1 || true
fi"""
    # Reject full mounts even if a truncated trace happens to end on a record boundary.
    export = f"""if [[ $(stat -f -c %f "$TF_THREADS") -gt 0 && $(stat -f -c %d "$TF_THREADS") -gt 0 ]]; then
    (ulimit -f {MAX_BYTES // 1024 + 1024} && tar --format=ustar -cf {dest} -C "$TF_THREADS" .) || rm -f -- {dest}
fi
"""
    return setup, cleanup, export, mount + "/thread-%d.log"


def _read_archive(path):
    # Read regular members into memory. Never unpack guest-provided names.
    if path.stat().st_size > MAX_BYTES + 1024 * 1024:
        raise _Incomplete("thread_log_limit")
    shards = {}
    total = 0
    with tarfile.open(path, "r:") as archive:
        for index, item in enumerate(archive):
            if index == 0 and item.isdir() and item.name == ".":
                continue
            match = re.fullmatch(r"\./thread-([1-9][0-9]{0,9})\.log", item.name)
            if not match or not item.isreg() or item.sparse is not None or item.size < 0:
                raise _Incomplete("invalid_thread_archive")
            tid = int(match[1])
            total += item.size
            if len(shards) >= MAX_THREADS or total > MAX_BYTES:
                raise _Incomplete("thread_log_limit")
            if tid in shards:
                raise _Incomplete("invalid_thread_archive")
            with archive.extractfile(item) as stream:
                shards[tid] = stream.read()
    return shards


def finish_capture(context, returncode):
    from .elf_runtime import ElfImage
    from .unified_runtime import write_json

    run = context.run_dir
    logs = run / "logs"
    image = ElfImage(context.host_binary)
    ranges = [(s.address, s.address + s.file_size) for s in image.segments if s.kind == 1 and s.flags & 1]
    selected = context.execution_plan.arm_coverage_file
    try:
        shards = _read_archive(logs / "arm-threads.tar")
    except (OSError, ValueError, tarfile.TarError, _Incomplete) as exc:
        shards = {}
        failure = str(exc) if isinstance(exc, _Incomplete) else "missing_or_damaged_thread_archive"
    else:
        failure = None
    metric = collect_threads(
        shards, image.target.entry_point, ranges, returncode=returncode, input_file=selected
    )
    if failure:
        metric["reason"] = failure
    # Keep one ordered stream per TID. Worker events cannot be placed on
    # the leader's timeline, so the legacy syscall log contains only the leader.
    with (logs / "qemu_strace.log").open("xb") as leader:
        for tid, data in shards.items():
            first = single.TB.fullmatch(io.BytesIO(data).readline(single.MAX_LINE))
            if first and first[1] == b"0":
                for _ in single._records(io.BytesIO(data), leader):
                    pass
            else:
                with (logs / f"arm-worker-{tid}.strace").open("xb") as worker:
                    for _ in single._records(io.BytesIO(data), worker):
                        pass
    metric["syscall_trace_scope"] = "leader_only"
    write_json(run / "config/arm_coverage.json", metric)
