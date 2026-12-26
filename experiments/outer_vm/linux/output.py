"""Bound host reads from a single Linux boot, including post-shutdown ext4 reads."""
import hashlib
import os
import re
import selectors
import subprocess
import time


MIB = 1024 * 1024
BLOCK_BYTES = 64 * 1024
CASE_BYTES = 64 * MIB
EXTRACT_SECONDS = 30
TCP_STDOUT = "/n/net/tcp/pipeline/session/iterations/0000/run/logs/runtime_stdout.log"
LOG_LIMITS = {"console.log": 2 * MIB, "qemu.stderr": 256 * 1024, "debugfs.stderr": BLOCK_BYTES}
FILE_LIMITS = {
    "/tf-fault.json": 16 * 1024,
    "/tf-result.json": MIB,
    TCP_STDOUT: 8,
    "/n/p/acceptance.json": MIB,
    "/n/p/campaign/campaign.json": 4 * MIB,
    "/n/p/campaign/afl/default/fuzzer_stats": BLOCK_BYTES,
}
HASH_LIMITS = {
    "/n/net/tcp/input/client.elf": MIB,
    "/n/p/fixture/guest-i386": MIB,
    "/opt/tf-warm/qemu-i386": 48 * MIB,
    "/usr/bin/afl-fuzz": 8 * MIB,
}
# Per read on the two fixed file profiles. The same CASE_BYTES ceiling still
# applies across all attempts, archives, metadata, diagnostics and live logs.
FORK_LIMITS = {
    "stat": 16 * 1024, "record": MIB, "events": 8 * MIB, "plugin": 8 * MIB,
    "runtime": CASE_BYTES, "upx": 8 * MIB, "elf": BLOCK_BYTES,
    "case": 16 * 1024, "config": 32, "rejection": 16 * 1024,
}


def report_text(value):
    """Keep nested or oversized guest data out of the repeatedly saved host journal."""
    if not isinstance(value, str) or not 0 < len(value) <= 256 or not value.isprintable():
        raise ValueError("invalid guest report field")
    return value


class OutputLimit(ValueError):
    def __init__(self, source, scope, limit, *, declared=None):
        self.details = {"source": source, "scope": scope, "limit_bytes": limit}
        if declared is None:
            self.details["observed_bytes"] = limit + 1
        else:
            self.details["declared_bytes"] = declared
        super().__init__(f"{source} exceeded the {scope} limit of {limit} bytes")


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("debugfs extraction timed out")
    return seconds


def drain_streams(streams, counts, *, deadline=None, stopped=None, per_read=()):
    """Multiplex both file descriptors and read at most one byte past a limit."""
    total = sum(counts.values())
    with selectors.DefaultSelector() as selector:
        for file, name, limit, consume in streams:
            counts.setdefault(name, 0)
            # Aggregate many fork files under a fixed key without resetting the
            # boot total or the cumulative diagnostic limit between invocations.
            start = counts[name] if name in per_read else 0
            selector.register(file, selectors.EVENT_READ, (name, limit, consume, start))
        while selector.get_map():
            timeout = remaining(deadline) if deadline is not None else 0.5
            ready = selector.select(timeout)
            if not ready and stopped is not None and stopped.is_set():
                raise TimeoutError("log writer still open after QEMU and controller exit")
            for key, _ in ready:
                name, limit, consume, start = key.data
                available = min(limit - (counts[name] - start), CASE_BYTES - total)
                chunk = os.read(key.fd, min(BLOCK_BYTES, available + 1))
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                accepted = chunk[:available]
                written = consume(accepted)
                if written is not None and written != len(accepted):
                    raise OSError(f"short write to {name}")
                counts[name] += len(accepted)
                total += len(accepted)
                if len(chunk) > available:
                    if counts[name] - start == limit:
                        raise OutputLimit(name, "stream", limit)
                    raise OutputLimit(name, "case", CASE_BYTES)


class DiskReader:
    """One powered-off disk and its existing per-boot output counters."""

    def __init__(self, disk, row):
        self.disk = disk
        self.row = row
        self.counts = row.setdefault("output_bytes", {})

    def _run(self, command, path, source, limit, *, digest=False, missing=False, expected=None):
        target = hashlib.sha256() if digest else bytearray()
        errors = bytearray()
        previous = self.counts.get(source, 0)
        deadline = time.monotonic() + EXTRACT_SECONDS
        with subprocess.Popen(["debugfs", "-R", f"{command} {path}", self.disk],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env={**os.environ, "LC_ALL": "C"}) as reader:
            try:
                streams = [(reader.stdout, source, limit, target.update if digest else target.extend),
                           (reader.stderr, "debugfs.stderr", LOG_LIMITS["debugfs.stderr"], errors.extend)]
                drain_streams(streams, self.counts, deadline=deadline,
                              per_read=(source,) if source.startswith("fork.") else ())
                code = reader.wait(timeout=remaining(deadline))
            except BaseException as exc:
                reader.kill()
                reader.wait()
                if isinstance(exc, OutputLimit):
                    exc.details.update(stage="extract", guest_path=path, operation=command,
                                       reader_returncode=reader.returncode)
                    self.row["output_limit"] = exc.details
                if isinstance(exc, subprocess.TimeoutExpired):
                    raise TimeoutError("debugfs extraction timed out") from exc
                raise
        # debugfs may return zero for both an absent file and a failed read.
        diagnostic = re.sub(rb"^debugfs [0-9][^\r\n]*\n", b"", errors, count=1).strip()
        length = self.counts[source] - previous
        if missing and not code and not length and diagnostic == path.encode() + b": File not found by ext2_lookup":
            return None
        if code or diagnostic or missing or (length != expected if expected is not None else not length):
            detail = diagnostic[-350:].decode(errors="replace")
            raise ValueError(f"debugfs {command} failed for {path} (exit {code}, {length} bytes): {detail}")
        return target.hexdigest() if digest else bytes(target)

    def read(self, path, kind="record", *, missing=False, digest=False):
        """Check inode type and size first. Empty files are valid fork evidence."""
        path = str(path)
        if (len(path) > 1024 or not re.fullmatch(r"(?:/[a-zA-Z0-9_.-]+)+", path)
                or any(part in (".", "..") for part in path.split("/"))):
            raise ValueError("invalid guest evidence path")
        limit = FORK_LIMITS[kind]
        stat = self._run("stat", path, "fork.stat", FORK_LIMITS["stat"], missing=missing)
        if missing:
            return None
        size = re.search(rb"\bSize:\s+([0-9]+)\b", stat)
        if not re.match(rb"Inode:\s+[0-9]+\s+Type:\s+regular\b", stat) or not size:
            raise ValueError(f"expected regular file on disk: {path}")
        size = int(size[1])
        source = "fork." + kind
        if size > limit or size > CASE_BYTES - sum(self.counts.values()):
            scope, cap = ("stream", limit) if size > limit else ("case", CASE_BYTES)
            exc = OutputLimit(source, scope, cap, declared=size)
            exc.details.update(stage="extract", guest_path=path, operation="stat", reader_returncode=0)
            self.row["output_limit"] = exc.details
            raise exc
        return self._run("cat", path, source, limit, expected=size, digest=digest)


def extract(disk, guest_path, row):
    """Read a fixed artifact or stream a binary directly into its SHA-256."""
    digest = guest_path in HASH_LIMITS
    limit = HASH_LIMITS[guest_path] if digest else FILE_LIMITS[guest_path]
    return DiskReader(disk, row)._run("cat", guest_path, guest_path, limit, digest=digest)
