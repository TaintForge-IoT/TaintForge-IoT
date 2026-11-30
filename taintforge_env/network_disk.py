"""Disk measurements at the NET-9 round and artifact-publication boundaries."""
from __future__ import annotations

from contextlib import contextmanager
import errno
import json
import os
from pathlib import Path
import shutil
import stat

from .network_acceptance import require, write_json

MIB = 1024 * 1024
DEFAULT_FLOOR_MIB = 256
DEFAULT_ROUND_MIB = 1024
RESERVE = 8 * MIB
SPACE_ERRORS = {errno.ENOSPC, errno.EDQUOT}


def mib(value):
    if type(value) is not int or not 1 <= value <= 2**30:
        raise ValueError("disk limits must be positive integer MiB")
    return value * MIB


def _raise(error):
    raise error


def tree_size(root, block):
    """Count apparent file bytes and charged blocks; estimate unshared copy space."""
    logical = allocated = planned = ir_bytes = 0
    seen = set()
    for directory, _, files in os.walk(root, onerror=_raise, followlinks=False):
        planned += block
        for name in files:
            path = Path(directory, name)
            info = path.stat(follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):
                continue
            logical += info.st_size
            if path == root / "logs/phase1/ir_runtime.jsonl":
                ir_bytes = info.st_size
            cost = ((info.st_size + block - 1) // block) * block
            planned += cost
            if Path(directory) != root and name in ("runtime_requirements.json", "repair_plan.json"):
                planned += cost  # Promoted to the artifact bundle root by the publisher.
            key = info.st_dev, info.st_ino
            if info.st_nlink == 1 or key not in seen:
                allocated += info.st_blocks * 512
                if info.st_nlink > 1:
                    seen.add(key)
    return {"logical_bytes": logical, "allocated_bytes": allocated, "copy_estimate_bytes": planned, "ir_runtime_bytes": ir_bytes}


class NetworkDisk:
    def __init__(self, out, *, floor_mib=DEFAULT_FLOOR_MIB, round_mib=DEFAULT_ROUND_MIB):
        self.out = out.resolve(strict=True)
        self.floor = mib(floor_mib)
        self.estimate = mib(round_mib)
        self.data = {"schema_version": 1, "floor_bytes": self.floor, "initial_round_bytes": self.estimate,
                     "diagnostic_reserve_bytes": RESERVE, "rounds": [], "stop": None}
        self.reserve = None
        self.reserve_path = self.out / ".net9-diagnostic-reserve"

    def open(self):
        self.reserve = self.reserve_path.open("x+b", buffering=0)
        try:
            try:
                os.posix_fallocate(self.reserve.fileno(), 0, RESERVE)
            except OSError as exc:
                if exc.errno not in {errno.EOPNOTSUPP, errno.ENOSYS}:
                    raise
                with os.fdopen(os.dup(self.reserve.fileno()), "wb") as stream:
                    chunk = 64 * 1024
                    for _ in range(RESERVE // chunk):
                        stream.write(os.urandom(chunk))  # Keep the reserve effective on compressing filesystems.
                    stream.flush()
                    os.fsync(stream.fileno())
        except OSError as exc:
            if exc.errno in SPACE_ERRORS:
                self.stop("diagnostic_reserve", errno_value=exc.errno, needed=RESERVE)
            raise

    def close(self):
        if self.reserve is not None:
            self.reserve.close()
            self.reserve = None
            self.reserve_path.unlink(missing_ok=True)

    def free(self):
        return shutil.disk_usage(self.out).free

    def sample(self):
        free = self.free()
        if self.data["rounds"]:
            row = self.data["rounds"][-1]
            row["min_free_bytes"] = min(free, row["min_free_bytes"])
            row["peak_fs_growth_observed_bytes"] = row["start_free_bytes"] - row["min_free_bytes"]
        return free

    def stop(self, stage, *, errno_value=None, needed=None, copy=None):
        if self.data["stop"] is not None:
            return
        row = self.data["rounds"][-1] if self.data["rounds"] else None
        record = {"status": "resource_limited", "stage": stage, "round": row["index"] if row else None,
                  "errno": errno_value, "available_bytes": self.sample(), "required_free_bytes": needed,
                  "floor_bytes": self.floor, "copy": copy}
        self.data["stop"] = record
        if self.reserve:
            # This inode and its blocks already exist even if allocating a new report now fails.
            raw = (json.dumps(record, indent=2) + "\n").encode()
            # Release the surplus before writing so copy-on-write filesystems can allocate a fresh block.
            self.reserve.truncate(len(raw))
            self.reserve.seek(0)
            view = memoryview(raw)
            while view:
                written = self.reserve.write(view)
                if not written:
                    raise OSError(errno.EIO, "short NET-9 diagnostic write")
                view = view[written:]
            os.fsync(self.reserve.fileno())
            os.replace(self.reserve_path, self.out / "storage-diagnostic.json")
        else:
            write_json(self.out / "storage-diagnostic.json", record)

    def check(self, stage, extra=0, copy=None):
        required = self.floor + extra
        if self.sample() < required:
            self.stop(stage, needed=required, copy=copy)
        if self.data["stop"]:
            raise OSError(errno.ENOSPC, f"NET-9 disk budget at {self.data['stop']['stage']}; see storage-diagnostic.json")

    def begin_round(self, index):
        previous = self.data["rounds"]
        estimate = max([self.estimate] + [row["peak_fs_growth_observed_bytes"] for row in previous])
        free = self.free()
        previous.append({"index": index, "forecast_bytes": estimate, "start_free_bytes": free, "min_free_bytes": free,
                         "peak_fs_growth_observed_bytes": 0, "peak_source_and_copy_bytes": 0, "copies": []})
        self.check("before_round", estimate)

    @contextmanager
    def observe_copy(self, source, staged):
        source = source.resolve(strict=True)
        staged = staged.parent.resolve(strict=True) / staged.name
        block = os.statvfs(staged.parent).f_frsize
        original = tree_size(source, block)
        sample = {"source": source.relative_to(self.out).as_posix(), "staged": staged.relative_to(self.out).as_posix(),
                  "source_size": original, "staged_size": None}
        row = self.data["rounds"][-1]
        row["copies"].append(sample)
        self.check("before_artifact_copy", original["copy_estimate_bytes"], sample)

        def measure_staged():
            copy_size = tree_size(staged, block)
            sample["staged_size"] = copy_size
            combined = original["allocated_bytes"] + copy_size["allocated_bytes"]
            sample["combined_allocated_bytes"] = combined
            row["peak_source_and_copy_bytes"] = max(row["peak_source_and_copy_bytes"], combined)

        try:
            yield
        except OSError as exc:
            if exc.errno in SPACE_ERRORS:
                if staged.is_dir():
                    try:
                        measure_staged()
                    except OSError as scan_error:
                        sample["scan_error"] = str(scan_error)
                self.stop("artifact_copy", errno_value=exc.errno, copy=sample)
            raise
        measure_staged()
        self.check("after_artifact_copy", copy=sample)


def validate_disk(data, rounds):
    require(isinstance(data, dict) and data.get("schema_version") == 1 and data.get("stop") is None
            and isinstance(data.get("rounds"), list) and len(data["rounds"]) == rounds, "incomplete NET-9 disk receipt")
    floor, forecast = data["floor_bytes"], data["initial_round_bytes"]
    require(all(type(n) is int and n > 0 for n in (floor, forecast))
            and data["diagnostic_reserve_bytes"] == RESERVE, "invalid NET-9 disk limits")
    for index, row in enumerate(data["rounds"], 1):
        start, low = row["start_free_bytes"], row["min_free_bytes"]
        require(all(type(row.get(key)) is int for key in ("index", "forecast_bytes", "start_free_bytes", "min_free_bytes",
                                                          "peak_fs_growth_observed_bytes", "peak_source_and_copy_bytes"))
                and row["index"] == index and row["forecast_bytes"] == forecast and start >= floor + forecast
                and floor <= low <= start and row["peak_fs_growth_observed_bytes"] == start - low
                and isinstance(row["copies"], list) and row["copies"], "missing NET-9 round disk observations")
        forecast = max(forecast, start - low)
        seen = set()
        peak = 0
        for item in row["copies"]:
            source, staged = item["source_size"], item["staged_size"]
            path, tmp = Path(item["source"]), Path(item["staged"])
            require(path.parts and path.parts[0] == f"round-{index:02d}" and ".." not in path.parts
                    and path.name == "run" and tmp == path.with_name(".artifacts.tmp") and path not in seen,
                    "unbound or duplicate NET-9 copy paths")
            seen.add(path)
            require(all(isinstance(size, dict) and all(type(size.get(key)) is int and size[key] >= 0 for key in
                        ("logical_bytes", "allocated_bytes", "ir_runtime_bytes", "copy_estimate_bytes"))
                        for size in (source, staged))
                    and 0 < source["logical_bytes"] <= staged["logical_bytes"]
                    and source["ir_runtime_bytes"] == staged["ir_runtime_bytes"] <= source["logical_bytes"]
                    and source["allocated_bytes"] > 0 and staged["allocated_bytes"] > 0
                    and type(item.get("combined_allocated_bytes")) is int
                    and item["combined_allocated_bytes"] == source["allocated_bytes"] + staged["allocated_bytes"],
                    "invalid NET-9 artifact copy observation")
            peak = max(peak, item["combined_allocated_bytes"])
        require(peak == row["peak_source_and_copy_bytes"], "NET-9 maximum differs from observed copy sizes")
