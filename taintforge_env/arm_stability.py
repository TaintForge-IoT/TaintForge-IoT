"""Empirical ARM32 coverage stability over completed Phase 2 reports."""

from collections import Counter
from pathlib import Path
import json
import re

from . import arm_coverage as single
from . import arm_thread_coverage as threaded
from .elf_runtime import canonical_hash


def _check(ok, message):
    if not ok:
        raise ValueError(message)


def _digest(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def _pc(value):
    return type(value) is int and 0 <= value < 2**32 and value % 2 == 0


def _thread_widths(cov):
    if "thread_policy" not in cov:
        _check("threads" not in cov and "thread_count" not in cov, "missing thread policy")
        return None
    parts = cov["threads"]
    _check(isinstance(parts, list) and 1 <= len(parts) <= threaded.MAX_THREADS
           and type(cov["thread_count"]) is int and len(parts) == cov["thread_count"], "thread count")
    tids = [p["tid"] for p in parts]
    _check(all(type(t) is int and 0 < t < 2**31 for t in tids) and len(set(tids)) == len(tids),
           "invalid or repeated TID")
    # The collector stores the leader first, then workers in clone order.
    _check(parts[0]["children"] == tids[1:] and parts[0]["cpu"] == 0
           and all(p["children"] == [] and p["cpu"] != 0 for p in parts[1:]), "thread inventory")
    for p in parts:
        _check(_digest(p["sets_sha256"]) and type(p["cpu"]) is int and p["cpu"] >= 0
               and type(p["block_count"]) is int and 0 < p["block_count"] <= cov["block_count"]
               and type(p["edge_count"]) is int and 0 <= p["edge_count"] <= cov["edge_count"],
               "invalid thread summary")
    return [len(str(t)) for t in tids]


def _validate(arm):
    _check(arm["architecture"] == "arm" and arm["schema_version"] == 1
           and arm["profile"] == "isolated_qemu", "expected an isolated ARM32 replay")
    obs, cov = arm["observed"], arm["coverage"]
    _check(arm["matched"] is True and arm["timed_out"] is False and obs == arm["expected"]
           and type(obs["returncode"]) is int and isinstance(obs["output_files"], dict)
           and all(_digest(obs[k]) for k in ("stdout_sha256", "stderr_sha256")), "unmatched replay")
    _check(isinstance(arm["case_id"], str) and arm["case_id"] and _digest(arm["case_sha256"]), "case identity")
    launch = dict(arm["coverage_context"])
    expected = launch.pop("sha256")
    identity = {k: arm[k] for k in ("qemu_sha256", "rebuilt_sha256", "stdin_sha256")}
    path = cov.get("input_file")
    _check((path is None and cov["scope"] == single.SCOPE)
           or (cov["scope"] == single.FILE_SCOPE and single.normalize_file(path) == path), "input scope")
    _check(launch["schema_version"] == 1 and all(map(_digest, identity.values()))
           and _digest(launch["argv_sha256"]) and _digest(launch["files_sha256"])
           and launch["guest_binary"] and launch["argv_bytes"] and isinstance(launch["environment"], list)
           and launch.get("thread_policy") == cov.get("thread_policy")
           and ("thread_policy" not in cov or cov["thread_policy"] == threaded.POLICY)
           and expected == canonical_hash({**launch, **identity, "scope": cov["scope"], "input_file": path}),
           "invalid coverage context")
    if cov["status"] == "incomplete":
        _check(isinstance(cov["reason"], str) and cov["reason"] and "coverage_sets_sha256" not in arm
               and not {"blocks", "edges", "block_count", "edge_count"}.intersection(cov), "partial sets")
        return None
    _check(cov["status"] == "complete" and _pc(cov["entry_pc"]) and type(cov["exit_code"]) is int
           and cov["exit_code"] == obs["returncode"], "coverage status or exit")
    for kind in ("block", "edge"):
        count = cov[kind + "_count"]
        _check(type(count) is int and count == len(cov[kind + "s"]), f"incorrect {kind} count")
    return {"case_id": arm["case_id"], "case_sha256": arm["case_sha256"], **identity,
            "context_sha256": expected, "entry_pc": cov["entry_pc"], "scope": cov["scope"],
            "input_file": path, "thread_policy": cov.get("thread_policy"), "tid_digits": _thread_widths(cov)}


def _profiles(counts):
    n = sum(counts.values())
    return {"unique_sets": len(counts), "pairs": n * (n - 1) // 2,
            "equal_pairs": sum(k * (k - 1) // 2 for k in counts.values())}


class _Series:
    """Every input is already a canonical set. Count presence once per run."""

    def __init__(self):
        self.hits = Counter()
        self.profiles = Counter()
        self.sizes = []
        self.initial = None

    def add(self, items, baseline):
        self.hits.update(items)
        self.profiles[canonical_hash({"items": items})] += 1
        self.sizes.append(len(items))
        if len(self.sizes) == baseline:
            self.initial = self.hits.copy()

    def summary(self, baseline):
        n = len(self.sizes)
        varying = [key for key, count in self.hits.items() if count < n]
        ever = len(self.hits)
        always = ever - len(varying)
        result = {**_profiles(self.profiles), "always": always, "ever": ever,
                  "variable": len(varying), "always_over_ever": always / ever if ever else None,
                  "min_count": min(self.sizes), "max_count": max(self.sizes),
                  "frequency_histogram": {str(k): v for k, v in sorted(Counter(self.hits.values()).items())},
                  "variable_hits": [[item, self.hits[item]] for item in sorted(varying)]}
        if baseline is not None and n > baseline:
            core = {item for item, hits in self.initial.items() if hits == baseline}
            result["holdout"] = {
                "baseline_runs": baseline, "later_runs": n - baseline, "baseline_always": len(core),
                "missing_in_some_later": sorted(item for item in core if self.hits[item] < n),
                "missing_in_all_later": sorted(item for item in core if self.hits[item] == baseline),
                "first_seen_later": sorted(self.hits.keys() - self.initial.keys()),
            }
        return result


class CoverageSeries:
    """Accumulate comparable, validated, sorted block and edge sets in input order."""

    def __init__(self, baseline=None):
        _check(baseline is None or type(baseline) is int and baseline >= 2, "baseline must be at least two")
        self.baseline = baseline
        self.blocks = _Series()
        self.edges = _Series()
        self.profiles = Counter()

    def add(self, blocks, edges, *, expected_hash=None):
        _check(isinstance(blocks, list) and 0 < len(blocks) <= single.MAX_BLOCKS
               and all(map(_pc, blocks)) and blocks == sorted(set(blocks)), "invalid blocks")
        pcs = set(blocks)
        _check(isinstance(edges, list) and len(edges) <= single.MAX_EDGES
               and all(isinstance(e, list) and len(e) == 2 and all(_pc(pc) and pc in pcs for pc in e)
                       for e in edges) and all(a < b for a, b in zip(edges, edges[1:])), "invalid edges")
        digest = canonical_hash({"blocks": blocks, "edges": edges})
        if expected_hash is not None:
            _check(expected_hash == digest, "coverage set hash mismatch")
        self.blocks.add(blocks, self.baseline)
        self.edges.add([tuple(e) for e in edges], self.baseline)
        self.profiles[digest] += 1

    def summary(self):
        n = sum(self.profiles.values())
        if n < 2:
            return {"runs": n, "status": "insufficient_repeats"}
        return {"runs": n, "status": "measured", "combined": _profiles(self.profiles),
                "blocks": self.blocks.summary(self.baseline), "edges": self.edges.summary(self.baseline)}


def summarize_reports(paths, *, baseline=None):
    """Read each session once. A missing measurement never contributes an empty set."""
    groups, excluded = {}, []
    seen_files, seen_runs = set(), set()
    for path in map(Path, paths):
        if path.is_dir():
            path /= "unified_report.json"
        try:
            stat = path.stat()
            inode = (stat.st_dev, stat.st_ino)
            report = json.loads(path.read_bytes())
            run = report["run_dir"]
            _check(isinstance(run, str) and run and inode not in seen_files and run not in seen_runs,
                   "duplicate or missing run identity")
            seen_runs.add(run)
            seen_files.add(inode)
            _check(report["outcome"] == "completed", "replay did not complete")
            execution = report["execution"]
            arm = execution["arm_cold"] if "arm_cold" in execution else execution["cold_replay"]
            _check(execution.get("cold_replay", arm) == arm, "conflicting replay records")
            key = _validate(arm)
            cov = arm["coverage"]
            if key is None:
                excluded.append({"report": str(path), "case_id": arm["case_id"], "reason": cov["reason"]})
                continue
            digest = canonical_hash(key)
            if digest not in groups:
                groups[digest] = (key, arm["expected"], CoverageSeries(baseline), [])
            _, expected, samples, sources = groups[digest]
            _check(expected == arm["expected"], "reference behavior changed")
            _check(_digest(arm["coverage_sets_sha256"]), "invalid set digest")
            samples.add(cov["blocks"], cov["edges"], expected_hash=arm["coverage_sets_sha256"])
            sources.append({"report": str(path), "sets_sha256": arm["coverage_sets_sha256"]})
        except (KeyError, TypeError, AttributeError, ValueError) as exc:
            raise ValueError(f"{path}: {exc}") from exc
    _check(seen_runs, "no reports supplied")
    rows = [{"identity": key, **samples.summary(), "sources": sources}
            for key, _, samples, sources in groups.values()]
    return {"schema_version": 1, "reports": len(seen_runs), "excluded": excluded,
            "measured_groups": sum(row["status"] == "measured" for row in rows),
            "baseline_runs": baseline, "groups": rows}
