"""Measure ARM32 coverage stability from existing Phase 2 sessions, in argument order."""
import argparse
import json
from pathlib import Path

from taintforge_env.arm_stability import summarize_reports


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", type=Path, nargs="+", help="session directory or unified_report.json")
    parser.add_argument("--out", type=Path, required=True, help="new JSON report")
    parser.add_argument("--baseline", type=int, help="compare the first N runs per group with later runs")
    args = parser.parse_args(argv)
    if args.baseline is not None and args.baseline < 2:
        parser.error("--baseline must be at least two")
    try:
        result = summarize_reports(args.reports, baseline=args.baseline)
        with args.out.open("x", encoding="utf-8") as f:
            json.dump(result, f, indent=2, sort_keys=True)
            f.write("\n")
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    for group in result["groups"]:
        key = group["identity"]
        label = " ".join((key["case_id"], key["context_sha256"][:12],
                          "/".join(map(str, key["tid_digits"])) if key["tid_digits"] else "single"))
        if group["status"] != "measured":
            print(label, group["status"])
            continue
        edges, combined = group["edges"], group["combined"]
        print(label, f"runs {group['runs']}, exact pairs {combined['equal_pairs']}/{combined['pairs']}, "
              f"edge profiles {edges['unique_sets']}, common/union {edges['always']}/{edges['ever']}")
        if args.baseline is not None:
            check = edges.get("holdout")
            if check:
                print("  Later runs", check["later_runs"], "missing at least once",
                      len(check["missing_in_some_later"]), "new", len(check["first_seen_later"]))
            else:
                print("  Insufficient runs for holdout")
    print("Reports", result["reports"], "measured groups", result["measured_groups"],
          "excluded", len(result["excluded"]), "output", args.out)
    return 0 if result["measured_groups"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
