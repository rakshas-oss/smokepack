"""Replay an operator-reviewed private CVE-to-source plan without executing source.

Run locally after a scheduled advisory snapshot is available. No fetch or deploy.
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.archive_candidate import archive_candidate
from tools.production_patch import require, REPOSITORIES, COMMIT, CVE, MAX_FILES, selected_path

MAX_CASES = 32
MAX_PLAN = 128 * 1024
FIELDS = {"repository", "checkout", "base", "fixed", "cve", "files", "regression_files"}


def load_plan(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_PLAN,
            "invalid private plan file")
    plan = json.loads(path.read_bytes())
    require(isinstance(plan, dict) and set(plan) == {"schema", "cases"} and
            type(plan["schema"]) is int and plan["schema"] == 1, "invalid plan schema")
    cases = plan["cases"]
    require(isinstance(cases, list) and 1 <= len(cases) <= MAX_CASES, "plan case count bound")
    for row in cases:
        require(isinstance(row, dict) and set(row) == FIELDS, "invalid plan case")
        require(row["repository"] in REPOSITORIES and isinstance(row["checkout"], str) and
                len(row["checkout"]) <= 4096 and Path(row["checkout"]).is_absolute(), "invalid checkout")
        for key, pattern in (("base", COMMIT), ("fixed", COMMIT), ("cve", CVE)):
            require(isinstance(row[key], str) and pattern.fullmatch(row[key]), "invalid plan identity")
        require(len(row["base"]) == len(row["fixed"]), "mixed Git commit ID lengths")
        for key in ("files", "regression_files"):
            values = row[key]
            require(isinstance(values, list) and 1 <= len(values) <= MAX_FILES and
                    all(isinstance(value, str) for value in values) and len(set(values)) == len(values),
                    "invalid plan file selection")
            for value in values:
                selected_path(value)
        require(set(row["regression_files"]) < set(row["files"]), "missing distinct fix or regression paths")
    return cases


def replay(plan, advisory, private_root, reviewed=False):
    require(reviewed is True, "explicit confirmation of the entire reviewed plan is required")
    cases = load_plan(plan)
    results = []
    for row in cases:
        try:
            result = archive_candidate(Path(row["checkout"]), row["repository"], row["base"], row["fixed"],
                                       row["files"], row["regression_files"], row["cve"],
                                       advisory, private_root, reviewed)
        except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as exc:
            result = {"status": "blocked", "reason": type(exc).__name__}
        results.append({"cve": row["cve"], "repository": row["repository"], **result})
    return results


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--plan", required=True, type=Path)
    p.add_argument("--advisory", required=True, type=Path)
    p.add_argument("--private-root", required=True, type=Path)
    p.add_argument("--confirm-reviewed", action="store_true")
    a = p.parse_args()
    try:
        results = replay(a.plan, a.advisory, a.private_root, a.confirm_reviewed)
    except (ValueError, KeyError, TypeError, OSError) as exc:
        p.exit(1, f"Private plan unavailable: {exc}\n")
    print(json.dumps(results, indent=2))
    if any(row["status"] == "blocked" for row in results):
        p.exit(1, "One or more cases blocked; no blocked case is treated as a pass.\n")


if __name__ == "__main__":
    main()
