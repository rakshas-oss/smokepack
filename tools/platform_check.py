"""Produce a bounded, platform-specific synthetic execution attestation."""
import argparse
import json
import platform
from pathlib import Path

from package_fixtures import package

RUNNERS = {"ubuntu-latest": "Linux", "windows-latest": "Windows", "macos-latest": "Darwin"}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("bundle", type=Path)
    p.add_argument("compiled", type=Path)
    p.add_argument("out", type=Path)
    p.add_argument("--runner", choices=RUNNERS, required=True)
    p.add_argument("--workflow-run", required=True)
    a = p.parse_args()
    if platform.system() != RUNNERS[a.runner]:
        raise ValueError("runner operating system mismatch")
    # Verify all execution rows and reconstruct the reviewed bytecode.
    package(a.bundle, a.compiled, None, a.out, "skipped", a.workflow_run)
    report = json.loads((a.out / "completion.json").read_text())
    host = json.loads((a.out / "execution-report.json").read_text())
    result = {"schema": 1, "runner": a.runner, "system": platform.system(),
              "scope": "Synthetic host-WASM execution only",
              "result": "passed", "source_manifest_sha256": report["source_manifest_sha256"],
              "fixture_count": report["fixture_count"], "vector_count": report["vector_count"],
              "baseline_passed": report["baseline_passed"], "workaround_passed": report["workaround_passed"],
              "node_version": host["execution"]["version"],
              "fixture_artifacts": {f["fixture_id"]: f["artifacts"] for f in report["fixtures"]}}
    (a.out / "platform-report.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
