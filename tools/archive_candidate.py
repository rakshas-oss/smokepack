"""Archive a CVE-linked, reviewed source patch and designated regression changes privately.

No advisory-driven executable input, source downloading, code execution, or deployment.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import kev_ledger as kev
from tools.cve_index import build_index
from tools.guidance import verified_source, read_file
from tools.production_patch import (REPOSITORIES, MAX_PATCH, build, require,
                                    selected_path, CVE)

MAX_METADATA = 256 * 1024
PACKAGE_FILES = {"candidate.patch", "review.json", "README.md", "case.json"}


def private_directory(path, checkout, advisory):
    """Reject source/public Git trees and symlinked paths, even on reruns."""
    path = path.absolute()
    require(all(not p.is_symlink() for p in (path, *path.parents)),
            "private archive must not use symlinks")
    root = path.resolve()
    generator = Path(__file__).resolve().parents[1]
    require(not any(root.is_relative_to(p) for p in (checkout, generator, advisory)),
            "private archive must be outside the source and advisory directories")
    require(not any((p / ".git").exists() or (p / ".git").is_symlink()
                    for p in (root, *root.parents)),
            "private archive must not reside in a Git worktree")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    require(root.is_dir(), "private archive root must be a directory")
    if os.name == "posix":
        stat = root.stat()
        require(stat.st_uid == os.getuid() and stat.st_mode & 0o077 == 0,
                "private archive must be owned by the operator and mode 0700")
    return root


def file_bytes(root, name):
    path = root / name
    limit = MAX_PATCH if name == "candidate.patch" else MAX_METADATA
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= limit,
            "invalid private archive file: " + name)
    return path.read_bytes()


def verify_case(root, identity, candidate):
    """Revalidate every byte and compare the actual patch to the fresh export."""
    require(root.is_dir() and not root.is_symlink(), "invalid existing case directory")
    require({p.name for p in root.iterdir()} == PACKAGE_FILES | {"manifest.json"},
            "unexpected files in existing case")
    manifest = json.loads(file_bytes(root, "manifest.json"))
    require(isinstance(manifest, dict) and set(manifest) == PACKAGE_FILES, "case manifest files")
    for name, digest in manifest.items():
        require(kev.DIGEST.fullmatch(digest) and kev.sha(file_bytes(root, name)) == digest,
                "case integrity mismatch")
    case = json.loads(file_bytes(root, "case.json"))
    review = json.loads(file_bytes(root, "review.json"))
    require(case["identity"] == identity and
            review["patch_sha256"] == identity["patch_sha256"] and
            review["repository"] == identity["repository"] and
            review["cve"] == identity["cve"] and
            review["base_commit"] == identity["base_commit"] and
            review["reviewed_fixed_commit"] == identity["fixed_commit"] and
            review["production_approved"] is False and review["production_deployed"] is False,
            "existing case identity mismatch")
    require(file_bytes(root, "candidate.patch") == file_bytes(candidate, "candidate.patch"),
            "existing case patch differs from reviewed revision")
    return case


def archive_candidate(checkout, repository, base, fixed, files, regression_files,
                      cve, advisory, private_root, reviewed=False):
    require(reviewed is True, "explicit maintainer review confirmation is required")
    require(CVE.fullmatch(cve), "expected canonical CVE identifier")
    require(regression_files and len(set(regression_files)) == len(regression_files),
            "designate unique changed regression source paths")
    regression_files = sorted(selected_path(p) for p in regression_files)
    require(set(regression_files) < set(files),
            "include distinct reviewed fix files and regression files in --file")
    checkout, advisory = checkout.resolve(strict=True), advisory.resolve(strict=True)
    report, ledger, _ = verified_source(advisory)
    manifest_digest = kev.sha(read_file(advisory, "manifest.json"))
    index = build_index(report, ledger, manifest_digest)
    require(cve in index["cases"], "CVE not present in the verified advisory snapshot")
    root = private_directory(private_root, checkout, advisory)

    with tempfile.TemporaryDirectory(prefix=".case-", dir=root) as staging:
        candidate = Path(staging) / "candidate"
        review = build(checkout, repository, base, fixed, files, cve, candidate,
                       reviewed, advisory)
        identity = {"repository": review["repository"], "cve": cve, "base_commit": base,
                    "fixed_commit": fixed, "patch_sha256": review["patch_sha256"],
                    "regression_files": regression_files}
        case_id = kev.sha(kev.encode(identity))
        # One immutable case per CVE/repository/exact reviewed patch and regression set.
        parent = root / cve / repository
        require(not any(p.is_symlink() for p in (parent, parent.parent)), "symlinked case path")
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        dest = parent / case_id
        if dest.exists() or dest.is_symlink():
            verify_case(dest, identity, candidate)
            return {"status": "already-archived", "case_id": case_id, "path": str(dest)}
        case = {
            "schema": 1, "identity": identity,
            "advisory_snapshot": {"date": report["date"], "generator_revision": report["revision"],
                                  "manifest_sha256": manifest_digest,
                                  "observation": index["cases"][cve]},
            "source_patch_status": "reviewed-reference-exported",
            "regression_status": "changed-files-present; execution-not-verified",
            "applicability": "operator-associated; independent review required",
            "build_tests": "not-run", "staging_validation": "not-run",
            "production_approved": False, "production_deployed": False,
        }
        (candidate / "case.json").write_bytes(kev.encode(case))
        with (candidate / "README.md").open("ab") as handle:
            handle.write(("\n## CVE-specific regression evidence\n\n"
                          "See case.json for archived advisory observations and the exact reviewed "
                          "regression file paths. Changes are present, but regression execution, "
                          "build validation and CVE applicability remain unverified.\n").encode())
        manifest = {name: hashlib.sha256(file_bytes(candidate, name)).hexdigest()
                    for name in sorted(PACKAGE_FILES)}
        (candidate / "manifest.json").write_bytes(kev.encode(manifest))
        verify_case(candidate, identity, candidate)
        # Rename a complete staged directory. A concurrent successful writer wins;
        # never overwrite a nonempty existing case, and always recheck its integrity.
        try:
            candidate.rename(dest)
        except OSError:
            if not dest.exists():
                raise
            verify_case(dest, identity, candidate)
            return {"status": "already-archived", "case_id": case_id, "path": str(dest)}
        return {"status": "archived", "case_id": case_id, "path": str(dest)}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--checkout", required=True, type=Path)
    p.add_argument("--repository", required=True, choices=REPOSITORIES)
    p.add_argument("--base", required=True)
    p.add_argument("--fixed", required=True)
    p.add_argument("--cve", required=True)
    p.add_argument("--file", action="append", required=True, dest="files")
    p.add_argument("--regression-file", action="append", required=True, dest="regression_files")
    p.add_argument("--advisory", required=True, type=Path, help="Verified source bundle or completed fixture archive")
    p.add_argument("--private-root", required=True, type=Path, help="Owner-only archive outside all Git worktrees")
    p.add_argument("--confirm-reviewed", action="store_true")
    a = p.parse_args()
    try:
        result = archive_candidate(a.checkout, a.repository, a.base, a.fixed, a.files,
                                   a.regression_files, a.cve, a.advisory, a.private_root,
                                   a.confirm_reviewed)
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as exc:
        p.exit(1, f"Private case unavailable: {exc}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
