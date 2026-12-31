"""Create a private, applicable Git patch from an explicitly reviewed local fix."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

REPOSITORIES = ("Overhauled", "YuKKi-OS", "Stovecoil", "smokepack")
MAX_FILES = 16
MAX_BLOB = 128 * 1024
MAX_PATCH = 512 * 1024
COMMIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
OBJECT_ID_LENGTHS = {"sha1": 40, "sha256": 64}
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
PATH = re.compile(r"[A-Za-z0-9_./-]{1,240}")
EXTENSIONS = {".rs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx",
              ".py", ".go", ".java", ".js", ".mjs", ".ts", ".toml", ".lock", ".json"}
SPECIAL = {"CMakeLists.txt", "Makefile"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def git(root, *args, index=None, stdin=None, limit=MAX_PATCH):
    # Do not inherit alternate Git config, index, worktree or executable settings.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_NO_REPLACE_OBJECTS="1", GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0")
    if index is not None:
        env["GIT_INDEX_FILE"] = str(index)
    command = ["git", "--literal-pathspecs", "-c", "core.fsmonitor=false",
               "-c", f"core.hooksPath={os.devnull}", "-C", str(root), *args]
    try:
        proc = subprocess.run(command, input=stdin, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=env, timeout=30, check=False)
    except subprocess.TimeoutExpired as exc:
        raise ValueError("local Git operation exceeded its time limit") from exc
    require(proc.returncode == 0, "local Git operation failed; check repository, revisions and paths")
    require(len(proc.stdout) <= limit, "Git output exceeds the patch size limit")
    return proc.stdout


def selected_path(value):
    require(isinstance(value, str) and PATH.fullmatch(value), "invalid relative file path")
    parts = value.split("/")
    require(all(p and not p.startswith(".") for p in parts), "hidden, absolute or traversal path")
    path = PurePosixPath(value)
    require(path.suffix in EXTENSIONS or path.name in SPECIAL, "unsupported source or manifest file")
    return value


def object_format(root):
    value = git(root, "rev-parse", "--show-object-format", limit=128).decode().strip()
    require(value in OBJECT_ID_LENGTHS, "unsupported repository Git object format")
    return value


def exact_commit(root, value):
    require(isinstance(value, str) and COMMIT.fullmatch(value), "expected a full SHA-1 or SHA-256 Git commit ID")
    require(len(value) == OBJECT_ID_LENGTHS[object_format(root)], "commit ID length does not match Git object format")
    actual = git(root, "rev-parse", "--verify", value + "^{commit}", limit=128).decode().strip()
    require(actual == value, "commit ID did not resolve exactly")
    return actual


def repository(root, name):
    require(name in REPOSITORIES, "repository is outside the configured owner scope")
    top = Path(git(root, "rev-parse", "--show-toplevel", limit=4096).decode().strip()).resolve()
    require(top == root, "checkout must be the repository root")
    urls = git(root, "config", "--local", "--get-all", "remote.origin.url", limit=4096).decode().splitlines()
    expected = {
        f"https://github.com/rakshas-oss/{name}",
        f"https://github.com/rakshas-oss/{name}.git",
        f"git@github.com:rakshas-oss/{name}.git",
        f"ssh://git@github.com/rakshas-oss/{name}.git",
    }
    require(len(urls) == 1 and urls[0] in expected, "origin is not the selected Rakshas-OSS repository")
    return f"rakshas-oss/{name}"


def entry(root, commit, path):
    raw = git(root, "ls-tree", "-z", commit, "--", path, limit=1024)
    if not raw:
        return None
    records = raw.rstrip(b"\0").split(b"\0")
    require(len(records) == 1, "expected one exact file")
    info, filename = records[0].split(b"\t", 1)
    mode, kind, oid = info.decode("ascii").split(" ")
    require(filename.decode("ascii") == path and kind == "blob" and mode in ("100644", "100755"),
            "only regular tracked files are supported")
    size = int(git(root, "cat-file", "-s", oid, limit=128))
    require(0 <= size <= MAX_BLOB, "source file size exceeds limit")
    data = git(root, "cat-file", "blob", oid, limit=MAX_BLOB)
    require(len(data) == size and b"\0" not in data, "binary source file")
    try:
        data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("only UTF-8 text changes are supported") from exc
    return mode, oid, hashlib.sha256(data).hexdigest()


def build(checkout, name, base, fixed, files, cve, output, reviewed=False, archive=None):
    require(reviewed is True, "explicit confirmation of authorization and reviewed fixed reference is required")
    require(isinstance(cve, str) and CVE.fullmatch(cve), "expected canonical CVE identifier")
    require(1 <= len(files) <= MAX_FILES and len(set(files)) == len(files), "select 1–16 unique source paths")
    files = sorted(selected_path(path) for path in files)
    root = checkout.resolve(strict=True)
    require(root.is_dir(), "checkout must be a directory")
    owner = repository(root, name)
    base, fixed = exact_commit(root, base), exact_commit(root, fixed)
    require(base != fixed, "fixed revision must differ from base")
    require(git(root, "rev-parse", "--verify", "HEAD", limit=128).decode().strip() == base,
            "checkout HEAD must match the exact base commit")
    git(root, "merge-base", "--is-ancestor", base, fixed, limit=128)
    dest = output.resolve()
    generator = Path(__file__).resolve().parents[1]
    require(not dest.is_relative_to(root) and not dest.is_relative_to(generator),
            "write production candidates outside both tracked source directories")
    require(not output.exists() and not output.is_symlink(), "output must be a new directory")
    changes = []
    for path in files:
        before, after = entry(root, base, path), entry(root, fixed, path)
        require(after is not None, "deletions are not supported by this patch exporter")
        require(before is not None or after[0] == "100644", "new executable files are not supported")
        require(before is None or before[0] == after[0], "file mode changes are not supported")
        require(before is None or before[1] != after[1], "selected file has no content change")
        changes.append({"path": path, "base_sha256": before[2] if before else None,
                        "fixed_sha256": after[2], "fixed_git_blob": after[1]})
    patch = git(root, "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames",
                "--full-index", "--src-prefix=a/", "--dst-prefix=b/", "--text", base, fixed, "--", *files)
    require(patch.startswith(b"diff --git ") and b"\0" not in patch, "expected a nonempty text diff")
    with tempfile.TemporaryDirectory(prefix="smokepack-index-") as workspace:
        index = Path(workspace) / "index"
        # Only an isolated index is populated; neither the actual index nor worktree changes.
        git(root, "read-tree", base, index=index, limit=128)
        git(root, "apply", "--check", "--cached", "--whitespace=nowarn", "-", index=index, stdin=patch, limit=128)
    advisory = {"status": "not-provided"}
    if archive is not None:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        from tools.guidance import remediation
        context = remediation(archive, cve)
        advisory = {
            "status": "verified-local-archive",
            "snapshot_date": context["snapshot_date"],
            "kev_status": context["kev_status"],
            "sampled_publisher_references": context["sampled_publisher_references"],
            "official_references": context["official_references"],
            "applicability": "unknown; verify against current vendor guidance",
        }
    digest = hashlib.sha256(patch).hexdigest()
    report = {
        "schema": 1, "repository": owner, "git_object_format": object_format(root),
        "base_commit": base, "reviewed_fixed_commit": fixed,
        "cve": cve, "cve_applicability": "operator asserted; not independently determined",
        "scope": "selected reviewed source changes for an authorized local repository",
        "reviewed_reference_confirmed_by_operator": True, "patch_sha256": digest,
        "advisory_context": advisory,
        "files": changes, "patch_apply_check": "passed against isolated index at exact base",
        "build_tests": "not-run", "staging_validation": "not-run", "security_review": "not-verified",
        "production_approved": False, "production_deployed": False,
    }
    encoded = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    readme = (
        "# Production remediation candidate\n\n"
        f"Repository: {owner}\n\nCVE: {cve} (operator-associated; applicability unverified)\n\n"
        f"Exact base: `{base}`\n\nReviewed fixed revision: `{fixed}`\n\n"
        "The Git patch was generated from the selected reviewed changes and passed a clean-application check "
        "against an isolated index at the exact base. No checkout was modified and no code was executed.\n\n"
        "## Evidence\n\n- [Candidate Git patch](candidate.patch)\n- [Change record](review.json)\n"
        "- [SHA-256 manifest](manifest.json)\n\n"
        "## Before using this candidate\n\n"
        "1. Confirm the current vendor advisory, applicability, fixed reference authenticity, and completeness of all selected changes.\n"
        "2. Have an authorized maintainer independently review the diff and its dependency impact.\n"
        "3. In a separate staging checkout at the exact base, independently check the patch, apply through normal change control, "
        "build and run existing security and regression checks without weakening them.\n"
        "4. Obtain release authorization; plan monitoring, rollback, and acceptance checks before deployment.\n\n"
        "**Not approved or deployed.** Keep this package private; reviewed diffs can contain confidential source. "
        "An application check is not a build, security test or proof of remediation.\n"
    ).encode()
    contents = {"candidate.patch": patch, "review.json": encoded, "README.md": readme}
    manifest = {file: hashlib.sha256(data).hexdigest() for file, data in contents.items()}
    contents["manifest.json"] = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
    dest.mkdir(parents=True, exist_ok=False, mode=0o700)
    for file, data in contents.items():
        with (dest / file).open("xb") as handle:
            handle.write(data)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", type=Path, required=True, help="Authorized local repository root")
    parser.add_argument("--repository", choices=REPOSITORIES, required=True)
    parser.add_argument("--base", required=True, help="Exact current HEAD commit ID")
    parser.add_argument("--fixed", required=True, help="Exact reviewed descendant fix commit ID")
    parser.add_argument("--file", dest="files", action="append", required=True, help="Explicit relative source path")
    parser.add_argument("--cve", required=True, help="Operator-associated public CVE identifier")
    parser.add_argument("--archive", type=Path, help="Optional compatible local Smokepack archive for verified advisory context")
    parser.add_argument("--output", type=Path, required=True, help="New private output directory outside both repositories")
    parser.add_argument("--confirm-reviewed", action="store_true", help="Confirm authority and review of the fixed reference")
    args = parser.parse_args()
    try:
        result = build(args.checkout, args.repository, args.base, args.fixed, args.files, args.cve, args.output,
                       args.confirm_reviewed, args.archive)
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"Production patch unavailable: {exc}\n")
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
