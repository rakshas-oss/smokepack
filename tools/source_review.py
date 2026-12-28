"""Bounded, local-only source comparison for a CVE remediation review.

A reviewer selects exact relative source paths and optionally supplies a trusted
fixed-source reference. Text is never executed or sent to a network service.
"""
import difflib
import hashlib
import re
from pathlib import Path, PurePosixPath

MAX_FILES = 16
MAX_FILE_BYTES = 128 * 1024
MAX_LINES = 4096
MAX_HUNKS = 64
MAX_MENTIONS = 64
SOURCE_EXTENSIONS = {
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".rs",
    ".py", ".go", ".java", ".kt", ".cs", ".js", ".ts", ".tsx", ".jsx",
    ".rb", ".swift", ".php", ".m", ".mm", ".zig", ".lua", ".sh",
    ".toml", ".json", ".yaml", ".yml", ".xml", ".cmake", ".txt", ".md",
}


def safe_path(root, name):
    """Accept only explicit portable relative paths under a local root."""
    if (not re.fullmatch(r"[A-Za-z0-9_./+-]{1,240}", name)
            or any(part in ("", ".", "..") for part in name.split("/"))):
        raise ValueError("source path must be a normal relative path")
    relative = PurePosixPath(name)
    if relative.suffix.lower() not in SOURCE_EXTENSIONS and relative.name != "Makefile":
        raise ValueError("unsupported source extension")
    if not root.is_dir() or root.is_symlink():
        raise ValueError("source root must be a local directory, not a symlink")
    path = root
    for part in relative.parts:
        path = path / part
        if path.is_symlink():
            raise ValueError("symlink in selected source path")
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("source path escapes root")
    return path


def read_source(root, name, allow_missing=False):
    path = safe_path(root, name)
    if allow_missing and not path.exists():
        return None
    if not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError("source file missing, nonregular or too large")
    with path.open("rb") as stream:
        data = stream.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES or b"\0" in data:
        raise ValueError("source byte limit or binary content")
    try:
        lines = data.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise ValueError("selected source must be UTF-8 text") from exc
    if len(lines) > MAX_LINES:
        raise ValueError("source line limit")
    return data, lines


def describe(source, cve):
    if source is None:
        return None
    data, lines = source
    exact = re.compile(r"(?<![A-Za-z0-9-])" + re.escape(cve) + r"(?![A-Za-z0-9-])")
    mentions = [i for i, line in enumerate(lines, 1) if exact.search(line)]
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data), "lines": len(lines),
        "literal_cve_mentions": len(mentions),
        "mention_lines": mentions[:MAX_MENTIONS],
        "mention_lines_truncated": len(mentions) > MAX_MENTIONS,
    }


def line_changes(local, reference):
    """Describe changed ranges, without printing source snippets or commands."""
    left = local[1] if local else []
    right = reference[1] if reference else []
    # autojunk limits work on repeated lines; file/line counts independently cap input.
    matcher = difflib.SequenceMatcher(None, left, right, autojunk=True)
    changes = []
    added = removed = 0
    for kind, a, b, c, d in matcher.get_opcodes():
        if kind == "equal":
            continue
        removed += b - a
        added += d - c
        changes.append({
            "kind": kind,
            "local_start": a + 1 if b > a else None,
            "local_end": b if b > a else None,
            "reference_start": c + 1 if d > c else None,
            "reference_end": d if d > c else None,
        })
    return {"added_lines_in_reference": added, "removed_lines_from_local": removed,
            "changed_ranges": changes[:MAX_HUNKS], "total_changed_ranges": len(changes),
            "changed_ranges_truncated": len(changes) > MAX_HUNKS}


def review(guidance, source_root, files, reference_root=None, capture=None):
    if not 1 <= len(files) <= MAX_FILES or len(set(files)) != len(files):
        raise ValueError("select 1–16 unique files explicitly")
    if not source_root.is_dir() or source_root.is_symlink():
        raise ValueError("invalid source root")
    if reference_root is not None:
        if (not reference_root.is_dir() or reference_root.is_symlink()
                or source_root.resolve() == reference_root.resolve()):
            raise ValueError("choose a separate local reference root")
    output = []
    for i, name in enumerate(files, 1):
        local = read_source(source_root, name)
        fixed = read_source(reference_root, name, allow_missing=True) if reference_root is not None else None
        result = {"path": name, "local": describe(local, guidance["cve"])}
        if reference_root is not None:
            result["reference"] = describe(fixed, guidance["cve"])
            if fixed is None:
                result["comparison"] = "reference-file-missing"
            else:
                result["comparison"] = "identical-bytes" if local[0] == fixed[0] else "different-bytes"
                result["line_changes"] = line_changes(local, fixed)
        else:
            result["comparison"] = "reference-not-provided"
        if capture is not None:
            # Only explicitly authorized callers opt into capturing source text in memory.
            capture[f"F{i:02}"] = {"local": local[0].decode("utf-8"),
                                   "reference": fixed[0].decode("utf-8") if fixed else None}
        output.append(result)
    return {
        "mode": "local CVE source review",
        "advisory_context": guidance,
        "source_files": output,
        "reference_authentication": "not performed; operator must verify the vendor source and version",
        "applicability": "unknown; selected paths and byte/line differences do not prove vulnerability or remediation",
        "review_checklist": [
            "Confirm the affected and fixed versions and relevant paths in the current vendor advisory.",
            "Verify the provenance of the reference source separately; do not treat a user-selected reference as authenticated.",
            "Review the reported source ranges in an authorized local editor and assess whether vendor-supported defensive changes are present.",
            "Account for dependencies, generated code, build options and downstream modifications before drawing conclusions.",
            "Validate any approved change in isolated staging, using appropriate regression and service-health checks.",
        ],
        "limits": {"max_files": MAX_FILES, "max_bytes_per_file": MAX_FILE_BYTES,
                   "max_lines_per_file": MAX_LINES, "max_reported_ranges_per_file": MAX_HUNKS},
        "scope": "Read-only local comparison phase; no target scanning, code execution, exploit synthesis or patch application. Any explicitly opted-in model review is separate.",
    }
