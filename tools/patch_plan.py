"""Prepare an unsigned, single-asset remediation proposal for independent review."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import time


def require(ok):
    if not ok:
        raise ValueError("invalid input, stale evidence or unapproved scope")


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def read(path, limit):
    require(path.is_file() and not path.is_symlink())
    with path.open("rb") as f:
        data = f.read(limit + 1)
    require(0 < len(data) <= limit)
    return data


def token(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value)


def check_deb(m):
    kernel = m["schema"] == "smokepack.kernel.v1"
    extra = {"running", "release"} if kernel else set()
    require(set(m) == extra | set("schema target asset advisory package architecture installed version sha256 issued_at expires_at".split()))
    if kernel:
        for field in ("running", "release"):
            require(re.fullmatch(r"[0-9][a-z0-9.+-]{1,110}", m[field]))
        require(m["running"] != m["release"] and m["package"] == "linux-image-" + m["release"])
    else:
        require(m["schema"] == "smokepack.deb.v1" and not m["package"].startswith("linux-image"))
    require(token(m["target"]) and token(m["asset"]))
    require(re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", m["advisory"]))
    require(re.fullmatch(r"[a-z0-9][a-z0-9+.-]{1,127}", m["package"]))
    require(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", m["architecture"]))
    for key in ("installed", "version"):
        require(re.fullmatch(r"[0-9][a-zA-Z0-9.+:~-]{0,127}", m[key]))
    require(m["installed"] != m["version"] and re.fullmatch("[a-f0-9]{64}", m["sha256"]))
    require(type(m["issued_at"]) is int and type(m["expires_at"]) is int)
    require(0 < m["expires_at"] - m["issued_at"] <= 3600)


def match(snapshot, target, asset, cve, now):
    require(snapshot["schema"] == "stovecoil.alerts.v1" and snapshot["ok"] is True)
    require(type(snapshot["generated"]) is int and 0 <= now - snapshot["generated"] < 86400)
    rows = snapshot["rows"]
    require(isinstance(rows, list) and type(snapshot["total"]) is int and
            len(rows) == min(100, snapshot["total"]))
    require(token(target) and token(asset) and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", cve))
    hits = [r for r in rows if (r["target"], r["asset"], r["cve"]) == (target, asset, cve)]
    require(len(hits) == 1)
    return hits[0]["priority"]


def proposal(args, now):
    snapshot = json.loads(read(args.alerts, 262144), object_pairs_hook=unique)
    priority = match(snapshot, args.target, args.asset, args.cve, now)
    common = dict(target=args.target, advisory=args.cve, issued_at=now,
                  expires_at=min(now + 3600, snapshot["generated"] + 86400))
    if args.kind in ("deb", "kernel"):
        require(args.artifact.is_file() and not args.artifact.is_symlink())
        digest = hashlib.sha256()
        with args.artifact.open("rb") as f:
            require(0 < os.fstat(f.fileno()).st_size <= 512 * 1024**2)
            for _ in range(513):
                block = f.read(1024**2)
                if not block:
                    break
                digest.update(block)
            else:
                raise ValueError("oversize package")
        m = dict(common, schema="smokepack.deb.v1", asset=args.asset, package=args.package,
                 architecture=args.architecture, installed=args.installed, version=args.version,
                 sha256=digest.hexdigest())
        if args.kind == "kernel":
            m.update(schema="smokepack.kernel.v1", running=args.running, release=args.release)
        check_deb(m)
    else:
        base, new = (read(p, 1048576) for p in (args.baseline, args.artifact))
        require(token(args.component) and 0 < args.generation < 2**64 and base != new)
        require(all(b.startswith(b"\0asm\x01\0\0\0") for b in (base, new)))
        m = dict(common, schema=1, component=args.component, generation=args.generation,
                 base_sha256=list(hashlib.sha256(base).digest()),
                 replacement_sha256=list(hashlib.sha256(new).digest()))
    return m, dict(asset=args.asset, priority=priority, omitted=snapshot["total"] - len(snapshot["rows"]),
                   deployment_authorized=False)


def main():
    from guidance import remediation, analyze
    from tools.llm_providers import PROVIDERS, ReviewUnavailable
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("alerts", "archive", "artifact", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("target", "asset", "cve"):
        parser.add_argument("--" + name, required=True)
    llm_mode = parser.add_mutually_exclusive_group()
    llm_mode.add_argument("--llm", choices=["metadata"], help="Opt into model-assisted advisory review")
    llm_mode.add_argument("--openai", action="store_true", help="Legacy alias for --llm metadata --provider openai")
    parser.add_argument("--provider", choices=PROVIDERS)
    parser.add_argument("--model")
    parser.add_argument("--base-url")
    sub = parser.add_subparsers(dest="kind", required=True)
    deb = sub.add_parser("deb")
    for name in ("package", "architecture", "installed", "version"):
        deb.add_argument("--" + name, required=True)
    kernel = sub.add_parser("kernel")
    for name in ("architecture", "installed", "version", "running", "release"):
        kernel.add_argument("--" + name, required=True)
    wasm = sub.add_parser("wasm")
    wasm.add_argument("--baseline", type=Path, required=True)
    wasm.add_argument("--component", required=True)
    wasm.add_argument("--generation", type=int, required=True)
    args = parser.parse_args()
    if args.openai and args.provider not in (None, "openai"):
        parser.error("--openai conflicts with a non-OpenAI provider")
    if not (args.llm or args.openai) and any(
            value is not None for value in (args.provider, args.model, args.base_url)):
        parser.error("--provider, --model and --base-url require --llm metadata")
    if args.kind == "kernel":
        args.package = "linux-image-" + args.release
    manifest, report = proposal(args, int(time.time()))
    evidence = remediation(args.archive, args.cve)
    require(evidence["publisher_record"] or evidence["sampled_publisher_references"])
    report["evidence"] = evidence
    report["review_queue"] = "expedited" if evidence["kev_status"] == "listed" else "standard"
    report["proposed_action"] = {
        "kernel": "Stage a parallel vendor image, verify boot entries, then schedule a canary reboot.",
        "deb": "Test the pinned vendor upgrade and check dependent services.",
        "wasm": "Compile and smoke-test the signed guest before authenticated handoff.",
    }[args.kind]
    if args.llm or args.openai:
        try:
            report["guidance"] = analyze(evidence, "metadata", args.model,
                                         provider="openai" if args.openai else args.provider,
                                         base_url=args.base_url)
        except ReviewUnavailable as exc:
            parser.exit(1, f"LLM review unavailable; no proposal written: {exc}\n")
    args.output.mkdir(mode=0o700)
    for name, data in (("review", report), ("manifest", manifest)):
        (args.output / (name + ".json")).write_text(json.dumps(data, sort_keys=True), encoding="ascii")


if __name__ == "__main__":
    main()
