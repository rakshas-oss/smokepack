"""Package already-verified synthetic fixtures, never executing downloaded modules."""
import argparse
import hashlib
import json
from pathlib import Path
from datetime import date

from compile_fixtures import SOURCE, module, tensor
import kev_ledger as kev
from fixture_catalog import DOMAIN, DOMAINS, names_for
from readable_reports import package_readme, fixture_readme
from cve_index import FILENAME as CVE_INDEX, build_index, index_bytes
from synthetic_release_proposal import proposal_bytes

MAX_JSON = 256 * 1024


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load(path):
    if not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_JSON:
        raise ValueError(f"invalid evidence file: {path.name}")
    return json.loads(path.read_bytes())


def need(condition, message):
    if not condition:
        raise ValueError(message)


def encoded(data):
    return (json.dumps(data, indent=2, sort_keys=True) + "\n").encode()


def package(bundle, compiled, native, output, native_status, workflow_run, platform_status="not-run", platform_dir=None,
            ecosystem_status="not-run", ecosystem_report=None):
    need(native_status in ("pending", "passed", "failed", "cancelled", "abandoned", "skipped"), "unknown native status")
    need(platform_status in ("not-run", "passed", "failed", "cancelled", "abandoned", "skipped"), "unknown platform status")
    need(ecosystem_status in ("not-run", "passed", "failed", "cancelled", "abandoned", "skipped"), "unknown ecosystem status")
    source = load(bundle / "report.json")
    if source["schema"] == 2:
        import smokepack
        smokepack.verify(bundle, source["revision"])
    names = names_for(source)
    manifest = load(bundle / "manifest.json")
    compile_report = load(compiled / "compile-report.json")
    host = load(compiled / "execution-report.json")
    digest = sha((bundle / "manifest.json").read_bytes())
    for report in (compile_report, host):
        need(report["fixture_date"] == source["date"] and report["generator_revision"] == source["revision"]
             and report["archive_manifest_sha256"] == digest, "report identity mismatch")
        need([f["fixture_id"] for f in report["fixtures"]] == names, "unexpected fixture IDs")
    need(host["execution"]["result"] == "passed" and host["execution"]["runtime"] == "Node.js WebAssembly", "host execution incomplete")
    if native_status == "passed":
        need(native is not None, "native report required")
        shf = load(native)
        need(shf["schema"] == 2 and shf["result"] == "passed" and shf["runtime"] == "YuKKi-OS Security Hypercompiler Fabric"
             and shf["runtime_release"] == "v6.35.0"
             and shf["runtime_revision"] == "e30c0b63aebea0c782053c044f8169d0281fc757"
             and shf["fixture_date"] == source["date"] and shf["archive_manifest_sha256"] == digest,
             "native identity mismatch")
        need([f["fixture_id"] for f in shf["fixtures"]] == names, "native fixture set mismatch")
    else:
        need(native is None, "unexpected native evidence")
        shf = None
    files = {}
    details = []
    for i, name in enumerate(names):
        archived = bundle / "fixtures" / name
        c, h = compile_report["fixtures"][i], host["fixtures"][i]
        for variant, original in zip(("baseline", "workaround"), SOURCE[name]):
            filename = f"{variant}.py.txt"
            data = (archived / filename).read_bytes()
            need(data.decode() == original and sha(data) == manifest[f"fixtures/{name}/{filename}"], "source mismatch")
            binary = (compiled / f"{name}-{variant}.wasm").read_bytes()
            # Reconstruct trusted toy bytecode without executing artifact-supplied code.
            need(binary == module(original), "compiled module mismatch")
            meta = {"file": f"{name}-{variant}.wasm", "source_sha256": sha(data),
                    "wasm_sha256": sha(binary), "wasm_bytes": len(binary)}
            need(c["compiled"][variant] == meta and h["compiled"][variant] == meta, "compiled metadata mismatch")
            files[f"{name}/{filename}"] = data
            files[f"{name}/{variant}.wasm"] = binary
        for filename in ("candidate.diff", "vectors.json"):
            data = (archived / filename).read_bytes()
            need(sha(data) == manifest[f"fixtures/{name}/{filename}"], "fixture input mismatch")
            files[f"{name}/{filename}"] = data
        vectors = load(archived / "vectors.json")
        need(len(vectors) == len(h["vectors"]) == len(c["vectors"]), "vector count mismatch")
        baseline_pass = 0
        for j, v in enumerate(vectors):
            expected_row = {"vector_id": f"{name}-{j+1:02}", "args": v["args"],
                            "tensor_i64": tensor(name, v["args"]), "expected": v["expected"],
                            "archived_baseline": v["baseline"], "archived_workaround": v["workaround"]}
            need(c["vectors"][j] == expected_row, "compiler vector mismatch")
            actual = dict(expected_row, baseline_actual=v["baseline"], workaround_actual=v["expected"])
            need(h["vectors"][j] == actual and v["workaround"] is v["expected"], "host evidence mismatch")
            baseline_pass += v["baseline"] is v["expected"]
            if shf:
                row = shf["fixtures"][i]["vectors"][j]
                need(row == {"vector_id": expected_row["vector_id"], "args": v["args"], "expected": v["expected"],
                             "baseline_actual": v["baseline"], "workaround_actual": v["expected"]}, "native vector mismatch")
        need(0 <= baseline_pass < len(vectors) and h["baseline_passed"] == baseline_pass
             and h["workaround_passed"] == len(vectors), "test counts")
        if shf:
            result = shf["fixtures"][i]
            proposal = proposal_bytes(compiled, name)
            need(result["smokepack_proposal_sha256"] == sha(proposal), "SHF proposal digest mismatch")
            files[f"{name}/shf-proposal.json"] = proposal
            need(result["artifact_identity"] == c["compiled"] and result["baseline_passed"] == baseline_pass
                 and result["workaround_passed"] == result["vector_count"] == len(vectors)
                 and result["failed_probe_preserved_baseline"] is True and result["signed_activation"] is True
                 and result["replay_rejected"] is True and result["active_generation"] == 2, "native activation checks")
            need(result["reopen_verified"] is True and result["signed_restoration_verified"] is True
                 and result["restoration_generation"] == 3, "native restoration checks")
        details.append({"fixture_id": name, "domain": DOMAIN[name], "baseline_passed": baseline_pass,
                        "workaround_passed": len(vectors), "vectors": len(vectors), "artifacts": c["compiled"]})
    files["compile-report.json"] = encoded(compile_report)
    files["execution-report.json"] = encoded(host)
    files["source-report.json"] = (bundle / "report.json").read_bytes()
    files["source-manifest.json"] = (bundle / "manifest.json").read_bytes()
    if shf:
        files["shf-execution-report.json"] = encoded(shf)
    total = sum(f["vectors"] for f in details)
    baseline = sum(f["baseline_passed"] for f in details)
    need(host["execution"]["fixture_count"] == len(names) and host["execution"]["vector_count"] == total
         and host["execution"]["baseline_passed"] == baseline and host["execution"]["workaround_passed"] == total,
         "aggregate host counts")
    completion = {
        "schema": 1, "date": source["date"], "scope": "synthetic-fixture-only",
        "fixture_production_status": "completed", "host_wasm_status": "passed",
        "native_shf_status": native_status, "production_deployed": False,
        "source_status": source["source_status"], "generator_revision": source["revision"],
        "source_manifest_sha256": digest, "workflow_run": workflow_run,
        "fixture_count": len(names), "compiled_artifact_count": 2 * len(names),
        "baseline_passed": baseline, "workaround_passed": total, "vector_count": total,
        "fixtures": details,
        "note": "Completion means synthetic candidate production and host-WASM regression evaluation; never authorizes a real product patch."
    }
    if shf:
        completion["native_shf_restoration_verified"] = True
        completion["native_shf_proposal_verified"] = True
    completion["native_ecosystem_status"] = ecosystem_status
    if ecosystem_status == "passed":
        need(ecosystem_report is not None, "native ecosystem evidence required")
        from native_evidence import expected_report
        ecosystem = load(ecosystem_report)
        lock = ecosystem_report.parent / "stovecoil-Cargo.lock"
        need(lock.is_file() and not lock.is_symlink() and 0 < lock.stat().st_size <= MAX_JSON, "missing native resolved lock")
        lock_bytes = lock.read_bytes()
        need(kev.encode(ecosystem) == kev.encode(expected_report(bundle, compiled, sha(lock_bytes))), "native ecosystem identity mismatch")
        files["native-ecosystem-report.json"] = encoded(ecosystem)
        files["stovecoil-Cargo.lock"] = lock_bytes
    else:
        need(ecosystem_report is None, "unexpected native ecosystem evidence")
    platforms = {"ubuntu-latest": "Linux", "windows-latest": "Windows", "macos-latest": "Darwin"}
    platform_reports = {}
    if platform_status == "passed":
        need(platform_dir is not None, "platform evidence required")
        for runner, system in platforms.items():
            report = load(platform_dir / ("smokepack-platform-" + runner) / "platform-report.json")
            need(report["runner"] == runner and report["system"] == system
                 and report["result"] == "passed" and report["source_manifest_sha256"] == digest
                 and report["fixture_count"] == len(names) and report["vector_count"] == total
                 and report["baseline_passed"] == baseline and report["workaround_passed"] == total
                 and report["fixture_artifacts"] == {f["fixture_id"]: f["artifacts"] for f in details},
                 "platform evidence mismatch")
            platform_reports[runner] = report
            files[f"platforms/{runner}.json"] = encoded(report)
    else:
        need(platform_dir is None, "unexpected platform evidence")
    completion["platform_matrix_status"] = platform_status
    ledger = None
    if "kev-ledger.json" in manifest:
        for filename in ("kev-ledger.json", "kev-risk-report.json"):
            path = bundle / filename
            value = kev.load(path)
            raw = path.read_bytes()
            need(raw == kev.encode(value) and sha(raw) == manifest[filename], "KEV evidence digest mismatch")
            files[filename] = raw
        ledger = kev.validate(kev.load(bundle / "kev-ledger.json"))
        from fixture_catalog import CWE_MAP
        risk = kev.load(bundle / "kev-risk-report.json")
        need(risk == kev.risk_report(ledger, source["sources"], source["date"], CWE_MAP)
             and source["sources"]["us-cisa-kev"]["ledger_sha256"] == manifest["kev-ledger.json"], "KEV report identity")
        completion["kev"] = {key: risk[key] for key in ("catalog_version", "catalog_released", "catalog_count",
            "retained_count", "matched_sampled_cves", "mapped_catalog_cves", "unmapped_catalog_cves",
            "deadline_counts", "ransomware_counts", "forensic_triage_counts", "local_review_counts")}
    else:
        need("kev-risk-report.json" not in manifest and "ledger_sha256" not in source.get("sources", {}).get("us-cisa-kev", {}),
             "missing KEV evidence")
    if source["schema"] == 2:
        sources = source["sources"]
        freshness = {}
        for name, item in sources.items():
            dates = [r["published"] for r in item.get("records", []) if r["published"]]
            latest = max(dates) if dates else None
            freshness[name] = {"status": item["status"], "latest_reported_date": latest,
                               "sample_age_days": (date.fromisoformat(source["date"]) - date.fromisoformat(latest)).days if latest else None}
        coverage = {
            "scope": "Defined synthetic predicate matrix, not product security coverage",
            "sources": {"configured": len(source["sources"]),
                        "responded": sum(x["status"] == "ok" for x in source["sources"].values()), "freshness": freshness},
            "classification": source["coverage"],
            "domains": {d: {"planned": sum(DOMAIN[n] == d for n in names),
                            "host_passed": sum(f["domain"] == d for f in details),
                            "native_passed": sum(f["domain"] == d for f in details) if shf else 0}
                        for d in DOMAINS},
            "fixture_catalog": {"planned": len(names), "host_passed": len(details),
                               "native_passed": len(details) if shf else 0},
            "execution": {"host_wasm": "passed", "native_shf": native_status,
                          "host_vectors_passed": total, "total_vectors": total},
            "platforms": {"matrix_status": platform_status, "planned": list(platforms),
                          "verified": sorted(platform_reports)},
            "limitations": ["Predicate models only: no physical accelerators, live networking, concurrent workload or real sandbox escape testing.",
                            "Non-KEV source ingestion is a bounded sample, not complete advisory enumeration."]
        }
        if "critical-feed-report.json" in manifest:
            raw = (bundle / "critical-feed-report.json").read_bytes()
            need(sha(raw) == manifest["critical-feed-report.json"], "critical feed report digest mismatch")
            critical = json.loads(raw)
            need(critical["date"] == source["date"]
                 and critical["critical_record_count"] == source["coverage"]["critical_records"]
                 and critical["distinct_critical_cve_count"] == source["coverage"]["distinct_critical_cves"],
                 "critical report identity mismatch")
            files["critical-feed-report.json"] = raw
            coverage["critical_feed_report"] = "critical-feed-report.json"
        files["coverage.json"] = encoded(coverage)
        completion["coverage"] = coverage
        # Index each observed CVE separately, without inventing product-specific patches.
        index = build_index(source, ledger, digest)
        files[CVE_INDEX] = index_bytes(index)
        completion["cve_review_index"] = index["counts"]
    files["completion.json"] = encoded(completion)
    for detail in details:
        files[f"{detail['fixture_id']}/README.md"] = fixture_readme(detail).encode("utf-8")
    files["README.md"] = package_readme(completion, source.get("sources", {}),
                                        "critical-feed-report.json" in files).encode("utf-8")
    files["manifest.json"] = encoded({path: sha(data) for path, data in sorted(files.items())})
    output.mkdir(parents=True, exist_ok=False)
    for path, data in files.items():
        target = output / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    print(f"{source['date']}: {len(names)} synthetic fixtures, {total}/{total} candidate vectors; native SHF {native_status}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("bundle", type=Path)
    p.add_argument("compiled", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--native-report", type=Path)
    p.add_argument("--native-status", choices=["pending", "passed", "failed", "cancelled", "abandoned", "skipped"], required=True)
    p.add_argument("--workflow-run", required=True)
    p.add_argument("--platform-status", choices=["not-run", "passed", "failed", "cancelled", "abandoned", "skipped"], default="not-run")
    p.add_argument("--platform-dir", type=Path)
    p.add_argument("--ecosystem-status", choices=["not-run", "passed", "failed", "cancelled", "abandoned", "skipped"], default="not-run")
    p.add_argument("--ecosystem-report", type=Path)
    a = p.parse_args()
    if not a.workflow_run.isdecimal() or not 1 <= len(a.workflow_run) <= 24:
        raise ValueError("invalid workflow run identifier")
    package(a.bundle, a.compiled, a.native_report, a.output, a.native_status, a.workflow_run, a.platform_status, a.platform_dir, a.ecosystem_status, a.ecosystem_report)


if __name__ == "__main__":
    main()
