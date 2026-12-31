"""Render verified fixture metadata as plain-language Markdown, without running code."""
import argparse
import json
import re
from datetime import date
from pathlib import Path

from fixture_catalog import CATALOG

DOMAINS = {
    "memory": "Memory bounds", "concurrency": "Concurrent operations",
    "identity": "Identity and authorization", "network": "Network input",
    "wasm": "WebAssembly limits", "distributed": "Distributed state",
    "dependency": "Dependencies", "accelerator": "Accelerator resources",
}
SOURCES = {
    "canada-cccs": "Canada — Cyber Centre", "us-cisa-kev": "US — CISA Known Exploited Vulnerabilities",
    "us-cisa-advisories": "US — CISA cybersecurity advisories",
    "eu-cert": "EU — CERT-EU", "jp-jpcert": "Japan — JPCERT/CC",
    "au-acsc": "Australia — Cyber Security Centre", "uk-ncsc": "UK — NCSC",
    "global-cve-program": "CVE Program", "eu-enisa-euvd": "EU — ENISA EUVD",
    "global-nvd": "NIST NVD — general", "global-nvd-critical-v3": "NIST NVD — critical CVSS v3",
    "global-nvd-critical-v4": "NIST NVD — critical CVSS v4",
    "global-ghsa": "GitHub Advisory Database — general",
    "global-ghsa-critical": "GitHub Advisory Database — critical",
    "rustsec": "RustSec",
}
PURPOSES = {
    "value-range": "Keep a number within both ends of an allowed interval.",
    "slice-window": "Keep a requested slice inside its fixed capacity.",
    "state-transition": "Check the prerequisite before accepting a state change.",
    "single-claim": "Check that the claim agrees with its owner label.",
    "label-consistency": "Check that a requested label matches an approved label.",
    "credential-window": "Check whether a credential is within its allowed time period.",
    "message-length": "Check that declared and observed lengths agree and fit the limit.",
    "deadline-window": "Check that a completion time fits the modeled time budget.",
    "fuel-budget": "Keep modeled instruction use within a budget.",
    "sandbox-permission": "Check that the requested capability matches its approved label.",
    "generation-order": "Accept only a state update that advances its generation.",
    "checkpoint-match": "Check a checkpoint against its stored identity.",
    "version-floor": "Keep a modeled version within its allowed interval.",
    "dependency-label": "Check that a package matches its approved identity label.",
    "resource-budget": "Keep a modeled resource request within its budget.",
    "buffer-capacity": "Keep a modeled element range inside its capacity.",
}
STATUS = {"passed": "Passed", "failed": "Failed", "pending": "Pending",
          "cancelled": "Cancelled", "abandoned": "Abandoned (incomplete)", "skipped": "Skipped", "not-run": "Not run",
          "ok": "Responded", "unavailable": "Unavailable",
          "complete": "All queries responded", "partial_sources": "Some queries unavailable",
          "no_sources": "No queries responded"}


def status(value):
    return STATUS.get(value, "Not reported")


def summary(report):
    total = report["vector_count"]
    out = [
        "| Measure | Result |", "| --- | --- |",
        f"| Synthetic fixtures generated | {report['fixture_count']} |",
        f"| Compiled WebAssembly modules | {report['compiled_artifact_count']} |",
        f"| Intentional baseline checks passed | {report['baseline_passed']}/{total} |",
        f"| Candidate checks passed | {report['workaround_passed']}/{total} |",
        f"| Host WebAssembly (WASM) execution | {status(report['host_wasm_status'])} |",
        f"| Independent Linux, macOS and Windows replay | {status(report.get('platform_matrix_status'))} |",
        f"| Native YuKKi-OS SHF validation (Linux) | {status(report['native_shf_status'])} |",
        f"| Native Overhauled and Stovecoil conformance | {status(report.get('native_ecosystem_status'))} |",
        f"| Advisory collection | {status(report['source_status'])} |",
    ]
    if report.get("native_shf_proposal_verified") is True:
        out.append("| Smokepack unsigned proposal → signed ephemeral SHF activation | Passed |")
    if report.get("native_shf_restoration_verified") is True:
        out.append("| Signed synthetic restoration and reopen | Passed |")
    coverage = report.get("coverage", {})
    if "sources" in coverage:
        feeds = coverage["sources"]
        out.append(f"| Feed queries responding | {feeds['responded']}/{feeds['configured']} |")
    plan = coverage.get("classification", {})
    if "critical_records" in plan:
        out += [f"| Advisory records sampled | {plan['observed_records']} |",
                f"| Confirmed critical records | {plan['critical_records']} |",
                f"| Distinct critical CVE identifiers | {plan['distinct_critical_cves']} |",
                f"| Critical records without a category mapping | {plan['critical_unclassified_records']} |"]
    kev = report.get("kev")
    if kev:
        out += [f"| CISA KEV records retained | {kev['retained_count']}/{kev['catalog_count']} |",
                f"| Known ransomware campaign use | {kev['ransomware_counts'].get('Known', 0)} |",
                f"| CISA forensic triage indicated | {kev['forensic_triage_counts'].get('Yes', 0)} |",
                f"| Local urgent-review candidates | {kev['local_review_counts'].get('urgent-review', 0)} |"]
    else:
        out.append("| Complete KEV ledger | Unavailable or legacy sample |")
    if "cve_review_index" in report:
        out.append(f"| Distinct CVE review tasks indexed | {report['cve_review_index']['distinct_cves']} |")
    out.append("| Production deployment | None |")
    return out


def package_readme(report, sources, has_critical):
    day = report["date"]
    run = report["workflow_run"]
    out = [f"# Smokepack results — {day}", "",
           "Synthetic defensive test fixtures, not real product patches or a proof of vulnerability remediation.", "",
           f"[GitHub Actions run {run}](https://github.com/rakshas-oss/smokepack/actions/runs/{run}) · "
           "[Archive navigation](https://github.com/rakshas-oss/smokepack/tree/archive)", "",
           "## Results at a glance", "", *summary(report), "",
           "The baseline is intentionally incomplete; the candidate must pass every listed test. "
           "Native and platform status are reported separately, and unavailable feeds are not treated as empty feeds.", "",
           "## Browse the fixtures", "",
           "| Area | Fixture | What it checks | Baseline | Candidate |",
           "| --- | --- | --- | ---: | ---: |"]
    for item in sorted(report["fixtures"], key=lambda row: (row["domain"], row["fixture_id"])):
        name = item["fixture_id"]
        count = item["vectors"]
        out.append(f"| {DOMAINS[item['domain']]} | [{name}]({name}/README.md) | "
                   f"{PURPOSES[name]} | {item['baseline_passed']}/{count} | {item['workaround_passed']}/{count} |")
    if report.get("native_ecosystem_status") == "passed":
        out += ["", "[Native Overhauled / Stovecoil evidence](native-ecosystem-report.json)"]
    if sources:
        out += ["", "## Advisory source availability", "",
                "Counts are bounded records retained in this run, not the total published by each source. "
                "A responding feed can have zero matching records.", "",
                "| Publisher / query | Availability | Sampled records | Critical records |",
                "| --- | --- | ---: | ---: |"]
        for name, item in sorted(sources.items()):
            if item["status"] == "ok":
                records = item["records"]
                count = str(len(records))
                critical = str(sum(r.get("severity") == "critical" for r in records))
            else:
                count = critical = "—"
            out.append(f"| {SOURCES.get(name, 'Other configured source')} | {status(item['status'])} | {count} | {critical} |")
    plan = report.get("coverage", {}).get("classification", {})
    if "critical_records" in plan:
        domains = ", ".join(DOMAINS[d] for d in plan["priority_domains"]) or "None mapped"
        out += ["", f"**Critical-prioritized test areas:** {domains}.",
                "One advisory may appear in several sources. Critical means an explicit publisher rating or valid CVSS v3/v4 score of 9.0–10.0; unknown ratings remain unknown."]
    out += ["", "## Evidence files", "",
            "- [Completion and per-fixture evidence](completion.json)",
            "- [Public advisory metadata](source-report.json)",
            "- [Compilation log](compile-report.json)",
            "- [Host WebAssembly execution results](execution-report.json)",
            "- [Integrity manifest](manifest.json) (SHA-256 hashes of the rest of this package)"]
    if "coverage" in report:
        out.append("- [Coverage and source availability](coverage.json)")
    if report.get("kev"):
        out += ["- [Complete normalized CISA KEV ledger](kev-ledger.json)",
                "- [KEV risk and deadline evidence](kev-risk-report.json)",
                "Review tiers are local metadata-only priorities; they do not establish asset applicability or CISA SSVC decisions."]
    if "cve_review_index" in report:
        out.append("- [CVE-specific review index](cve-index.json) — source provenance, severity, KEV and related synthetic categories; not product patches.")
    if has_critical:
        out.append("- [Critical advisory identifiers, publisher links and severity evidence](critical-feed-report.json)")
    if report["native_shf_status"] == "passed":
        out.append("- [Native Security Hypercompiler Fabric execution evidence](shf-execution-report.json)")
    if report.get("platform_matrix_status") == "passed":
        out.extend(f"- [{name} host execution report](platforms/{runner}.json)" for name, runner in
                   (("Linux", "ubuntu-latest"), ("macOS", "macos-latest"), ("Windows", "windows-latest")))
    out += ["", "## Scope and limitations", "",
            "These fixed, reviewed examples demonstrate local predicate behavior. They do not test real products, live networks, actual races, hardware accelerators or production sandboxes. "
            "Use vendor guidance and independent review for actual security updates. No production deployment occurred.", ""]
    return "\n".join(out)


def fixture_readme(item):
    name = item["fixture_id"]
    title = name.replace("-", " ").capitalize()
    count = item["vectors"]
    return "\n".join([
        f"# {title}", "", "[Back to the run results](../README.md)", "",
        PURPOSES[name], "",
        f"**Test area:** {DOMAINS[CATALOG[name][0]]}.", "",
        f"The deliberately incomplete baseline passed {item['baseline_passed']}/{count} regression vectors. "
        f"The candidate passed {item['workaround_passed']}/{count}.", "",
        "## Files", "",
        "- [Original example](baseline.py.txt)",
        "- [Corrected example](workaround.py.txt)",
        "- [Candidate changes](candidate.diff)",
        "- [Regression vectors](vectors.json)",
        "- [Compiled baseline](baseline.wasm) and [compiled candidate](workaround.wasm)", "",
        "This is a synthetic example. It does not repair an actual product or prove a real vulnerability.", "",
    ])


def archive_latest(report, package_path):
    # Only constrained archive paths can enter the generated relative links.
    m = re.fullmatch(r"fixtures/(?:_runs/)?(\d{4}-\d{2}-\d{2})(?:/([0-9]+)-([0-9]+))?", package_path)
    if not m or date.fromisoformat(m[1]).isoformat() != report["date"]:
        raise ValueError("invalid archive package path")
    if bool(m[2]) != package_path.startswith("fixtures/_runs/"):
        raise ValueError("invalid archive run path")
    run = report["workflow_run"]
    if not re.fullmatch(r"[0-9]{1,24}", run) or (m[2] and m[2] != run):
        raise ValueError("invalid archive run identifier")
    day = report["date"]
    links = [f"[Completion evidence]({package_path}/completion.json)", f"[Integrity manifest]({package_path}/manifest.json)"]
    if report.get("kev"):
        links.append(f"[Complete KEV ledger]({package_path}/kev-ledger.json)")
        links.append(f"[KEV risk report]({package_path}/kev-risk-report.json)")
        links.append("[KEV change history](kev/LATEST.json)")
    if "coverage" in report:
        links.append(f"[Coverage report]({package_path}/coverage.json)")
    if report.get("coverage", {}).get("critical_feed_report") == "critical-feed-report.json":
        links.append(f"[Critical advisory report]({package_path}/critical-feed-report.json)")
    if "cve_review_index" in report:
        links.append(f"[CVE review index]({package_path}/cve-index.json)")
    return "\n".join([
        "# Latest archived Smokepack run", "",
        f"**Archive date:** {day} · [Actions run {run}](https://github.com/rakshas-oss/smokepack/actions/runs/{run})", "",
        f"**[Open the completed fixture package]({package_path}/README.md)**", "",
        " · ".join(links), "",
        *summary(report), "",
        "These are simulated defensive examples; no production software was patched or deployed. "
        "This navigation page is refreshed by the archive workflow; prior fixture packages are preserved.", "",
        "[Browse archive history](README.md)", "",
    ])


def main():
    parser = argparse.ArgumentParser(description="Generate latest archive navigation from verified completion metadata")
    parser.add_argument("completion", type=Path)
    parser.add_argument("package_path")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.completion.is_symlink() or args.completion.stat().st_size > 256 * 1024 or args.output.is_symlink():
        raise ValueError("invalid navigation input or output")
    report = json.loads(args.completion.read_bytes())
    args.output.write_text(archive_latest(report, args.package_path), encoding="utf-8")


if __name__ == "__main__":
    main()
