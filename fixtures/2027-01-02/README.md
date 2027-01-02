# Smokepack results — 2027-01-02

Synthetic defensive test fixtures, not real product patches or a proof of vulnerability remediation.

[GitHub Actions run 53277028755](https://github.com/rakshas-oss/smokepack/actions/runs/53277028755) · [Archive navigation](https://github.com/rakshas-oss/smokepack/tree/archive)

## Results at a glance

| Measure | Result |
| --- | --- |
| Synthetic fixtures generated | 16 |
| Compiled WebAssembly modules | 32 |
| Intentional baseline checks passed | 35/58 |
| Candidate checks passed | 58/58 |
| Host WebAssembly (WASM) execution | Passed |
| Independent Linux, macOS and Windows replay | Passed |
| Native YuKKi-OS SHF validation (Linux) | Passed |
| Native Overhauled and Stovecoil conformance | Passed |
| Advisory collection | Some queries unavailable |
| Smokepack unsigned proposal → signed ephemeral SHF activation | Passed |
| Signed synthetic restoration and reopen | Passed |
| Feed queries responding | 12/15 |
| Advisory records sampled | 61 |
| Confirmed critical records | 25 |
| Distinct critical CVE identifiers | 19 |
| Critical records without a category mapping | 10 |
| CISA KEV records retained | 1883/1883 |
| Known ransomware campaign use | 366 |
| CISA forensic triage indicated | 173 |
| Local urgent-review candidates | 1881 |
| Distinct CVE review tasks indexed | 1910 |
| Production deployment | None |

The baseline is intentionally incomplete; the candidate must pass every listed test. Native and platform status are reported separately, and unavailable feeds are not treated as empty feeds.

## Browse the fixtures

| Area | Fixture | What it checks | Baseline | Candidate |
| --- | --- | --- | ---: | ---: |
| Accelerator resources | [buffer-capacity](buffer-capacity/README.md) | Keep a modeled element range inside its capacity. | 2/3 | 3/3 |
| Accelerator resources | [resource-budget](resource-budget/README.md) | Keep a modeled resource request within its budget. | 3/4 | 4/4 |
| Concurrent operations | [single-claim](single-claim/README.md) | Check that the claim agrees with its owner label. | 2/3 | 3/3 |
| Concurrent operations | [state-transition](state-transition/README.md) | Check the prerequisite before accepting a state change. | 2/3 | 3/3 |
| Dependencies | [dependency-label](dependency-label/README.md) | Check that a package matches its approved identity label. | 2/3 | 3/3 |
| Dependencies | [version-floor](version-floor/README.md) | Keep a modeled version within its allowed interval. | 2/3 | 3/3 |
| Distributed state | [checkpoint-match](checkpoint-match/README.md) | Check a checkpoint against its stored identity. | 2/3 | 3/3 |
| Distributed state | [generation-order](generation-order/README.md) | Accept only a state update that advances its generation. | 2/4 | 4/4 |
| Identity and authorization | [credential-window](credential-window/README.md) | Check whether a credential is within its allowed time period. | 2/4 | 4/4 |
| Identity and authorization | [label-consistency](label-consistency/README.md) | Check that a requested label matches an approved label. | 2/4 | 4/4 |
| Memory bounds | [slice-window](slice-window/README.md) | Keep a requested slice inside its fixed capacity. | 3/5 | 5/5 |
| Memory bounds | [value-range](value-range/README.md) | Keep a number within both ends of an allowed interval. | 3/5 | 5/5 |
| Network input | [deadline-window](deadline-window/README.md) | Check that a completion time fits the modeled time budget. | 2/3 | 3/3 |
| Network input | [message-length](message-length/README.md) | Check that declared and observed lengths agree and fit the limit. | 2/3 | 3/3 |
| WebAssembly limits | [fuel-budget](fuel-budget/README.md) | Keep modeled instruction use within a budget. | 2/4 | 4/4 |
| WebAssembly limits | [sandbox-permission](sandbox-permission/README.md) | Check that the requested capability matches its approved label. | 2/4 | 4/4 |

[Native Overhauled / Stovecoil evidence](native-ecosystem-report.json)

## Advisory source availability

Counts are bounded records retained in this run, not the total published by each source. A responding feed can have zero matching records.

| Publisher / query | Availability | Sampled records | Critical records |
| --- | --- | ---: | ---: |
| Australia — Cyber Security Centre | Unavailable | — | — |
| Canada — Cyber Centre | Unavailable | — | — |
| EU — CERT-EU | Unavailable | — | — |
| EU — ENISA EUVD | Responded | 6 | 3 |
| CVE Program | Responded | 1 | 0 |
| GitHub Advisory Database — general | Responded | 6 | 4 |
| GitHub Advisory Database — critical | Responded | 6 | 6 |
| NIST NVD — general | Responded | 6 | 6 |
| NIST NVD — critical CVSS v3 | Responded | 6 | 6 |
| NIST NVD — critical CVSS v4 | Responded | 0 | 0 |
| Japan — JPCERT/CC | Responded | 6 | 0 |
| RustSec | Responded | 6 | 0 |
| UK — NCSC | Responded | 6 | 0 |
| US — CISA cybersecurity advisories | Responded | 6 | 0 |
| US — CISA Known Exploited Vulnerabilities | Responded | 6 | 0 |

**Critical-prioritized test areas:** Identity and authorization, Memory bounds.
One advisory may appear in several sources. Critical means an explicit publisher rating or valid CVSS v3/v4 score of 9.0–10.0; unknown ratings remain unknown.

## Evidence files

- [Completion and per-fixture evidence](completion.json)
- [Public advisory metadata](source-report.json)
- [Compilation log](compile-report.json)
- [Host WebAssembly execution results](execution-report.json)
- [Integrity manifest](manifest.json) (SHA-256 hashes of the rest of this package)
- [Coverage and source availability](coverage.json)
- [Complete normalized CISA KEV ledger](kev-ledger.json)
- [KEV risk and deadline evidence](kev-risk-report.json)
Review tiers are local metadata-only priorities; they do not establish asset applicability or CISA SSVC decisions.
- [CVE-specific review index](cve-index.json) — source provenance, severity, KEV and related synthetic categories; not product patches.
- [Critical advisory identifiers, publisher links and severity evidence](critical-feed-report.json)
- [Native Security Hypercompiler Fabric execution evidence](shf-execution-report.json)
- [Linux host execution report](platforms/ubuntu-latest.json)
- [macOS host execution report](platforms/macos-latest.json)
- [Windows host execution report](platforms/windows-latest.json)

## Scope and limitations

These fixed, reviewed examples demonstrate local predicate behavior. They do not test real products, live networks, actual races, hardware accelerators or production sandboxes. Use vendor guidance and independent review for actual security updates. No production deployment occurred.
