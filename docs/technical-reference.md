# Smokepack technical reference

[Return to the project overview](../README.md)

A public, reproducible archive of **synthetic defensive regression fixtures** and simulated workaround evaluation. It is not a vulnerability scanner, exploit corpus, vendor patch feed, or production patch installer.

- [Daily archive](https://github.com/rakshas-oss/smokepack/tree/archive/daily)
- [GitHub Actions runs](https://github.com/rakshas-oss/smokepack/actions/workflows/daily.yml)

## Daily pipeline

GitHub Actions runs at **03:17, 09:17, 15:17 and 21:17 America/Toronto** every day (every six local-clock hours), on manual dispatch, and after a push to the default branch that changes the generator or workflow. GitHub may delay scheduled runs.

1. Read a fixed list of public advisory sources with bounded HTTPS requests. Store only selected public URLs, publication dates when present, explicit CVE identifiers, coarse reviewed CWE-category associations where structured metadata is present, record counts and source-response digests. Never follow advisory links or archive advisory descriptions. The separate KEV ledger retains bounded official remediation metadata, vendor/product identifiers, dates, and flags.
2. Synthesize all sixteen reviewed toy predicates daily. Structured CWE-category counts among confirmed critical advisories prioritize extra reviewed vectors in mapped domains; one rotating domain also receives extra vectors. Known-exploitation topics from the bounded newest KEV sample and exact CVE joins independently contribute to the same bounded selection. Advisory metadata never becomes code, inputs to a real target, or a claim of CVE remediation.
3. Evaluate the faulty baseline and candidate against benign positive controls and negative regression vectors. A baseline must demonstrate the expected regression, and a candidate must pass every vector.
4. Reconstruct and verify the archive against the trusted fixture catalog and SHA-256 manifest. Publish an immutable-by-workflow daily directory to the separate `archive` branch. A rerun never overwrites an existing date; the archive navigation pages are refreshed independently, and each run also retains a downloadable Actions artifact for 14 days.

The publication job uses a repository-scoped, short-lived GitHub Actions token. Evaluation has read-only permissions. Pull requests run offline tests only. The native SHF job reads a pinned public YuKKi-OS release; no other repository is modified, no production credentials are used and no live targets are assessed.

## Public advisory sources

| Region | Official publisher | Collection |
| --- | --- | --- |
| Canada | [Canadian Centre for Cyber Security](https://www.cyber.gc.ca/en/alerts-advisories) | Official alerts and advisories RSS, with official index fallback |
| United States | [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known Exploited Vulnerabilities JSON, from CISA's [official GitHub mirror](https://github.com/cisagov/kev-data) |
| United States | [CISA cybersecurity advisories](https://www.cisa.gov/news-events/cybersecurity-advisories) | Bounded metadata-only RSS where available; never follow advisory or attachment links |
| European Union | [CERT-EU](https://cert.europa.eu/publications/security-advisories/) | Public security advisory index for the current year |
| Japan | [JPCERT/CC](https://www.jpcert.or.jp/m/rss/) | Official RSS/RDF updates |
| Australia | [ASD Australian Cyber Security Centre](https://www.cyber.gov.au/alerts-and-advisories) | Public alerts and advisories index |
| Global | [CVE Program](https://github.com/CVEProject/cvelistV5) | Official CVE List V5 recent-delta metadata (no CVE record retrieval) |
| European Union | [ENISA EUVD](https://euvd.enisa.europa.eu/) | Official latest-vulnerability metadata endpoint |
| Global | [NIST NVD](https://nvd.nist.gov/developers/vulnerabilities) | Bounded seven-day publication-window CVE API sample and separate CVSS v3/v4 critical queries |
| Global | [GitHub Advisory Database](https://docs.github.com/en/rest/security-advisories/global-advisories) | Bounded reviewed global advisory API sample and separate critical-only query |
| Rust ecosystem | [RustSec](https://rustsec.org/advisories/) | Official public advisory index |
| United Kingdom | [NCSC](https://www.ncsc.gov.uk/information/rss-feeds) | Official guidance RSS |

This is a fifteen-query multinational and ecosystem collection, not exhaustive world coverage. NVD and GitHub samples (including dedicated critical queries) are capped at one page of 30 records, then six selected records. Unknown classifications and dates are explicit. RustSec is sampled from its public index in listing order. The fixture-context sample is bounded to six unique records per source; the separate complete KEV ledger retains all verified records. For samples, where dates are absent, selection uses source listing order (Australia, Canadian fallback) or deterministic URL ordering (CERT-EU) rather than claiming a date. CISA KEV entries are known-exploitation catalog additions, not necessarily newly released patches. JPCERT and NCSC include guidance and other updates, not exclusively patch notices. Entries are not downloaded again from their advisory links. Each source's availability and digest are recorded; the fixture evaluation remains independent even if sources fail. `partial_sources` and `no_sources` are explicit and never imply a successful feed fetch.

## Archive layout

```text
archive:daily/YYYY-MM-DD/
  manifest.json
  report.json
  fixtures/
    resource-budget/
      baseline.py.txt
      workaround.py.txt
      candidate.diff
      vectors.json
    label-consistency/
    generation-order/
    value-range/
```

The manifest covers each other file. The report identifies the generator revision, local archive date, source availability and synthetic evaluation result. Per-vector evidence includes expected, baseline and candidate results. No archived program is executed by the verifier, and no generated workaround is automatically applied to external software.

## Local evaluation

Python 3.11+ with system timezone data and Node.js 24+; no third-party Python or Node packages.

```sh
python3 -m unittest discover -s tests -v
python3 smokepack.py build bundle --revision local-test
python3 smokepack.py verify bundle --revision local-test
```

Only the build command reads public feeds. Tests use invented data, do not contact networks, and verify that altered or extra files are rejected. The verifier regenerates trusted fixture outputs; it validates provenance structure and stored data integrity, not authenticity of historical upstream advisory contents. Git history and source-response digests are provenance aids, not digital signatures.

## Publication boundary

Smokepack contains intentionally small, synthetic pedagogical examples only. A passing fixture is evidence of correctness against its listed toy vectors, not proof of remediation of a real vulnerability. Actual patches and mitigation decisions must follow vendor guidance and an independently reviewed production change process.

## Initial fixture hypercompilation

The [initial hypercompile workflow](https://github.com/rakshas-oss/smokepack/actions/workflows/hypercompile.yml) checks out the exact first archive and generator revisions, verifies the manifest and compiles the four reviewed toy predicates into eight bounded host-WASM modules. The local Node.js WebAssembly check and the separately pinned YuKKi-OS v6.34.0 Security Hypercompiler Fabric test exercise all 15 vectors. The latter uses ephemeral test-only Ed25519 authorization, checks failed-probe preservation and replay fencing, and never activates a production slot. The compiled evidence is a run artifact; the original daily archive is unchanged. This narrow fixture compiler is not a general Python compiler or an automated product patch generator.

## Automated completed fixture archive

Every scheduled run compiles sixteen reviewed toy fixtures to thirty-two host-WASM binaries and executes their regression vectors in Node.js. The host matrix also independently recompiles and tests on Linux, Windows, and macOS; a separate Linux SHF job uses the pinned runtime. A separate read-only job checks signed ephemeral activation, failed-probe preservation, and replay fencing through pinned YuKKi-OS v6.34.0 SHF. The publication job reconstructs the toy bytecode, verifies evidence and appends `archive:fixtures/YYYY-MM-DD/` with named fixture directories, both source and WASM variants, diffs, vectors, completion and integrity manifests. The initial [completed fixture set](https://github.com/rakshas-oss/smokepack/tree/archive/fixtures/2026-12-27) has been archived. A source collection failure does not manufacture advisory evidence. A native SHF or platform failure, cancellation or abandonment is recorded separately and never marks native validation as passed; verified local synthetic patch production can still be archived. Each run's native validation attestation is separately appended under `fixtures/_validations/YYYY-MM-DD/RUN-ATTEMPT/`, with the exact source-manifest digest to distinguish reruns. Existing date directories are not overwritten. Same-day reruns are retained as complete packages under `fixtures/_runs/YYYY-MM-DD/RUN-ATTEMPT/`. Toy fixture completion never means a real production patch is approved or deployed. The catalog contains reviewed fixed templates with adaptive selection of extra toy vectors, not real advisory-to-patch synthesis.

## Measurable coverage matrix (schema 2)

| Domain | Reviewed synthetic fixture IDs |
| --- | --- |
| Memory safety model | `value-range`, `slice-window` |
| Concurrency model | `state-transition`, `single-claim` |
| Identity model | `label-consistency`, `credential-window` |
| Network model | `message-length`, `deadline-window` |
| WebAssembly model | `fuel-budget`, `sandbox-permission` |
| Distributed state model | `generation-order`, `checkpoint-match` |
| Dependency model | `version-floor`, `dependency-label` |
| Accelerator model | `resource-budget`, `buffer-capacity` |

Every reviewed template executes on each scheduled run. Additional bounded, predefined positive or negative vectors are prioritized by broad structured CWE-topic counts among confirmed critical records and deterministic daily rotation. Unmapped classifications are explicitly counted; no real advisory-specific code, product patch or exploit is supplied. Historical schema 1 archives remain verifiable using their recorded generator revision.

Each completed package contains `coverage.json` measuring configured/available sources, latest observed date when available, mapped/unmapped classifications, per-domain fixture counts, host and native execution, and independently verified host platforms. It records failure or missing evidence explicitly. Platform checks are **host-WASM** on Linux, macOS and Windows, not native SHF on all three. SHF tests are Linux-only ephemeral slots. Predicate fixtures do not exercise actual thread races, live networking, physical accelerator memory, vendor dependencies, sandbox escapes or externally deployed systems. Coverage means the specified synthetic matrix, not total vulnerability detection or remediation. Additional national feeds (CERT-In, BSI, New Zealand NCSC) and specialized data adapters are follow-on integration targets; existing sources remain bounded samples.


## Critical advisory evaluation

Daily runs also query NVD CVSS v3 and v4 critical filters over the preceding seven complete days, and the latest reviewed, non-withdrawn GitHub critical advisories. Critical comes exclusively from a valid CVSS v3/v4 score of 9.0–10.0 (NVD and EUVD), or the publisher's structured GitHub advisory severity label. NVD uses the highest valid reported v3/v4 score. Unrated, malformed, legacy CVSS v2 and metadata-only records remain unknown; CISA KEV inclusion alone is not critical severity. Critical-only queries independently reject records not confirmed as critical by structured metadata.

Each source retains at most six sampled records, prioritizing confirmed critical when available; KEV also retains the complete separate ledger. `critical-feed-report.json` records severity evidence, sampled critical record counts and distinct CVE counts (duplicates across feeds are possible), source attribution and critical-prioritized toy domains. All sixteen reviewed fixtures still run, with extra prewritten regression vectors for each mapped critical domain and a rotating domain. Unmapped or absent critical records do not manufacture a fixture mapping. Archived candidate diffs are synthetic predicate workarounds only, not patches to named products, individual CVEs, or production deployments. This is bounded sampling rather than complete critical advisory coverage.


## CISA KEV ledger and risk review

The official CISA [KEV mirror](https://github.com/cisagov/kev-data) and its [published JSON schema](https://github.com/cisagov/kev-data/blob/develop/known_exploited_vulnerabilities_schema.json) are used as the input contract. The collector rejects duplicates, invalid dates, invalid flags, inconsistent catalog counts and over-limit snapshots instead of silently truncating. The existing 8 MiB response limit, 30,000-entry limit, bounded field lengths and 16 MiB normalized ledger/risk-file limit remain explicit. The legacy six-record sample is retained for context; it is no longer the KEV catalog retention limit.

- `kev-ledger.json`: normalized catalog version, release timestamp, count, source digest, exact CVE IDs, vendor, product, name, date added, required action, deadline, ransomware flag, forensic triage flag and CWE identifiers when reported. Missing optional flags remain null; unknown ransomware use is not evidence of absence.
- `kev-risk-report.json`: full-ledger counts and date-based review tiers, exact-CVE deduplicated joins with bounded sampled publisher records, severity evidence without conflating it with exploitation, and coarse mapped topics. Local urgency means the publisher deadline is within seven days or earlier, or its supplied ransomware/forensic flag warrants attention. Past deadlines are historical publisher dates, not a determination that an organization is overdue. Asset applicability remains unknown.
- `archive:kev/_runs/YYYY-MM-DD/RUN-ATTEMPT/delta.json`: added, removed and changed identifiers between complete snapshots, with predecessor and current digests. A first snapshot is a baseline, not a manufactured bulk addition. A stale snapshot is archived without advancing `kev/LATEST.json`; failed collection leaves the pointer unchanged.
- The manifest provides content integrity; a pinned GitHub Actions attestation signs the verified package manifest's build provenance before publication. Verify locally with `gh attestation verify manifest.json --repo rakshas-oss/smokepack` (from the package directory). This attests to the workflow artifact, **not** the authenticity of upstream advisory data, CISA approval, actual remediation or immutable Git hosting.

KEV-aware topic selection is limited to the newest six KEV records and exact matches from the bounded other source samples. All 16 fixed toy fixtures still run, at most one additional prewritten vector per selected fixture; there is no code generation from publisher instructions. This implements local review prioritization, not CISA SSVC scoring or a BOD 26-04 compliance determination. The CISA feed does not confer authority to act on systems.

## Local SBOM and VEX context

Run this optional local-only, read-only correlator against a completed KEV ledger and an operator-provided CycloneDX JSON document with explicit vulnerability entries and/or an OpenVEX JSON document:

```sh
python3 tools/kev_context.py kev-ledger.json --cyclonedx local-bom.json --openvex local-vex.json
```

It joins exact CVE IDs, retains document component/product references and VEX states as **unverified document claims**, and prints bounded JSON to standard output. It does not infer CVEs from a component name or version, trust signed/unsigned claims, infer safety from absence, scan a target, or transmit local context. Do not place private input or output in the public archive. Full SBOM component-version matching, SPDX/CSAF support, validated VEX signatures, and asset-specific risk decisions remain outside this narrow adapter.
