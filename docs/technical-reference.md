# Smokepack technical reference

[Home](../README.md) · [User guide](user-guide.md) · [Glossary](glossary.md) · [Native ecosystem](native-ecosystem.md)

A public, reproducible archive of **synthetic defensive regression fixtures** and simulated workaround evaluation. It is not a vulnerability scanner, exploit corpus, vendor patch feed, or production patch installer.

- [Daily archive](https://github.com/rakshas-oss/smokepack/tree/archive/daily)
- [GitHub Actions runs](https://github.com/rakshas-oss/smokepack/actions/workflows/daily.yml)

## Scheduled pipeline and validation

GitHub Actions runs at **03:17, 09:17, 15:17 and 21:17 America/Toronto** every day (every six local-clock hours), on manual dispatch, and after a push to the default branch that changes the generator or workflow. GitHub may delay scheduled runs.

1. Read a fixed list of public advisory sources with bounded HTTPS requests. Store only selected public URLs, publication dates when present, explicit CVE identifiers, coarse reviewed CWE-category associations where structured metadata is present, record counts and source-response digests. Never follow advisory links or archive advisory descriptions. The separate KEV ledger retains bounded official remediation metadata, vendor/product identifiers, dates, and flags.
2. Synthesize all sixteen reviewed toy predicates daily. Structured CWE-category counts among confirmed critical advisories prioritize extra reviewed vectors in mapped domains; one rotating domain also receives extra vectors. Known-exploitation topics from the bounded newest KEV sample and exact CVE joins independently contribute to the same bounded selection. Advisory metadata never becomes code, inputs to a real target, or a claim of CVE remediation.
3. Evaluate the faulty baseline and candidate against benign positive controls and negative regression vectors. A baseline must demonstrate the expected regression, and a candidate must pass every vector.
4. Reconstruct and verify the archive against the trusted fixture catalog and SHA-256 manifest. Publish an immutable-by-workflow daily directory to the separate `archive` branch. A rerun never overwrites an existing date; the archive navigation pages are refreshed independently, and each run also retains a downloadable Actions artifact for 14 days.

The publication job uses a repository-scoped, short-lived GitHub Actions token. Evaluation has read-only permissions. Pull requests use invented advisory data for offline tests and host-WASM execution, then run the pinned native checks. The independent three-platform host matrix and archive publication run on the main branch, not pull requests. Native jobs read pinned public Overhauled, Stovecoil and YuKKi-OS sources; no upstream repository is modified. No production credentials or live target assessment are involved. See [native ecosystem validation](native-ecosystem.md).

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

### Collection limits

- **15 queries, not exhaustive global coverage.** NVD and GitHub samples (including dedicated critical queries) are capped at one page of 30 records; six selected records per query are retained.
- **Complete validated KEV:** the separate catalog retains every verified record, while its fixture-context sample remains six records.
- **Unknown dates stay unknown.** RustSec uses listing order; Australia and the Canadian fallback use listing order when dates are absent; CERT-EU uses deterministic URL ordering.
- **Advisories are not necessarily patches.** KEV entries are known-exploitation catalog additions; Japan and UK feeds also include general security guidance.
- **No link following.** The collector records selected metadata and source digests, and does not download advisory attachments or descriptions.
- **Availability is explicit.** `partial_sources` and `no_sources` never imply successful collection; tests still run independently.

## Archive layout and evidence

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
    ... (all 16 reviewed fixtures in current runs)
  kev-ledger.json           # When complete KEV data is available
  kev-risk-report.json
  critical-feed-report.json
```

The manifest covers each other file. The report identifies the generator revision, local archive date, source availability and synthetic evaluation result. Per-vector evidence includes expected, baseline and candidate results. No archived program is executed by the verifier, and no generated workaround is automatically applied to external software.

The readable completed packages are separate from the source bundles:

| Archive path | Contents |
| --- | --- |
| `daily/YYYY-MM-DD/` | First verified source bundle for the local date. |
| `fixtures/YYYY-MM-DD/` | First completed package for the date (compiled examples, reports and manifest). |
| `fixtures/_runs/YYYY-MM-DD/RUN-ATTEMPT/` | Each additional same-day completed package. |
| `fixtures/_validations/YYYY-MM-DD/RUN-ATTEMPT/` | Per-run native/platform validation summary and available native reports. |
| `kev/_runs/YYYY-MM-DD/RUN-ATTEMPT/` | KEV snapshot changes, when recorded. |
| `LATEST.md` / `kev/LATEST.json` | Navigation pointers, not rewrites of prior evidence. |

## Local evaluation

Python 3.11+ with system timezone data and Node.js 24+; no third-party Python or Node packages.

```sh
python3 -m unittest discover -s tests -v
python3 smokepack.py build bundle --revision local-test
python3 smokepack.py verify bundle --revision local-test
```

Only the build command reads public feeds. Tests use invented data, do not contact networks, and verify that altered or extra files are rejected. The verifier reconstructs fixture outputs; it validates provenance structure and stored data integrity, not authenticity of historical upstream advisory contents. Git history and source-response digests are provenance aids, not digital signatures. For the remaining compile, replay and packaging commands, see the [quick start](user-guide.md#3-run-smokepack-locally).

## Publication boundary

Smokepack contains intentionally small, synthetic pedagogical examples only. A passing fixture is evidence of correctness against its listed toy vectors, not proof of remediation of a real vulnerability. Actual patches and mitigation decisions must follow vendor guidance and an independently reviewed production change process.

## Initial fixture hypercompilation

The [initial hypercompile workflow](https://github.com/rakshas-oss/smokepack/actions/workflows/hypercompile.yml) checks out the exact first archive and generator revisions, verifies the manifest and compiles the four reviewed toy predicates into eight bounded host-WASM modules. The local Node.js WebAssembly check and the separately pinned YuKKi-OS v6.34.0 Security Hypercompiler Fabric test exercise all 15 vectors. The latter uses ephemeral test-only Ed25519 authorization, checks failed-probe preservation and replay fencing, and never activates a production slot. The compiled evidence is a run artifact; the original daily archive is unchanged. This narrow fixture compiler is not a general Python compiler or an automated product patch generator.

## Completed fixture archive

Current scheduled runs compile 16 reviewed toy fixtures into 32 host-WASM binaries and execute their regression vectors in Node.js.

| Validation | What runs |
| --- | --- |
| Host WASM | Node.js executes the reviewed examples. |
| Platform replay | Linux, Windows and macOS independently recompile and replay the examples. |
| Native SHF (Linux) | Pinned YuKKi-OS tests signed activation, failure-preservation, replay rejection, independent reopening and signed restoration. |
| Native ecosystem (Linux) | Pinned Overhauled checks bounded admission and logical lanes; pinned Stovecoil checks exact-CVE intelligence and local scope. |

The publication job reconstructs the toy bytecode and verifies evidence before appending the completed package. The initial [completed fixture set](https://github.com/rakshas-oss/smokepack/tree/archive/fixtures/2026-12-27) preserves its historical four-fixture results.

Native SHF, platform and ecosystem failure, cancellation, abandonment or skipping are recorded separately; verified host synthetic results can still be archived. Each native validation record identifies its source-manifest digest to distinguish reruns. Existing date directories remain unchanged. A passing fixture does not authorize a real production change.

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

## Verify a completed package

Check the package against its build provenance with the GitHub CLI (from the completed package directory):

```sh
gh attestation verify manifest.json --repo rakshas-oss/smokepack
```

The attestation is about the workflow-produced manifest. It is not a vendor signature, an endorsement by CISA, proof of phase completion beyond the recorded evidence, or an independently verified upstream advisory snapshot. Guidance also checks file hashes and reconstructs the source manifest; it does not execute archived code. Use the recorded generator revision for historical formats.

## Local source-code review

The [source review command](user-guide.md#5-review-source-code-for-a-cve) accepts a verified archive, CVE identifier, local source root, explicit relative paths, and optionally a separate reference root. It reads only selected UTF-8 text files, at most 16 files of 128 KiB and 4,096 lines each per tree. Symlink paths, traversal, binaries and oversized files fail closed.

For each file it reports content hashes, counts and literal CVE mention line numbers. Optional reference comparison reports byte equality and line-change ranges (up to 64 reported ranges), not source excerpts or executable diffs. The reference's origin and affected/fixed versions remain operator-verified. Neither a matching source file nor a missing CVE mention determines applicability. Without explicit LLM opt-in, this command performs no network requests, build, target execution, automatic patching or source upload. See the optional external review below.

## Optional AI-assisted review

The [LLM-assisted review](user-guide.md#6-optional-llm-assisted-review) uses an operator-selected API protocol (OpenAI Responses, chat completions, Anthropic Messages, Gemini generateContent or Ollama chat) and model ID. The OpenAI and Ollama adapters request the review schema; the other adapters instruct the model to emit JSON (Gemini also requests JSON MIME type). All providers use the same local strict field/size/evidence-ID validation and reject incomplete, refused or tool-call responses. Schema validation is not semantic validation of a finding.

Metadata modes omit source text, paths and file hashes. Source mode requires separate explicit permission and sends only operator-selected UTF-8 text captured during the verified local review. The source text cap is 64 KiB, serialized evidence cap 128 KiB, response text cap 32 KiB, response envelope cap 256 KiB and requested output limit 5,000 tokens. The standard-library HTTP transport uses a 90-second socket timeout, verifies remote TLS, forbids redirects and ignores ambient proxies. Operator-selected endpoints are restricted to HTTPS or loopback HTTP. There are no automatic retries, provider fallback, tools or model-triggered actions. Vendor-specific credentials are not forwarded to custom endpoints. Provider errors are summarized without printing credentials or response bodies. The public workflow is unchanged, and no API key is stored by the repository.

Model output is advisory evidence for human review, never a change instruction, proof of applicability, product-specific exploit, or verified remediation. External API processing is opt-in; verify disclosure approval and provider data controls.

## Local SBOM and VEX context

Run this optional local-only, read-only correlator against a completed KEV ledger and an operator-provided CycloneDX JSON document with explicit vulnerability entries and/or an OpenVEX JSON document:

```sh
python3 tools/kev_context.py kev-ledger.json --cyclonedx local-bom.json --openvex local-vex.json
```

It joins exact CVE IDs, retains document component/product references and VEX states as **unverified document claims**, and prints bounded JSON to standard output. It does not infer CVEs from a component name or version, trust signed/unsigned claims, infer safety from absence, scan a target, or transmit local context. Do not place private input or output in the public archive. Full SBOM component-version matching, SPDX/CSAF support, validated VEX signatures, and asset-specific risk decisions remain outside this narrow adapter.
