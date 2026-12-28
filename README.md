# Smokepack

A public, reproducible archive of **synthetic defensive regression fixtures** and simulated workaround evaluation. It is not a vulnerability scanner, exploit corpus, vendor patch feed, or production patch installer.

- [Daily archive](https://github.com/rakshas-oss/smokepack/tree/archive/daily)
- [GitHub Actions runs](https://github.com/rakshas-oss/smokepack/actions/workflows/daily.yml)

## Daily pipeline

GitHub Actions runs at **03:17 America/Toronto** every day, on manual dispatch, and after a push to the default branch that changes the generator or workflow. GitHub may delay scheduled runs.

1. Read a fixed list of public advisory sources with bounded HTTPS requests. Store only selected public URLs, publication dates when present, explicit CVE identifiers, record counts and source-response digests. Never follow advisory links or archive advisory text.
2. Independently synthesize narrowly scoped workarounds from a repository-owned toy fixture catalog. The source metadata provides contemporaneous security-release context, not code, test payloads or a claim that a particular CVE is reproduced.
3. Evaluate the faulty baseline and candidate against benign positive controls and negative regression vectors. A baseline must demonstrate the expected regression, and a candidate must pass every vector.
4. Reconstruct and verify the archive against the trusted fixture catalog and SHA-256 manifest. Publish an immutable-by-workflow daily directory to the separate `archive` branch. A rerun never overwrites an existing date; each run also retains a downloadable Actions artifact for 14 days.

The publication job uses a repository-scoped, short-lived GitHub Actions token. Evaluation has read-only permissions. Pull requests run offline tests only. No other repositories, systems, secrets, or live targets are accessed.

## Public advisory sources

| Region | Official publisher | Collection |
| --- | --- | --- |
| Canada | [Canadian Centre for Cyber Security](https://www.cyber.gc.ca/en/alerts-advisories) | Official alerts and advisories RSS, with official index fallback |
| United States | [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known Exploited Vulnerabilities JSON, from CISA's [official GitHub mirror](https://github.com/cisagov/kev-data) |
| European Union | [CERT-EU](https://cert.europa.eu/publications/security-advisories/) | Public security advisory index for the current year |
| Japan | [JPCERT/CC](https://www.jpcert.or.jp/m/rss/) | Official RSS/RDF updates |
| Australia | [ASD Australian Cyber Security Centre](https://www.cyber.gov.au/alerts-and-advisories) | Public alerts and advisories index |
| United Kingdom | [NCSC](https://www.ncsc.gov.uk/information/rss-feeds) | Official guidance RSS |

This is an initial multinational source set, not exhaustive world coverage. Latest selection is bounded to six unique records per source; where dates are absent, selection uses source listing order (Australia, Canadian fallback) or deterministic URL ordering (CERT-EU) rather than claiming a date. CISA KEV entries are known-exploitation catalog additions, not necessarily newly released patches. JPCERT and NCSC include guidance and other updates, not exclusively patch notices. Entries are not downloaded again from their advisory links. Each source's availability and digest are recorded; the fixture evaluation remains independent even if sources fail. `partial_sources` and `no_sources` are explicit and never imply a successful feed fetch.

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

Python 3.11+ with system timezone data; no third-party packages.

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

Every daily run now additionally compiles the four verified toy fixtures to eight host-WASM binaries and executes their regression vectors in Node.js. A separate read-only job checks signed ephemeral activation, failed-probe preservation, and replay fencing through pinned YuKKi-OS v6.34.0 SHF. The publication job reconstructs the toy bytecode, verifies evidence and appends `archive:fixtures/YYYY-MM-DD/` with named fixture directories, both source and WASM variants, diffs, vectors, completion and integrity manifests. The initial [completed fixture set](https://github.com/rakshas-oss/smokepack/tree/archive/fixtures/2026-12-27) has been archived. A source collection failure does not manufacture advisory evidence. A native SHF failure or cancellation is recorded separately and never marks native validation as passed; verified local synthetic patch production can still be archived. Each run's native validation attestation is separately appended under `fixtures/_validations/YYYY-MM-DD/RUN-ATTEMPT/`, with the exact source-manifest digest to distinguish reruns. Existing date directories are not overwritten. Toy fixture completion never means a real production patch is approved or deployed. The catalog is still fixed and does not implement real advisory-to-patch synthesis.
