# Smokepack

**A public archive of daily security-advisory summaries and tested, simulated defensive workarounds.**

Smokepack follows public security advisories, prioritizes those rated critical by their publishers, and tests small, reproducible defensive examples. It is intended for developers, researchers and anyone who wants to understand defensive regression testing. It does not scan live systems or create, approve or deploy real vendor patches.

## Start here

| I want to… | Go to |
| --- | --- |
| See the most recent completed run | [Latest run and results](https://github.com/rakshas-oss/smokepack/blob/archive/LATEST.md) |
| Browse all archived runs and files | [Archive guide](https://github.com/rakshas-oss/smokepack/tree/archive) |
| See how the current workflow is doing | [GitHub Actions](https://github.com/rakshas-oss/smokepack/actions/workflows/daily.yml) |
| Understand the 16 example tests | [Fixture guide](docs/fixture-guide.md) |
| Explore a synthetic vulnerability or plan vendor-supported production remediation | [User guidance and native ecosystem checks](docs/native-ecosystem.md) |
| Reproduce or verify the results | [Technical reference](docs/technical-reference.md) |

## What happens every six hours?

1. **Collect** a bounded sample from 15 official advisory queries, including the Canadian Centre for Cyber Security, CISA, NIST NVD, GitHub and international sources. Preserve a complete validated CISA Known Exploited Vulnerabilities (KEV) metadata snapshot separately from the six-record advisory samples.
2. **Prioritize** published critical severity using explicit ratings or CVSS version 3/4 scores of 9.0–10.0. Unrated items remain unknown. Known exploitation alone does not establish critical severity; the separate KEV risk report prioritizes review using publisher deadlines, ransomware and forensic-triage indicators, and exact CVE cross-source matches.
3. **Generate** 16 reviewed synthetic defensive fixtures (small example programs and their candidate corrections), with additional predefined tests for relevant broad security categories.
4. **Validate** each baseline and candidate. Compile both versions into WebAssembly (WASM) and independently replay the tests on Linux, macOS and Windows. A separate Linux job checks test-only signed activation and restoration through the YuKKi-OS Security Hypercompiler Fabric (SHF); another exercises Overhauled admission and Stovecoil intelligence on verified input.
5. **Archive** the human-readable results, machine-readable evidence, example diffs, test vectors, compiled modules and integrity hashes. Older results are preserved. Complete KEV snapshots and changes between successful snapshots are retained; the verified package manifest receives GitHub build-provenance attestation.

Scheduled four times daily at **3:17 a.m., 9:17 a.m., 3:17 p.m. and 9:17 p.m. Toronto time**; GitHub may delay scheduled jobs. The workflow also supports manual runs. 

## How to read the results

Open the latest run, then its README. Look for:

- **Feeds responding:** a failed or unavailable publisher is not counted as responding. A responding feed may have zero matching records.
- **Critical advisory records and distinct CVEs:** the same vulnerability can appear in several feeds, so these counts can differ. CVE means Common Vulnerabilities and Exposures, a public vulnerability identifier.
- **Baseline vs. candidate:** the baseline intentionally fails some regression tests; a candidate must pass all listed vectors. This demonstrates only the behavior of the small example.
- **Execution checks:** host WebAssembly, independent platform replay and native SHF have separate results. A successful local candidate does not imply native validation passed.
- **Fixture directory:** open the readable description, candidate diff, vectors or compiled modules. A fixture is an illustrative test, not code targeting an actual vulnerability.

All 16 fixtures run even if feeds are unavailable. The KEV ledger is complete within the validated source snapshot; other sources remain bounded samples, not comprehensive global advisory coverage. Actual product patches and production decisions require vendor guidance and independent review.

## Run locally

Prerequisites: Python 3.11+ (with timezone data) and Node.js 24+. No additional Python or Node packages are required.

```sh
python3 -m unittest discover -s tests -v
python3 smokepack.py build bundle --revision local-test
python3 smokepack.py verify bundle --revision local-test
python3 tools/compile_fixtures.py bundle compiled
node tools/execute_fixtures.mjs compiled
python3 tools/package_fixtures.py bundle compiled readable-results --native-status pending --workflow-run 0
```

The build command fetches public feeds; unit tests use invented offline data. Open `readable-results/README.md` after packaging. Local execution does not claim native SHF or cross-platform validation.

## User guidance

```sh
python3 tools/guidance.py demo readable-results --fixture value-range
python3 tools/guidance.py remediation readable-results --cve CVE-2099-1000
```

The first command explains failure cases and corrections in a reviewed toy model; the second uses an actual CVE identifier (replace the invented example) to retrieve archived public advisory context and a production change-control checklist. Neither executes a target or deploys a product patch. See [native ecosystem guidance](docs/native-ecosystem.md) for input verification and limitations.

## CISA KEV intelligence

The latest complete run includes `kev-ledger.json` and `kev-risk-report.json` where the KEV source was available. [KEV change history](https://github.com/rakshas-oss/smokepack/blob/archive/kev/LATEST.json) advances only on a valid non-stale snapshot; an unavailable feed never means that vulnerabilities disappear. This is an intelligence and research archive, not an official CISA compliance assessment or a determination of asset exposure.

Optional local-only CycloneDX/OpenVEX correlation is documented in the [technical reference](docs/technical-reference.md#local-sbom-and-vex-context). Never upload private asset inventories to the public workflow. See the [security policy](SECURITY.md) for responsible reporting.

## Project boundaries

Smokepack contains synthetic examples, public advisory metadata, and evidence of controlled local regression tests. No exploit proofs, live target probing, production credentials, or automatically deployed product patches are included. The separate archive branch preserves historical evidence; only its navigation pages are refreshed.
