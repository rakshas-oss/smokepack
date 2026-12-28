# Native ecosystem guidance and validation

Smokepack is the public evidence and regression archive of the Rakshas-OSS ecosystem. It uses reviewed toy vulnerability models rather than executable instructions targeting actual products. The two user routes below are intentionally separate.

## 1. Understand a vulnerability in a local synthetic example

Choose a fixture from the [fixture guide](fixture-guide.md), and point the read-only guidance command at a verified source bundle or a schema-2 completed package from the archive.

```sh
python3 tools/guidance.py demo readable-results --fixture value-range
```

The output identifies intentional baseline failures, expected valid-input controls and whether the archived candidate meets the toy expectations. For independently reproduced execution, use the documented host-WASM workflow. No supplied product binaries, network endpoints, or arbitrary target inputs are accepted. A successful toy regression does not establish exploitability or remediation of a real CVE.

## 2. Plan a production remediation

```sh
python3 tools/guidance.py remediation readable-results --cve CVE-2099-1000
```

Replace the invented example identifier with the CVE under review. The read-only JSON output contains the archived CISA Known Exploited Vulnerabilities (KEV) publisher record when available: product, vendor, deadline, required action, ransomware and forensic-triage indicators. It also gives exact-CVE sampled publisher references and official KEV/NVD links. Missing catalog data is reported as unavailable; absence from the snapshot is not evidence of safety.

The checklist covers current vendor guidance, applicability, authentic patch or mitigation selection, staging, backup/recovery, approval, post-change verification and evidence. Consult the current vendor advisory, not the toy diff, to select and deploy an approved production update. The archive does not authorize deployment, establish fixed versions, generate product-specific exploit instructions, or apply changes. Keep any actual asset version inventory and change records private.

For downloaded packages, the guidance tool checks the package hashes, reconstructs the source manifest and checks the selected toy vectors. Hash consistency is not publisher authentication: independently verify GitHub build provenance for a trusted archived manifest and compare current publisher guidance. Legacy four-fixture completed packages are not supported by the guidance command.

## 3. Native validation in CI

| Repository | Reused native implementation | What Smokepack checks |
| --- | --- | --- |
| [Overhauled](https://github.com/rakshas-oss/Overhauled) | Rust `admission::Budget` and `scheduling::select_domain` | Request/retained-byte bounds on every synthetic artifact pair, rejection without leaked reservations, release, preferred logical lane and deterministic fallback. Not a physical NUMA placement or throughput measurement. |
| [Stovecoil](https://github.com/rakshas-oss/Stovecoil) | Rust `apply_cisa_kev_entry`, `CveRecord` and `AuthorizationScope` | All retained KEV rows preserve identifier, required action, due date and idempotent provenance; mismatches fail. Scope admission is checked with invented local fixture IDs. No network probe or asset assessment. |
| [YuKKi-OS](https://github.com/rakshas-oss/YuKKi-OS) | Security Hypercompiler Fabric (SHF) `PatchSlot` | Ephemeral signed generation-2 activation, failed-smoke-test preservation, replay rejection, independent candidate reopen and explicit signed generation-3 restoration in a separate toy slot. Actual production rollback requires a safe vendor-supported recovery policy. |

The Overhauled and Stovecoil checks run in a distinct Linux job against pinned source revisions, with locked Cargo test commands. Overhauled supplies its committed lockfile; Stovecoil does not, so CI resolves one before testing and archives the resulting lockfile and digest. Dependency resolution may differ between runs. Pull requests use invented offline advisory data. Scheduled or manual main-branch runs consume the verified evaluated fixture bundle; unavailable KEV data still allows the invented native conformance case but does not claim validation of a live snapshot. The isolated native job reports separately from fixture compilation, host replay and SHF. The six-hour cadence is unchanged.

A successful job produces `native-ecosystem-report.json` bound to the source manifest digest, upstream revisions, artifact count/size, resolved Stovecoil lockfile digest and KEV digest/count. Packaging validates this binding and records the job status, including failed, cancelled, abandoned or skipped runs. The archive's attested manifest covers the report. A local rendering of the evidence contract alone is not a native test result; trust the CI job and provenance, not a standalone JSON file.

SHF schema-2 reports additionally record the reopen and signed restoration checks; schema-1 historical reports show only their original checks. These tests are not production patch certification, physical accelerator testing or performance benchmarks.
