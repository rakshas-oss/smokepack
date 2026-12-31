# Native ecosystem and user guidance

[Home](../README.md) · [Step-by-step user guide](user-guide.md) · [Technical reference](technical-reference.md)

Smokepack uses existing Rakshas-OSS components to validate its public evidence and reviewed synthetic examples. It does not combine scanning and live production changes into its public archive workflow.

## 1. Understand a vulnerability in a local synthetic example

See [explore a synthetic vulnerability](user-guide.md#1-explore-a-synthetic-vulnerability) for the command, inputs and output. This route explains failures and corrections in the reviewed examples. It is not a real-product exploit demonstration.

## 2. Plan a production remediation

See [plan a production security update](user-guide.md#2-plan-a-production-security-update) for the CVE lookup, publisher data and operator checklist. This route supplies guidance only; actual vendor updates require an authorized operator. See [local source-code review](user-guide.md#5-review-source-code-for-a-cve) for bounded comparisons of operator-selected source and an optional vendor-fixed reference.

## 3. Native validation in CI

Continuous integration (CI) runs checks using the three upstream projects. Their source revisions are pinned to the verified published release commits rather than silently following a moving branch. Current daily validation targets Overhauled v1.22.0, Stovecoil v0.3.0 (SHA-256 Git object format), and YuKKi-OS v6.35.0. The historical initial hypercompile replay remains pinned to v6.34.0.

| Repository | What it contributes | What a passing check establishes |
| --- | --- | --- |
| [Overhauled](https://github.com/rakshas-oss/Overhauled) | Bounded workload admission and logical lane selection. | Every synthetic artifact pair fits the tested request/retained-byte rules, rejection does not leak reservations, resources are released, and lane fallback is deterministic. |
| [Stovecoil](https://github.com/rakshas-oss/Stovecoil) | Exact CVE matching, advisory record handling and bounded authorization policy. | Retained KEV records preserve identifier, action, deadline and source without duplicate provenance. Mismatched identifiers are rejected; invented scope identifiers are checked locally. The released administrator alert producer unit tests also run, validating failure/clear distinction, deduplication and bounds. |
| [YuKKi-OS](https://github.com/rakshas-oss/YuKKi-OS) | Security Hypercompiler Fabric (SHF). | Smokepack creates an unsigned proposal from an invented Stovecoil-shaped alert and the reviewed toy WASM pair. The exact proposal is signed using an ephemeral test key and activates in an isolated test slot; a failed smoke test preserves the prior revision, stale updates are rejected, a candidate can reopen, and a separately signed newer generation can restore the original toy artifact. |

### Implementation details

| Native code | Where used |
| --- | --- |
| Overhauled: `admission::Budget`, `scheduling::select_domain` | `tools/smokepack_overhauled.rs` |
| Stovecoil: `apply_cisa_kev_entry`, `CveRecord`, `AuthorizationScope` | `tools/smokepack_stovecoil.rs` |
| YuKKi-OS: SHF `PatchSlot` | `tools/smokepack_shf.rs` |

Overhauled and Stovecoil run together in a distinct Linux native job; YuKKi-OS SHF has another Linux job. Pull requests use invented offline advisory inputs. Scheduled and manual main-branch runs consume the verified evaluated bundle. Missing KEV data permits the invented conformance case but cannot establish validation of a live catalog.

Overhauled supplies a committed Cargo lockfile. Stovecoil resolves dependencies before its locked test command because its pinned source has no committed lockfile. The resulting lockfile and digest are archived; dependency versions may differ between runs.

### Evidence to inspect

- `native-ecosystem-report.json` and `stovecoil-Cargo.lock` are included when the Overhauled/Stovecoil job passes. The report is bound to the source manifest digest, upstream revisions, artifact count/size, resolved lockfile digest and KEV digest/count (when available).
- `shf-execution-report.json` is included when the YuKKi-OS SHF job passes. Schema 2 adds independent reopen and generation-3 signed restoration, after generation-2 activation. Current release-pinned runs also record the digest of the exact Smokepack-generated unsigned proposal, and package it as each fixture's `shf-proposal.json`. Historical reports retain their original checks only. The invented alert and CVE are test inputs, never a real asset or advisory match.
- `completion.json` records each job's status separately. Packaging verifies the available evidence against the bundle before the archive manifest receives build-provenance attestation.

A standalone JSON report is not independent assurance that a native test ran; verify the actual workflow and its provenance. No native check establishes physical NUMA placement, hardware accelerator performance, real product exploitability, asset exposure, or production patch certification. A production recovery procedure must follow approved, vendor-supported policy.
