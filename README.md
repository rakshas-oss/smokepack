# Smokepack archive

A public history of advisory sampling and simulated defensive fixture validation. Start with the latest results or browse previous runs.

| Browse | What you will find |
| --- | --- |
| [Latest run](LATEST.md) | Readable results, critical advisory counts, validation status and links to the finished package. |
| [Daily fixture packages](fixtures/) | The first completed package for each date. |
| [Same-day reruns](fixtures/_runs/) | Independent rerun packages, preserved separately. |
| [Validation history](fixtures/_validations/) | Per-run completion, evidence and integrity hashes. |
| [Daily source bundles](daily/) | Original advisory metadata and fixture inputs. |
| [Project overview and instructions](https://github.com/rakshas-oss/smokepack/tree/main) | How Smokepack works and how to reproduce results. |

## Reading a completed package

Open its README for the result summary, then choose a fixture directory. New packages include a description of each fixture and links to its example source, candidate changes, regression vectors and compiled modules. Older packages retain their original format and integrity manifests.

The baseline is intentionally incomplete; a candidate that passes all vectors demonstrates behavior only in the synthetic example. Host WebAssembly, Linux/macOS/Windows replay and native YuKKi-OS checks are reported separately. Feed outages and missing ratings are explicit.

**No product patches are deployed.** These are synthetic defensive examples and bounded samples of public advisory metadata, not real vulnerability fixes or exhaustive security coverage. Historical evidence is append-only by the workflow; navigation pages may be refreshed.
