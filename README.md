# Smokepack

**Public security-advisory intelligence and reproducible defensive testing.**

Smokepack collects public vulnerability advisories, highlights critical issues and known exploitation, and tests small examples of defensive fixes. It helps users understand vulnerabilities, review security updates and independently inspect the evidence.

It also exports private, real Git patch candidates from maintainer-reviewed fixes for authorized Rakshas-OSS local checkouts. It does not scan live systems, create product-specific exploits or install patches through the exporter. A separate [operator-run installer](docs/patch-delivery.md) supports approved Debian packages and parallel kernel images.

## Start here

| What do you want to do? | Where to go |
| --- | --- |
| See the latest results | [Latest archived run](https://github.com/rakshas-oss/smokepack/blob/archive/LATEST.md) |
| Understand a vulnerability and its correction | [Fixture guide](docs/fixture-guide.md) |
| Look up a CVE and plan a production patch | [User guide](docs/user-guide.md#2-plan-a-production-security-update) |
| Find distinct CVE review tasks and archive reviewed source fixes | [CVE-specific source archive](docs/cve-source-archive.md) |
| Export a real Git patch from a reviewed fix | [Production patch candidates](docs/production-patches.md) |
| Review selected source files associated with a CVE | [Local source-code review](docs/user-guide.md#5-review-source-code-for-a-cve) |
| Ask a model of your choice to help interpret the evidence | [Optional AI-assisted review](docs/user-guide.md#6-optional-llm-assisted-review) |
| Run Smokepack yourself | [Quick start](docs/user-guide.md#3-run-smokepack-locally) |
| See what the other Rakshas-OSS projects contribute | [Native ecosystem](docs/native-ecosystem.md) |
| Inspect sources, limits and verification | [Technical reference](docs/technical-reference.md) |
| Track newly added or changed known-exploited vulnerabilities | [CISA KEV change history](https://github.com/rakshas-oss/smokepack/blob/archive/kev/LATEST.json) |

## What Smokepack does

1. **Collect:** read 15 public advisory queries, including Canada's Cyber Centre, CISA, NIST and international security publishers.
2. **Prioritize:** separately identify confirmed critical severity and known-exploited vulnerabilities. Preserve the complete validated CISA Known Exploited Vulnerabilities (KEV) catalog when available.
3. **Demonstrate:** generate 16 small security-rule examples across eight areas. Each compares an intentionally incomplete original with a proposed correction.
4. **Test:** compile both versions to WebAssembly (WASM) and check their behavior. Independent platform and native-runtime jobs provide additional evidence.
5. **Archive:** save the results, source metadata, example changes, compiled files and integrity records for review. Each completed run also includes a deduplicated CVE review index; reviewed source candidates can be saved in a separate private archive.

The pipeline is scheduled four times daily: **3:17 a.m., 9:17 a.m., 3:17 p.m. and 9:17 p.m. Toronto time**. GitHub may delay a scheduled run. See [workflow status](https://github.com/rakshas-oss/smokepack/actions/workflows/daily.yml) or [archive history](https://github.com/rakshas-oss/smokepack/tree/archive).

## User guidance and patch preparation

| Mode | What you get |
| --- | --- |
| Vulnerability demonstration | A safe, synthetic example showing why an incomplete rule fails and whether the corrected example meets its test expectations. |
| Production remediation guidance | Archived CVE information, publisher references, remediation deadlines when available, and an operator checklist for a vendor-supported update. |
| Local source-code review | Inspect explicitly selected local source files and compare them with an optional vendor-fixed reference; mark changed source ranges for authorized review. |
| Production patch candidate | Export selected, reviewed changes from an exact local fixed commit into a private Git patch, with an application check and integrity record. |

The guidance modes read a verified local bundle or compatible completed package; the production exporter works from local Git commits and can optionally verify an archive for advisory context. The source-review mode also reads explicitly selected local source files without uploading or executing them by default. Optional LLM assistance is an explicit request to your selected model server; source text is sent only with a separate consent flag. No mode scans a target, downloads a product patch, or authorizes deployment. Production candidates are local-only and require separate build, review and staging approval. Follow the [step-by-step user guide](docs/user-guide.md) for commands and output interpretation.

## How the ecosystem fits together

Read the [Rakshas-OSS research abstract](https://github.com/rakshas-oss/YuKKi-OS/blob/main/docs/RESEARCH_ABSTRACT.md) for Smokepack’s role in testing reviewed fixes and links to the three papers on Zenodo.

Latest research editions (2 January 2027, CC BY 4.0); see [CITATION.cff](CITATION.cff):

- **Research Program, v1.3** — [10.5281/zenodo.25901301](https://doi.org/10.5281/zenodo.25901301) ([all versions](https://doi.org/10.5281/zenodo.25182194)).
- **Architectural Review and Reproducibility Assessment, v1.2** — [10.5281/zenodo.25901346](https://doi.org/10.5281/zenodo.25901346) ([all versions](https://doi.org/10.5281/zenodo.25461149)).
- **The Conductor and the Fault Lines, v1.1** — [10.5281/zenodo.25901357](https://doi.org/10.5281/zenodo.25901357) ([all versions](https://doi.org/10.5281/zenodo.25621516)) (security, QoS and industrial-control boundaries).

See the [publication register](https://github.com/rakshas-oss/YuKKi-OS/blob/main/docs/RESEARCH_PUBLICATION.md) for earlier immutable editions. The addenda pin [Smokepack source](https://github.com/rakshas-oss/smokepack/commit/5b6e34e8e40f84d03c32af1b47502d83a755c248). The merged development scope includes deduplicated CVE review, exact-commit reviewed patch export, separately operator-approved signed Debian/Ubuntu package and parallel kernel-image staging, and optional provider-neutral AI assistance. Metadata is the default model input; source sharing requires explicit consent. These are not autonomous deployment, live kernel patching, or certification of AI output.

These are research DOIs, not software-release identifiers, security certifications or evidence of deployed patches.

| Project | Contribution |
| --- | --- |
| [Stovecoil](https://github.com/rakshas-oss/Stovecoil) | Validate vulnerability identifiers, advisory information and evidence provenance (where the information came from). |
| [Overhauled](https://github.com/rakshas-oss/Overhauled) | Check resource limits, release of reservations and logical workload routing. |
| [YuKKi-OS](https://github.com/rakshas-oss/YuKKi-OS) | Test signed activation, rejection of stale updates and controlled restoration through the Security Hypercompiler Fabric (SHF). |
| [Smokepack](https://github.com/rakshas-oss/smokepack) | Collect, demonstrate, verify and archive the results. |

See [native ecosystem validation](docs/native-ecosystem.md) for exact interfaces, evidence and limitations.

## Read the results correctly

- An incomplete **baseline** is expected to fail some checks. A **candidate** should pass all its listed tests.
- A passing example is not proof that a real product is secure or patched.
- Host, platform, SHF and ecosystem checks have separate statuses. A failed, pending or skipped check is not a pass.
- Missing feeds are not empty feeds. The complete KEV snapshot is retained only when validated; other sources are bounded samples.
- Confirm applicability and current vendor instructions before an authorized production change.

Questions about terminology? See the [glossary](docs/glossary.md). For reporting a security issue, see the [security policy](SECURITY.md).
