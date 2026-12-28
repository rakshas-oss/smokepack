# Glossary

[Home](../README.md) · [User guide](user-guide.md) · [Technical reference](technical-reference.md)

| Term | Plain-language meaning |
| --- | --- |
| Advisory | A notice from a vendor or security organization describing a security issue and, where available, recommended action. |
| CISA | The United States Cybersecurity and Infrastructure Security Agency. |
| CVE | Common Vulnerabilities and Exposures: a shared identifier for a publicly recorded vulnerability. |
| CVSS | Common Vulnerability Scoring System: a standardized severity score; versions 3 and 4 range from 0 to 10. Severity is not the same as known exploitation. |
| CWE | Common Weakness Enumeration: a classification of common software or hardware weaknesses. |
| KEV | Known Exploited Vulnerabilities: CISA's catalog of vulnerabilities with evidence of exploitation. Inclusion alone does not establish a critical CVSS score or whether your assets are affected. |
| NVD | National Vulnerability Database, maintained by the U.S. National Institute of Standards and Technology (NIST). |
| SBOM | Software Bill of Materials: an inventory of software components. |
| VEX | Vulnerability Exploitability eXchange: a document communicating claims about the applicability or status of a vulnerability in a product. |
| Fixture | A small, reviewed synthetic example with known expected behavior. |
| Baseline | The intentionally incomplete version of a fixture, used to demonstrate a failure. |
| Candidate / workaround | The corrected version of a fixture. It is not a vendor patch. |
| Test vector | An input and its expected result; a positive control is an expected accepted input. |
| Regression test | A check that a specified behavior remains correct after a change. |
| WASM | WebAssembly: a portable executable format used here to replay the small examples. |
| SHF | YuKKi-OS Security Hypercompiler Fabric: the runtime interface used for test-only signed activation and restoration. |
| Native check | A check using an actual upstream runtime or library rather than a stand-in implementation. |
| Admission control | Checking that a workload fits the permitted request and memory budgets before accepting it. |
| NUMA | Non-Uniform Memory Access: a hardware memory architecture where access cost can differ by CPU/memory location. Logical lane selection alone does not prove physical placement. |
| CI | Continuous integration: automated build and test jobs, such as GitHub Actions. |
| Manifest | A file listing the expected files and their integrity hashes. |
| SHA-256 | Secure Hash Algorithm 256-bit: produces a content fingerprint used to detect changes. A matching hash by itself does not identify the publisher. |
| Attestation | A verifiable statement about how an artifact was produced; in Smokepack, GitHub build provenance for the package manifest. |
| Provenance | The recorded source and history of information or an artifact. |
| Lockfile | A record of dependency versions resolved for a particular software build. |
| Restoration / rollback | Reverting to a known artifact or recovery state under an approved policy; Smokepack exercises signed restoration only in ephemeral synthetic slots. |
| Schema | The expected structure and fields of a data document. |
| SSVC | Stakeholder-Specific Vulnerability Categorization, a vulnerability decision framework. Smokepack's local review tiers are not an SSVC assessment. |
