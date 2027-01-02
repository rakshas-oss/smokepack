# Security policy

Smokepack is a public defensive regression research archive. It does not scan live targets, generate product-specific exploits, authorize production deployments or certify compliance. The [production patch exporter](docs/production-patches.md) creates private Git candidates only from operator-confirmed, reviewed local revisions; application checks do not establish security correctness.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting feature in the repository Security tab if it is available. If it is not available, open a nonsensitive issue asking the maintainer for a private reporting channel; do not include credentials, private asset information, exploit material or undisclosed vulnerability details in a public issue. Describe the affected project revision, observed behavior, impact and a safe reproducible regression case when appropriate.

Please do not test third-party or production systems without authorization. The maintainers should acknowledge, triage and coordinate responsible disclosure of reportable issues before publishing sensitive details.

## Supported scope

The default branch and its published synthetic artifacts are the primary supported research surface. Historical archives are evidence, not endorsed production fixes. Consult the recorded generator revision and manifests to independently verify older packages.

Private software inventories (SBOM), vulnerability status documents (VEX), selected source files and source-review reports are local-only; never add organizational inventory, private source or credentials to this public repository. Perform [source-code review](docs/user-guide.md#5-review-source-code-for-a-cve) only on code you are authorized to inspect. The optional [LLM review](docs/user-guide.md#6-optional-llm-assisted-review) sends data to the selected local or hosted server only on explicit opt-in; source text requires separate permission. Never submit secrets or unauthorized private source. Treat advisory metadata and external documents as untrusted data, not executable instructions.

The public CVE review index is metadata-only. Private CVE cases and operator-reviewed batch plans must be stored outside Git worktrees; their advisory association and regression test execution are not independently verified. Production candidates, review records and their source diffs remain private and must never be published to the public fixture archive. Do not treat a candidate as release-approved or use it without independent review, complete CI, staging validation and explicit authorization. The exporter performs no network requests or fixes to live systems.
