# Prepare a production patch candidate

[Home](../README.md) · [User guide](user-guide.md) · [Security policy](../SECURITY.md)

Smokepack can now **export a real Git patch** from an explicitly reviewed fix for an authorized local checkout of Rakshas-OSS Overhauled, YuKKi-OS, Stovecoil or Smokepack. This is different from the scheduled synthetic fixtures: the candidate contains actual selected repository changes, and remains private on your machine.

It is not an autonomous advisory-to-code generator. You supply a maintainer-reviewed fixed revision and the exact files to include. An advisory or AI suggestion alone cannot establish which source changes are correct, whether they fully fix a CVE, or whether they are safe to deploy.

For CVE-linked immutable private cases with explicit changed regression files and
repeatable operator-reviewed batch plans, see the [CVE-specific source archive](cve-source-archive.md).
The public scheduled archive includes advisory review tasks, not actual source patches.

## 1. Prepare the inputs

- Use a trusted local Git checkout of one of the four supported repositories. Its configured origin must match the selected Rakshas-OSS repository.
- Identify the exact base commit currently checked out and a reviewed fixed descendant commit already present in the same local repository.
- Confirm the official advisory, applicability, authenticity and completeness of the fix. No network access or remote fetching occurs in the exporter.
- Select the changed source files explicitly (up to 16 UTF-8 text files, 128 KiB each, 512 KiB total patch). New regular files are supported; deletions, symlinks, executable additions, mode changes, hidden paths and binary files are rejected. Workflow configuration is not an eligible path.
- If you have a compatible locally verified Smokepack source bundle or completed package, you may attach its public advisory context with `--archive`.

The sample CVE and file names below are illustrative placeholders; replace them with your actual reviewed inputs.

## 2. Generate the candidate

Run from the Smokepack source directory with Python 3.11+ and Git installed.

```sh
python3 tools/production_patch.py \
  --repository Overhauled \
  --checkout /path/to/Overhauled \
  --base BASE_COMMIT_SHA \
  --fixed REVIEWED_FIX_COMMIT_SHA \
  --cve CVE-2099-1000 \
  --file src/example.cpp \
  --output /path/to/private/patch-review \
  --confirm-reviewed
```

Add another `--file` for each reviewed changed file. Optionally supply `--archive /path/to/readable-results` to verify the matching archived advisory context; an absent advisory match does not prove applicability or non-applicability. Use full Git commit IDs matching the repository object format: 40 hexadecimal characters for SHA-1 or 64 for SHA-256 (Stovecoil). Abbreviations and mixed object formats are rejected. The output must be a new directory outside both source repositories.

`--confirm-reviewed` confirms your authority and prior review of the fixed reference. It is not a release or deployment approval. The tool reads commit contents rather than dirty working-tree files. It produces the diff and checks its applicability using a temporary Git index at the exact base; it does not change the real index, checkout, branch, or deployment.

## 3. Inspect the private output

| File | Meaning |
| --- | --- |
| `candidate.patch` | Standard Git unified diff of selected actual repository changes. |
| `review.json` | Exact base and fixed commit IDs, changed file hashes, patch hash, advisory context if supplied, application-check status, and explicit outstanding review/test states. |
| `README.md` | Human-readable results and promotion checklist. |
| `manifest.json` | SHA-256 integrity hashes of the other output files. |

The successful application check means the patch fits the recorded base, not that it corrects the CVE. Build, security review, staging and production approval remain explicitly unverified. Keep this output private; never upload it or local source to the public fixture archive.

## 4. Promote only through the normal release process

Independently review the selected patch and its omitted dependencies, verify its provenance, and replay the complete existing CI suite in a clean staging checkout at the exact base. Do not weaken or bypass tests. A maintainer must approve release and test rollback, monitoring, and recovery. Use the repository's normal pull-request and release process. Smokepack never automatically applies, merges, pushes or deploys production candidates, and the four-times-daily public archive remains synthetic-only.

The exporter does not invoke a model server or transmit data. Optional AI-assisted advisory review remains informational and separate.
