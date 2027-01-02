# User guide

[Home](../README.md) · [Latest results](https://github.com/rakshas-oss/smokepack/blob/archive/LATEST.md) · [Glossary](glossary.md)

You can use Smokepack without running anything: open the latest archived run, then select **Open the completed fixture package**. Each run has a readable overview, test results and links to supporting files.

The local commands below let you explore a small vulnerability example, prepare a production security update using public advisory information, or review selected local source code against a reference.

## Before you start

Run the commands from the Smokepack source checkout (the `main` branch).

- Install Python 3.11 or later, with timezone data.
- For local compilation and test replay, also install Node.js 24 or later.
- Obtain a complete, compatible archive package or source bundle. Use its actual directory path wherever the examples say `readable-results`, or [build one locally](#3-run-smokepack-locally).

A downloaded package includes its manifest and all referenced files. Downloading selected files alone may not be enough to verify it. The tools check their integrity before giving guidance. Older packages may require their recorded generator revision; the legacy four-example completed packages are not supported by this guidance command.

## 1. Explore a synthetic vulnerability

Choose one of the 16 examples in the [fixture guide](fixture-guide.md). For example:

```sh
python3 tools/guidance.py demo readable-results --fixture value-range
```

Read the resulting structured JSON (machine-readable text):

| Field | Meaning |
| --- | --- |
| `description` | What the example is intended to check. |
| `baseline_failing_vectors` | The published test cases that disagree with the intentionally incomplete original. |
| `positive_controls` | Valid-input test cases that are expected to be accepted. |
| `candidate_passed` | Whether every archived candidate result matches the expected result. |

You can also read the fixture's `README.md`, compare its original and corrected examples, and inspect its test cases in `vectors.json`.

The guidance command reads and verifies archived evidence; it does not run new tests. To independently replay the examples, use the local compilation commands below. These examples are educational models, not product-specific exploit procedures or proof of real-world vulnerability remediation.

## 2. Plan a production security update

A Common Vulnerabilities and Exposures identifier (CVE ID) names a publicly recorded vulnerability. Use the CVE you are reviewing to look up archived information:

```sh
python3 tools/guidance.py remediation readable-results --cve CVE-2099-1000
```

**Replace the invented example CVE with the actual identifier you are reviewing.**

The output contains the snapshot date, matching sampled publisher references, official catalog links and a change-control checklist. When a matching record appears in the retained CISA Known Exploited Vulnerabilities (KEV) catalog, it also includes the publisher's vendor/product, required action, deadline and available risk flags.

| KEV status | Meaning |
| --- | --- |
| `listed` | The CVE appears in the validated archived catalog. |
| `not-listed-in-snapshot` | No match was found in this particular complete snapshot. It may still be vulnerable or exploited. |
| `unavailable` | No complete KEV catalog is present in the input. No conclusion about listing status is possible. |

### Operator checklist

1. Confirm the installed product, edition and version against the current vendor advisory.
2. Review the publisher's required action and deadline; prioritize according to your organization's policy.
3. Obtain the official vendor-supported patch or mitigation and verify its signature or published integrity information.
4. Review dependencies and downtime. Back up the affected system and test the change in an isolated, representative staging environment.
5. Prepare a change window, acceptance criteria, monitoring and a tested vendor-supported recovery plan. Obtain the appropriate authorization.
6. Have the authorized operator apply the change according to vendor instructions. Verify the installed version and service health; record the result and residual risk.

Smokepack does not determine whether your assets are affected or identify a guaranteed fixed version. For an authorized Rakshas-OSS local checkout with an explicitly reviewed fixed commit, the separate [production patch exporter](production-patches.md) can generate a real Git candidate and check that it applies; it does not automatically apply or deploy it. Its archived advisory data can be older than the vendor's current guidance. The output explicitly leaves applicability unknown and deployment unauthorized. Keep asset inventories and change records private.

## 3. Run Smokepack locally

Run these commands in order from the project root, using new output directories.

```sh
# Run the offline unit tests (no live feeds).
python3 -m unittest discover -s tests -v

# Collect public advisory metadata and build a source bundle.
python3 smokepack.py build bundle --revision local-test

# Verify the bundle without executing downloaded programs.
python3 smokepack.py verify bundle --revision local-test

# Compile and independently replay the reviewed synthetic examples.
python3 tools/compile_fixtures.py bundle compiled
node tools/execute_fixtures.mjs compiled

# Write a completed local results package.
python3 tools/package_fixtures.py bundle compiled readable-results --native-status pending --workflow-run 0
```

Open `readable-results/README.md`. The two earlier guidance commands can now read this package. The build step contacts public feeds; the unit tests use invented data. A local build is not an attested GitHub workflow run and does not certify the native or cross-platform checks.

If you use PowerShell on Windows, the same commands work with `python` instead of `python3` if that is how Python was installed.

## 4. Read a completed run

| What to look at | What it tells you |
| --- | --- |
| Run README | Human-readable summary, test counts, source availability and links. |
| Fixture README | What the example checks, original vs. corrected results, and supporting files. |
| `completion.json` | Test results and individual validation statuses. |
| `critical-feed-report.json` | Sampled records with confirmed critical severity, not a list of all critical vulnerabilities. |
| `kev-ledger.json` / `kev-risk-report.json` | Complete retained KEV catalog and local review priorities, when available. |
| `manifest.json` | File hashes for checking integrity. |

**A failed original is expected.** A passing candidate means the small example met the listed test expectations. It does not establish that a particular product is repaired.

Separate validation statuses may say passed, failed, pending, cancelled, abandoned, skipped, not run, or not reported. No reported pass means that validation has not been established. If a feed is unavailable, Smokepack still evaluates all 16 reviewed examples.

For verification and build-provenance details, see the [technical reference](technical-reference.md#verify-a-completed-package). For the meaning of the native checks, see [native ecosystem validation](native-ecosystem.md).

## 5. Review source code for a CVE

Use this optional, local-only mode when you have permission to inspect the relevant source code. First locate the affected and fixed versions and the relevant source paths in the current vendor advisory. Obtain the applicable source and an authentic fixed reference through the vendor's authorized distribution channel.

This example compares two **local** source directories. Substitute your own approved paths, actual CVE and selected relative file names.

```sh
python3 tools/guidance.py source-review readable-results --cve CVE-2099-1000 --source-root ./local-source --reference-root ./vendor-fixed-source --file src/rule.rs
```

- Repeat `--file` for each relevant path, up to 16 unique files.
- Omit `--reference-root` to review the selected source without a fixed-reference comparison.
- Use UTF-8 text files (for example Rust, C/C++, Python, Go or Java), at most 128 KiB and 4,096 lines per file.
- Provide relative file paths only. Directory traversal, symlinks, binary and oversized files are rejected. No repository crawling, fetching, compiling, or execution occurs.

| Output | How to interpret it |
| --- | --- |
| `advisory_context` | The same archived CVE and publisher context as remediation guidance. |
| `local` / `reference` | Content hashes, line/byte counts, and the number and locations of lines that explicitly mention the CVE. |
| `comparison` | Identical bytes, different bytes, reference not provided, or the selected reference file is missing. |
| `line_changes` | Counts and numbered ranges of text edits, limited to 64 reported ranges per file. Start/end numbers are one-based and inclusive. |
| `applicability` | Unknown: even identical bytes in selected files do not prove that the complete installed product is fixed. |

Open the reported ranges in your authorized local editor and review the vendor's defensive changes. A differing file may contain unrelated changes; matching files may omit other vulnerable code. Newline or encoding differences may affect byte hashes without changing reported line ranges. A missing literal CVE reference is not evidence of safety. The tool does not authenticate the reference, perform semantic vulnerability detection, identify dangerous inputs, or synthesize a patch.

Without optional LLM assistance, the report prints no source snippets and does not upload the source or report. Keep the output private because paths, fingerprints and advisory context may be sensitive. Review only source you are authorized to inspect and use the vendor-supported change-control process described above.

## 6. Optional LLM-assisted review

Choose a local or hosted language model to interpret verified advisory records, explain defensive changes between selected local and reference source, and identify missing evidence for a vendor-supported change. Model suggestions are not verified findings.

This is a **manual opt-in**; the six-hour public archive workflow never contacts a model. Python 3.11+ is sufficient; no provider SDK is required.

### Choose a model and server

Select the API protocol with `--provider` (or `SMOKEPACK_LLM_PROVIDER`) and an available model ID with `--model` (or `SMOKEPACK_LLM_MODEL`). There is no fixed model catalog. Configure credentials through environment variables, not command arguments, committed files or public CI.

| Provider option | Server/API | Configuration |
| --- | --- | --- |
| `ollama` | Local Ollama HTTP API | Default `http://127.0.0.1:11434/api`; any installed chat model |
| `compatible` | Chat-completions-compatible servers: vLLM, llama.cpp, LM Studio, OpenRouter, Groq, Mistral, DeepSeek, Hugging Face routers, Azure OpenAI v1 and others | Required `--base-url` (or `SMOKEPACK_LLM_BASE_URL`); optional `SMOKEPACK_LLM_API_KEY` bearer token |
| `anthropic` | [Claude Messages API](https://platform.claude.com/docs/en/api/http/messages/create) | `ANTHROPIC_API_KEY` or `SMOKEPACK_LLM_API_KEY` |
| `gemini` | [Google Gemini Developer API](https://ai.google.dev/api/generate-content) | `GEMINI_API_KEY` or `SMOKEPACK_LLM_API_KEY` |
| `openai` | [OpenAI Responses API](https://developers.openai.com/api/docs/guides/text) | `OPENAI_API_KEY` or `SMOKEPACK_LLM_API_KEY` |

For Ollama on another server, set a base URL ending in `/api`; set `SMOKEPACK_LLM_API_KEY` if that server expects bearer authentication. For a compatible server, use its API base (usually ending in `/v1`, not `/chat/completions`). Remote connections require HTTPS; plain HTTP is allowed only for loopback addresses. Custom bases are supported only for the `compatible` and `ollama` protocols; other native providers use fixed API addresses. The generic key is scoped to the provider you select; unset it before switching servers unless it is valid for the next one. Vendor-specific keys are not forwarded to custom endpoints.

The model must support the selected non-streaming chat/response protocol and produce complete JSON. Not every model, endpoint, authentication scheme, or feature is compatible. Other APIs (such as direct AWS Bedrock or Vertex AI) need a compatible gateway or a separate adapter. Model names may include organization and tag identifiers. The tool does not download or run model weights itself.

### Review public advisory information

Local Ollama example (start your server and install the model separately):

```sh
python3 tools/guidance.py remediation readable-results --cve CVE-2099-1000 \
  --llm metadata --provider ollama --model qwen2.5:7b
```

Local alternative via an OpenAI-compatible API:

```sh
python3 tools/guidance.py remediation readable-results --cve CVE-2099-1000 \
  --llm metadata --provider compatible --base-url http://127.0.0.1:8000/v1 \
  --model YOUR_MODEL_ID
```

For a hosted gateway, replace the base URL and model ID with the provider's documented values and securely configure its credential as `SMOKEPACK_LLM_API_KEY` if required. To use a native hosted provider, select `anthropic`, `gemini` or `openai` with a model available to your account and its corresponding key. Hosted usage may incur charges.

For repeated use, set `SMOKEPACK_LLM_PROVIDER`, `SMOKEPACK_LLM_MODEL` and, when needed, `SMOKEPACK_LLM_BASE_URL` instead of passing flags. Legacy `OPENAI_MODEL` and `OPENAI_API_KEY` still work with the OpenAI provider; an existing legacy-only environment implies that provider. New configurations should always select one explicitly. There is no automatic provider failover or request retry.

### Review source evidence without sending source text

```sh
python3 tools/guidance.py source-review readable-results --cve CVE-2099-1000 \
  --source-root ./local-source --reference-root ./vendor-fixed-source --file src/rule.rs \
  --llm metadata --provider ollama --model qwen2.5:7b
```

Metadata mode sends public advisory context, anonymous file IDs, file extensions, counts and change ranges—not source text, file paths or hashes. Even structural metadata may be sensitive; use these options only if your organization permits processing at the chosen destination.

### Let the model examine selected source text

```sh
python3 tools/guidance.py source-review readable-results --cve CVE-2099-1000 \
  --source-root ./local-source --reference-root ./vendor-fixed-source --file src/rule.rs \
  --llm source --allow-source-upload --provider ollama --model qwen2.5:7b
```

Replace the invented CVE and paths with your authorized review inputs. This sends the selected local and reference text to the configured server, even if it is on your own machine. A local gateway may itself forward requests to a hosted model; confirm its routing and retention settings. Review selected files for credentials, private data and licensing restrictions before sending them. The total source text is capped at 64 KiB and serialized evidence at 128 KiB.

There is no automatic repository upload, patch generation, tool execution or deployment. The OpenAI adapter requests `store=false`; other APIs and gateways have their own retention policies. No adapter promises zero data retention.

### Read the AI result

The deterministic local report retains its original evidence. An optional `llm_review` section records the provider, requested model, provisional observations keyed to anonymous file IDs, review and verification suggestions, missing evidence, and limitations. The local file-ID map lets you find the selected paths. Models can misinterpret evidence or follow misleading source text; verify all claims independently against current vendor guidance. Do not treat the result as a proven finding or safe patch or publish private review output.

An incomplete, failed or malformed model response is recorded as `unavailable` with a nonzero exit status; deterministic evidence remains visible. No model response is needed for Smokepack's automated archive.
