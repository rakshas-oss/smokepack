# From an affected Stovecoil asset to a reviewed update

The planner prepares one unsigned proposal. CI also exercises this exact proposal format using an invented local alert and the synthetic WASM fixtures; YuKKi signs and tests it in an ephemeral slot. Daily native conformance pins the published Stovecoil v0.3.0 and YuKKi-OS v6.35.0 releases; it does not install a product patch. It matches the exact target, asset
and CVE in a successful Stovecoil v1 browser snapshot less than 24 hours old.
Only 100 pairs are exported. Review the omitted count and consult full
inventory for missing pairs. Treat snapshots as untrusted evidence.
Confirm the affected build, vendor advisory and fix independently.

## Plan on the review machine

Use Python 3.11+, a verified Smokepack archive and an authenticated vendor
package. Replace the example identifiers and versions with real inventory
and package values. For optional model-assisted metadata review choose a provider,
model and any required credentials as in the [LLM guide](user-guide.md#6-optional-llm-assisted-review).
Omit `--llm metadata` and the provider options for offline use. Only public advisory evidence goes to the
model. Known exploited entries receive expedited review. The model helps
plan verification and recovery. It cannot select hosts, supply executables,
sign a manifest or authorize installation. An unavailable model review prevents the
proposal from being written; omit the opt-in to prepare an offline proposal.
The old `--openai` flag remains an alias for `--llm metadata --provider openai`.

```sh
python3 tools/patch_plan.py --alerts stovecoil-alerts.json --archive readable-results \
  --target node-a --asset server-a --cve CVE-2099-1000 --llm metadata --provider ollama --model qwen2.5:7b \
  --artifact vendor.deb --output private-review kernel \
  --architecture amd64 --running 6.1.0-30-amd64 --installed 6.1.124-1 \
  --release 6.1.0-31-amd64 --version 6.1.128-1
```

The running and replacement releases are kernel names as reported by
uname -r. Installed and version are Debian package versions. Only parallel
linux-image-RELEASE packages are supported. For a single native package,
replace the kernel subcommand and its arguments with
`deb --package NAME --architecture amd64 --installed OLD --version NEW`.

For a reviewed host WebAssembly guest, supply its binary as --artifact and use
`wasm --baseline current.wasm --component xpu-worker --generation 2`.
Use a unique target matching the configured Overhauled receiver audience.
Follow [YuKKi SHF](https://github.com/rakshas-oss/YuKKi-OS/blob/main/docs/SECURITY_HYPERCOMPILER.md)
and [the proposed sender adapter](https://github.com/rakshas-oss/YuKKi-OS/pull/346)
for separate signature, approval, compilation, probe and authenticated delivery.
The Debian installer rejects this schema. Never send kernel packages as guests.

## Authorize one Debian or Ubuntu host

1. Review review.json and manifest.json. Compare the package SHA-256 to
   authenticated distribution metadata and verify the fix applies. Package
   maintainer scripts run as root. Confirm the complete dependency set is
   already installed, free boot space, Secure Boot compatibility, fallback
   entry, console access, backup and maintenance window. Test on a canary.
2. With a separate publisher key, sign the bytes consisting of ASCII
   `smokepack-deb/1`, one zero byte and the exact manifest.json bytes
   using Ed25519. Store the raw 64-byte signature in manifest.sig.
   Provision the root-owned /etc/smokepack/approval.json independently
   through host management. Set target and asset from trusted inventory,
   public_key to the pinned 32-byte raw public key in hex and approved_sha256
   to the lowercase digest of those same domain-prefixed manifest bytes.
   Keep the directory and policy writable only by root. Never import a
   policy or key from the update bundle.
3. Use existing authenticated management to stage only manifest.json,
   manifest.sig and payload.deb in a private host directory. Deploy reviewed
   install_patch.py and patch_plan.py together under /opt/smokepack with
   a root-controlled Python environment including cryptography >= 40.
   Run locally as root with Python isolated mode. Example preflight

```sh
/opt/smokepack/venv/bin/python -I /opt/smokepack/install_patch.py /var/lib/smokepack/canary
```

Append --install only during the authorized window (at most one hour).
Serialize with other package management. A failed dpkg transaction can
leave partial changes. Stop rollout and inspect dpkg state and logs.
The image package can change boot defaults through distribution hooks.
The installer checks the old and new image and initrd files for presence
and size only. Inspect boot entries before any supervised reboot.
After boot, repeat with --verify-boot to check the running release and
installed version. This read-only check permits expired manifests with
the same local approval. Check services, drivers and CVE status independently.
If boot fails, select the retained previous kernel from the console and
investigate before retrying. Revoke the approval after reconciliation.

No automatic reboot, unattended fleet push, dependency resolver, kernel
source generation, live patching or rollback is included. Other package
formats and same-release kernel replacements are unsupported.

Run `python3 -m unittest discover -s tests -p test_patch_plan.py -v` on
Linux with cryptography >= 40 to exercise the signature and installer tests.
