import argparse
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from contextlib import redirect_stderr

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import patch_plan as plan

try:
    import install_patch as installer
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ModuleNotFoundError as exc:
    if exc.name not in ("cryptography", "fcntl"):
        raise
    installer = None


class TestPlan(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.row = dict(asset="server", target="node", cve="CVE-2026-1234", priority=91)
        self.snapshot = dict(schema="stovecoil.alerts.v1", generated=100, ok=True,
                             total=1, rows=[self.row])
        self.args = argparse.Namespace(**self.row, kind="kernel", alerts=root / "alerts",
                                       artifact=root / "payload.deb", installed="1.0",
                                       package="linux-image-2.0", architecture="amd64",
                                       version="2.0", running="1.0", release="2.0")
        self.args.alerts.write_text(json.dumps(self.snapshot))
        self.args.artifact.write_bytes(b"sample")

    def test_llm_planner_opt_in_uses_only_public_advisory_and_keeps_manifest(self):
        import guidance
        root = self.args.alerts.parent
        base = ["patch_plan.py", "--alerts", str(self.args.alerts), "--archive", "archive",
                "--target", "node", "--asset", "server", "--cve", self.row["cve"],
                "--artifact", str(self.args.artifact)]
        kernel = ["kernel", "--architecture", "amd64", "--installed", "1.0",
                  "--version", "2.0", "--running", "1.0", "--release", "2.0"]
        evidence = {"publisher_record": {"vendorProject": "example"}, "kev_status": "listed"}
        with patch.object(plan.time, "time", return_value=100), (
            patch.object(guidance, "remediation", return_value=evidence)
        ), patch.object(guidance, "analyze", return_value={"status": "completed"}) as review:
            with patch.object(sys, "argv", base + ["--output", str(root / "offline")] + kernel):
                plan.main()
            review.assert_not_called()
            opts = ["--llm", "metadata", "--provider", "ollama", "--model", "local"]
            with patch.object(sys, "argv", base + ["--output", str(root / "online")] + opts + kernel):
                plan.main()
            self.assertEqual(review.call_args.args, (evidence, "metadata", "local"))
            self.assertEqual(review.call_args.kwargs, {"provider": "ollama", "base_url": None})
            self.assertEqual((root / "offline/manifest.json").read_bytes(),
                             (root / "online/manifest.json").read_bytes())
            self.assertFalse(json.loads((root / "online/review.json").read_text())["deployment_authorized"])
            review.side_effect = guidance.ReviewUnavailable("unavailable")
            with patch.object(sys, "argv", base + ["--output", str(root / "failed")] + opts + kernel):
                with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    plan.main()
            self.assertFalse((root / "failed").exists())

    def test_alert_gate(self):
        for bad in (dict(ok=False), dict(generated=101), dict(total=2),
                    dict(rows=[self.row, self.row], total=2)):
            with self.assertRaises(ValueError):
                plan.match(self.snapshot | bad, "node", "server", self.row["cve"], 100)
        for target, now in (("other", 100), ("node", 86500)):
            with self.assertRaises(ValueError):
                plan.match(self.snapshot, target, "server", self.row["cve"], now)

    def test_wasm(self):
        a = self.args
        a.kind, a.component, a.generation = "wasm", "worker", 2
        a.baseline = a.alerts.parent / "baseline"
        a.baseline.write_bytes(b"\0asm\1\0\0\0")
        a.artifact.write_bytes(a.baseline.read_bytes() + b"\0\1\0")
        m, report = plan.proposal(a, 100)
        self.assertEqual(m["replacement_sha256"], list(hashlib.sha256(a.artifact.read_bytes()).digest()))
        self.assertFalse(report["deployment_authorized"])
        a.baseline = a.artifact
        with self.assertRaises(ValueError):
            plan.proposal(a, 100)

    def test_kernel_requires_new_image(self):
        self.args.release = "1.0"
        self.args.package = "linux-image-1.0"
        with self.assertRaises(ValueError):
            plan.proposal(self.args, 100)

    @unittest.skipIf(installer is None, "requires Linux and cryptography")
    def test_signed_scope(self):
        raw = json.dumps(plan.proposal(self.args, 100)[0]).encode()
        key = Ed25519PrivateKey.generate()
        signed = installer.DOMAIN + raw
        sig = key.sign(signed)
        policy = dict(target="node", asset="server",
                      public_key=key.public_key().public_bytes_raw().hex(),
                      approved_sha256=hashlib.sha256(signed).hexdigest())
        installer.authorize(raw, sig, policy, 100)
        with self.assertRaises(InvalidSignature):
            installer.authorize(raw + b" ", sig, policy, 100)
        for override, now in ((dict(target="other"), 100), (dict(approved_sha256=""), 100), ({}, 3700)):
            with self.assertRaises(ValueError):
                installer.authorize(raw, sig, policy | override, now)

    @unittest.skipIf(installer is None, "requires Linux and cryptography")
    def test_kernel_preflight(self):
        m, _ = plan.proposal(self.args, 100)
        folder = self.args.alerts.parent
        with patch.object(installer, "BOOT", folder), patch.object(installer.os, "uname") as uname, (
            patch.object(installer, "run")
        ) as run:
            uname.return_value.release = "1.0"
            run.side_effect = ["amd64", m["package"], "amd64", "2.0", "linux-image-1.0",
                               "installed 1.0", "", "", ""]
            for prefix in ("vmlinuz-", "initrd.img-"):
                (folder / (prefix + "1.0")).write_bytes(b"old")
            installer.preflight(m, self.args.artifact)
            self.assertIn("--no-act", run.call_args.args)
            run.side_effect = ["amd64", m["package"], "amd64", "2.0"]
            uname.return_value.release = "other"
            with self.assertRaises(ValueError):
                installer.preflight(m, self.args.artifact)
            with self.assertRaises(ValueError):
                installer.stage(self.args.artifact, folder / "copy", "0" * 64)
