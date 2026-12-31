"""Local, operator-invoked installer for one approved Debian package or kernel image."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
if sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from patch_plan import check_deb, read, require, unique

DOMAIN = b"smokepack-deb/1\0"
POLICY = Path("/etc/smokepack")
BOOT = Path("/boot")


def authorize(raw, signature, policy, now, *, verify_only=False):
    signed = DOMAIN + raw
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(policy["public_key"])).verify(signature, signed)
    require(hashlib.sha256(signed).hexdigest() == policy["approved_sha256"])
    m = json.loads(raw, object_pairs_hook=unique)
    check_deb(m)
    require(m["target"] == policy["target"] and m["asset"] == policy["asset"])
    require(m["issued_at"] <= now and (verify_only or now < m["expires_at"]))
    return m


def run(*args):
    result = subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE,
                            cwd="/", env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    return result.stdout.strip()


def installed(package):
    return run("/usr/bin/dpkg-query", "-W", "-f=${db:Status-Status} ${Version}", package)


def bootable(release):
    for prefix in ("vmlinuz-", "initrd.img-"):
        path = BOOT / (prefix + release)
        require(path.is_file() and path.stat().st_size > 0)


def preflight(m, path):
    require(run("/usr/bin/dpkg", "--print-architecture") == m["architecture"])
    for field in ("Package", "Architecture", "Version"):
        require(run("/usr/bin/dpkg-deb", "-f", path, field) == m[field.lower()])
    kernel = m["schema"] == "smokepack.kernel.v1"
    if kernel:
        require(os.uname().release == m["running"])
        bootable(m["running"])
        for prefix in ("vmlinuz-", "initrd.img-"):
            require(not os.path.lexists(BOOT / (prefix + m["release"])))
        old = "linux-image-" + m["running"]
        packages = run("/usr/bin/dpkg-query", "-W", "-f=${Package}\n").splitlines()
        require(m["package"] not in packages)
    else:
        old = m["package"] + ":" + m["architecture"]
    require(installed(old) == "installed " + m["installed"])
    run("/usr/bin/dpkg", "--compare-versions", m["version"], "gt", m["installed"])
    require(not run("/usr/bin/dpkg", "--audit"))
    run("/usr/bin/dpkg", "--no-act", "--install", path)


def stage(source, dest, expected):
    require(source.is_file() and not source.is_symlink())
    digest = hashlib.sha256()
    with source.open("rb") as src, dest.open("xb") as dst:
        while block := src.read(1048576):
            require(dst.tell() + len(block) <= 512 * 1048576)
            digest.update(block)
            dst.write(block)
    require(digest.hexdigest() == expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--install", action="store_true")
    mode.add_argument("--verify-boot", action="store_true")
    args = parser.parse_args()
    require(sys.flags.isolated and os.geteuid() == 0)
    os.umask(0o077)
    config = POLICY / "approval.json"
    for entry in (POLICY, config):
        require(not entry.is_symlink() and entry.stat().st_uid == 0 and not entry.stat().st_mode & 0o022)
    with (POLICY / "installer.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        raw = read(args.bundle / "manifest.json", 4096)
        signature = read(args.bundle / "manifest.sig", 64)

        def approved():
            policy = json.loads(read(config, 4096), object_pairs_hook=unique)
            return authorize(raw, signature, policy, int(time.time()), verify_only=args.verify_boot)

        m = approved()
        kernel = m["schema"] == "smokepack.kernel.v1"
        if args.verify_boot:
            require(kernel and os.uname().release == m["release"])
            bootable(m["release"])
            require(installed(m["package"]) == "installed " + m["version"])
            print("Expected kernel running. Check service health separately.")
            return
        with tempfile.TemporaryDirectory(dir="/var/tmp") as folder:
            path = Path(folder) / "approved.deb"
            stage(args.bundle / "payload.deb", path, m["sha256"])
            preflight(m, path)
            if not args.install:
                print("Preflight passed. No installation requested.")
                return
            approved()
            run("/usr/bin/dpkg", "--install", path)
            require(installed(m["package"]) == "installed " + m["version"])
            if kernel:
                bootable(m["running"])
                bootable(m["release"])
                print("Kernel installed. Check boot entries before a supervised reboot.")
            else:
                print("Package installed. Check service health separately.")


if __name__ == "__main__":
    main()
