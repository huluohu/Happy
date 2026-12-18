#!/usr/bin/env python3
"""CI-only stages. A producer observation is never approval or authority to publish."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile

review = runpy.run_path(str(Path(__file__).with_name("review-linux-https-pair.py")))
pair, require = review["pair"], review["require"]


def authority(e):
    # The plan job has no environment and sees any repository/organization
    # fallback. Never route the secret itself into that job.
    require(e["FALLBACK"] == "false", "Remove the organization/repository signature fallback")
    key, pin = e["REVIEW_KEY"], e["REVIEW_FINGERPRINT"]
    require(re.fullmatch("[0-9a-f]{64}", key) and sha256(bytes.fromhex(key)).hexdigest() == pin,
            "Configure the independent HTTPS reviewer key and fingerprint")
    return key, pin


def verify_signature(raw, key, fingerprint, signature):
    # GitHub's ubuntu-24.04 runner does not promise a system cryptography
    # module. Verify the identical offline review message using OpenSSL 3.
    openssl = "/usr/bin/openssl"
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    require(re.fullmatch("[0-9a-f]{64}", key) and sha256(bytes.fromhex(key)).hexdigest() == fingerprint
            and re.fullmatch("[0-9a-f]{128}", signature), "Invalid HTTPS review inputs")
    require(subprocess.check_output([openssl, "version"], env=env).startswith(b"OpenSSL 3."),
            "OpenSSL 3 required")
    with tempfile.TemporaryDirectory() as tmp:
        public, message = Path(tmp)/"key.der", Path(tmp)/"message"
        # RFC 8410 SubjectPublicKeyInfo, id-Ed25519, raw 32-byte public key.
        public.write_bytes(bytes.fromhex("302a300506032b6570032100"+key))
        message.write_bytes(review["DOMAIN"] + sha256(raw).digest())
        result = subprocess.run([openssl, "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                                 "-inkey", str(public), "-in", str(message), "-sigfile", "/dev/stdin"],
                                env=env, input=bytes.fromhex(signature), capture_output=True)
        require(result.returncode == 0, "Detached HTTPS review differs")


def approve(source, directory, e):
    desktop_id, pair_id = e["DESKTOP"], e["HTTPS_ID"]
    raw = pair["downloads"]["https_observe"](source, directory/"desktop", directory/"https",
                                             (desktop_id, pair_id))
    verify_signature(raw, e["REVIEW_KEY"], e["REVIEW_FINGERPRINT"], e["REVIEW_SIGNATURE"])
    return sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("propose", "authority", "approve"))
    args = parser.parse_args()
    e = dict(os.environ)
    os.environ.pop("REVIEW_SIGNATURE", None)  # Do not forward it to Git subprocesses.
    directory = Path(e["RUNNER_TEMP"])
    require(e["GITHUB_REPOSITORY"] == "huluohu/Happy", "Wrong repository")
    version = e["VERSION"]
    source = pair["identity"](version + "@" + e["GITHUB_SHA"])
    if args.stage == "propose":
        pair["propose"](source, directory/"HappyHTTPS")
        return
    require((e["GITHUB_EVENT_NAME"] == "push" or (e["GITHUB_EVENT_NAME"] == "workflow_dispatch" and e.get("GITHUB_ACTOR") == "github-actions[bot]")) and e.get("NEW_RELEASE_TAG") == "true"
            and e["GITHUB_REF"] == "refs/tags/" + version, "New version tag push required")
    if args.stage == "authority":
        key, pin = authority(e)
        result = "key=" + key + "\nfingerprint=" + pin
    else:
        # Keep environment material local; output only a digest of the
        # re-observed, signed statement, never the detached signature.
        result = "approved=" + approve(source, directory, e)
    with open(e["GITHUB_OUTPUT"], "a") as output:
        print(result, file=output)


if __name__ == "__main__":
    main()
