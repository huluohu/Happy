#!/usr/bin/env python3
"""Read ordinary QDK vendor input bytes without a product or lifecycle approval."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess


def main():
    qdk = runpy.run_path(str(Path(__file__).resolve().with_name("prepare-qdk-project.py")))
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--vendor-dir", type=Path, required=True, action=qdk["Once"],
                        help="absolute path containing only Happy.sh, package_routines and THIRD_PARTY_NOTICES.md")
    args = parser.parse_args()
    try:
        files, _ = qdk["vendor_inputs"](args.vendor_dir, qdk["FORMAT"])
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"QDK vendor inputs refused: {exc}\n")
    # The project builder independently reads and checks the approved bytes.
    # This is deliberately neither a project review nor a publication input.
    print(json.dumps(dict(status="ordinary-vendor-input-bytes-only",
                          sha256={name:qdk["digest"](data) for name,data in files.items()},
                          lifecycleVerified=False, appCenterVerified=False,
                          approved=False, packageBuilt=False), sort_keys=True))


if __name__ == "__main__":
    main()
