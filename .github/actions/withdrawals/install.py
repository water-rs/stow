"""Install one immutable withdrawal list without passing its bytes through the environment."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


def install():
    pin = json.loads(os.environ["POLICY"])
    if set(pin) != {"url", "sha256"} or not re.fullmatch(r"[0-9a-f]{64}", pin["sha256"]):
        raise ValueError("expected a withdrawal asset URL and SHA-256")
    if not re.fullmatch(
        r"https://github\.com/water-rs/stow/releases/download/withdrawals-[0-9a-f]+/withdrawals\.txt",
        pin["url"],
    ):
        raise ValueError("expected a stow withdrawal release asset")

    # Each job fetches independently. Never trust the build job's copy in publish.
    with tempfile.NamedTemporaryFile(dir=os.environ["RUNNER_TEMP"], delete=False) as policy:
        path = Path(policy.name)
    try:
        # A reset during TLS setup falls outside curl's default retry set.
        # Replaying this GET is safe because curl owns and resets the output file.
        subprocess.run([
            "curl", "--disable", "--proto", "=https", "--location", "--fail",
            "--silent", "--show-error", "--retry", "3", "--retry-all-errors",
            "--max-time", "60", "--output", path, pin["url"],
        ], check=True)
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != pin["sha256"]:
            raise ValueError("withdrawal asset SHA-256 mismatch")
        if not data.strip() or any(not re.fullmatch(rb"sha256:[0-9a-f]{64}", d) for d in data.split()):
            raise ValueError("expected a nonempty list of withdrawn bundle digests")
    except (OSError, subprocess.CalledProcessError, ValueError):
        path.unlink(missing_ok=True)
        raise

    with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as env:
        print(f"STOW_WITHDRAWAL_FILE={path}", file=env)


if __name__ == "__main__":
    install()
