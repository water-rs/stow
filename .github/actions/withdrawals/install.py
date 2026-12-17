"""Install one immutable withdrawal list without passing its bytes through the environment."""

import hashlib
import json
import os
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
    data = subprocess.check_output([
        "curl", "--disable", "--proto", "=https", "--location", "--fail",
        "--silent", "--show-error", "--retry", "3", "--max-time", "60", pin["url"],
    ])
    if hashlib.sha256(data).hexdigest() != pin["sha256"]:
        raise ValueError("withdrawal asset SHA-256 mismatch")
    if not data.strip() or any(not re.fullmatch(rb"sha256:[0-9a-f]{64}", d) for d in data.split()):
        raise ValueError("expected a nonempty list of withdrawn bundle digests")

    with tempfile.NamedTemporaryFile(dir=os.environ["RUNNER_TEMP"], delete=False) as policy:
        policy.write(data)
    with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as env:
        print(f"STOW_WITHDRAWAL_FILE={policy.name}", file=env)


if __name__ == "__main__":
    install()
