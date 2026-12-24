"""Channel fixture for the operations runner. The real probe has loopback tests."""

import os
import sys

with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as out:
    if sys.argv[1:] == ["--current-stable"]:
        print("RUSTC_FULL_VERSION=rustc 1.98.1 (04b871bb4 2026-01-01)", file=out)
    elif sys.argv[1:] == ["--rustc-version", "1.99.0"]:
        print("RUSTUP_DIST_SERVER=https://dev-static.rust-lang.org", file=out)
        print("RUSTC_FULL_VERSION=rustc 1.99.0 (a1b2c3d4e 2026-08-17)", file=out)
    else:
        raise ValueError(sys.argv)
