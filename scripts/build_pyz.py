#!/usr/bin/env python3
"""Build a single-file logpipe-audit distribution (zipapp, stdlib only).

logpipe-audit has zero third-party dependencies, so the whole CLI can ship
as one executable .pyz that needs only Python >= 3.11:

    python3 scripts/build_pyz.py            # -> dist/logpipe-audit.pyz
    ./dist/logpipe-audit.pyz audit config.yaml  # exit 0/1/2 as documented

This is a local packaging check, not a release: the product name is
taken on PyPI (see the project measurement notes in the
company repo), so renaming is required before any publication.
"""
from __future__ import annotations

import shutil
import sys
import tempfile
import zipapp
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
DIST = ROOT / "dist"

SHIM = '''\
import sys

from logpipe_audit.cli import main

if __name__ == "__main__":
    sys.exit(main())
'''


def build(out: Path | None = None) -> Path:
    out = out or (DIST / "logpipe-audit.pyz")
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        staging = Path(tmp)
        shutil.copytree(
            SRC / "logpipe_audit", staging / "logpipe_audit",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (staging / "__main__.py").write_text(SHIM, encoding="utf-8")
        zipapp.create_archive(staging, out,
                              interpreter="/usr/bin/env python3",
                              compressed=True)
    out.chmod(0o755)
    return out


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    print(build(target))
