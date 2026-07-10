#!/usr/bin/env python3
"""Cross-platform one-file build driver for the ``dcent`` CLI.

W12 "One Tool To Rule Them All" — signed one-file installer pipeline.

This wraps PyInstaller against ``dcent.spec`` (the one-file spec next to
this script) so an operator gets a single ``dcent`` / ``dcent.exe`` binary
on Windows, macOS, or Linux with one command::

    python packaging/pyinstaller/build.py

It is intentionally a Python script (not a per-OS shell script) so the
SAME entry point works on every platform and in CI. The companion
``build-windows.ps1`` / ``build-linux.sh`` / ``build-macos.sh`` scripts in
the parent ``packaging/`` dir remain for the dual onedir/onefile
operator-local flow; this driver is the narrow one-file, CI-shippable path.

Signing
-------
Signing is **operator-cert-gated** and never performed here by default.
This script builds an UNSIGNED binary. To sign, the operator sets the
appropriate environment before invoking PyInstaller's codesign hook:

- macOS:   ``DCENT_CODESIGN_IDENTITY="Developer ID Application: ..."``
           (read by the spec; notarization is a separate ``notarytool`` step)
- Windows: sign the produced ``dist/dcent.exe`` with ``signtool`` AFTER the
           build (see ``.github/workflows/dcent-build.yml``).

No private keys are embedded in, or read by, this repo. The CI workflow
shows exactly where a cert would slot in — and gates it on a repository
secret being present, so forks/PRs build unsigned.

Usage
-----
    python packaging/pyinstaller/build.py            # build (assumes deps present)
    python packaging/pyinstaller/build.py --install  # pip install .[all] + pyinstaller first
    python packaging/pyinstaller/build.py --clean     # remove dist/ build/ first
    python packaging/pyinstaller/build.py --no-smoke  # skip the post-build --version smoke test
"""

from __future__ import annotations

import argparse
import platform
import shutil
import subprocess
import sys
from pathlib import Path

# packaging/pyinstaller/build.py -> the toolbox
HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent.parent
SPEC_PATH = HERE / "dcent.spec"


def _run(cmd: list[str]) -> None:
    """Run a subprocess, echoing the command, raising on non-zero exit."""
    print("    $ " + " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, cwd=str(PROJECT_ROOT))


def _binary_path() -> Path:
    """Expected one-file output path for the current platform."""
    name = "dcent.exe" if platform.system() == "Windows" else "dcent"
    return PROJECT_ROOT / "dist" / name


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build the dcent one-file binary via PyInstaller.",
    )
    parser.add_argument(
        "--install",
        action="store_true",
        help="pip install .[all] + pyinstaller before building.",
    )
    parser.add_argument(
        "--clean",
        action="store_true",
        help="remove dist/ and build/ before building.",
    )
    parser.add_argument(
        "--no-smoke",
        action="store_true",
        help="skip the post-build `dcent --version` smoke test.",
    )
    args = parser.parse_args(argv)

    print("==> DCENT_Toolbox — one-file build")
    print(f"    project root: {PROJECT_ROOT}")
    print(f"    spec:         {SPEC_PATH}")
    print(f"    platform:     {platform.system()} {platform.machine()}")

    if not SPEC_PATH.exists():
        print(f"error: spec not found at {SPEC_PATH}", file=sys.stderr)
        return 2

    if args.clean:
        print("==> Cleaning dist/ and build/")
        for d in ("dist", "build"):
            shutil.rmtree(PROJECT_ROOT / d, ignore_errors=True)

    if args.install:
        print("==> Installing dcent-toolbox[all] + PyInstaller")
        _run([sys.executable, "-m", "pip", "install", "--upgrade", "pip"])
        _run([sys.executable, "-m", "pip", "install", "-e", ".[all]"])
        _run([sys.executable, "-m", "pip", "install", "pyinstaller>=6.0"])

    # Smoke-test the CLI BEFORE packaging (catches a broken checkout early).
    print("==> Smoke-testing `python -m dcent_toolbox --version`")
    _run([sys.executable, "-m", "dcent_toolbox", "--version"])

    print("==> Running PyInstaller (one-file)")
    _run([
        sys.executable,
        "-m", "PyInstaller",
        "--noconfirm",
        "--clean",
        str(SPEC_PATH),
    ])

    out = _binary_path()
    if not out.exists():
        print(f"error: build produced no binary at {out}", file=sys.stderr)
        return 4

    size_mb = out.stat().st_size / (1024 * 1024)
    print()
    print("==> Build succeeded")
    print(f"    output: {out}")
    print(f"    size:   {size_mb:.1f} MB")

    if not args.no_smoke:
        print()
        print("==> Smoke-testing the produced one-file binary")
        try:
            subprocess.run([str(out), "--version"], check=True)
            print("==> Smoke test PASSED")
        except (subprocess.CalledProcessError, OSError) as exc:
            print(f"warning: produced-binary smoke test failed: {exc}",
                  file=sys.stderr)

    print()
    print("Next steps (operator):")
    print("  - This binary is UNSIGNED. Sign it before public distribution:")
    print("      macOS:   codesign + notarytool (DCENT_CODESIGN_IDENTITY)")
    print("      Windows: signtool sign /fd sha256 dist/dcent.exe")
    print("  - CI produces the shippable signed artifact, not this script.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
