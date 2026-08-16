# -*- mode: python ; coding: utf-8 -*-
"""One-file PyInstaller spec for the ``dcent`` CLI — DCENT_Toolbox.

W12 "One Tool To Rule Them All" — signed one-file installer pipeline.

Goal
----
Produce a SINGLE self-contained ``dcent`` (``dcent.exe`` on Windows)
binary so a non-Python operator can run the toolbox with no Python
install, no ``pip``, and no virtualenv. This spec is deliberately
**one-file only** (``--onefile``) — it is the artifact CI ships to a
GitHub release. The pre-existing ``packaging/pyinstaller.spec`` keeps
the dual onedir/onefile operator-local build; this spec is the narrow,
CI-shippable one-file flavour.

Entry point
-----------
The ``dcent`` console_script declared in ``pyproject.toml`` is::

    [project.scripts]
    dcent = "dcent_toolbox.cli.app:main"

PyInstaller needs a real script file as the analysis root, so we point
at ``src/dcent_toolbox/__main__.py`` (``python -m dcent_toolbox``),
which simply calls ``dcent_toolbox.cli.app.main`` — the exact same
entry the console_script invokes.

Bundled package_data (must match ``pyproject.toml`` ``package-data``)
---------------------------------------------------------------------
``pyproject.toml`` declares::

    [tool.setuptools.package-data]
    "dcent_toolbox.audio"           = ["assets/*.it", "MUTE_BINDING.md"]
    "dcent_toolbox.tui.assets"      = ["readings/*.txt", "readings/*.pdf"]
    "dcent_toolbox.core.forensics"  = ["rules.yaml"]

Every one of those is added to ``datas`` below (plus ``tui/tui.tcss``,
the Textual stylesheet loaded at runtime, and any enabler tarballs that
happen to be present under ``packages/``). The BraiinsOS S9 SSH installer
is NOT bundled — ``dcent install`` fetches it on demand and SHA-256-pins
it. Each source path is guarded
with ``.exists()`` so the spec stays loadable even on a partial checkout
— but in a full checkout every declared asset is present (the companion
``tests/test_pyinstaller_spec.py`` asserts that).

Optional submodules
-------------------
The TUI / audio / SSH / axe extras are OPTIONAL (``pyproject`` extras),
so their top-level packages are collected only when importable in the
build environment. CI installs ``.[all]`` before building, so the
shipped one-file binary includes them; a minimal build environment
silently omits them and the CLI degrades gracefully (the same
ImportError-tolerant behaviour the package already ships).

Signing / notarization
-----------------------
This spec NEVER embeds signing keys. ``codesign_identity`` and
``entitlements_file`` are read from environment variables that default
to ``None`` (unsigned). The CI workflow
(``.github/workflows/dcent-build.yml``) shows where an operator-supplied
certificate would slot in — signing is an operator-cert-gated CI step,
not something this spec or this wave performs.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

# PyInstaller helpers — only importable when this spec is loaded BY
# PyInstaller (i.e. ``pyinstaller dcent.spec``), never by plain Python.
from PyInstaller.utils.hooks import collect_data_files, collect_submodules  # noqa: E402

block_cipher = None

# ---------------------------------------------------------------------------
# Path resolution
# ---------------------------------------------------------------------------
# PyInstaller injects ``SPECPATH`` (the spec's own directory). Fall back to
# ``__file__`` so the spec can also be imported for static linting (the
# companion test loads it this way).
try:
    _SPEC_DIR = Path(SPECPATH)  # type: ignore[name-defined]  # noqa: F821
except NameError:
    _SPEC_DIR = Path(__file__).resolve().parent

# packaging/pyinstaller/dcent.spec -> the toolbox
PROJECT_ROOT = _SPEC_DIR.parent.parent
SRC_DIR = PROJECT_ROOT / "src"
PKG_DIR = SRC_DIR / "dcent_toolbox"
PACKAGES_DIR = PROJECT_ROOT / "packages"

# The analysis entry point: ``python -m dcent_toolbox`` -> app.main(),
# identical to the ``dcent`` console_script.
ENTRY_POINT = PKG_DIR / "__main__.py"

# ---------------------------------------------------------------------------
# Bundled package_data — (abs_source_path, dest_dir_inside_bundle) tuples.
# These mirror [tool.setuptools.package-data] in pyproject.toml exactly so
# the one-file binary carries the same runtime assets a wheel install would.
# ---------------------------------------------------------------------------

# (relative-to-src source path, destination dir inside the bundle)
_DATA_SOURCES: list[tuple[str, str]] = [
    # dcent_toolbox.audio — chiptune module + mute-binding doc
    ("dcent_toolbox/audio/assets/omega.it", "dcent_toolbox/audio/assets"),
    ("dcent_toolbox/audio/MUTE_BINDING.md", "dcent_toolbox/audio"),
    # dcent_toolbox.tui.assets — readings (bitcoin whitepaper etc.)
    ("dcent_toolbox/tui/assets/readings/bitcoin-whitepaper.txt",
     "dcent_toolbox/tui/assets/readings"),
    ("dcent_toolbox/tui/assets/readings/bitcoin.pdf",
     "dcent_toolbox/tui/assets/readings"),
    ("dcent_toolbox/tui/assets/readings/cyberspace-independence.txt",
     "dcent_toolbox/tui/assets/readings"),
    # dcent_toolbox.core.forensics — expert-system rule catalogue
    ("dcent_toolbox/core/forensics/rules.yaml", "dcent_toolbox/core/forensics"),
    # Textual stylesheet loaded at runtime by the keygen TUI
    ("dcent_toolbox/tui/tui.tcss", "dcent_toolbox/tui"),
]

datas: list[tuple[str, str]] = []
for _rel_src, _dest in _DATA_SOURCES:
    _abs = SRC_DIR / _rel_src
    if _abs.exists():
        datas.append((str(_abs), _dest))

# Bundle any enabler tarballs present under ``packages/`` at build time.
# The BraiinsOS S9 SSH installer is fetched on demand by ``dcent install``
# (SHA-256-pinned), not shipped here, so this glob is usually empty.
if PACKAGES_DIR.exists():
    for _pkg in PACKAGES_DIR.glob("*.tar.gz"):
        datas.append((str(_pkg), "packages"))

# Best-effort: let PyInstaller also walk the package for any data file we
# may have missed (raises outside PyInstaller; the explicit list above is
# the source of truth so the test can validate it deterministically).
try:
    datas.extend(collect_data_files("dcent_toolbox"))
except Exception:  # pragma: no cover - only meaningful inside PyInstaller
    pass

# ---------------------------------------------------------------------------
# Hidden imports — plugin-style modules PyInstaller's static graph can't see.
# dcent-toolbox discovers commands/backends/exploits via lazy/dynamic import,
# so the discovery roots are declared explicitly. Each name below is a REAL
# importable module in this checkout (the companion test asserts this).
# ---------------------------------------------------------------------------

hiddenimports: list[str] = [
    # CLI command-plugin discovery root + representative subcommands.
    "dcent_toolbox.cli.app",
    "dcent_toolbox.cli.commands",
    "dcent_toolbox.cli.commands.scan",
    "dcent_toolbox.cli.commands.detect",
    "dcent_toolbox.cli.commands.info",
    "dcent_toolbox.cli.commands.install",
    "dcent_toolbox.cli.commands.flash",
    "dcent_toolbox.cli.commands.unlock",
    "dcent_toolbox.cli.commands.prepare",
    "dcent_toolbox.cli.commands.artifact",
    "dcent_toolbox.cli.commands.fund",
    "dcent_toolbox.cli.commands.forensics",
    "dcent_toolbox.cli.commands.serve",
    "dcent_toolbox.cli.commands.tui",
    # G1–G9 North Star identity / install path (dynamic imports).
    "dcent_toolbox.core.device_capabilities",
    "dcent_toolbox.core.artifact_catalog",
    "dcent_toolbox.core.artifact_fetch",
    "dcent_toolbox.core.lan_discovery",
    "dcent_toolbox.core.stock_s19_first_install",
    # Backend registry + every vendor backend (decorator-registered).
    "dcent_toolbox.backends",
    "dcent_toolbox.backends.stock_antminer",
    "dcent_toolbox.backends.braiinsos",
    "dcent_toolbox.backends.luxos",
    "dcent_toolbox.backends.vnish",
    "dcent_toolbox.backends.dcentos",
    "dcent_toolbox.backends.bitaxe",
    "dcent_toolbox.backends.whatsminer",
    "dcent_toolbox.backends.avalon",
    # Forensics engine (loads the bundled rules.yaml at runtime).
    "dcent_toolbox.core.forensics",
    "dcent_toolbox.core.forensics.engine",
    # Core runtime deps — usually traced, declared for safety.
    "rich",
    "httpx",
    "cryptography",
]

# Best-effort: pull every submodule under the package so dynamically
# imported command/exploit modules are present in the one-file binary.
try:
    hiddenimports.extend(collect_submodules("dcent_toolbox"))
except Exception:  # pragma: no cover - only meaningful inside PyInstaller
    pass

# Optional extras — collect the whole subtree ONLY when importable in the
# build env. Missing => silently skipped (the package degrades gracefully).
_OPTIONAL_PACKAGES = (
    "paramiko",     # [ssh]
    "textual",      # [tui]
    "numpy",        # [tui]
    "sounddevice",  # [audio]
    "esptool",      # [axe]/[esp]
    "serial",       # [axe]/[esp] (pyserial)
    "grpc",         # [grpc]
)
for _opt in _OPTIONAL_PACKAGES:
    if importlib.util.find_spec(_opt) is not None:
        hiddenimports.append(_opt)
        try:
            hiddenimports.extend(collect_submodules(_opt))
        except Exception:  # pragma: no cover
            pass
        try:
            datas.extend(collect_data_files(_opt))
        except Exception:  # pragma: no cover
            pass

# De-duplicate while preserving order (collect_submodules can overlap).
_seen: set[str] = set()
hiddenimports = [m for m in hiddenimports if not (m in _seen or _seen.add(m))]

# ---------------------------------------------------------------------------
# Signing — operator-cert-gated, read from the environment, NEVER embedded.
# Defaults to unsigned. The CI workflow documents how a cert would slot in.
# ---------------------------------------------------------------------------
_CODESIGN_IDENTITY = os.environ.get("DCENT_CODESIGN_IDENTITY") or None
_ENTITLEMENTS_FILE = os.environ.get("DCENT_ENTITLEMENTS_FILE") or None

# ---------------------------------------------------------------------------
# PyInstaller graph — single-file EXE.
# ---------------------------------------------------------------------------

a = Analysis(
    [str(ENTRY_POINT)],
    pathex=[str(SRC_DIR)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        # Dev/test-only deps — never shipped in the operator binary.
        "pytest",
        "pytest_asyncio",
        "pytest_cov",
        "pytest_timeout",
        "ruff",
    ],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

# One-file: bundle scripts + binaries + datas into a single executable.
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="dcent",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=_CODESIGN_IDENTITY,
    entitlements_file=_ENTITLEMENTS_FILE,
    icon=None,
)
