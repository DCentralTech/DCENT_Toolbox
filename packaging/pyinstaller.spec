# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for `dcent` — DCENT_OS Toolbox v2.5.

Supremacy S4.5 — LuxOS Commander parity: native cross-platform
installers. PyInstaller is invoked from one of the platform-specific
shell scripts in this directory (`build-windows.ps1`,
`build-macos.sh`, `build-linux.sh`).

This spec is a **scaffold** — confirmed to be syntactically loadable
+ dependency-complete. Actual binary packaging is run by the operator
on each target platform; CI does NOT ship binaries from this spec yet.

Build modes
-----------
The spec supports both PyInstaller modes via the `DCENT_PYI_MODE`
environment variable read by the platform scripts. The spec itself
emits BOTH a `--onedir` `COLLECT` and a `--onefile` `EXE` chunk;
which one actually runs is controlled by the platform script's
`pyinstaller` invocation (the script passes the chosen mode through
to PyInstaller, which uses the matching chunk).

Usage from a platform script
----------------------------
::

    pyinstaller --noconfirm --clean packaging/pyinstaller.spec

Or for one-file mode override (see build-windows.ps1)::

    DCENT_PYI_MODE=onefile pyinstaller --noconfirm --clean packaging/pyinstaller.spec

Output
------
- `dist/dcent` (Linux ELF) / `dist/dcent.exe` (Windows) / `dist/dcent`
  inside `dist/dcent.app` (macOS bundle).

Bundled assets
--------------
- `dcent_toolbox.audio.assets:omega.it` (OMEGA chiptune Impulse Tracker)
- `dcent_toolbox.tui:tui.tcss` (Textual stylesheet)
- `packages/braiins-os_am1-s9_ssh_22.08.1-plus.tar.gz` (BraiinsOS SSH
  installer for the S9 NAND-flash path; large, kept as data-only)

Hidden imports
--------------
PyInstaller can't walk the lazy-import paths that dcent-toolbox uses
for plugin-style command/backend/exploit discovery, so they're
declared explicitly under `hiddenimports`.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# PyInstaller import — only available when this spec is loaded by
# PyInstaller (which is why it must be invoked via `pyinstaller`,
# not `python pyinstaller.spec`).
from PyInstaller.utils.hooks import collect_data_files, collect_submodules  # noqa: E402

block_cipher = None

# ---------------------------------------------------------------------------
# Spec location resolution
# ---------------------------------------------------------------------------

# PyInstaller injects `SPECPATH` (the spec's directory) at runtime.
# Fall back to __file__ when running spec-syntax linting outside PyInstaller.
try:
    _SPEC_DIR = Path(SPECPATH)  # type: ignore[name-defined]
except NameError:
    _SPEC_DIR = Path(__file__).resolve().parent

PROJECT_ROOT = _SPEC_DIR.parent # the toolbox
SRC_DIR = PROJECT_ROOT / "src"
PACKAGES_DIR = PROJECT_ROOT / "packages"

# ---------------------------------------------------------------------------
# Bundled assets — (src_path, dest_dir) tuples
# ---------------------------------------------------------------------------

datas: list[tuple[str, str]] = []

# Chiptune module (Impulse Tracker, 14 KB)
omega_it = SRC_DIR / "dcent_toolbox" / "audio" / "assets" / "omega.it"
if omega_it.exists():
    datas.append((str(omega_it), "dcent_toolbox/audio/assets"))

# Textual stylesheet for the keygen-aesthetic TUI
tui_css = SRC_DIR / "dcent_toolbox" / "tui" / "tui.tcss"
if tui_css.exists():
    datas.append((str(tui_css), "dcent_toolbox/tui"))

# Bundled BraiinsOS SSH installer for `dcent install` on S9 NAND
if PACKAGES_DIR.exists():
    for pkg in PACKAGES_DIR.glob("*.tar.gz"):
        datas.append((str(pkg), "packages"))

# Let PyInstaller walk the package for any other data files we forgot
# (templates, fixtures shipped at runtime, etc.) — best-effort.
try:
    datas.extend(collect_data_files("dcent_toolbox"))
except Exception:
    # collect_data_files() raises when run outside PyInstaller; the
    # explicit datas above remain the source of truth.
    pass


# ---------------------------------------------------------------------------
# Hidden imports — plugin-style modules PyInstaller can't trace
# ---------------------------------------------------------------------------

hiddenimports: list[str] = [
    # CLI command plugins — registered via dcent_toolbox.cli.commands
    "dcent_toolbox.cli.app",
    "dcent_toolbox.cli.commands",
    "dcent_toolbox.cli.commands.pools",
    "dcent_toolbox.cli.commands.scan",
    "dcent_toolbox.cli.commands.detect",
    "dcent_toolbox.cli.commands.info",
    "dcent_toolbox.cli.commands.config",
    "dcent_toolbox.cli.commands.flash",
    "dcent_toolbox.cli.commands.unlock",
    "dcent_toolbox.cli.commands.execute",
    "dcent_toolbox.cli.commands.reboot",
    "dcent_toolbox.cli.commands.build",
    "dcent_toolbox.cli.commands.install",
    "dcent_toolbox.cli.commands.prepare",
    "dcent_toolbox.cli.commands.artifact",
    "dcent_toolbox.cli.commands.fund",
    "dcent_toolbox.cli.commands.sdcard",
    "dcent_toolbox.cli.commands.tui",
    "dcent_toolbox.cli.commands.doctor",
    "dcent_toolbox.cli.commands.env_vars",
    "dcent_toolbox.cli.commands.support",
    "dcent_toolbox.cli.commands.bmu",
    "dcent_toolbox.cli.commands.verify_mining",
    "dcent_toolbox.cli.commands.diff",
    "dcent_toolbox.cli.commands.fleet",
    # Backends — auto-registered via decorator
    "dcent_toolbox.backends",
    "dcent_toolbox.backends.stock_antminer",
    "dcent_toolbox.backends.braiinsos",
    "dcent_toolbox.backends.luxos",
    "dcent_toolbox.backends.vnish",
    "dcent_toolbox.backends.dcentos",
    "dcent_toolbox.backends.bitaxe",
    "dcent_toolbox.backends.whatsminer",
    # G1–G9 North Star identity / install path (dynamic imports).
    "dcent_toolbox.core.device_capabilities",
    "dcent_toolbox.core.artifact_catalog",
    "dcent_toolbox.core.artifact_fetch",
    "dcent_toolbox.core.lan_discovery",
    "dcent_toolbox.core.stock_s19_first_install",
    "dcent_toolbox.core.forensics.engine",
    # Exploits — referenced indirectly via cli/commands/* dispatch
    "dcent_toolbox.exploits.signature_bypass",
    "dcent_toolbox.exploits.ssh_enabler",
    "dcent_toolbox.exploits.api_enabler",
    "dcent_toolbox.exploits.payload_builder",
    "dcent_toolbox.exploits.custom_payload",
    "dcent_toolbox.exploits.hostname_injection",
    "dcent_toolbox.exploits.eeprom_decrypt",
    "dcent_toolbox.exploits.eeprom_writer",
    "dcent_toolbox.exploits.config_backup",
    "dcent_toolbox.exploits.firmware_backup",
    "dcent_toolbox.exploits.password_crack",
    "dcent_toolbox.exploits.vnish_probe",
    "dcent_toolbox.exploits.vnish_security_audit",
    "dcent_toolbox.exploits.vnish_cleaner",
    "dcent_toolbox.exploits.miner_hardener",
    "dcent_toolbox.exploits.board_fingerprint",
    "dcent_toolbox.exploits.fan_controller",
    "dcent_toolbox.exploits.freq_tuner",
    "dcent_toolbox.exploits.firmware_unpacker",
    "dcent_toolbox.exploits.sd_card_builder",
    # Core dependencies — usually traced, declared for safety
    "rich",
    "rich.console",
    "rich.table",
    "rich.progress",
    "httpx",
    "cryptography",
]

# Best-effort: pull every submodule that dcent_toolbox exposes.
try:
    hiddenimports.extend(collect_submodules("dcent_toolbox"))
except Exception:
    pass

# Optional extras — only included when the user's environment has them.
# PyInstaller will error if any of these can't be resolved, so we wrap
# each in a try/except via the spec's environment check.
for optional_mod in (
    "paramiko",  # ssh extra
    "textual",   # tui extra
    "numpy",     # tui extra
    "sounddevice",  # audio extra
    "esptool",   # axe extra
    "serial",    # axe extra (pyserial)
):
    try:
        __import__(optional_mod)
        hiddenimports.append(optional_mod)
    except ImportError:
        pass


# ---------------------------------------------------------------------------
# PyInstaller graph
# ---------------------------------------------------------------------------

a = Analysis(
    [str(SRC_DIR / "dcent_toolbox" / "__main__.py")],
    pathex=[str(SRC_DIR)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        # Skip dev-only deps to shrink the bundle.
        "pytest",
        "pytest_asyncio",
        "pytest_cov",
    ],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

# ---------------------------------------------------------------------------
# Mode selection — `onedir` vs `onefile`
# ---------------------------------------------------------------------------

MODE = os.environ.get("DCENT_PYI_MODE", "onedir").lower().strip()
if MODE not in ("onedir", "onefile"):
    MODE = "onedir"

EXE_NAME = "dcent"
ICON_PATH = None  # Optional; platform scripts can override.

if MODE == "onefile":
    # Single binary; slower startup but easier to ship.
    exe = EXE(
        pyz,
        a.scripts,
        a.binaries,
        a.zipfiles,
        a.datas,
        [],
        name=EXE_NAME,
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
        codesign_identity=None,
        entitlements_file=None,
        icon=ICON_PATH,
    )
else:
    # `onedir` — faster startup, ships a folder of files in `dist/dcent/`.
    exe = EXE(
        pyz,
        a.scripts,
        [],
        exclude_binaries=True,
        name=EXE_NAME,
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=False,
        console=True,
        disable_windowed_traceback=False,
        argv_emulation=False,
        target_arch=None,
        codesign_identity=None,
        entitlements_file=None,
        icon=ICON_PATH,
    )
    coll = COLLECT(
        exe,
        a.binaries,
        a.zipfiles,
        a.datas,
        strip=False,
        upx=False,
        upx_exclude=[],
        name=EXE_NAME,
    )


# ---------------------------------------------------------------------------
# macOS .app bundle — emitted only when building on Darwin
# ---------------------------------------------------------------------------

if sys.platform == "darwin":
    app = BUNDLE(
        coll if MODE == "onedir" else exe,
        name="dcent.app",
        icon=ICON_PATH,
        bundle_identifier="tech.d-central.dcent-toolbox",
        info_plist={
            "CFBundleName": "dcent",
            "CFBundleDisplayName": "DCENT_OS Toolbox",
            "CFBundleShortVersionString": "2.5.0",
            "CFBundleVersion": "2.5.0",
            "NSHighResolutionCapable": True,
            "LSBackgroundOnly": False,
            "LSUIElement": False,
        },
    )
