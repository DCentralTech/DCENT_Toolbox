# DCENT_OS Toolbox — Native Installer Packaging

The canonical Windows/macOS installer pipeline is [native/README.md](native/README.md),
driven by `native/build.py` and the monorepo `dcent-toolbox-native.yml` workflow.
It wraps one-folder builds in Inno Setup `.exe` and macOS `.pkg` installers,
labels unsigned results explicitly, and checks signed Toolbox update feeds.

The older developer scripts documented below remain available for historical
one-file/Linux builds. They are not the native installer release pipeline.

## Files

| File | Purpose |
|---|---|
| `pyinstaller.spec` | PyInstaller spec; bundles `dcent` + all extras + assets |
| `build-windows.ps1` | Windows packaging script (PowerShell) |
| `build-macos.sh` | macOS packaging script (bash) |
| `build-linux.sh` | Linux packaging script (bash) |
| `README.md` | This file |

## Quickstart — local maintainer build

### Windows

```powershell
# In an elevated developer PowerShell with Python 3.9+ + Visual Studio Build Tools.
# run from the repository root
./packaging/build-windows.ps1                 # onedir mode (default)
./packaging/build-windows.ps1 -OneFile        # single .exe
./packaging/build-windows.ps1 -Clean -OneFile # nuke dist/, then onefile
```

Output: `dist/dcent.exe` (onefile) or `dist/dcent/dcent.exe` (onedir).

### macOS

```bash
# run from the repository root
./packaging/build-macos.sh                 # onedir + .app bundle
./packaging/build-macos.sh --onefile       # raw single-binary mode
./packaging/build-macos.sh --clean         # nuke dist/, build/
```

Output: `dist/dcent.app/` bundle (onedir) or `dist/dcent` (onefile).

### Linux

```bash
# run from the repository root
./packaging/build-linux.sh                 # onedir mode (default)
./packaging/build-linux.sh --onefile       # single ELF
./packaging/build-linux.sh --clean         # nuke dist/, build/
```

Output: `dist/dcent` (onefile) or `dist/dcent/dcent` (onedir).

## Modes — onedir vs onefile

| Mode | Startup | Ship | Disk |
|---|---|---|---|
| `onedir` (default) | Fast (~0.5s) | A folder of files in `dist/dcent/` | ~80 MB |
| `onefile` | Slower (~2s; extracts a temp dir on each launch) | One binary | ~70 MB |

For end-user GUI/installer distribution, prefer `onedir` wrapped into
the OS-native installer format (MSI / DMG / DEB). For ad-hoc
sharing, `onefile` is simpler.

## What's bundled

The PyInstaller spec explicitly bundles:

- `dcent_toolbox.audio.assets:omega.it` — 14 KB OMEGA chiptune (Impulse Tracker)
- `dcent_toolbox.tui:tui.tcss` — Textual stylesheet for the keygen-aesthetic TUI
- any `packages/*.tar.gz` enabler tarballs present at build time (the spec
  globs `packages/`). The BraiinsOS S9 SSH installer used by the S9 NAND-flash
  path is **not** bundled — `dcent install` fetches it on demand and
  SHA-256-pins it (see `DEVELOPMENT.md`)

Plus every Python dependency declared by `dcent-toolbox[all]`:
`rich`, `httpx`, `cryptography`, `paramiko`, `textual`, `numpy`,
`sounddevice`, `esptool`, `pyserial`.

## Smoke-testing the spec without PyInstaller

The spec can be syntax-checked without actually running PyInstaller:

```bash
# run from the repository root
python -c "
import sys, types
fake = types.ModuleType('PyInstaller.utils.hooks')
fake.collect_data_files = lambda *a, **k: []
fake.collect_submodules  = lambda *a, **k: []
sys.modules['PyInstaller'] = types.ModuleType('PyInstaller')
sys.modules['PyInstaller.utils'] = types.ModuleType('PyInstaller.utils')
sys.modules['PyInstaller.utils.hooks'] = fake
for name in ('Analysis', 'PYZ', 'EXE', 'COLLECT', 'BUNDLE'):
    setattr(__builtins__, name, type(name, (), {}))
__builtins__.SPECPATH = 'packaging'
exec(open('packaging/pyinstaller.spec').read())
print('OK')
"
```

The build scripts run this check implicitly (via PyInstaller's own
parser) before they attempt to package.

## Operator caveats (NOT done from this scaffold)

The packaging scripts intentionally STOP at "produced a binary +
smoke-tested it". They do NOT:

- **Sign the binary.** Windows: `signtool sign /sha1 <thumbprint> dist/dcent.exe`.
  macOS: `codesign --deep --force --sign "Developer ID Application: ..."`.
- **Notarise (macOS).** `xcrun notarytool submit ...`.
- **Wrap into an OS-native installer.** Use Inno Setup / WiX / `pkgbuild` /
  `fpm` to produce `.msi` / `.dmg` / `.pkg` / `.deb` / `.rpm`.
- **Publish a GitHub release.** Release publishing is handled separately
  by maintainers; the GitHub Actions workflow is out of scope here.

The maintainer running the build is responsible for the signing /
notarising / release pipeline.

## Optional extras + native deps

The `[all]` extra installs everything. Cherry-picked extras to shrink
the binary:

| Extra | Adds | Used for |
|---|---|---|
| `[ssh]` | `paramiko` | Fast SSH path (toolbox falls back to Node.js helper) |
| `[tui]` | `textual`, `numpy` | `dcent tui` keygen-aesthetic dashboard |
| `[audio]` | `sounddevice` | OMEGA v2 chiptune playback inside the TUI |
| `[axe]` | `esptool`, `pyserial` | `dcent ota` / DCENT_axe USB-serial flash |
| `[grpc]` | `grpcio` | BraiinsOS gRPC backend |

To skip `[all]` and ship a minimal binary, edit the install line in
the platform script (`pip install -e ".[ssh,tui]"`) and prune the
`hiddenimports` list in `pyinstaller.spec`.

## Troubleshooting

- **"PyInstaller cannot find module dcent_toolbox.X"** — add it to
  the `hiddenimports` list at the top of `pyinstaller.spec`.
- **"FileNotFoundError: omega.it / tui.tcss"** — confirm the asset
  exists at `src/dcent_toolbox/audio/assets/omega.it` /
  `src/dcent_toolbox/tui/tui.tcss`; the spec uses `.exists()` to
  silently skip missing assets so the build won't fail.
- **macOS: `code signature is missing`** — expected; codesigning is
  out of scope for this scaffold.
- **Linux: GLIBC version mismatch on target host** — build inside
  a manylinux2014 / older-Ubuntu Docker container (see comment in
  `build-linux.sh`).
- **`sounddevice` ImportError at runtime** — the audio extra is
  optional; player auto-mutes if missing or PortAudio isn't
  installed on the target host. Skip with `dcent tui --no-fx`.

## See also

- `DEVELOPMENT.md` — toolbox architecture and contributor guide
- `CAPABILITIES.md` — full capability reference
- PyInstaller docs: https://pyinstaller.org/en/stable/spec-files.html
