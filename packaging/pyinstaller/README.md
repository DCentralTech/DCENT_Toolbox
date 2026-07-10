# `dcent` one-file installer pipeline

W12 — "One Tool To Rule Them All": a **signed, one-file** build of the
`dcent` CLI so a non-Python operator can download a single binary and run
it — no Python, no `pip`, no virtualenv.

| File | What it is |
| --- | --- |
| `dcent.spec` | PyInstaller **one-file** spec. Entry = the `dcent` console_script (`dcent_toolbox.cli.app:main` via `__main__.py`). Bundles the `pyproject` `package-data` (audio `.it`, `MUTE_BINDING.md`, TUI `readings/*`, forensics `rules.yaml`, `tui.tcss`) + the BraiinsOS S9 SSH tarball, and collects optional extras (`textual`, `numpy`, `paramiko`, `sounddevice`, `esptool`, `pyserial`, `grpc`) only when importable. |
| `build.py` | Cross-platform build driver (`python packaging/pyinstaller/build.py`). Same command on Windows/macOS/Linux. |
| `README.md` | This file. |

> The **dual onedir/onefile, operator-local** build lives one directory up
> (`packaging/pyinstaller.spec` + `build-windows.ps1` / `build-linux.sh` /
> `build-macos.sh`). This subdirectory is the **narrow one-file, CI-shippable**
> flavour. Both coexist; neither replaces the other.

## Build it locally

```bash
# From the project root (the toolbox).
# Assumes PyInstaller + the package (+ extras) are already installed.
python packaging/pyinstaller/build.py

# Or do everything in one shot (installs .[all] + pyinstaller first):
python packaging/pyinstaller/build.py --install --clean
```

Output: `dist/dcent` (Linux/macOS) or `dist\dcent.exe` (Windows).

The driver smoke-tests `python -m dcent_toolbox --version` **before**
packaging and runs the produced binary's `--version` **after**, so a broken
checkout or a missing-asset bundle fails loudly instead of shipping.

## Signing & notarization — operator-cert-gated, NO keys in this repo

The build is **UNSIGNED by default**. This repo never embeds, requires, or
reads a private signing key. Signing is a separate, operator-cert-gated step:

- **macOS** — set `DCENT_CODESIGN_IDENTITY="Developer ID Application: …"`
  (read by `dcent.spec`'s `codesign_identity`), then notarize the produced
  binary with `notarytool` + a stored Apple API key.
- **Windows** — sign the produced `dist\dcent.exe` after the build:
  `signtool sign /fd sha256 /tr <timestamp-url> /td sha256 dist\dcent.exe`.

The CI workflow (`.github/workflows/dcent-build.yml`) shows exactly where
these steps slot in and **gates them on a repository secret being present**,
so forks and pull requests build unsigned while a maintainer release with the
secret configured produces a signed artifact.

## A signed shippable binary is produced by CI — not this wave

This wave authored the **spec + driver + CI scaffold + a spec-validation
test**. It does **not** run a full PyInstaller build (slow, environment- and
platform-dependent) and does **not** sign anything. The
`tests/test_pyinstaller_spec.py` test validates the spec is well-formed:

- the entry-point script exists,
- every `datas` source path resolves in the repo,
- every `hiddenimports` entry is a real importable module.

The actual signed, shippable one-file binary is produced by the CI workflow
on a tagged release with signing secrets configured.
