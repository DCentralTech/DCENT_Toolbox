#!/usr/bin/env bash
# DCENT_OS Toolbox — macOS native installer build script
# Supremacy S4.5 — LuxOS Commander parity
#
# Outputs:
#   dist/dcent.app/        (macOS bundle, default; signed afterwards by operator)
#   dist/dcent             (raw ELF/Mach-O, when --onefile)
#
# Usage:
#   ./packaging/build-macos.sh                  # default: onedir + .app bundle
#   ./packaging/build-macos.sh --onefile        # single-binary mode
#   ./packaging/build-macos.sh --skip-install   # skip pip install -e .
#   ./packaging/build-macos.sh --clean          # nuke dist/, build/
#
# Requirements:
#   - Python 3.9+ (via brew, system, or pyenv)
#   - Xcode Command Line Tools (`xcode-select --install`) for native wheels
#   - Optional: Apple Developer ID cert for codesigning (handled outside this script)

set -euo pipefail

# Resolve project root.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_ROOT}"

MODE="onedir"
SKIP_INSTALL=0
CLEAN=0

for arg in "$@"; do
    case "${arg}" in
        --onefile) MODE="onefile" ;;
        --onedir)  MODE="onedir" ;;
        --skip-install) SKIP_INSTALL=1 ;;
        --clean)   CLEAN=1 ;;
        -h|--help)
            sed -n '2,/^set -e/p' "$0" | head -n 20
            exit 0
            ;;
        *) echo "unknown flag: ${arg}" >&2; exit 2 ;;
    esac
done

echo "==> DCENT_OS Toolbox — macOS packaging"
echo "    project root: ${PROJECT_ROOT}"
echo "    packaging:    ${SCRIPT_DIR}"
echo "    mode:         ${MODE}"

# Refuse non-Darwin host (operator can override via SKIP_PLATFORM_CHECK=1).
if [[ "$(uname -s)" != "Darwin" && -z "${SKIP_PLATFORM_CHECK:-}" ]]; then
    echo "warning: not running on Darwin ($(uname -s)); .app bundle won't work." >&2
    echo "Set SKIP_PLATFORM_CHECK=1 to proceed anyway." >&2
    exit 3
fi

if [[ "${CLEAN}" == "1" ]]; then
    echo "==> Cleaning dist/, build/"
    rm -rf dist build
fi

# Step 1: install dcent-toolbox + PyInstaller + full extras.
if [[ "${SKIP_INSTALL}" == "0" ]]; then
    echo "==> Installing dcent-toolbox[all] + PyInstaller"
    python3 -m pip install --upgrade pip
    python3 -m pip install -e ".[all]"
    python3 -m pip install "pyinstaller>=6.0"
fi

# Step 2: smoke-test the CLI before packaging.
echo "==> Smoke-testing dcent CLI"
python3 -m dcent_toolbox --version

# Step 3: invoke PyInstaller via the spec.
echo "==> Running PyInstaller (mode=${MODE})"
export DCENT_PYI_MODE="${MODE}"
python3 -m PyInstaller --noconfirm --clean packaging/pyinstaller.spec

# Step 4: verify the output.
if [[ "${MODE}" == "onefile" ]]; then
    OUT_BIN="${PROJECT_ROOT}/dist/dcent"
else
    OUT_BIN="${PROJECT_ROOT}/dist/dcent.app"
fi

if [[ ! -e "${OUT_BIN}" ]]; then
    echo "error: build produced no output at ${OUT_BIN}" >&2
    exit 4
fi

if [[ -d "${OUT_BIN}" ]]; then
    SIZE_BYTES=$(find "${OUT_BIN}" -type f -exec stat -f%z {} \; 2>/dev/null | awk '{s+=$1} END {print s}')
else
    SIZE_BYTES=$(stat -f%z "${OUT_BIN}")
fi
SIZE_MB=$(echo "scale=1; ${SIZE_BYTES} / 1048576" | bc 2>/dev/null || echo "?")

echo ""
echo "==> Build succeeded"
echo "    output: ${OUT_BIN}"
echo "    size:   ${SIZE_MB} MB"

# Step 5: tiny smoke test on the produced binary.
echo ""
echo "==> Smoke-testing produced binary"
if [[ "${MODE}" == "onefile" ]]; then
    SMOKE_BIN="${OUT_BIN}"
else
    SMOKE_BIN="${OUT_BIN}/Contents/MacOS/dcent"
fi

if [[ -x "${SMOKE_BIN}" ]]; then
    "${SMOKE_BIN}" --version || echo "warning: smoke test exited non-zero"
else
    echo "warning: ${SMOKE_BIN} is not executable; manual verification required"
fi

cat <<'EOF'

Next steps:
  - codesign the .app with your Apple Developer ID cert:
        codesign --deep --force --sign "Developer ID Application: ..." dist/dcent.app
  - Notarise for Gatekeeper:
        xcrun notarytool submit dist/dcent.app.zip --keychain-profile <profile>
  - Wrap into a .dmg / .pkg installer with `hdiutil` or `pkgbuild`.
  - Operator: this script does NOT codesign or publish to GitHub releases.

EOF
