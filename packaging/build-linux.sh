#!/usr/bin/env bash
# DCENT_OS Toolbox — Linux native installer build script
# Supremacy S4.5 — LuxOS Commander parity
#
# Outputs:
#   dist/dcent                   (Linux ELF, --onefile mode)
#   dist/dcent/dcent + folder    (--onedir mode, default)
#
# Usage:
#   ./packaging/build-linux.sh                  # onedir (default)
#   ./packaging/build-linux.sh --onefile        # single-binary mode
#   ./packaging/build-linux.sh --skip-install   # skip pip install -e .
#   ./packaging/build-linux.sh --clean          # nuke dist/, build/
#
# Requirements:
#   - Python 3.9+ (most distros ship 3.10+)
#   - Build essentials: `apt install build-essential python3-dev libffi-dev`
#                       (for cryptography / numpy / sounddevice native wheels)
#   - PortAudio system lib if you want the audio extra to work at runtime:
#                       `apt install libportaudio2`
#
# Notes:
#   - This builds a glibc-linked binary against the host's libc, so a binary
#     built on Ubuntu 22.04 will NOT run on RHEL 7. For broader compatibility,
#     build inside a manylinux2014 / Ubuntu 18.04 container.

set -euo pipefail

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
            sed -n '2,/^set -e/p' "$0" | head -n 28
            exit 0
            ;;
        *) echo "unknown flag: ${arg}" >&2; exit 2 ;;
    esac
done

echo "==> DCENT_OS Toolbox — Linux packaging"
echo "    project root: ${PROJECT_ROOT}"
echo "    packaging:    ${SCRIPT_DIR}"
echo "    mode:         ${MODE}"

# Soft platform check.
if [[ "$(uname -s)" != "Linux" && -z "${SKIP_PLATFORM_CHECK:-}" ]]; then
    echo "warning: not running on Linux ($(uname -s)); binary won't be portable." >&2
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
    OUT_BIN="${PROJECT_ROOT}/dist/dcent/dcent"
fi

if [[ ! -e "${OUT_BIN}" ]]; then
    echo "error: build produced no output at ${OUT_BIN}" >&2
    exit 4
fi

SIZE_BYTES=$(stat -c%s "${OUT_BIN}" 2>/dev/null || stat -f%z "${OUT_BIN}")
SIZE_MB=$(awk -v s="${SIZE_BYTES}" 'BEGIN{printf "%.1f", s/1048576}')

echo ""
echo "==> Build succeeded"
echo "    output: ${OUT_BIN}"
echo "    size:   ${SIZE_MB} MB"

# Step 5: smoke-test the produced binary.
echo ""
echo "==> Smoke-testing produced binary"
if [[ -x "${OUT_BIN}" ]]; then
    "${OUT_BIN}" --version || echo "warning: smoke test exited non-zero"
else
    echo "warning: ${OUT_BIN} is not executable; manual verification required"
fi

cat <<'EOF'

Next steps:
  - For broader distro compatibility, rebuild inside a manylinux2014 container.
  - Wrap into a .deb / .rpm via fpm:
        fpm -s dir -t deb -n dcent-toolbox -v 2.5.0 -C dist/dcent .
  - Or ship as a tarball:
        tar czf dcent-toolbox-2.5.0-linux-x86_64.tar.gz -C dist dcent
  - Operator: this script does NOT publish to GitHub releases.

EOF
