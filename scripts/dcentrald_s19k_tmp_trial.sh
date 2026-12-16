#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
#
# S19k Pro Track1 host helper — LAB TRYABLE BETA (Lead GO 2026-08-12)
#
# Alias: braiins-ssh-tmp → braiinsos-amlogic-s19k-runtime
# Honesty locks:
#   customer_writable=false
#   flash_allowed=false
#   route_status=tryable_beta
#   mining_claimed=false
#
# This script NEVER flashes NAND, NEVER claims mining, and NEVER uses a
# password dry-run-ready path. It stages an armhf dcentrald userspace under
# /tmp via host-key SSH + scp -O.
#
# Identity on device (when DCENT_OS is present):
#   /etc/dcentos/board_target  →  am3-s19k | am3-s19kpro | am3-aml-s19kpro
# Full OS helper (alias admit + CFG_BT stamp) lives in
# dcentos/scripts/dcentrald_s19k_tmp_trial.sh.
#
# Usage (lab operator):
#   DCENTRALD_BIN=./dcentrald TARGET=root@203.0.113.N \
#     ./scripts/dcentrald_s19k_tmp_trial.sh
#
set -euo pipefail

BANNER="Lab tryable beta — not customer install / not stock"
echo "==> ${BANNER}"
echo "==> Track1 Braiins SSH tmp (route_status=tryable_beta)"
echo "==> flash_allowed=false mining_claimed=false customer_writable=false"

TARGET="${TARGET:-}"
DCENTRALD_BIN="${DCENTRALD_BIN:-}"
SSH_OPTS=${SSH_OPTS:-"-o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new"}

if [[ -z "${TARGET}" ]]; then
  echo "Set TARGET=user@host (host-key auth only; no password dry-run path)." >&2
  exit 2
fi
if [[ -z "${DCENTRALD_BIN}" || ! -f "${DCENTRALD_BIN}" ]]; then
  echo "Set DCENTRALD_BIN=/path/to/armhf/dcentrald" >&2
  exit 2
fi

echo "==> host-key SSH probe (BatchMode — refuses password prompts)"
# shellcheck disable=SC2086
ssh ${SSH_OPTS} "${TARGET}" 'uname -m; echo OK_SSH'

REMOTE_DIR="/tmp/dcent-s19k-lab-$$"
echo "==> stage armhf userspace under ${REMOTE_DIR} (tmp only; not persistent)"
# shellcheck disable=SC2086
ssh ${SSH_OPTS} "${TARGET}" "mkdir -p '${REMOTE_DIR}'"

echo "==> scp -O (OpenSSH compatibility with older dropbear)"
# Prefer scp -O when available; fall back to plain scp.
if scp -O 2>&1 | grep -qi 'unknown option\|illegal option\|usage:'; then
  # shellcheck disable=SC2086
  scp ${SSH_OPTS} "${DCENTRALD_BIN}" "${TARGET}:${REMOTE_DIR}/dcentrald"
else
  # shellcheck disable=SC2086
  scp -O ${SSH_OPTS} "${DCENTRALD_BIN}" "${TARGET}:${REMOTE_DIR}/dcentrald"
fi

# shellcheck disable=SC2086
ssh ${SSH_OPTS} "${TARGET}" "chmod 755 '${REMOTE_DIR}/dcentrald'; file '${REMOTE_DIR}/dcentrald' || true"

echo "==> DONE (tryable_beta). No flash. No mining claim. Not customer install / not stock."
echo "==> Next: review internal development notes"
echo "==> Identity reminder: /etc/dcentos/board_target must be a live S19k alias (am3-s19k|am3-s19kpro|am3-aml-s19kpro)"
