#!/bin/bash
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
#
# install_amlogic_7mtd_nvdata.sh — Host-driven 7-MTD Amlogic A113D UBIFS installer & stock revert
#
# Targets: am3-s19jpro-aml, am3-s19jproa, am3-s19jproplus, am3-s19kpro (and any
# Amlogic A113D unit presenting the exact 7-MTD stock/VNish /proc/mtd layout).
#
# HARD SAFETY INVARIANTS:
#   1. STRICT 6-MTD vs 7-MTD MUTUAL EXCLUSION:
#      - Admits ONLY exact 7-MTD /proc/mtd (mtd5="config" 0x00500000, mtd6="nvdata" 0x0B900000).
#      - Refuses 6-MTD Braiins /proc/mtd (mtd5="system" 0x09900000) — directs operator
#        to install_amlogic_persistent.sh instead.
#   2. ZERO RAW WRITES TO mtd0..mtd5 (OR RAW mtd6):
#      - This script contains NO flash_erase and NO nandwrite invocations, and NEVER formats UBI.
#      - mtd0..mtd5 are read-only backup sources only.
#      - Payloads are staged exclusively into the verified live rw UBIFS mount of
#        mtd6 ubi0:nvdada_log (resolved via /proc/self/mountinfo, e.g. /nvdata on stock/VNish
#        or /mnt/dcentos-nvdata) at <mount>/dcentos/native-boot/slot-{a,b}/.
#   3. CRYPTOGRAPHIC Ed25519 AUTHENTICATION + SLOT COMPATIBILITY:
#      - Verifies NATIVE_BOOT.sig against caller-pinned --pubkey (Ed25519) on the host,
#        binding all 7 required boot files, board_target, copy_directory
#        (slot-${dcent_slot} or exact inactive slot-{a,b}), legacy uImage CRCs, and FDT header.
#   4. BACKUP-FIRST MANDATE & PURE BUSYBOX POSIX SH ON TARGET (ZERO REMOTE python3):
#      - Captures verified mtd0..mtd5 + 64 KiB CRC32 /dev/nand_env + UBI0 metadata before writes.
#      - Every command sent over SSH to the stock/VNish A113D miner uses pure BusyBox POSIX sh.
#   5. 16 MiB VENDOR RESERVE + GPIO437 SAFEOFF READBACK + DETERMINISTIC REVERT:
#      - Enforces >= 16 MiB free space remaining on ubi0:nvdada_log before & after staging.
#      - Quiesces miner and verifies GPIO437 SafeOff (active_low=0, direction=out, value=1).
#      - Preserves stock bootcmd in dcent_stock_bootcmd; --revert restores it and cleans slots
#        on the real resolved ubi0:nvdada_log mountpoint.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CRC_HELPER="${SCRIPT_DIR}/s19k_nand_env_crc.py"

VENDOR_RESERVE_KIB=16384
FIRSTBOOT_WAL="/data/.firstboot-pending"
BOOT_SLOT_CMD='ubifsumount; setenv verify yes && ubi part nvdata && ubifsmount ubi0:nvdada_log && ubifsload 0x07c00000 /dcentos/native-boot/slot-${dcent_slot}/boot-ubifs.scr 0x10000 && autoscr 0x07c00000'
ROLLBACK_BOOTCMD='if test "${dcent_boot_pending}" = "0"; then run dcent_boot_slot; elif test "${dcent_boot_pending}" = "1"; then setenv dcent_boot_pending 2; env save; run dcent_boot_slot; else echo DCENT_OS 7-MTD rollback triggered; if test -n "${dcent_prev_slot}"; then setenv dcent_slot ${dcent_prev_slot}; setenv dcent_prev_slot; setenv dcent_boot_pending 0; env save; run dcent_boot_slot; fi; fi; echo DCENT_OS 7-MTD fallback to stock; run dcent_stock_bootcmd'

usage() {
    cat >&2 <<USAGE
Usage: $(basename "$0") <miner_ip> --artifact-dir <dir> --known-hosts <file> --variant <am3-s19jpro-aml|am3-s19jproa|am3-s19jproplus|am3-s19kpro> [--bundle <publish-dir> --pubkey <release_ed25519.pub>] [--backup-only] [--dry-run] [--revert]

Required:
  <miner_ip>              Target 7-MTD Amlogic miner IP (root SSH)
  --artifact-dir <dir>    Local directory for mtd0..mtd5 + /dev/nand_env + UBIFS backup
  --known-hosts <file>    Pinned OpenSSH known_hosts file (StrictHostKeyChecking=yes)
  --variant <target>      Exact 7-MTD board target:
                            am3-s19jpro-aml | am3-s19jproa | am3-s19jproplus | am3-s19kpro

Modes:
  --bundle <publish-dir>  Signed prepare_native_boot.py publish/ directory to stage into inactive UBIFS slot
  --pubkey <pem-or-hex>   Pinned Ed25519 release public key (required for --bundle / --dry-run)
  --backup-only           Capture verified mtd0..mtd5 + /dev/nand_env + UBIFS metadata only; no target writes
  --dry-run               Run preflight + backup + Ed25519 bundle verification only; no target writes
  --revert                Deterministically restore stock bootcmd from dcent_stock_bootcmd and clean staged slots

Environment:
  DCENT_SSH_USER          SSH username (default: root)
  DCENT_PASSWORD          Optional SSH password (requires sshpass); otherwise SSH keys/agent
  DCENT_SSH_KNOWN_HOSTS   Alternative to --known-hosts
  DCENT_RELEASE_PUBKEY    Alternative to --pubkey
USAGE
    exit 2
}

[ $# -ge 1 ] || usage
MINER_IP="$1"
shift

ARTIFACT_DIR=""
KNOWN_HOSTS="${DCENT_SSH_KNOWN_HOSTS:-}"
PUBKEY_FILE="${DCENT_RELEASE_PUBKEY:-}"
VARIANT=""
BUNDLE_DIR=""
BACKUP_ONLY=false
DRY_RUN=false
REVERT_MODE=false
SSH_USER="${DCENT_SSH_USER:-root}"

while [ $# -gt 0 ]; do
    case "$1" in
        --artifact-dir) ARTIFACT_DIR="${2:?--artifact-dir requires path}"; shift 2 ;;
        --known-hosts)  KNOWN_HOSTS="${2:?--known-hosts requires path}"; shift 2 ;;
        --pubkey)       PUBKEY_FILE="${2:?--pubkey requires path}"; shift 2 ;;
        --variant)      VARIANT="${2:?--variant requires board target}"; shift 2 ;;
        --bundle)       BUNDLE_DIR="${2:?--bundle requires publish directory}"; shift 2 ;;
        --backup-only)  BACKUP_ONLY=true; shift ;;
        --dry-run)      DRY_RUN=true; shift ;;
        --revert)       REVERT_MODE=true; shift ;;
        -h|--help)      usage ;;
        *)              echo "ERROR: unknown argument: $1" >&2; usage ;;
    esac
done

case "$VARIANT" in
    am3-s19jpro-aml|am3-s19jproa|am3-s19jproplus|am3-s19kpro) ;;
    *)
        echo "ERROR: unsupported 7-MTD --variant '${VARIANT:-<unset>}' (expected am3-s19jpro-aml|am3-s19jproa|am3-s19jproplus|am3-s19kpro)" >&2
        exit 2
        ;;
esac

[ -n "$ARTIFACT_DIR" ] || { echo "ERROR: --artifact-dir is required" >&2; exit 2; }
[ -n "$KNOWN_HOSTS" ] && [ -f "$KNOWN_HOSTS" ] && [ ! -L "$KNOWN_HOSTS" ] || {
    echo "ERROR: pinned --known-hosts file is required and must be a regular non-symlink file" >&2
    exit 2
}
if [ "$REVERT_MODE" = false ] && [ "$BACKUP_ONLY" = false ]; then
    [ -n "$BUNDLE_DIR" ] || { echo "ERROR: --bundle <publish-dir> is required unless --backup-only or --revert is set" >&2; exit 2; }
    [ -n "$PUBKEY_FILE" ] && [ -f "$PUBKEY_FILE" ] && [ ! -L "$PUBKEY_FILE" ] || {
        echo "ERROR: pinned Ed25519 --pubkey (or DCENT_RELEASE_PUBKEY) is required and must be a regular non-symlink file" >&2
        exit 2
    }
fi

SSH_OPTS=(
    -o StrictHostKeyChecking=yes
    -o "UserKnownHostsFile=${KNOWN_HOSTS}"
    -o BatchMode=yes
    -o ConnectTimeout=15
)

run_ssh() {
    if [ -n "${DCENT_PASSWORD:-}" ]; then
        SSHPASS="$DCENT_PASSWORD" sshpass -e ssh \
            -o StrictHostKeyChecking=yes \
            -o "UserKnownHostsFile=${KNOWN_HOSTS}" \
            -o ConnectTimeout=15 \
            "${SSH_USER}@${MINER_IP}" "$@"
    else
        ssh "${SSH_OPTS[@]}" "${SSH_USER}@${MINER_IP}" "$@"
    fi
}

run_scp_to() {
    local local_src="$1"
    local remote_dst="$2"
    if [ -n "${DCENT_PASSWORD:-}" ]; then
        SSHPASS="$DCENT_PASSWORD" sshpass -e scp \
            -o StrictHostKeyChecking=yes \
            -o "UserKnownHostsFile=${KNOWN_HOSTS}" \
            -o ConnectTimeout=15 \
            "$local_src" "${SSH_USER}@${MINER_IP}:${remote_dst}"
    else
        scp "${SSH_OPTS[@]}" "$local_src" "${SSH_USER}@${MINER_IP}:${remote_dst}"
    fi
}

# Exact 7-MTD vs 6-MTD /proc/mtd verification on remote target (pure BusyBox POSIX sh).
SEVEN_MTD_GUARD='
dcent_mtd_rows=$(awk '\''NR == 1 && $0 ~ /^dev:/ { next } NF { $1=$1; print }'\'' /proc/mtd) || exit 1
dcent_six="mtd0: 00200000 00020000 \"bootloader\"
mtd1: 00800000 00020000 \"tpl\"
mtd2: 03200000 00020000 \"stock_system\"
mtd3: 00500000 00020000 \"stock_config\"
mtd4: 02000000 00020000 \"overlay\"
mtd5: 09900000 00020000 \"system\""
dcent_seven="mtd0: 00200000 00020000 \"bootloader\"
mtd1: 00800000 00020000 \"tpl\"
mtd2: 00200000 00020000 \"misc\"
mtd3: 01000000 00020000 \"recovery\"
mtd4: 02000000 00020000 \"boot\"
mtd5: 00500000 00020000 \"config\"
mtd6: 0b900000 00020000 \"nvdata\""
if [ "$dcent_mtd_rows" = "$dcent_six" ]; then
    echo "ERROR: target has 6-MTD Braiins layout (mtd5=system); refusing 7-MTD UBIFS installer — use install_amlogic_persistent.sh" >&2
    exit 10
fi
if [ "$dcent_mtd_rows" != "$dcent_seven" ]; then
    echo "ERROR: target /proc/mtd matches neither 7-MTD stock/nvdata nor 6-MTD layout; refusing (fail-closed)" >&2
    exit 11
fi
[ -c /dev/mtd6 ] && [ ! -L /dev/mtd6 ] || { echo "ERROR: /dev/mtd6 missing" >&2; exit 12; }
[ "$(cat /sys/class/mtd/mtd5/name)" = "config" ] && [ "$(cat /sys/class/mtd/mtd6/name)" = "nvdata" ] || {
    echo "ERROR: sysfs mtd5/mtd6 names disagree with 7-MTD layout" >&2
    exit 13
}
'

# Pure BusyBox POSIX sh live UBIFS mount resolver via /proc/self/mountinfo + /sys/class/ubi/ubi0.
# Resolves existing live rw ubifs mount of ubi0:nvdada_log (e.g. /nvdata on stock/VNish or
# /mnt/dcentos-nvdata on DCENT_OS), or mounts ubi0:nvdada_log at /mnt/dcentos-nvdata WITHOUT
# formatting when genuinely unmounted, and re-verifies /proc/self/mountinfo readback.
NVDATA_MOUNT_RESOLVER='
dcent_find_ubifs_mount() {
    awk -v pref="${DCENT_NVDATA_DEFAULT_MOUNT:-/mnt/dcentos-nvdata}" '\''
    function has_opt(opts, want, a, n, i) {
        n = split(opts, a, ",")
        for (i = 1; i <= n; i++) if (a[i] == want) return 1
        return 0
    }
    function valid_src(s) {
        return (s == "ubi0:nvdada_log" || s == "ubi0_0" || s == "/dev/ubi0_0")
    }
    {
        sep = 0
        for (i = 1; i <= NF; i++) if ($i == "-") { sep = i; break }
        if (sep < 7 || sep + 3 > NF) next
        root = $4; mp = $5; mopts = $6; fstype = $(sep + 1); src = $(sep + 2); sopts = $(sep + 3)
        while (length(mp) > 1 && substr(mp, length(mp), 1) == "/") mp = substr(mp, 1, length(mp) - 1)
        all_mp[++n_all] = mp
        top_root[mp] = root; top_fs[mp] = fstype; top_src[mp] = src
        top_mopts[mp] = mopts; top_sopts[mp] = sopts
        if (fstype == "ubifs" && root == "/" && valid_src(src)) cand[++n_cand] = mp
    }
    END {
        if (n_cand == 0) exit 3
        chosen = ""
        for (i = 1; i <= n_cand; i++) {
            mp = cand[i]
            if (mp == pref && top_fs[mp] == "ubifs" && top_root[mp] == "/" && valid_src(top_src[mp])) { chosen = mp; break }
        }
        if (chosen == "") {
            for (i = 1; i <= n_cand; i++) {
                mp = cand[i]
                if (top_fs[mp] == "ubifs" && top_root[mp] == "/" && valid_src(top_src[mp])) { chosen = mp; break }
            }
        }
        if (chosen == "") exit 7
        if (index(chosen, "\\") > 0) exit 4
        if (!has_opt(top_mopts[chosen], "rw") || has_opt(top_mopts[chosen], "ro")) exit 5
        if (!has_opt(top_sopts[chosen], "rw") || has_opt(top_sopts[chosen], "ro")) exit 5
        base = chosen "/dcentos/native-boot"
        for (i = 1; i <= n_all; i++) {
            p = all_mp[i]
            if (p == chosen) continue
            if (index(p, chosen "/") == 1) {
                if (p == base || index(base, p "/") == 1 || index(p, base "/") == 1) exit 6
            }
        }
        print chosen
    }
    '\'' "${DCENT_MOUNTINFO:-/proc/self/mountinfo}"
}
dcent_resolve_7mtd_nvdata_mount() {
    DCENT_WE_MOUNTED_NVDATA=0
    DCENT_UBI_SYS="${DCENT_SYS_CLASS_UBI:-/sys/class/ubi}"
    if [ ! -d "$DCENT_UBI_SYS/ubi0" ]; then
        command -v ubiattach >/dev/null 2>&1 || { echo "ERROR: ubi0 absent and ubiattach missing" >&2; return 1; }
        ubiattach -m 6 -d 0 >/dev/null || { echo "ERROR: ubiattach -m 6 -d 0 failed" >&2; return 1; }
    fi
    [ "$(cat "$DCENT_UBI_SYS/ubi0/mtd_num" 2>/dev/null)" = "6" ] || { echo "ERROR: ubi0 mtd_num != 6" >&2; return 1; }
    [ "$(cat "$DCENT_UBI_SYS/ubi0/ro_mode" 2>/dev/null)" = "0" ] || { echo "ERROR: ubi0 ro_mode != 0" >&2; return 1; }
    [ "$(cat "$DCENT_UBI_SYS/ubi0_0/name" 2>/dev/null)" = "nvdada_log" ] || { echo "ERROR: ubi0_0 name != nvdada_log" >&2; return 1; }
    [ "$(cat "$DCENT_UBI_SYS/ubi0_0/corrupted" 2>/dev/null)" = "0" ] || { echo "ERROR: ubi0_0 corrupted != 0" >&2; return 1; }
    [ -r "${DCENT_MOUNTINFO:-/proc/self/mountinfo}" ] || { echo "ERROR: unreadable mountinfo" >&2; return 1; }
    dcent_mnt_rc=0
    NVDATA_MNT=$(dcent_find_ubifs_mount) || dcent_mnt_rc=$?
    if [ "$dcent_mnt_rc" -eq 3 ]; then
        dcent_def="${DCENT_NVDATA_DEFAULT_MOUNT:-/mnt/dcentos-nvdata}"
        mkdir -p "$dcent_def" || return 1
        [ ! -L "$dcent_def" ] || { echo "ERROR: symlink mountpoint refused: $dcent_def" >&2; return 1; }
        mount -t ubifs ubi0:nvdada_log "$dcent_def" || { echo "ERROR: mount ubifs ubi0:nvdada_log failed (refusing format)" >&2; return 1; }
        DCENT_WE_MOUNTED_NVDATA=1
        NVDATA_MNT=$(dcent_find_ubifs_mount) || { echo "ERROR: post-mount mountinfo readback mismatch" >&2; return 1; }
    elif [ "$dcent_mnt_rc" -ne 0 ]; then
        echo "ERROR: live ubi0:nvdada_log mountinfo verification failed (rc=$dcent_mnt_rc)" >&2
        return 1
    fi
    [ -n "$NVDATA_MNT" ] && [ -d "$NVDATA_MNT" ] && [ ! -L "$NVDATA_MNT" ] || { echo "ERROR: invalid resolved NVDATA_MNT" >&2; return 1; }
}
'

echo "=== DCENT_OS 7-MTD Amlogic nvdata UBIFS Installer (${VARIANT} @ ${MINER_IP}) ==="

# Step 1: Preflight exact 7-MTD layout and pure BusyBox POSIX tools (NO remote python3 required!).
echo "[1/5] Verifying live 7-MTD /proc/mtd geometry and BusyBox tools..."
run_ssh "set -eu; ${SEVEN_MTD_GUARD}
for t in nanddump fw_printenv fw_setenv sha256sum awk dd df sync mount wc tr sed; do
    command -v \"\$t\" >/dev/null 2>&1 || { echo \"ERROR: missing target tool: \$t\" >&2; exit 14; }
done
echo PREFLIGHT_7MTD_OK"

# Deterministic stock revert path (--revert).
if [ "$REVERT_MODE" = true ]; then
    echo "[REVERT] Restoring stock bootcmd from dcent_stock_bootcmd and cleaning staged UBIFS slots..."
    run_ssh "set -eu
DCENT_WE_MOUNTED_NVDATA=0
dcent_revert_cleanup() {
    if [ \"\$DCENT_WE_MOUNTED_NVDATA\" = '1' ] && [ -n \"\${NVDATA_MNT:-}\" ]; then
        sync 2>/dev/null || true
        umount \"\$NVDATA_MNT\" 2>/dev/null || true
    fi
}
trap dcent_revert_cleanup 0
${SEVEN_MTD_GUARD}
${NVDATA_MOUNT_RESOLVER}
stock=\$(fw_printenv -n dcent_stock_bootcmd 2>/dev/null || fw_printenv dcent_stock_bootcmd 2>/dev/null | sed 's/^dcent_stock_bootcmd=//' || true)
[ -n \"\$stock\" ] || { echo 'ERROR: dcent_stock_bootcmd is unset; cannot revert' >&2; exit 1; }
case \"\$stock\" in
    *dcent_stock_bootcmd*|*dcent_boot_slot*|*dcent_boot_pending*)
        echo 'ERROR: dcent_stock_bootcmd is recursive/corrupt; refusing revert' >&2; exit 1 ;;
esac
fw_setenv bootcmd \"\$stock\"
fw_setenv dcent_slot || true
fw_setenv dcent_prev_slot || true
fw_setenv dcent_boot_pending || true
fw_setenv dcent_boot_slot || true
fw_setenv dcent_stock_bootcmd || true
rb=\$(fw_printenv -n bootcmd 2>/dev/null || fw_printenv bootcmd 2>/dev/null | sed 's/^bootcmd=//')
[ \"\$rb\" = \"\$stock\" ] || { echo 'ERROR: bootcmd readback mismatch after revert' >&2; exit 1; }
dcent_resolve_7mtd_nvdata_mount
rm -rf \"\$NVDATA_MNT/dcentos/native-boot/slot-a\" \"\$NVDATA_MNT/dcentos/native-boot/slot-b\" '${FIRSTBOOT_WAL}'
sync
echo DCENT_7MTD_REVERT_OK"
    echo "[REVERT] Deterministic stock revert complete (ZERO writes to mtd0..mtd5)."
    exit 0
fi

# Step 2: Mandatory backup-first capture of mtd0..mtd5 + /dev/nand_env + UBIFS metadata.
echo "[2/5] Capturing pre-install backup (mtd0..mtd5 + /dev/nand_env + UBIFS metadata) -> ${ARTIFACT_DIR}..."
mkdir -p "${ARTIFACT_DIR}/mtd_backup"
chmod 0700 "${ARTIFACT_DIR}" "${ARTIFACT_DIR}/mtd_backup"

MTD_SPECS=(
    "0:bootloader:2097152"
    "1:tpl:8388608"
    "2:misc:2097152"
    "3:recovery:16777216"
    "4:boot:33554432"
    "5:config:5242880"
)

for spec in "${MTD_SPECS[@]}"; do
    IFS=: read -r idx name expected_size <<< "$spec"
    out_file="${ARTIFACT_DIR}/mtd_backup/mtd${idx}_${name}.padbad.bin"
    echo "  Dumping /dev/mtd${idx} (${name}, ${expected_size} bytes)..."
    run_ssh "nanddump --bb=padbad --omitoob -q /dev/mtd${idx}" > "$out_file"
    actual_size=$(stat -c%s "$out_file")
    if [ "$actual_size" -ne "$expected_size" ]; then
        echo "ERROR: /dev/mtd${idx} backup size ${actual_size} != expected ${expected_size}" >&2
        exit 1
    fi
done

echo "  Dumping /dev/nand_env (65536 bytes) and verifying ISO-HDLC CRC32..."
ENV_BAK="${ARTIFACT_DIR}/nand_env.bak"
run_ssh "dd if=/dev/nand_env bs=65536 count=1 2>/dev/null" > "$ENV_BAK"
if [ "$(stat -c%s "$ENV_BAK")" -ne 65536 ]; then
    echo "ERROR: /dev/nand_env backup is not 65536 bytes" >&2
    exit 1
fi
if [ -f "$CRC_HELPER" ]; then
    python3 "$CRC_HELPER" "$ENV_BAK" >/dev/null
fi
run_ssh "fw_printenv" > "${ARTIFACT_DIR}/fw_printenv.txt"
run_ssh "cat /proc/mtd" > "${ARTIFACT_DIR}/proc_mtd.txt"

# Capture UBI0/UBIFS sysfs metadata with pure POSIX sh on target; format & validate locally on host.
UBIFS_KV=$(run_ssh 'set -eu
if [ ! -d /sys/class/ubi/ubi0 ]; then
    command -v ubiattach >/dev/null 2>&1 && ubiattach -m 6 -d 0 >/dev/null || exit 1
fi
for kv in \
    mtd_num:/sys/class/ubi/ubi0/mtd_num \
    volumes_count:/sys/class/ubi/ubi0/volumes_count \
    ro_mode:/sys/class/ubi/ubi0/ro_mode \
    min_io_size:/sys/class/ubi/ubi0/min_io_size \
    leb_size:/sys/class/ubi/ubi0/eraseblock_size \
    volume_name:/sys/class/ubi/ubi0_0/name \
    volume_type:/sys/class/ubi/ubi0_0/type \
    corrupted:/sys/class/ubi/ubi0_0/corrupted \
    reserved_ebs:/sys/class/ubi/ubi0_0/reserved_ebs; do
    k=${kv%%:*}; p=${kv#*:}
    v=$(cat "$p" 2>/dev/null | tr -d "\r\n" || true)
    printf "%s=%s\n" "$k" "$v"
done')

UBIFS_KV="$UBIFS_KV" python3 - "${ARTIFACT_DIR}/ubifs_metadata.json" <<'PYHOST_UBI'
import json, os, sys
from pathlib import Path

out_path = Path(sys.argv[1])
kv = {}
for line in os.environ.get("UBIFS_KV", "").splitlines():
    if "=" in line:
        k, v = line.split("=", 1)
        kv[k.strip()] = v.strip()

meta = {
    "mtd_num": kv.get("mtd_num", ""),
    "volumes_count": kv.get("volumes_count", ""),
    "ro_mode": kv.get("ro_mode", ""),
    "min_io_size": int(kv.get("min_io_size") or 0),
    "leb_size": int(kv.get("leb_size") or 0),
    "volume_name": kv.get("volume_name", ""),
    "volume_type": kv.get("volume_type", ""),
    "corrupted": int(kv.get("corrupted") if kv.get("corrupted", "") != "" else 1),
    "reserved_ebs": int(kv.get("reserved_ebs") or 0),
}
if (
    meta["mtd_num"] != "6"
    or meta["ro_mode"] != "0"
    or meta["volume_name"] != "nvdada_log"
    or meta["leb_size"] != 126976
    or meta["min_io_size"] != 2048
    or meta["corrupted"] != 0
):
    sys.stderr.write(f"ERROR: UBI0 metadata failed 7-MTD mtd6 ubi0:nvdada_log verification: {meta}\n")
    raise SystemExit(1)
out_path.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PYHOST_UBI

(cd "${ARTIFACT_DIR}" && sha256sum nand_env.bak mtd_backup/*.bin > SHA256SUMS)
echo "[2/5] Pre-install backup verified in ${ARTIFACT_DIR}."

if [ "$BACKUP_ONLY" = true ]; then
    echo "BACKUP_ONLY_7MTD_OK (no target writes performed)"
    exit 0
fi

# Query active slot from /dev/nand_env so host verification enforces exact slot compatibility!
CUR_SLOT=$(run_ssh "fw_printenv -n dcent_slot 2>/dev/null || fw_printenv dcent_slot 2>/dev/null | sed 's/^dcent_slot=//' || true" | tr -d ' \t\r\n')
case "$CUR_SLOT" in
    a|slot-a) TARGET_SLOT="b" ;;
    b|slot-b) TARGET_SLOT="a" ;;
    "")       TARGET_SLOT="a" ;;
    *)
        echo "ERROR: unrecognized active dcent_slot '${CUR_SLOT}' in /dev/nand_env" >&2
        exit 1
        ;;
esac

# Step 3: Cryptographically verify local signed bundle on the operator host against --pubkey.
echo "[3/5] Cryptographically verifying local signed native-boot bundle (${BUNDLE_DIR}) for ${VARIANT} slot-${TARGET_SLOT}..."
HOST_WORK="$(mktemp -d "${TMPDIR:-/tmp}/dcent-7mtd-host.XXXXXX")"
trap 'rm -rf "$HOST_WORK"' EXIT
SLOT_MANIFEST_LOCAL="${HOST_WORK}/SLOT_MANIFEST.json"

VERIFY_META=$(python3 - "$BUNDLE_DIR" "$PUBKEY_FILE" "$VARIANT" "$TARGET_SLOT" "$SLOT_MANIFEST_LOCAL" <<'PYHOST_VERIFY'
import base64
import binascii
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

bundle_dir = Path(sys.argv[1])
pubkey_path = Path(sys.argv[2])
variant = sys.argv[3]
target_slot = sys.argv[4]
sm_out = Path(sys.argv[5])

ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
PEM_BEGIN = "-----BEGIN PUBLIC KEY-----"
PEM_END = "-----END PUBLIC KEY-----"
FDT_MAGIC = bytes.fromhex("d00dfeed")
SLOT_AGNOSTIC_COPY_DIR = "/dcentos/native-boot/slot-${dcent_slot}"
REQUIRED = ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin", "boot-ubifs.scr", "NATIVE_BOOT.json", "NATIVE_BOOT.sig")
LIMITS = {
    "Image": 16 * 1024 * 1024,
    "ramdisk.uimage": 40 * 1024 * 1024,
    "final.dtb": 65536,
    "boot-guard.bin": 65536,
    "boot-ubifs.scr": 65536,
    "boot-sd.scr": 65536,
    "NATIVE_BOOT.json": 32768,
    "NATIVE_BOOT.sig": 64,
}


def fail(msg: str) -> None:
    sys.stderr.write(f"ERROR: host 7-MTD bundle verification: {msg}\n")
    raise SystemExit(1)


def unique_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            fail(f"duplicate NATIVE_BOOT.json key: {k!r}")
        out[k] = v
    return out


def parse_pubkeys(raw: bytes) -> list[bytes]:
    if not raw or len(raw) > 16384 or b"\x00" in raw:
        fail("pinned pubkey file invalid")
    text = raw.decode("ascii", errors="strict").strip()
    if re.fullmatch(r"[0-9a-f]{64}", text):
        return [bytes.fromhex(text)]
    keys, seen, in_blk, body = [], set(), False, []
    for line in text.splitlines():
        s = line.strip()
        if not in_blk:
            if not s:
                continue
            if s != PEM_BEGIN:
                fail("unexpected text outside Ed25519 PEM block")
            in_blk, body = True, []
            continue
        if s == PEM_END:
            if not body:
                fail("empty Ed25519 PEM block")
            try:
                der = base64.b64decode("".join(body).encode("ascii"), validate=True)
            except (binascii.Error, ValueError):
                fail("invalid base64 in Ed25519 PEM block")
            if len(der) != 44 or not der.startswith(ED25519_SPKI_PREFIX):
                fail("pinned pubkey is not Ed25519 SPKI")
            rk = der[12:]
            if rk in seen or len(keys) >= 2:
                fail("duplicate or excessive pinned pubkeys")
            seen.add(rk)
            keys.append(rk)
            in_blk, body = False, []
            continue
        body.append(s)
    if in_blk or not keys:
        fail("unterminated or empty Ed25519 PEM pubkey")
    return keys


def verify_sig(data: bytes, sig: bytes, raw_keys: list[bytes]) -> None:
    if len(sig) != 64:
        fail(f"NATIVE_BOOT.sig must be 64 bytes (got {len(sig)})")
    with tempfile.TemporaryDirectory(prefix="dcent-7mtd-sig-") as td:
        dpath = Path(td) / "data"
        spath = Path(td) / "sig"
        dpath.write_bytes(data)
        spath.write_bytes(sig)
        for idx, rk in enumerate(raw_keys):
            kpath = Path(td) / f"k{idx}.pub"
            b64 = base64.b64encode(ED25519_SPKI_PREFIX + rk).decode("ascii")
            kpath.write_text(f"{PEM_BEGIN}\n{b64}\n{PEM_END}\n", encoding="ascii")
            res = subprocess.run(
                ["openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
                 "-inkey", str(kpath), "-sigfile", str(spath), "-in", str(dpath)],
                capture_output=True,
            )
            if res.returncode == 0:
                return
    fail("Ed25519 NATIVE_BOOT.sig verification failed against pinned --pubkey")


def verify_uimage(raw: bytes, kind: int, comp: int, label: str) -> bytes:
    if len(raw) <= 64:
        fail(f"{label} legacy uImage truncated")
    f = struct.unpack(">7I4B32s", raw[:64])
    body = raw[64:]
    if (
        f[0] != 0x27051956
        or f[1] != (zlib.crc32(raw[:4] + bytes(4) + raw[8:64]) & 0xFFFFFFFF)
        or f[3] != len(body)
        or f[6] != (zlib.crc32(body) & 0xFFFFFFFF)
        or f[7:11] != (5, 22, kind, comp)
    ):
        fail(f"{label} legacy uImage header/CRC/type invalid")
    return body


if not bundle_dir.is_dir() or bundle_dir.is_symlink():
    fail(f"invalid bundle directory: {bundle_dir}")
if not pubkey_path.is_file() or pubkey_path.is_symlink():
    fail(f"invalid pubkey file: {pubkey_path}")

raw_keys = parse_pubkeys(pubkey_path.read_bytes())
files: dict[str, bytes] = {}
for req in REQUIRED:
    p = bundle_dir / req
    if not p.is_file() or p.is_symlink():
        fail(f"bundle missing required file: {req}")
    sz = p.stat().st_size
    if sz <= 0 or sz > LIMITS[req]:
        fail(f"bundle file {req} size {sz} out of bounds")
    files[req] = p.read_bytes()

sd_path = bundle_dir / "boot-sd.scr"
if sd_path.exists() or sd_path.is_symlink():
    if not sd_path.is_file() or sd_path.is_symlink():
        fail("boot-sd.scr must be a regular non-symlink file")
    if not (0 < sd_path.stat().st_size <= LIMITS["boot-sd.scr"]):
        fail("boot-sd.scr size out of bounds")
    files["boot-sd.scr"] = sd_path.read_bytes()

if sum(len(b) for b in files.values()) > 64 * 1024 * 1024:
    fail("bundle total size exceeds 64 MiB")

nb_raw = files["NATIVE_BOOT.json"]
nb_sig = files["NATIVE_BOOT.sig"]
verify_sig(nb_raw, nb_sig, raw_keys)

nb = json.loads(nb_raw.decode("utf-8"), object_pairs_hook=unique_pairs)
if (json.dumps(nb, indent=2, sort_keys=True) + "\n").encode("utf-8") != nb_raw:
    fail("NATIVE_BOOT.json is not canonical JSON")
if nb.get("schema") != "dcentos.classic-native-boot/v1":
    fail(f"unexpected NATIVE_BOOT.json schema: {nb.get('schema')!r}")
if nb.get("board_target") != variant:
    fail(f"bundle board_target {nb.get('board_target')!r} != --variant {variant!r}")
auth_sha = nb.get("authenticated_manifest_sha256", "")
if not isinstance(auth_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", auth_sha):
    fail("authenticated_manifest_sha256 malformed")
if (
    nb.get("source_package_signature_verified") is not True
    or nb.get("boot_selector_changed") is not False
    or nb.get("vendor_data_reformatted") is not False
):
    fail("NATIVE_BOOT.json security posture flags rejected")

copy_dir = nb.get("copy_directory")
expected_slot_dir = f"/dcentos/native-boot/slot-{target_slot}"
if copy_dir not in (SLOT_AGNOSTIC_COPY_DIR, expected_slot_dir):
    fail(
        f"NATIVE_BOOT.json copy_directory {copy_dir!r} is incompatible with target slot-{target_slot} "
        f"(expected {SLOT_AGNOSTIC_COPY_DIR!r} or {expected_slot_dir!r})"
    )

members = nb.get("members")
scripts = nb.get("scripts")
if not isinstance(members, dict) or set(members) != {"Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin"}:
    fail("NATIVE_BOOT.json members roster invalid")
if not isinstance(scripts, dict) or "ubifs" not in scripts:
    fail("NATIVE_BOOT.json scripts roster missing ubifs")


def check_pin(entry, blob: bytes, name: str) -> tuple[int, str]:
    sha = hashlib.sha256(blob).hexdigest()
    if (
        not isinstance(entry, dict)
        or set(entry) != {"bytes", "sha256"}
        or type(entry["bytes"]) is not int
        or entry["bytes"] != len(blob)
        or entry["sha256"] != sha
    ):
        fail(f"digest/size mismatch for {name}")
    return len(blob), sha


digests: dict[str, tuple[int, str]] = {}
for name in ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin"):
    digests[name] = check_pin(members[name], files[name], name)
digests["boot-ubifs.scr"] = check_pin(scripts["ubifs"], files["boot-ubifs.scr"], "boot-ubifs.scr")
if "boot-sd.scr" in files:
    if "sd" not in scripts:
        fail("boot-sd.scr present but missing from signed NATIVE_BOOT.json")
    digests["boot-sd.scr"] = check_pin(scripts["sd"], files["boot-sd.scr"], "boot-sd.scr")
    verify_uimage(files["boot-sd.scr"], 6, 0, "boot-sd.scr")
digests["NATIVE_BOOT.json"] = (len(nb_raw), hashlib.sha256(nb_raw).hexdigest())
digests["NATIVE_BOOT.sig"] = (len(nb_sig), hashlib.sha256(nb_sig).hexdigest())

verify_uimage(files["ramdisk.uimage"], 3, 1, "ramdisk.uimage")
scr_body = verify_uimage(files["boot-ubifs.scr"], 6, 0, "boot-ubifs.scr")
if len(scr_body) <= 8:
    fail("boot-ubifs.scr script payload truncated")
scr_len, scr_zero = struct.unpack(">II", scr_body[:8])
if scr_zero != 0 or scr_len == 0 or 8 + scr_len > len(scr_body):
    fail("boot-ubifs.scr script length header invalid")
scr_text = scr_body[8 : 8 + scr_len].decode("ascii")
for req_ref in ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin"):
    if f"{copy_dir}/{req_ref}" not in scr_text:
        fail(f"boot-ubifs.scr does not reference {copy_dir}/{req_ref}")

dtb = files["final.dtb"]
if len(dtb) < 8 or dtb[:4] != FDT_MAGIC or struct.unpack_from(">I", dtb, 4)[0] != len(dtb):
    fail("final.dtb FDT header invalid")
guard = files["boot-guard.bin"]
if not (0 < len(guard) < 0x10000):
    fail("boot-guard.bin size exceeds guarded RAM span")
if "guard_crc32" in nb and nb["guard_crc32"] != f"{zlib.crc32(guard) & 0xFFFFFFFF:08x}":
    fail("boot-guard.bin CRC32 mismatch")

slot_manifest = {
    "schema": "dcentos.aml-7mtd-slot/v1",
    "board_target": variant,
    "slot": f"slot-{target_slot}",
    "version": str(nb.get("version", "")).strip() or "0.0.0",
    "manifest_sha256": auth_sha,
    "files": [{"name": k, "bytes": sz, "sha256": sha} for k, (sz, sha) in sorted(digests.items())],
}
sm_bytes = (json.dumps(slot_manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
sm_out.write_bytes(sm_bytes)
sm_sha = hashlib.sha256(sm_bytes).hexdigest()

unit = 4096
all_sizes = [sz for sz, _ in digests.values()] + [len(sm_bytes)]
payload_alloc = sum(((s + unit - 1) // unit) * unit for s in all_sizes)
meta_alloc = (3 * len(all_sizes) + 4) * unit
required_kib = (payload_alloc + meta_alloc + 16 * 1024 * 1024 + 1023) // 1024

print(f"REQUIRED_KIB={required_kib}")
for k, (sz, sha) in sorted(digests.items()):
    print(f"FILE={sha}:{sz}:{k}")
print(f"SLOT_MANIFEST={sm_sha}:{len(sm_bytes)}:SLOT_MANIFEST.json")
PYHOST_VERIFY
)

REQUIRED_KIB=$(printf '%s\n' "$VERIFY_META" | awk -F= '$1=="REQUIRED_KIB"{print $2; exit}')
FILE_ROWS=$(printf '%s\n' "$VERIFY_META" | awk -F= '$1=="FILE"{print $2}')
SM_ROW=$(printf '%s\n' "$VERIFY_META" | awk -F= '$1=="SLOT_MANIFEST"{print $2; exit}')
[ -n "$REQUIRED_KIB" ] && [ -n "$FILE_ROWS" ] && [ -n "$SM_ROW" ] || {
    echo "ERROR: host bundle verification produced incomplete metadata" >&2
    exit 1
}

if [ "$DRY_RUN" = true ]; then
    echo "DRY_RUN_7MTD_OK (preflight + backup + Ed25519 bundle verified for slot-${TARGET_SLOT}; no target writes performed)"
    exit 0
fi

# Step 4: Upload verified bundle + host-generated SLOT_MANIFEST.json to temporary staging dir on target.
echo "[4/5] Uploading verified bundle for inactive UBIFS slot-${TARGET_SLOT} staging..."
REMOTE_TMP="/tmp/dcent-7mtd-upload.$$"
run_ssh "mkdir -m 0700 -p '${REMOTE_TMP}'"
ALL_ROWS=""
while IFS= read -r row; do
    [ -n "$row" ] || continue
    fname="${row##*:}"
    run_scp_to "${BUNDLE_DIR}/${fname}" "${REMOTE_TMP}/${fname}"
    ALL_ROWS="${ALL_ROWS} ${row}"
done <<< "$FILE_ROWS"
run_scp_to "${SLOT_MANIFEST_LOCAL}" "${REMOTE_TMP}/SLOT_MANIFEST.json"
ALL_ROWS="${ALL_ROWS} ${SM_ROW}"

# Step 5: Pure BusyBox POSIX sh live mountinfo verify + quiesce + GPIO437 SafeOff + atomic UBIFS slot stage + /dev/nand_env flip.
echo "[5/5] Staging into inactive UBIFS slot-${TARGET_SLOT} on mtd6 ubi0:nvdada_log (ZERO writes to mtd0..mtd5, ZERO remote python3)..."
run_ssh "set -eu
DCENT_WE_MOUNTED_NVDATA=0
TMP_SLOT=''
dcent_stage_cleanup() {
    rm -rf '${REMOTE_TMP}' \"\$TMP_SLOT\" 2>/dev/null || true
    if [ \"\$DCENT_WE_MOUNTED_NVDATA\" = '1' ] && [ -n \"\${NVDATA_MNT:-}\" ]; then
        sync 2>/dev/null || true
        umount \"\$NVDATA_MNT\" 2>/dev/null || true
    fi
}
trap dcent_stage_cleanup 0
${SEVEN_MTD_GUARD}
${NVDATA_MOUNT_RESOLVER}
dcent_resolve_7mtd_nvdata_mount

# Stop miner daemon if present and enforce GPIO437 SafeOff readback (0=ON, 1=OFF).
[ -x /etc/init.d/S82dcentrald ] && /etc/init.d/S82dcentrald stop || true
[ -x /etc/init.d/S70cgminer ] && /etc/init.d/S70cgminer stop || true
if [ ! -d /sys/class/gpio/gpio437 ] && [ -w /sys/class/gpio/export ]; then
    printf '437' > /sys/class/gpio/export 2>/dev/null || true
fi
printf '0' > /sys/class/gpio/gpio437/active_low
printf 'high' > /sys/class/gpio/gpio437/direction
[ \"\$(cat /sys/class/gpio/gpio437/active_low)\" = '0' ]
[ \"\$(cat /sys/class/gpio/gpio437/direction)\" = 'out' ]
[ \"\$(cat /sys/class/gpio/gpio437/value)\" = '1' ]

dcent_verify_dir() {
    vdir=\"\$1\"; shift
    for row in \"\$@\"; do
        exp_sha=\${row%%:*}; rest=\${row#*:}; exp_sz=\${rest%%:*}; fname=\${rest#*:}
        fpath=\"\$vdir/\$fname\"
        [ -f \"\$fpath\" ] && [ ! -L \"\$fpath\" ] || { echo \"ERROR: missing or symlink file: \$fpath\" >&2; return 1; }
        act_sz=\$(wc -c < \"\$fpath\" | tr -d ' \t\r\n')
        act_sha=\$(sha256sum \"\$fpath\" | awk '{print \$1}')
        [ \"\$act_sz\" = \"\$exp_sz\" ] && [ \"\$act_sha\" = \"\$exp_sha\" ] || { echo \"ERROR: digest/size mismatch: \$fpath\" >&2; return 1; }
    done
}

# Verify uploaded files before touching UBIFS.
dcent_verify_dir '${REMOTE_TMP}' ${ALL_ROWS}

# Verify non-symlink directory chain and 16 MiB vendor-data headroom BEFORE writing to UBIFS.
NATIVE_ROOT=\"\$NVDATA_MNT/dcentos/native-boot\"
[ ! -L \"\$NVDATA_MNT/dcentos\" ] && [ ! -L \"\$NATIVE_ROOT\" ] || { echo 'ERROR: symlink under nvdata refused' >&2; exit 1; }
mkdir -p \"\$NATIVE_ROOT\"
[ -d \"\$NATIVE_ROOT\" ] && [ ! -L \"\$NATIVE_ROOT\" ]
dcent_avail_kib() { (df -kP \"\$1\" 2>/dev/null || df -k \"\$1\") | awk 'NR>1 && NF>=4 {a=\$(NF-2)} END {print a}'; }
avail_kib=\$(dcent_avail_kib \"\$NATIVE_ROOT\")
[ -n \"\$avail_kib\" ] && [ \"\$avail_kib\" -ge '${REQUIRED_KIB}' ] || {
    echo \"ERROR: insufficient ubi0:nvdada_log headroom: \${avail_kib:-0}KiB < ${REQUIRED_KIB}KiB\" >&2
    exit 1
}

# Re-check active slot from /dev/nand_env to ensure no concurrent slot drift.
cur_slot=\$(fw_printenv -n dcent_slot 2>/dev/null || fw_printenv dcent_slot 2>/dev/null | sed 's/^dcent_slot=//' || true)
cur_pend=\$(fw_printenv -n dcent_boot_pending 2>/dev/null || fw_printenv dcent_boot_pending 2>/dev/null | sed 's/^dcent_boot_pending=//' || true)
cur_stock=\$(fw_printenv -n dcent_stock_bootcmd 2>/dev/null || fw_printenv dcent_stock_bootcmd 2>/dev/null | sed 's/^dcent_stock_bootcmd=//' || true)
cur_boot=\$(fw_printenv -n bootcmd 2>/dev/null || fw_printenv bootcmd 2>/dev/null | sed 's/^bootcmd=//' || true)
case \"\$cur_slot\" in
    a|slot-a) live_target='b' ;;
    b|slot-b) live_target='a' ;;
    '')       live_target='a' ;;
    *)        echo \"ERROR: invalid live dcent_slot: \$cur_slot\" >&2; exit 1 ;;
esac
[ \"\$live_target\" = '${TARGET_SLOT}' ] || { echo 'ERROR: active slot changed concurrently; aborting' >&2; exit 1; }

# Stage files atomically into hidden directory on the same UBIFS mount (pure POSIX sh).
TMP_SLOT=\"\$NATIVE_ROOT/.staging-slot-${TARGET_SLOT}.\$\$\"
rm -rf \"\$TMP_SLOT\"
mkdir -m 0700 \"\$TMP_SLOT\"
for row in ${ALL_ROWS}; do
    fname=\${row##*:}
    (umask 077; cat '${REMOTE_TMP}'/\"\$fname\" > \"\$TMP_SLOT/\$fname\")
done
sync
dcent_verify_dir \"\$TMP_SLOT\" ${ALL_ROWS}

# Re-check 16 MiB vendor reserve AFTER staging completes.
avail_after_kib=\$(dcent_avail_kib \"\$NATIVE_ROOT\")
[ -n \"\$avail_after_kib\" ] && [ \"\$avail_after_kib\" -ge '${VENDOR_RESERVE_KIB}' ] || {
    echo \"ERROR: post-stage headroom \${avail_after_kib:-0}KiB < ${VENDOR_RESERVE_KIB}KiB reserve\" >&2
    exit 1
}

# Publish inactive slot atomically (preserving opposite active slot untouched!).
SLOT_DIR=\"\$NATIVE_ROOT/slot-${TARGET_SLOT}\"
OLD_SLOT=''
[ ! -L \"\$SLOT_DIR\" ] || { echo 'ERROR: refusing symlink slot dir' >&2; exit 1; }
if [ -e \"\$SLOT_DIR\" ]; then
    OLD_SLOT=\"\$NATIVE_ROOT/.retire-slot-${TARGET_SLOT}.\$\$\"
    rm -rf \"\$OLD_SLOT\"
    mv \"\$SLOT_DIR\" \"\$OLD_SLOT\"
fi
mv \"\$TMP_SLOT\" \"\$SLOT_DIR\"
TMP_SLOT=''
sync
if [ -n \"\$OLD_SLOT\" ] && [ -e \"\$OLD_SLOT\" ]; then
    rm -rf \"\$OLD_SLOT\"
    sync
fi
dcent_verify_dir \"\$SLOT_DIR\" ${ALL_ROWS}

# Write durable WAL under /data/.firstboot-pending before env flip (when /data exists or can be created).
if mkdir -p /data 2>/dev/null; then
    (umask 077; printf 'slot=%s\nvariant=%s\n' '${TARGET_SLOT}' '${VARIANT}' > '${FIRSTBOOT_WAL}.tmp.\$\$')
    sync
    mv -f '${FIRSTBOOT_WAL}.tmp.\$\$' '${FIRSTBOOT_WAL}'
    sync
fi

# Preserve original stock bootcmd verbatim (never clobber with DCENT bootcmd).
if [ -z \"\$cur_stock\" ]; then
    [ -n \"\$cur_boot\" ] || { echo 'ERROR: bootcmd empty; refusing env flip' >&2; exit 1; }
    case \"\$cur_boot\" in
        *dcent_stock_bootcmd*|*dcent_boot_slot*|*dcent_boot_pending*)
            echo 'ERROR: refusing to save DCENT-managed bootcmd as dcent_stock_bootcmd' >&2; exit 1 ;;
    esac
    fw_setenv dcent_stock_bootcmd \"\$cur_boot\"
fi
if [ \"\$cur_pend\" = '0' ] && [ -n \"\$cur_slot\" ] && [ \"\$cur_slot\" != '${TARGET_SLOT}' ]; then
    fw_setenv dcent_prev_slot \"\$cur_slot\"
else
    fw_setenv dcent_prev_slot || true
fi
fw_setenv dcent_boot_slot '${BOOT_SLOT_CMD}'
fw_setenv dcent_slot '${TARGET_SLOT}'
fw_setenv dcent_boot_pending 1
fw_setenv bootcmd '${ROLLBACK_BOOTCMD}'

rb_slot=\$(fw_printenv -n dcent_slot 2>/dev/null || fw_printenv dcent_slot 2>/dev/null | sed 's/^dcent_slot=//')
rb_pend=\$(fw_printenv -n dcent_boot_pending 2>/dev/null || fw_printenv dcent_boot_pending 2>/dev/null | sed 's/^dcent_boot_pending=//')
rb_stock=\$(fw_printenv -n dcent_stock_bootcmd 2>/dev/null || fw_printenv dcent_stock_bootcmd 2>/dev/null | sed 's/^dcent_stock_bootcmd=//')
[ \"\$rb_slot\" = '${TARGET_SLOT}' ] && [ \"\$rb_pend\" = '1' ] && [ -n \"\$rb_stock\" ]
sync
echo DCENT_7MTD_STAGE_OK"

echo "=== 7-MTD UBIFS install staged & armed (ZERO writes to mtd0..mtd5; auto-rollback active) ==="
