#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# AM2 dual-UBI first install; inactive firmware/FPGA only, no reboot.
# The authenticated host supplies a private directory and its request digest.
# Fixture mode uses ONLY ordinary files below a canonical marked directory.
set -eu
umask 077
export LC_ALL=C
MODE=${1:-}
WORK=${2:-}
REQUEST_SHA=${3:-}
ROOT=''
FIXTURE=0
MOUNTED=0
ATTACHED=0
LOCKED=0
STATE=preflight
BOOT_KEYS='firmware upgrade_stage first_boot nandboot dcent_native_slot dcent_vendor_nandboot dcent_fpga_hash_pin dcent_fpga_load dcent_nand_fallback dcent_nandboot'
case "$MODE" in preflight|install|status|rollback) ;; *) exit 64 ;; esac
case "$WORK" in /*) ;; *) exit 64 ;; esac
[ -d "$WORK" ] && [ ! -L "$WORK" ] || exit 64
[ "$(cd -P "$WORK" && pwd -P)" = "$WORK" ] || exit 64
if [ "${4:-}" = --fixture-root ]; then
    ROOT=${5:-}
    case "$ROOT" in /|/dev|/dev/*|/proc|/proc/*|/sys|/sys/*|'') exit 64 ;; esac
    [ -d "$ROOT" ] && [ ! -L "$ROOT" ] || exit 64
    [ "$(cd -P "$ROOT" && pwd -P)" = "$ROOT" ] || exit 64
    [ "$(cat "$ROOT/FIXTURE" 2>/dev/null)" = dcent-am2-ordinary-files-v1 ] || exit 64
    case "$WORK" in "$ROOT"/*) ;; *) exit 64 ;; esac
    [ -z "$(find "$ROOT" -type l -print)" ] || exit 64
    [ -z "$(find "$ROOT" ! -type d ! -type f -print)" ] || exit 64
    FIXTURE=1
elif [ "$#" -ne 3 ]; then exit 64; fi
digest() { sha256sum "$1" | awk '{print $1}'; }
bytes() { wc -c < "$1" | tr -d '[:space:]'; }
config_hex() {
    value=$1
    case "$value" in 0x*|0X*) value=${value#??} ;; esac
    case "$value" in ''|*[!0-9a-fA-F]*) return 1 ;; esac
    printf '%d' "0x$value"
}
config_offset() {
    case "$1" in 0x*|0X*) config_hex "$1"; return ;; esac
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    printf '%d' "$1"
}
durable_sync() { if [ "$FIXTURE" = 0 ]; then sync; fi; }
field() {
    # No eval/source of request bytes; duplicate/missing keys refuse.
    awk -F= -v key="$1" '$1 == key { n++; value=substr($0,length(key)+2) } END { if(n!=1) exit 1; print value }' "$WORK/request"
}
fail() { printf 'am2-first-install: %s\n' "$*" >&2; exit 1; }
write_state() {
    STATE=$1
    printf '%s\n' "$STATE" > "$WORK/state.next"
    durable_sync
    mv "$WORK/state.next" "$WORK/state"
    durable_sync
}
receipt() {
    printf 'schema=dcentos.am2-dual-ubi-receipt.v1\nrequest_sha256=%s\nstate=%s\nactive_mtd=%s\ninactive_mtd=%s\nreboot_performed=false\n' "$REQUEST_SHA" "$STATE" "${ACTIVE:-unknown}" "${INACTIVE:-unknown}"
}
cleanup() {
    status=$?
    trap - EXIT HUP INT TERM
    if [ "$MOUNTED" = 1 ] && [ "$FIXTURE" = 0 ]; then umount "$WORK/data" || status=1; fi
    if [ "$ATTACHED" = 1 ] && [ "$FIXTURE" = 0 ]; then ubidetach -d "$UBI" || status=1; fi
    if [ "$LOCKED" = 1 ] && [ "$FIXTURE" = 1 ]; then rmdir "$ROOT/tmp/dcent-am2-first-install.lock" || status=1; fi
    receipt
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
[ -f "$WORK/request" ] && [ ! -L "$WORK/request" ] || fail request_missing
[ "$(digest "$WORK/request")" = "$REQUEST_SHA" ] || fail request_digest
[ "$(field schema)" = dcentos.am2-dual-ubi-request.v1 ] || fail request_schema
[ "$(wc -l < "$WORK/request" | tr -d '[:space:]')" = 19 ] || fail request_fields
EXPECTED_MAC=$(field mac)
EXPECTED_HWID=$(field hwid)
SOURCE=$(field source)
ACTIVE=$(field active_mtd)
case "$ACTIVE" in 7) INACTIVE=8; OLD_FW=1; NEW_FW=2 ;; 8) INACTIVE=7; OLD_FW=2; NEW_FW=1 ;; *) fail active_slot ;; esac
case "$(field board_target)" in am2-s19pro|am2-s19jpro-zynq|am2-s17p|am2-s17plus|am2-t17|am2-t17plus) ;; *) fail board_target ;; esac
case "$SOURCE" in
    braiins-dual-ubi-mtd7-mtd8) SOURCE_CONFIG="$ROOT/overlay" ;;
    luxos-dual-ubi-mtd7-mtd8) SOURCE_CONFIG="$ROOT/config" ;;
    *) fail source_layout ;;
esac
if [ "$MODE" = preflight ] || [ "$MODE" = install ]; then
for pair in 'kernel kernel_sha256' 'rootfs rootfs_sha256' 'dcentrald.toml config_sha256' 'am2-fabric.itb fpga_sha256' 'am2-nand-window writer_sha256' 'env.boot bootenv_sha256' 'ssh-host-rsa ssh_host_rsa_sha256' 'ssh-host-ed25519 ssh_host_ed25519_sha256' 'ssh-authorized_keys ssh_authorized_keys_sha256'; do
    set -- $pair
    [ -f "$WORK/$1" ] && [ ! -L "$WORK/$1" ] || fail missing_payload
    [ "$(digest "$WORK/$1")" = "$(field "$2")" ] || fail payload_digest
done
[ "$(bytes "$WORK/kernel")" -gt 0 ] && [ "$(bytes "$WORK/kernel")" -le 2920448 ] || fail kernel_window
[ "$(bytes "$WORK/rootfs")" -gt 0 ] && [ "$(bytes "$WORK/rootfs")" -le 22728704 ] || fail rootfs_window
[ "$(bytes "$WORK/dcentrald.toml")" -le 1048576 ] || fail config_window
[ "$(bytes "$WORK/am2-fabric.itb")" -gt 0 ] && [ "$(bytes "$WORK/am2-fabric.itb")" -le 2097152 ] || fail fpga_window
[ "$(bytes "$WORK/am2-nand-window")" -gt 0 ] && [ "$(bytes "$WORK/am2-nand-window")" -le 4194304 ] || fail writer_window
for name in ssh-host-rsa ssh-host-ed25519 ssh-authorized_keys; do [ "$(bytes "$WORK/$name")" -le 16384 ] || fail ssh_input_window; done
[ -s "$WORK/ssh-host-rsa" ] || [ -s "$WORK/ssh-host-ed25519" ] || fail ssh_server_identity_missing
[ -s "$WORK/ssh-authorized_keys" ] || fail ssh_client_key_missing
awk 'BEGIN {split("nandboot dcent_native_slot dcent_vendor_nandboot dcent_fpga_hash_pin dcent_fpga_load dcent_nand_fallback dcent_nandboot", keys); for(i in keys) allowed[keys[i]]=1} {if(!($1 in allowed) || seen[$1]++ || NF<2) exit 1; n++} END {if(n!=7) exit 1}' "$WORK/env.boot" || fail boot_environment_shape
[ "$(awk '$1=="dcent_native_slot" {print $2}' "$WORK/env.boot")" = "$NEW_FW" ] || fail boot_environment_slot
fi
if [ -f "$WORK/state" ]; then STATE=$(cat "$WORK/state"); fi
if [ "$MODE" = status ]; then exit 0; fi

printenv_all() {
    if [ "$FIXTURE" = 1 ]; then cat "$ROOT/env"; else fw_printenv -c /etc/fw_env.config; fi
}
env_field() {
    awk -F= -v key="$1" '$1==key {n++; v=substr($0,length(key)+2)} END {if(n!=1) exit 1; print v}' "$WORK/env.current"
}
env_optional() {
    awk -F= -v key="$1" '$1==key {n++; v=substr($0,length(key)+2)} END {if(n>1) exit 1; print v}' "$WORK/env.current"
}
capture_env() {
    printenv_all > "$WORK/env.current" 2> "$WORK/env.stderr" || fail unreadable_environment
    [ ! -s "$WORK/env.stderr" ] || fail environment_diagnostics
    [ "$(env_field miner_hwid)" = "$EXPECTED_HWID" ] || fail hardware_id_changed
    case "$(env_field firmware)" in 1|2) ;; *) fail invalid_firmware_selector ;; esac
    # Healthy BOS deletes these keys. U-Boot changes stage 0 to 1 on the
    # first boot attempt; an explicit postboot rollback must accept that 1.
    UPGRADE_STAGE=$(env_optional upgrade_stage) || fail duplicate_upgrade_stage
    FIRST_BOOT=$(env_optional first_boot) || fail duplicate_first_boot
    case "$UPGRADE_STAGE" in ''|0|1) ;; *) fail invalid_upgrade_stage ;; esac
    case "$FIRST_BOOT" in ''|yes|no) ;; *) fail invalid_first_boot ;; esac
}
probe_env_script() {
    # Classic U-Boot uses "key value"; libubootenv uses "key=value" and
    # can return success while ignoring the other format. Discover behavior
    # only on generated ordinary files, never by testing writes to MTD.
    ENV_SCRIPT_SYNTAX=whitespace
    [ "$FIXTURE" = 0 ] || return 0
    for tool in fw_setenv fw_printenv mktemp head; do
        command -v "$tool" >/dev/null 2>&1 || fail "missing_tool_$tool"
    done
    probe=$(mktemp -d "$WORK/fwenv-probe.XXXXXX") || fail env_probe_directory
    [ ! -L "$probe" ] && [ "$(stat -c '%u:%g:%a' "$probe")" = 0:0:700 ] || fail env_probe_directory
    # Two redundant 4096-byte records, little-endian CRC32, flag 1. The
    # constant CRC covers exactly the following 4091-byte zero-padded data.
    { printf '\111\022\155\072\001dcent_probe=before\000dcent_remove=present\000\000'; head -c 4050 /dev/zero; } > "$probe/record"
    [ "$(digest "$probe/record")" = 939a269c744df26e5a808eb1ceb4cd889e022f0e277f834986c21a8f7cc9d403 ] || fail env_probe_template
    printf '%s 0x0 0x1000 0x1000\n%s 0x1000 0x1000 0x1000\n' "$probe/env" "$probe/env" > "$probe/config"
    for syntax in equals whitespace; do
        cat "$probe/record" "$probe/record" > "$probe/env"
        fw_printenv -c "$probe/config" > "$probe/before" 2> "$probe/errors" || fail env_probe_read
        [ ! -s "$probe/errors" ] && [ "$(cat "$probe/before")" = "$(printf 'dcent_probe=before\ndcent_remove=present')" ] || fail env_probe_read
        if [ "$syntax" = equals ]; then
            printf 'dcent_probe=after\ndcent_remove=\n' > "$probe/change"
        else printf 'dcent_probe after\ndcent_remove\n' > "$probe/change"; fi
        if fw_setenv -c "$probe/config" --script "$probe/change" > "$probe/output" 2> "$probe/errors" && [ ! -s "$probe/errors" ]; then
            if fw_printenv -c "$probe/config" > "$probe/after" 2> "$probe/errors" && [ ! -s "$probe/errors" ] && [ "$(cat "$probe/after")" = dcent_probe=after ]; then
                ENV_SCRIPT_SYNTAX=$syntax
                printf '%s\n' "$syntax" > "$WORK/fwenv.syntax"
                # Keep only the selected-format receipt; exact private files.
                rm "$probe/record" "$probe/env" "$probe/config" "$probe/before" "$probe/change" "$probe/output" "$probe/errors" "$probe/after"
                rmdir "$probe"
                return 0
            fi
        fi
    done
    fail unsupported_env_script_tool
}
identity() {
    [ "$(cat "$ROOT/sys/class/net/eth0/address")" = "$EXPECTED_MAC" ] || fail mac_changed
    [ "$(digest "$ROOT/proc/mtd")" = "$(field proc_mtd_sha256)" ] || fail partition_map_changed
    # DCENT may format this file differently after boot. Rollback still
    # requires the identical parsed geometry and real device identity below.
    if [ "$MODE" != rollback ]; then
        [ "$(digest "$ROOT/etc/fw_env.config")" = "$(field fw_env_sha256)" ] || fail env_config_changed
    fi
    # libubootenv permits comments, whitespace and an omitted sector count.
    # Pin the observed bytes above, then independently validate their geometry.
    awk '{sub(/#.*/, ""); if(NF) {if(NF!=4 && NF!=5) exit 1; print $1,$2,$3,$4,(NF==5 ? $5 : 1)}}' "$ROOT/etc/fw_env.config" > "$WORK/fw_config.rows" || fail env_config_encoding
    [ "$(wc -l < "$WORK/fw_config.rows" | tr -d '[:space:]')" = 2 ] || fail env_geometry
    env_offset=0
    while read -r dev offset size erase count; do
        [ "$dev" = /dev/mtd4 ] || fail env_geometry
        [ "$(config_offset "$offset")" = "$env_offset" ] && [ "$(config_hex "$size")" = 131072 ] && [ "$(config_hex "$erase")" = 131072 ] && [ "$(config_hex "$count")" = 1 ] || fail env_geometry
        env_offset=131072
    done < "$WORK/fw_config.rows"
    booted=$(tr ' ' '\n' < "$ROOT/proc/cmdline" | sed -n 's/^ubi.mtd=//p')
    if [ "$MODE" = rollback ]; then
        case "$booted" in "$ACTIVE"|"$INACTIVE") ;; *) fail active_slot_changed ;; esac
    else [ "$booted" = "$ACTIVE" ] || fail active_slot_changed; fi
    if [ "$FIXTURE" = 0 ]; then
        [ "$(id -u)" = 0 ] || fail root_required
        [ -c /dev/mtd4 ] && [ ! -L /dev/mtd4 ] || fail env_device
        [ "$(cat /sys/class/mtd/mtd4/name)" = uboot_env ] || fail env_name
        [ "$(cat /sys/class/mtd/mtd4/size)" = 524288 ] || fail env_size
        [ "$(cat /sys/class/mtd/mtd4/erasesize)" = 131072 ] || fail env_erase
        actual_dev=$(stat -c '%t:%T' /dev/mtd4)
        expected_dev=$(cat /sys/class/mtd/mtd4/dev)
        [ "$(printf '%d:%d' "0x${actual_dev%:*}" "0x${actual_dev#*:}")" = "$expected_dev" ] || fail env_node
        if [ "$MODE" != rollback ]; then
        case "$SOURCE" in
            braiins-*) [ -f /etc/bos_version ] || fail source_firmware_changed ;;
            luxos-*) [ -f /config/luxminer.toml ] || fail source_firmware_changed ;;
        esac
        fi
    fi
    capture_env
}
identity
if [ "$FIXTURE" = 1 ]; then
    mkdir "$ROOT/tmp/dcent-am2-first-install.lock" || fail concurrent_transaction
else
    [ -f "$WORK/am2-nand-window" ] && [ ! -L "$WORK/am2-nand-window" ] && [ "$(digest "$WORK/am2-nand-window")" = "$(field writer_sha256)" ] || fail lock_helper_identity
    chmod 700 "$WORK/am2-nand-window"
    lock=/tmp/dcent-am2-first-install.lock
    if [ ! -d "$lock" ]; then mkdir -m 700 "$lock" || fail lock_create; fi
    [ ! -L "$lock" ] && [ "$(stat -c '%u:%g:%a' "$lock")" = 0:0:700 ] || fail unsafe_lock_directory
    if [ ! -e "$lock/mutex" ]; then (set -C; : > "$lock/mutex") || fail lock_create; fi
    [ -f "$lock/mutex" ] && [ ! -L "$lock/mutex" ] && [ "$(stat -c '%u:%g:%a:%h' "$lock/mutex")" = 0:0:600:1 ] || fail unsafe_lock_file
    exec 9> "$lock/mutex"
    "$WORK/am2-nand-window" lock || fail concurrent_transaction
fi
LOCKED=1
# A prior transaction may have completed between the initial device checks
# and acquiring the mutex. Capture the boot tuple again under our ownership.
identity
if [ -f "$WORK/env.before" ]; then
    [ ! -L "$WORK/env.before" ] && [ "$(digest "$WORK/env.before")" = "$(field env_before_sha256)" ] || fail original_environment_digest
elif [ "$MODE" != rollback ]; then
    [ "$(digest "$WORK/env.current")" = "$(field env_before_sha256)" ] || fail original_environment_changed
fi
probe_env_script
if [ "$MODE" = preflight ]; then
    [ "$(env_field firmware)" = "$OLD_FW" ] || fail selector_not_active
    [ "$UPGRADE_STAGE" != 1 ] || fail boot_attempt_in_progress
    [ -d "$SOURCE_CONFIG" ] && [ ! -L "$SOURCE_CONFIG" ] || fail source_config_missing
    overlay_kib=$(du -sk "$SOURCE_CONFIG" | awk '{print $1}')
    case "$overlay_kib" in ''|*[!0-9]*) fail overlay_size_unknown ;; esac
    [ "$overlay_kib" -le 16384 ] || fail overlay_archive_exceeds_budget
    available=$(df -Pk "$WORK" | awk 'NR==2 {print $4}')
    case "$available" in ''|*[!0-9]*) fail scratch_space_unknown ;; esac
    [ "$available" -ge 32768 ] || fail scratch_space_insufficient
    if [ "$FIXTURE" = 0 ]; then
        for tool in ubiattach ubidetach ubiupdatevol ubiformat ubimkvol ubirmvol mount umount fw_setenv fw_printenv tar head; do
            command -v "$tool" >/dev/null 2>&1 || fail "missing_tool_$tool"
        done
    fi
    STATE=preflight_ready
    exit 0
fi
if [ "$MODE" = install ]; then
    case "$STATE" in
        committed) [ "$(env_field firmware)" = "$NEW_FW" ] || fail committed_selector_changed; exit 0 ;;
        env_commit_pending|rollback_pending) fail indeterminate_environment_use_status_or_rollback ;;
        rolled_back) fail completed_transaction_requires_new_scope ;;
        preflight|writing|payloads_verified) ;;
        *) fail unknown_resume_state ;;
    esac
    [ "$(env_field firmware)" = "$OLD_FW" ] || fail selector_not_active
    [ "$UPGRADE_STAGE" != 1 ] || fail boot_attempt_in_progress
    if [ ! -f "$WORK/env.before" ]; then cp "$WORK/env.current" "$WORK/env.before"; durable_sync; fi
    # Preserve the original active firmware/FPGA, overlay and factory partitions.
    if [ "$FIXTURE" = 1 ]; then
        UBI=1
        VROOT="$ROOT/flash"
        [ -d "$VROOT" ] || fail fixture_flash
    else
        for tool in ubiattach ubidetach ubiupdatevol ubiformat ubimkvol ubirmvol mount umount fw_setenv fw_printenv tar head; do
            command -v "$tool" >/dev/null 2>&1 || fail "missing_tool_$tool"
        done
        # Bind the destructive UBI operation to the actual inactive character
        # device as well as the captured /proc/mtd map. Stock MTD numbers must
        # never reach this dual-slot branch.
        mtd_node="/sys/class/mtd/mtd$INACTIVE"
        [ "$(cat "$mtd_node/name")" = "firmware$NEW_FW" ] || fail inactive_name
        [ "$(cat "$mtd_node/size")" = 59768832 ] && [ "$(cat "$mtd_node/erasesize")" = 131072 ] || fail inactive_geometry
        [ -c "/dev/mtd$INACTIVE" ] && [ ! -L "/dev/mtd$INACTIVE" ] || fail inactive_device
        dev=$(stat -c '%t:%T' "/dev/mtd$INACTIVE")
        [ "$(printf '%d:%d' "0x${dev%:*}" "0x${dev#*:}")" = "$(cat "$mtd_node/dev")" ] || fail inactive_device_identity
        UBI=''
        for node in /sys/class/ubi/ubi[0-9]*; do
            [ -f "$node/mtd_num" ] || continue
            if [ "$(cat "$node/mtd_num")" = "$INACTIVE" ]; then
                owned_index=${node##*/ubi}
                [ -f "$WORK/ubi.index" ] && [ ! -L "$WORK/ubi.index" ] && [ "$(cat "$WORK/ubi.index")" = "$owned_index" ] || fail inactive_attached_by_another_transaction
                UBI=$owned_index
            fi
        done
        if [ -z "$UBI" ]; then
            UBI=1
            while [ -e "/sys/class/ubi/ubi$UBI" ]; do UBI=$((UBI + 1)); [ "$UBI" -lt 32 ] || fail no_free_ubi; done
            # Save ownership before attachment: a killed shell can reclaim
            # only its own inactive UBI device on an explicit resume.
            printf '%s\n' "$UBI" > "$WORK/ubi.index"
            durable_sync
            if ! ubiattach -m "$INACTIVE" -d "$UBI" -O 2048 --max-beb-per1024=20; then
                # A blank vendor spare is normal. The original active slot and
                # full NAND backup are already retained; format only the exact
                # unowned inactive device, then use the same UBI geometry.
                [ ! -e "/sys/class/ubi/ubi$UBI" ] || fail partial_attach
                write_state writing
                ubiformat "/dev/mtd$INACTIVE" -y -O 2048 || fail inactive_format
                ubiattach -m "$INACTIVE" -d "$UBI" -O 2048 --max-beb-per1024=20 || fail attach_failed
            fi
        fi
        ATTACHED=1
        [ "$(cat "/sys/class/ubi/ubi$UBI/mtd_num")" = "$INACTIVE" ] || fail wrong_ubi_attachment
        [ "$(cat "/sys/class/ubi/ubi$UBI/eraseblock_size")" = 126976 ] || fail leb_geometry
        # Only the previous invocation's exact migration mount can be cleaned.
        # A mounted inactive slot anywhere else belongs to another workflow.
        awk -v id="$UBI" -v dst="$WORK/data" '$1 ~ ("^(ubi" id "[:_]|/dev/(ubi|ubiblock)" id "_)") {if($1!="ubi" id ":rootfs_data" || $2!=dst || $3!="ubifs" || ++n>1) exit 1; print $2}' /proc/mounts > "$WORK/owned_mount" || fail inactive_volume_mounted_elsewhere
        if [ -s "$WORK/owned_mount" ]; then umount "$WORK/data" || fail interrupted_migration_unmount; fi
        canonical=1
        [ "$(cat "/sys/class/ubi/ubi$UBI/volumes_count")" = 3 ] || canonical=0
        usable=$(cat "/sys/class/ubi/ubi$UBI/avail_eraseblocks")
        case "$usable" in ''|*[!0-9]*) fail available_geometry ;; esac
        for node in /sys/class/ubi/ubi${UBI}_[0-9]*; do
            [ -f "$node/reserved_ebs" ] || continue
            reserved=$(cat "$node/reserved_ebs")
            case "$reserved" in ''|*[!0-9]*) fail reserved_geometry ;; esac
            usable=$((usable + reserved))
        done
        [ "$usable" = 412 ] || fail inactive_usable_geometry
        for row in '0 kernel 23' '1 rootfs 179' '2 rootfs_data 210'; do
            set -- $row
            node="/sys/class/ubi/ubi${UBI}_$1"
            if [ ! -f "$node/name" ] || [ "$(cat "$node/name")" != "$2" ] || [ "$(cat "$node/reserved_ebs")" != "$3" ] || [ "$(cat "$node/type")" != dynamic ]; then canonical=0; fi
        done
        if [ "$canonical" = 0 ]; then
            # Vendor versions legitimately use different root/data sizes. The
            # entire inactive slot is the transaction destination: recreate its
            # volumes without changing the exact DCENT 179-LEB rootfs budget.
            write_state writing
            for node in /sys/class/ubi/ubi${UBI}_[0-9]*; do
                [ -f "$node/reserved_ebs" ] || continue
                vol=${node##*_}
                case "$vol" in ''|*[!0-9]*) fail volume_id ;; esac
                if [ -b "/dev/ubiblock${UBI}_$vol" ]; then
                    command -v ubiblock >/dev/null 2>&1 || fail missing_ubiblock
                    ubiblock -r "/dev/ubi${UBI}_$vol" || fail inactive_block_release
                fi
                ubirmvol "/dev/ubi$UBI" -n "$vol" || fail inactive_volume_remove
            done
            for row in '0 kernel 2920448' '1 rootfs 22728704' '2 rootfs_data 26664960'; do
                set -- $row
                ubimkvol "/dev/ubi$UBI" -n "$1" -N "$2" -s "$3" -t dynamic || fail inactive_volume_create
            done
        fi
        [ "$(cat "/sys/class/ubi/ubi$UBI/volumes_count")" = 3 ] || fail volume_count
        for row in '0 kernel 23' '1 rootfs 179' '2 rootfs_data 210'; do
            set -- $row
            node="/sys/class/ubi/ubi${UBI}_$1"
            [ "$(cat "$node/name")" = "$2" ] && [ "$(cat "$node/reserved_ebs")" = "$3" ] || fail volume_geometry
            [ "$(cat "$node/type")" = dynamic ] || fail volume_state
            # Replacing this inactive destination also repairs an interrupted
            # prior UBI update. The successful update/readback must clear it.
            case "$(cat "$node/corrupted")" in 0|1) ;; *) fail volume_state ;; esac
            [ -c "/dev/ubi${UBI}_$1" ] && [ ! -L "/dev/ubi${UBI}_$1" ] || fail volume_node
            dev=$(stat -c '%t:%T' "/dev/ubi${UBI}_$1")
            [ "$(printf '%d:%d' "0x${dev%:*}" "0x${dev#*:}")" = "$(cat "$node/dev")" ] || fail volume_node_identity
        done
        VROOT=/dev
    fi
    write_state writing
    if [ "$FIXTURE" = 1 ]; then
        cp "$WORK/am2-fabric.itb" "$VROOT/fpga$NEW_FW"
        [ "${DCENT_AM2_FIXTURE_FAIL:-}" != fpga ] || fail injected_fpga_failure
        [ "$(digest "$VROOT/fpga$NEW_FW")" = "$(field fpga_sha256)" ] || fail fpga_readback
    else
        chmod 700 "$WORK/am2-nand-window"
        "$WORK/am2-nand-window" write dual10 "fpga$NEW_FW" "$WORK/am2-fabric.itb" || fail inactive_fpga_write
    fi
    for row in 'kernel 0' 'rootfs 1'; do
        set -- $row
        payload=$1; vol=$2
        if [ "$FIXTURE" = 1 ]; then
            cp "$WORK/$payload" "$VROOT/$payload"
            [ "${DCENT_AM2_FIXTURE_FAIL:-}" != "$payload" ] || fail injected_write_failure
            cp "$VROOT/$payload" "$WORK/readback"
            if [ "${DCENT_AM2_FIXTURE_FAIL:-}" = readback ]; then printf x >> "$WORK/readback"; fi
        else
            ubiupdatevol "$VROOT/ubi${UBI}_$vol" "$WORK/$payload" || fail payload_write
            head -c "$(bytes "$WORK/$payload")" "$VROOT/ubi${UBI}_$vol" > "$WORK/readback" || fail readback_io
            [ "$(cat "/sys/class/ubi/ubi${UBI}_$vol/corrupted")" = 0 ] || fail updated_volume_corrupted
        fi
        [ "$(bytes "$WORK/readback")" = "$(bytes "$WORK/$payload")" ] || fail readback_length
        [ "$(digest "$WORK/readback")" = "$(digest "$WORK/$payload")" ] || fail readback_hash
        rm "$WORK/readback"
    done
    if [ "$FIXTURE" = 1 ]; then
        DATA="$VROOT/data"; mkdir -p "$DATA"
        # Fixture admission already checked canonical ancestry and rejects all
        # symlinks/device nodes; only this disposable inactive data tree changes.
        find "$DATA" -type f -exec rm '{}' ';'
    else
        # Never inherit stale vendor credentials or autorun files from the
        # inactive slot. UBIFS initializes the empty volume on its first mount.
        ubiupdatevol -t "/dev/ubi${UBI}_2" || fail inactive_data_reset
        [ ! -L "$WORK/data" ] || fail migration_symlink
        mkdir -p "$WORK/data"
        mount -t ubifs -o rw "ubi$UBI:rootfs_data" "$WORK/data" || fail data_mount
        MOUNTED=1; DATA="$WORK/data"
        awk -v src="ubi$UBI:rootfs_data" -v dst="$DATA" '$1==src && $2==dst && $3=="ubifs" {n++} END {exit n!=1}' /proc/mounts || fail data_mount_identity
    fi
    [ ! -L "$DATA/vendor-first-install" ] && [ ! -L "$DATA/dcentrald.toml" ] || fail migration_symlink
    mkdir -p "$DATA/vendor-first-install"
    if [ ! -f "$DATA/vendor-first-install/overlay.tar" ]; then
        tar -cf "$WORK/overlay.tar" -C "$SOURCE_CONFIG" . || fail source_snapshot
        [ "$(bytes "$WORK/overlay.tar")" -le 16777216 ] || fail overlay_archive_exceeds_budget
        cp "$WORK/overlay.tar" "$DATA/vendor-first-install/overlay.tar"
        [ "$(digest "$WORK/overlay.tar")" = "$(digest "$DATA/vendor-first-install/overlay.tar")" ] || fail migration_readback
        rm "$WORK/overlay.tar"
    fi
    cp "$WORK/env.before" "$DATA/vendor-first-install/env.before"
    cp "$WORK/request" "$DATA/vendor-first-install/request"
    cp "$WORK/stage1.sh" "$DATA/vendor-first-install/stage1.sh"
    cp "$WORK/am2-nand-window" "$DATA/vendor-first-install/am2-nand-window"
    printf '%s\n' env_commit_pending > "$DATA/vendor-first-install/state"
    cp "$WORK/dcentrald.toml" "$DATA/dcentrald.toml"
    mkdir -p "$DATA/keys/dropbear" "$DATA/dcent"
    chmod 700 "$DATA/keys/dropbear" "$DATA/dcent"
    for kind in rsa ed25519; do
        if [ -s "$WORK/ssh-host-$kind" ]; then
            cp "$WORK/ssh-host-$kind" "$DATA/keys/dropbear/dropbear_${kind}_host_key"
            chmod 600 "$DATA/keys/dropbear/dropbear_${kind}_host_key"
        fi
    done
    cp "$WORK/ssh-authorized_keys" "$DATA/dcent/authorized_keys"
    chmod 600 "$DATA/dcent/authorized_keys"
    : > "$DATA/dcent/.ssh-enabled"
    OVERLAY_SHA=$(digest "$DATA/vendor-first-install/overlay.tar")
    durable_sync
    [ "$(digest "$DATA/dcentrald.toml")" = "$(field config_sha256)" ] || fail config_readback
    if [ "$FIXTURE" = 0 ]; then
        umount "$DATA" || fail data_unmount; MOUNTED=0
        mount -t ubifs -o ro "ubi$UBI:rootfs_data" "$DATA" || fail migration_remount; MOUNTED=1
        awk -v src="ubi$UBI:rootfs_data" -v dst="$DATA" '$1==src && $2==dst && $3=="ubifs" && $4 ~ /(^|,)ro(,|$)/ {n++} END {exit n!=1}' /proc/mounts || fail readonly_mount_identity
        [ "$(digest "$DATA/dcentrald.toml")" = "$(field config_sha256)" ] || fail persisted_config_readback
        [ "$(digest "$DATA/vendor-first-install/overlay.tar")" = "$OVERLAY_SHA" ] || fail persisted_overlay_readback
        [ "$(digest "$DATA/vendor-first-install/env.before")" = "$(digest "$WORK/env.before")" ] || fail persisted_env_readback
        [ "$(digest "$DATA/vendor-first-install/request")" = "$REQUEST_SHA" ] || fail persisted_request_readback
        [ "$(digest "$DATA/vendor-first-install/am2-nand-window")" = "$(field writer_sha256)" ] || fail persisted_helper_readback
        [ "$(digest "$DATA/dcent/authorized_keys")" = "$(field ssh_authorized_keys_sha256)" ] || fail persisted_ssh_client_readback
        [ -f "$DATA/dcent/.ssh-enabled" ] || fail persisted_ssh_enabled
        for kind in rsa ed25519; do
            if [ -s "$WORK/ssh-host-$kind" ]; then
                [ "$(digest "$DATA/keys/dropbear/dropbear_${kind}_host_key")" = "$(digest "$WORK/ssh-host-$kind")" ] || fail persisted_ssh_identity_readback
            fi
        done
        umount "$DATA" || fail data_unmount; MOUNTED=0
        rmdir "$DATA"
        ubidetach -d "$UBI" || fail detach; ATTACHED=0
    fi
    write_state payloads_verified
    identity
    [ "$(env_field firmware)" = "$OLD_FW" ] || fail selector_changed_before_commit
    for key in $BOOT_KEYS; do
        old_value=$(awk -F= -v key="$key" '$1==key {n++; v=substr($0,length(key)+2)} END {if(n>1) exit 1; print v}' "$WORK/env.before") || fail invalid_original_environment
        [ "$(env_optional "$key")" = "$old_value" ] || fail boot_tuple_changed_before_commit
    done
    printf 'first_boot yes\nupgrade_stage 0\nfirmware %s\n' "$NEW_FW" > "$WORK/env.change"
    cat "$WORK/env.boot" >> "$WORK/env.change"
    write_state env_commit_pending
else
    [ -f "$WORK/env.before" ] || fail missing_original_environment
    case "$STATE" in committed|env_commit_pending|rollback_pending|rolled_back|writing|payloads_verified) ;; *) fail no_transaction_to_rollback ;; esac
    # Restore/delete every changed boot key through the verified env utility.
    : > "$WORK/env.change"
    for key in $BOOT_KEYS; do
        # Canonical whitespace form; convert for the probed target tool below.
        awk -F= -v key="$key" '$1==key {n++; v=substr($0,length(key)+2)} END {if(n>1) exit 1; if(n) print key " " v; else print key}' "$WORK/env.before" >> "$WORK/env.change" || fail invalid_original_environment
    done
    write_state rollback_pending
fi
if [ "$FIXTURE" = 1 ]; then
    [ "${DCENT_AM2_FIXTURE_FAIL:-}" != env_before ] || fail injected_env_failure
    awk 'NR==FNR {k=$1; if(index($0," ")) {sub(/^[^ ]+ /, ""); changes[k]=$0} else changes[k]=""; next} {split($0,p,"="); if(p[1] in changes) {if(changes[p[1]]!="") print p[1] "=" changes[p[1]]; delete changes[p[1]]} else print} END {for(k in changes) if(changes[k]!="") print k "=" changes[k]}' "$WORK/env.change" "$ROOT/env" > "$ROOT/env.next"
    mv "$ROOT/env.next" "$ROOT/env"
    [ "${DCENT_AM2_FIXTURE_FAIL:-}" != env_after ] || fail injected_env_failure_after_commit
else
    if [ "$ENV_SCRIPT_SYNTAX" = equals ]; then
        awk '{sub(/ /,"="); if(index($0,"=")==0) $0=$0 "="; print}' "$WORK/env.change" > "$WORK/env.tool-script"
    else cp "$WORK/env.change" "$WORK/env.tool-script"; fi
    fw_setenv -c /etc/fw_env.config --script "$WORK/env.tool-script" || fail environment_indeterminate
fi
capture_env
if [ "$MODE" = install ]; then
    [ "$(env_field firmware)" = "$NEW_FW" ] && [ "$FIRST_BOOT" = yes ] && [ "$UPGRADE_STAGE" = 0 ] || fail commit_readback
    while IFS=' ' read -r key value; do [ "$(env_optional "$key")" = "$value" ] || fail boot_environment_readback; done < "$WORK/env.boot"
    write_state committed
else
    while IFS=' ' read -r key value; do [ "$(env_optional "$key")" = "$value" ] || fail rollback_readback; done < "$WORK/env.change"
    write_state rolled_back
fi
