#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Exact held stock8 transition: prepare recovery first, replace kernel last.
# No raw environment writes, source bootloader replacement, SSH stop or reboot.
set -eu
umask 077
export LC_ALL=C
MODE=${1:-}; WORK=${2:-}; REQUEST_SHA=${3:-}
STATE=preflight
case "$MODE" in preflight|install|restore-kernel|status) ;; *) exit 64 ;; esac
case "$WORK" in /tmp/dcent-am2-stock8-*) ;; *) exit 64 ;; esac
[ -d "$WORK" ] && [ ! -L "$WORK" ] && [ "$(cd -P "$WORK" && pwd -P)" = "$WORK" ] || exit 64
fail() { echo "am2-stock8-stage1: $*" >&2; exit 1; }
sha() { sha256sum "$1" | awk '{print $1}'; }
bytes() { wc -c < "$1" | tr -d '[:space:]'; }
field() { awk -F= -v key="$2" '$1==key {n++; value=substr($0,length(key)+2)} END {if(n!=1) exit 1; print value}' "$1"; }
request() { field "$WORK/request" "$1"; }
state() { STATE=$1; printf '%s\n' "$STATE" > "$WORK/state.next"; sync; mv "$WORK/state.next" "$WORK/state"; sync; }
receipt() { printf 'schema=dcentos.am2-stock8-stage1-receipt.v1\nrequest_sha256=%s\nstate=%s\nreboot_performed=false\n' "$REQUEST_SHA" "$STATE"; }
trap receipt EXIT
trap 'exit 130' HUP INT TERM
[ "$(id -u)" = 0 ] && [ "$(stat -c '%u:%g:%a' "$WORK")" = 0:0:700 ] || fail private_root_workspace
[ -f "$WORK/request" ] && [ ! -L "$WORK/request" ] && [ "$(sha "$WORK/request")" = "$REQUEST_SHA" ] || fail request_identity
[ "$(request schema)" = dcentos.am2-stock8-stage1-request.v1 ] && [ "$(request source)" = stock-8part-single-slot ] || fail request_schema
[ "$(cat /sys/class/net/eth0/address)" = "$(request mac)" ] || fail unit_changed
[ "$(sha /proc/mtd)" = 7aca7b8ac3114fd261b219c9b454025bd2e28fc786280f4eb146f27550facb93 ] || fail source_map_changed
case "$(request board_target)" in am2-s19pro|am2-s19jpro-zynq|am2-s17p|am2-s17plus|am2-t17|am2-t17plus) ;; *) fail target ;; esac
if [ -f "$WORK/state" ]; then STATE=$(cat "$WORK/state"); fi
if [ "$MODE" = status ]; then exit 0; fi
for pair in 'am2-nand-window writer_sha256' 'transition.itb transition_sha256' 'system.bit.gz recovery_fpga_sha256' 'kernel-backup.container kernel_backup_sha256' 'migration.container migration_sha256' 'env.defaults defaults_sha256' 'fw_printenv fw_tool_sha256' 'fw_setenv fw_tool_sha256' 'ld-musl-armhf.so.1 loader_sha256' 'libc.so libc_sha256' 'libgcc_s.so.1 libgcc_sha256'; do
    set -- $pair
    [ -f "$WORK/$1" ] && [ ! -L "$WORK/$1" ] && [ "$(sha "$WORK/$1")" = "$(request "$2")" ] || fail payload_identity
done
for row in 'transition.itb 8388608' 'system.bit.gz 1048576' 'kernel-backup.container 13631488' 'migration.container 59768832' 'env.defaults 65536'; do
    set -- $row
    [ "$(bytes "$WORK/$1")" -gt 0 ] && [ "$(bytes "$WORK/$1")" -le "$2" ] || fail payload_window
done
chmod 700 "$WORK/am2-nand-window" "$WORK/fw_printenv" "$WORK/fw_setenv" "$WORK/ld-musl-armhf.so.1"
HELPER="$WORK/am2-nand-window"
LOCK=/tmp/dcent-am2-stock8.lock
if [ ! -d "$LOCK" ]; then mkdir -m 700 "$LOCK" || fail lock_create; fi
[ ! -L "$LOCK" ] && [ "$(stat -c '%u:%g:%a' "$LOCK")" = 0:0:700 ] || fail lock_directory
if [ ! -e "$LOCK/mutex" ]; then (set -C; : > "$LOCK/mutex") || fail lock_create; fi
[ -f "$LOCK/mutex" ] && [ ! -L "$LOCK/mutex" ] && [ "$(stat -c '%u:%g:%a:%h' "$LOCK/mutex")" = 0:0:600:1 ] || fail lock_identity
exec 9> "$LOCK/mutex"
"$HELPER" lock || fail concurrent_writer
"$HELPER" check stock8 transition-kernel || fail exact_source_device
# The pinned vendor fw_env tool segfaults for both -l and --lock.
# Its default lock directory is volatile on this exact RAM-root source.
mkdir -p /var/lock || fail environment_lock_directory
envread() { "$WORK/ld-musl-armhf.so.1" --library-path "$WORK" "$WORK/fw_printenv" -c "$1"; }
envwrite() { "$WORK/ld-musl-armhf.so.1" --library-path "$WORK" "$WORK/fw_setenv" -c "$1" --script "$2"; }
[ "$(field "$WORK/env.defaults" nandboot)" = 'run nandboot_recovery' ] || fail recovery_boot_policy
[ "$(field "$WORK/env.defaults" factory_reset)" = no ] || fail recovery_factory_policy
[ "$(field "$WORK/env.defaults" miner_hwid)" = "$(request hwid)" ] || fail recovery_hardware_identity
[ "$(field "$WORK/env.defaults" dcent_stock_request_sha256)" = "$(request migration_request_sha256)" ] || fail recovery_request_anchor
awk -F= 'NF<2 || $1!~/^[A-Za-z0-9_]+$/ || seen[$1]++ {exit 1}' "$WORK/env.defaults" || fail defaults_encoding

fresh_file() {
    if [ -e "$1" ]; then [ -f "$1" ] && [ ! -L "$1" ] || fail recovery_file_identity; rm "$1"; fi
}
fresh_file "$WORK/live-kernel"
"$HELPER" read stock8 transition-kernel "$WORK/live-kernel" || fail original_kernel_capture
if [ "$STATE" != kernel_committed ] && [ "$STATE" != kernel_commit_pending ]; then
    [ "$(sha "$WORK/live-kernel")" = "$(request original_kernel_sha256)" ] || fail original_kernel_changed
fi
dd if="$WORK/kernel-backup.container" bs=1048576 skip=1 2>/dev/null > "$WORK/original-kernel.gz"
gzip -dc "$WORK/original-kernel.gz" > "$WORK/original-kernel" || fail recovery_decompression
[ "$(bytes "$WORK/original-kernel")" = 8388608 ] && [ "$(sha "$WORK/original-kernel")" = "$(request original_kernel_sha256)" ] || fail recovery_kernel_identity
rm "$WORK/original-kernel.gz"
if [ "$MODE" = restore-kernel ]; then
    state kernel_restore_pending
    "$HELPER" write stock8 transition-kernel "$WORK/original-kernel" || fail original_kernel_restore
    state stock_kernel_restored
    exit 0
fi

# Exercise blank-record initialization with the exact bundled ARM utility and
# its bundled musl/libgcc closure. All files below env-probe are ordinary RAM.
mkdir -p "$WORK/env-probe"
[ ! -L "$WORK/env-probe" ] || fail probe_directory
head -c 262144 /dev/zero | tr '\000' '\377' > "$WORK/env-probe/env"
printf '%s 0x0 0x20000 0x20000 1\n%s 0x20000 0x20000 0x20000 1\n' "$WORK/env-probe/env" "$WORK/env-probe/env" > "$WORK/env-probe/config"
envread "$WORK/env-probe/config" > "$WORK/env-probe/fallback" 2> "$WORK/env-probe/blank.errors" || fail probe_default_read
awk -F= 'NF<2 || $1!~/^[A-Za-z0-9_]+$/ || seen[$1]++ {exit 1} {print $1 "="}' "$WORK/env-probe/fallback" > "$WORK/env-probe/change" || fail probe_default_encoding
cat "$WORK/env.defaults" >> "$WORK/env-probe/change"
envwrite "$WORK/env-probe/config" "$WORK/env-probe/change" > "$WORK/env-probe/output" 2> "$WORK/env-probe/write.errors" || fail probe_initialize
cmp "$WORK/env-probe/blank.errors" "$WORK/env-probe/write.errors" || fail probe_write_diagnostics
envread "$WORK/env-probe/config" > "$WORK/env-probe/after" 2> "$WORK/env-probe/after.errors" || fail probe_readback
[ ! -s "$WORK/env-probe/after.errors" ] || fail probe_readback_diagnostics
sort "$WORK/env.defaults" > "$WORK/env-probe/expected.sorted"
sort "$WORK/env-probe/after" > "$WORK/env-probe/after.sorted"
cmp "$WORK/env-probe/expected.sorted" "$WORK/env-probe/after.sorted" || fail probe_policy_readback
if [ "$MODE" = preflight ]; then STATE=preflight_ready; exit 0; fi
case "$STATE" in
    kernel_committed) exit 0 ;;
    kernel_commit_pending|kernel_restore_pending) fail indeterminate_kernel_use_restore ;;
    stock_kernel_restored) fail restored_transaction_requires_new_scope ;;
    preflight|preparing_recovery|recovery_verified|environment_initializing|environment_verified) ;;
    *) fail unknown_state ;;
esac

# Stop only the held stock writer/mining services. SSH remains running.
for service in S50lighttpd S71monitorcg S70cgminer S71monitor-cminer S70cminer S52miner_act S66monitor-recobtn; do
    if [ -f "/etc/init.d/$service" ]; then "/etc/init.d/$service" stop || true; fi
done
for process in S71monitorcg S71monitor-cminer S52miner_act monitor-recobtn cgminer bmminer cminer bitmain_logrotate upgrade.cgi daemonc updateporc.sh; do
    if pidof "$process" >/dev/null 2>&1; then
        killall "$process" 2>/dev/null || true
        count=0
        while pidof "$process" >/dev/null 2>&1 && [ "$count" -lt 10 ]; do sleep 1; count=$((count + 1)); done
        if pidof "$process" >/dev/null 2>&1; then killall -9 "$process" || fail stock_process_stop; fi
    fi
done
for node in /sys/class/ubi/ubi[0-9]*; do
    [ -f "$node/mtd_num" ] || continue
    part=$(cat "$node/mtd_num")
    case "$part" in 4) expected_mount=/tmp/miner ;; 7) expected_mount=/nvdata ;; *) continue ;; esac
    index=${node##*/ubi}
    awk -v id="$index" -v expected="$expected_mount" '$1 ~ ("^(ubi" id "[:_]|/dev/(ubi|ubiblock)" id "_)") {if($2!=expected || ++n>1) exit 1; print $2}' /proc/mounts > "$WORK/reserve.mounts" || fail foreign_reserve_mount
    if [ -s "$WORK/reserve.mounts" ]; then umount "$expected_mount" || fail reserve_unmount; fi
    ubidetach -d "$index" || fail reserve_detach
done
sync
state preparing_recovery
"$HELPER" write stock8 fpga-staging "$WORK/system.bit.gz" || fail recovery_fpga_write
"$HELPER" write stock8 kernel-backup "$WORK/kernel-backup.container" || fail kernel_backup_write
"$HELPER" write stock8 migration "$WORK/migration.container" || fail migration_write
state recovery_verified

# Future env lives inside stock mtd0, and becomes dual-map mtd4 after reboot.
# Initialize both copies through fw_setenv, never dd/nandwrite/flash_erase.
printf '/dev/mtd0 0x1800000 0x20000 0x20000 1\n/dev/mtd0 0x1820000 0x20000 0x20000 1\n' > "$WORK/future-env.config"
state environment_initializing
for phase in 1 2; do
    envread "$WORK/future-env.config" > "$WORK/future.before" 2> "$WORK/future.errors" || fail future_environment_read
    if [ -s "$WORK/future.errors" ]; then cmp "$WORK/env-probe/blank.errors" "$WORK/future.errors" || fail future_environment_diagnostics; fi
    awk -F= 'NF<2 || $1!~/^[A-Za-z0-9_]+$/ || seen[$1]++ {exit 1} {print $1 "="}' "$WORK/future.before" > "$WORK/future.change" || fail future_environment_encoding
    cat "$WORK/env.defaults" >> "$WORK/future.change"
    printf 'dcent_env_initialization=%s\n' "$phase" >> "$WORK/future.change"
    envwrite "$WORK/future-env.config" "$WORK/future.change" > "$WORK/future.output" 2> "$WORK/future.write.errors" || fail future_environment_write
    cmp "$WORK/future.errors" "$WORK/future.write.errors" || fail future_environment_write_diagnostics
    envread "$WORK/future-env.config" > "$WORK/future.after" 2> "$WORK/future.after.errors" || fail future_environment_readback
    [ ! -s "$WORK/future.after.errors" ] || fail future_environment_readback_diagnostics
    { cat "$WORK/env.defaults"; printf 'dcent_env_initialization=%s\n' "$phase"; } | sort > "$WORK/future.expected"
    sort "$WORK/future.after" > "$WORK/future.observed"
    cmp "$WORK/future.expected" "$WORK/future.observed" || fail future_environment_policy
done
"$HELPER" verify-env stock8 || fail redundant_future_environment
state environment_verified
fresh_file "$WORK/live-kernel.before-commit"
"$HELPER" read stock8 transition-kernel "$WORK/live-kernel.before-commit" || fail original_kernel_recheck
[ "$(sha "$WORK/live-kernel.before-commit")" = "$(request original_kernel_sha256)" ] || fail original_kernel_changed_before_commit
state kernel_commit_pending
"$HELPER" write stock8 transition-kernel "$WORK/transition.itb" || fail transition_kernel_write
state kernel_committed
# Explicit reboot enters the fixed, authenticated recovery bootstrap/stage2.
