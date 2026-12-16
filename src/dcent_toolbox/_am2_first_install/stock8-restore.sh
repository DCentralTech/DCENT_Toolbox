#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Explicit full-stock replay from operator-retained bytes, in RAM recovery only.
set -eu
umask 077
export LC_ALL=C
MODE=${1:-}; WORK=${2:-}; ANCHOR=${3:-}; WINDOW=${4:-}; CHUNK=${5:-}
STATE=ready
fail() { echo "am2-stock-restore: $*" >&2; exit 1; }
sha() { sha256sum "$1" | awk '{print $1}'; }
field() { awk -F= -v key="$2" '$1==key {n++; value=substr($0,length(key)+2)} END {if(n!=1) exit 1; print value}' "$1"; }
request() { field "$WORK/request" "$1"; }
state() { STATE=$1; printf '%s\n' "$STATE" > "$WORK/state.next"; sync; mv "$WORK/state.next" "$WORK/state"; sync; }
receipt() { printf 'schema=dcentos.am2-stock8-restore-receipt.v1\nrequest_sha256=%s\nstate=%s\nreboot_performed=false\n' "$ANCHOR" "$STATE"; }
trap receipt EXIT
case "$MODE" in preflight|begin|restore|commit|status) ;; *) fail mode ;; esac
case "$WORK" in /tmp/dcent-am2-stock-restore-????????????????????????????????) ;; *) fail workspace ;; esac
[ "$(id -u)" = 0 ] && [ ! -L "$WORK" ] && [ "$(stat -c '%u:%g:%a' "$WORK")" = 0:0:700 ] || fail workspace_owner
case "$ANCHOR" in ''|*[!0-9a-f]*) fail request_digest ;; esac
[ "${#ANCHOR}" = 64 ] && [ "$(sha "$WORK/request")" = "$ANCHOR" ] || fail request_changed
[ "$(request schema)" = dcentos.am2-stock8-restore-request.v1 ] || fail schema
[ "$(cat /sys/class/net/eth0/address)" = "$(request mac)" ] || fail unit_changed
HELPER="$WORK/am2-nand-window"
for pair in 'am2-nand-window writer' 'fw_printenv fw_tool' 'fw_setenv fw_tool' 'ld-musl-armhf.so.1 loader' 'libc.so libc' 'libgcc_s.so.1 libgcc' 'env.restore environment'; do
    set -- $pair
    [ -f "$WORK/$1" ] && [ ! -L "$WORK/$1" ] && [ "$(sha "$WORK/$1")" = "$(request "$2"_sha256)" ] || fail input_changed
done
chmod 700 "$HELPER" "$WORK/ld-musl-armhf.so.1"
"$HELPER" check dual10 transition-kernel || fail ram_recovery_required
LOCK=/tmp/dcent-am2-stock8.lock
if [ ! -e "$LOCK" ]; then mkdir -m 700 "$LOCK" || fail lock_create; fi
[ ! -L "$LOCK" ] && [ "$(stat -c '%u:%g:%a' "$LOCK")" = 0:0:700 ] || fail lock_owner
[ ! -L "$LOCK/mutex" ] || fail lock_symlink
if [ ! -e "$LOCK/mutex" ]; then (set -C; : > "$LOCK/mutex") || fail lock_file; fi
exec 9> "$LOCK/mutex"
"$HELPER" lock || fail concurrent_transaction
if [ -f "$WORK/state" ]; then STATE=$(cat "$WORK/state"); fi
if [ "$MODE" = status ]; then exit 0; fi
mkdir -p /var/lock
printf '/dev/mtd4 0x0 0x20000 0x20000 1\n/dev/mtd4 0x20000 0x20000 0x20000 1\n' > "$WORK/fw_env.config"
# POSIX wrappers: never source an environment mapping as shell code.
printenv() { "$WORK/ld-musl-armhf.so.1" --library-path "$WORK" "$WORK/fw_printenv" -c "$WORK/fw_env.config" "$@"; }
setenv() { "$WORK/ld-musl-armhf.so.1" --library-path "$WORK" "$WORK/fw_setenv" -c "$WORK/fw_env.config" "$@"; }
printenv > "$WORK/env.current" 2> "$WORK/env.errors" || fail environment_read
[ ! -s "$WORK/env.errors" ] || fail environment_diagnostics
FINAL_POLICY_PRESENT=0
if [ "$(field "$WORK/env.current" miner_hwid || true)" != "$(request hwid)" ] ||
   [ "$(field "$WORK/env.current" dcent_stock_request_sha256 || true)" != "$(request installation_sha256)" ]; then
    # A lost connection after final env commit has already removed the DCENT
    # unit anchor. Admission then requires the exact final key set AND every
    # restored physical byte before any subsequent mutation can proceed.
    sort "$WORK/env.restore" > "$WORK/env.expected"
    sort "$WORK/env.current" > "$WORK/env.observed"
    cmp "$WORK/env.expected" "$WORK/env.observed" || fail installation_identity
    FINAL_POLICY_PRESENT=1
fi
ALL='stock-boot0 stock-boot1 stock-env-tail stock-config-tail stock-boot-tail stock-ramfs0 stock-ramfs1 stock-ramfs2 stock-ramfs3 stock-configs stock-sig stock-upgrade-ramfs0 stock-upgrade-ramfs1 stock-upgrade-file0 stock-upgrade-file1 stock-upgrade-file2 stock-upgrade-file3 stock-upgrade-file4 stock-upgrade-file5 stock-upgrade-file6 stock-reserve20 stock-reserve21 stock-reserve22 stock-reserve23 stock-reserve24 stock-reserve25 stock-reserve26 stock-reserve27 stock-reserve28 stock-reserve29 stock-reserve210 stock-reserve211 stock-reserve212 stock-reserve10 stock-reserve11 stock-reserve12 fpga1 fpga2 transition-kernel'
capture() {
    [ ! -L "$WORK/readback" ] || fail readback_symlink
    if [ -e "$WORK/readback" ]; then [ -f "$WORK/readback" ] || fail readback_file; rm "$WORK/readback"; fi
    "$HELPER" read dual10 "$1" "$WORK/readback" || fail window_read
    OBSERVED=$(sha "$WORK/readback")
    rm "$WORK/readback"
}
expected() { request "$(printf '%s' "$1" | tr '-' '_')_sha256"; }
if [ "$MODE" = preflight ]; then
    : > "$WORK/census"
    for name in $ALL; do
        capture "$name"
        if [ "$OBSERVED" = "$(expected "$name")" ]; then verdict=matches; else verdict=restore; fi
        if [ "$FINAL_POLICY_PRESENT" = 1 ] && [ "$verdict" != matches ]; then fail final_policy_with_incomplete_stock_bytes; fi
        case "$name:$verdict" in stock-boot0:restore|stock-boot1:restore|stock-env-tail:restore) fail original_boot_prefix_changed ;; esac
        printf '%s=%s\n' "$name" "$verdict" >> "$WORK/census"
    done
    state preflight_ready
    exit 0
fi
if [ "$MODE" = begin ]; then
    [ "$STATE" = preflight_ready ] || fail preflight_required
    # This probe exercises the exact bundled utility against ordinary records.
    [ ! -e "$WORK/probe" ] || fail probe_exists
    mkdir "$WORK/probe"
    { printf '\111\022\155\072\001dcent_probe=before\000dcent_remove=present\000\000'; head -c 4050 /dev/zero; } > "$WORK/probe/record"
    [ "$(sha "$WORK/probe/record")" = 939a269c744df26e5a808eb1ceb4cd889e022f0e277f834986c21a8f7cc9d403 ] || fail probe_template
    cat "$WORK/probe/record" "$WORK/probe/record" > "$WORK/probe/env"
    printf '%s 0x0 0x1000 0x1000\n%s 0x1000 0x1000 0x1000\n' "$WORK/probe/env" "$WORK/probe/env" > "$WORK/probe/config"
    printf 'dcent_probe=after\ndcent_remove=\n' > "$WORK/probe/change"
    "$WORK/ld-musl-armhf.so.1" --library-path "$WORK" "$WORK/fw_setenv" -c "$WORK/probe/config" --script "$WORK/probe/change" 2> "$WORK/probe/errors" || fail probe_write
    [ ! -s "$WORK/probe/errors" ] || fail probe_write_diagnostics
    "$WORK/ld-musl-armhf.so.1" --library-path "$WORK" "$WORK/fw_printenv" -c "$WORK/probe/config" > "$WORK/probe/after" 2> "$WORK/probe/errors" || fail probe_read
    [ ! -s "$WORK/probe/errors" ] && [ "$(cat "$WORK/probe/after")" = dcent_probe=after ] || fail probe_readback
    cp "$WORK/env.current" "$WORK/env.before"
    printf 'dcent_stock_stage=restoring\nnandboot=run nandboot_recovery\nupgrade_stage=\nfirst_boot=\n' > "$WORK/env.begin"
    printf 'miner_hwid=%s\ndcent_stock_request_sha256=%s\n' "$(request hwid)" "$(request installation_sha256)" >> "$WORK/env.begin"
    state restore_begin_pending
    setenv --script "$WORK/env.begin" || fail restore_begin_environment
    printenv > "$WORK/env.after" 2> "$WORK/env.errors" || fail restore_begin_read
    [ ! -s "$WORK/env.errors" ] && [ "$(field "$WORK/env.after" dcent_stock_stage)" = restoring ] && [ "$(field "$WORK/env.after" nandboot)" = 'run nandboot_recovery' ] || fail restore_begin_readback
    state restoring
    exit 0
fi
[ "$STATE" = restoring ] && [ "$(field "$WORK/env.current" dcent_stock_stage)" = restoring ] || fail restore_phase
if [ "$MODE" = restore ]; then
    case " $ALL " in *" $WINDOW "*) ;; *) fail unknown_window ;; esac
    case "$WINDOW" in stock-boot0|stock-boot1|stock-env-tail|transition-kernel) fail use_commit_or_preserve ;; esac
    case "$CHUNK" in "$WORK"/chunk-????????????????????????????????/payload) ;; *) fail chunk_path ;; esac
    [ ! -L "${CHUNK%/*}" ] && [ "$(stat -c '%u:%g:%a' "${CHUNK%/*}")" = 0:0:700 ] && [ -f "$CHUNK" ] && [ ! -L "$CHUNK" ] || fail chunk_identity
    [ "$(sha "$CHUNK")" = "$(expected "$WINDOW")" ] || fail chunk_hash
    capture "$WINDOW"
    if [ "$OBSERVED" != "$(expected "$WINDOW")" ]; then "$HELPER" write dual10 "$WINDOW" "$CHUNK" || fail stock_window_restore; fi
    rm "$CHUNK"; rmdir "${CHUNK%/*}"
    exit 0
fi
# Verify all other original bytes before the final stock kernel boot window.
for name in $ALL; do
    [ "$name" = transition-kernel ] && continue
    capture "$name"
    [ "$OBSERVED" = "$(expected "$name")" ] || fail stock_replay_incomplete
done
case "$CHUNK" in "$WORK"/chunk-????????????????????????????????/payload) ;; *) fail kernel_path ;; esac
[ ! -L "${CHUNK%/*}" ] && [ "$(stat -c '%u:%g:%a' "${CHUNK%/*}")" = 0:0:700 ] && [ -f "$CHUNK" ] && [ ! -L "$CHUNK" ] || fail kernel_identity
[ "$(sha "$CHUNK")" = "$(expected transition-kernel)" ] || fail original_kernel_hash
state stock_kernel_commit_pending
capture transition-kernel
if [ "$OBSERVED" != "$(expected transition-kernel)" ]; then
    "$HELPER" write dual10 transition-kernel "$CHUNK" || fail original_kernel_commit
fi
rm "$CHUNK"; rmdir "${CHUNK%/*}"
state stock_environment_commit_pending
# Delete every current key and replay the complete original/neutral key set in
# one batch. fw_setenv remains the only writer of either redundant record.
printenv > "$WORK/env.current" 2> "$WORK/env.errors" || fail final_environment_read
[ ! -s "$WORK/env.errors" ] || fail final_environment_diagnostics
awk -F= '{print $1 "="}' "$WORK/env.current" > "$WORK/env.change"
cat "$WORK/env.restore" >> "$WORK/env.change"
setenv --script "$WORK/env.change" || fail final_environment_commit
printenv > "$WORK/env.after" 2> "$WORK/env.errors" || fail final_environment_readback
[ ! -s "$WORK/env.errors" ] || fail final_environment_readback_diagnostics
sort "$WORK/env.restore" > "$WORK/env.expected"
sort "$WORK/env.after" > "$WORK/env.observed"
cmp "$WORK/env.expected" "$WORK/env.observed" || fail final_environment_keys
# Cycle an unchanged key set once more so both CRC-valid copies hold the final
# stock policy, including absence of all DCENT native boot commands.
setenv --script "$WORK/env.change" || fail redundant_environment_commit
"$HELPER" verify-env-keys dual10 "$WORK/env.restore" || fail redundant_environment_readback
state stock_restored
