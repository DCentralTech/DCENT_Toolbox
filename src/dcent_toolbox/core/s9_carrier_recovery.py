# SPDX-License-Identifier: GPL-3.0-only
"""Bounded first-install rescue provisioning in the authenticated RAM carrier.

The old firmware2 FIT remains untouched. A final named pointer is only written
after the dedicated mtd6 copy is verified; the older redundant generation can
still boot the original carrier. The first OTA later retires that generation
with its independently verified changed-key store before erasing firmware2.
"""
from __future__ import annotations

from dcent_toolbox.core.uboot_env import (
    S9_FIRST_INSTALL_RECOVERY, S9_FIRST_INSTALL_RECOVERY_FIT_SHA256,
    S9_PARTITION_RECOVERY, build_uboot_env, parse_uboot_env,
)

FIT_PADDED_BYTES = 5890048
FIT_PADDED_SHA256 = "242a40b5b86e4b5f1508b600d9b51bf4f540ceefd1907da75421f5b7b64b979a"
FPGA_PADDED_BYTES = 165888
FPGA_PADDED_SHA256 = "6723d1677142a02579abb7671c3da2d7c09df416c2dc1c671649e4bf1f458159"
# One reused page-padded FIT snapshot, plus a conservative bounded budget
# for raw pair snapshots, complete before/after/rollback inventories and
# batch files (at most 128 records of 128KiB across the entire transaction).
ENV_SCRATCH_BYTES = 16 * 1024 * 1024
SCRATCH_BYTES = FIT_PADDED_BYTES + ENV_SCRATCH_BYTES


def bind_final_environment(raw: bytes) -> bytes:
    """Author the intended final state; this function grants no write authority."""
    values, header = parse_uboot_env(raw)
    if (len(raw) != 131072 or header != 5 or values.get("firmware") != "1" or values.get("bootcmd") != "run nand_boot"
            or values.get("dcent_s9_first_install_recovery") != S9_FIRST_INSTALL_RECOVERY
            or values.get("dcent_s9_recovery_fit_expected_sha256") != S9_FIRST_INSTALL_RECOVERY_FIT_SHA256
            or "dcent_s9_recovery_location" in values):
        raise ValueError("carrier final environment is not the exact fresh legacy-rescue author")
    values["dcent_s9_first_install_recovery"] = S9_PARTITION_RECOVERY
    return build_uboot_env(values, header_size=5, flags_byte=raw[4:5])


PREFLIGHT = r'''
stage "preflight_recovery"
for tool in nanddump nandwrite mtd; do
    command -v "$tool" >/dev/null 2>&1 || error "carrier recovery primitive missing: $tool"
done
RECOVERY_TXN="$STAGING/recovery-transaction"
mkdir "$RECOVERY_TXN" || error "Recovery transaction already exists"
chmod 700 "$RECOVERY_TXN" || error "Recovery transaction permissions"
recovery_device() {
    case "$1" in
        2) recovery_name=fpga1; recovery_size=2097152;;
        6) recovery_name=recovery; recovery_size=23068672;;
        7) recovery_name=firmware1; recovery_size=99614720;;
        8) recovery_name=firmware2; recovery_size=99614720;;
        *) error "Unbounded carrier recovery device";;
    esac
    recovery_sys=/sys/class/mtd/mtd$1
    [ "$(cat "$recovery_sys/name")" = "$recovery_name" ] &&
        [ "$(cat "$recovery_sys/size")" = "$recovery_size" ] &&
        [ "$(cat "$recovery_sys/erasesize")" = 131072 ] &&
        [ "$(cat "$recovery_sys/writesize")" = 2048 ] &&
        [ "$(cat "$recovery_sys/type")" = nand ] || error "Carrier recovery geometry differs"
    recovery_node=/dev/mtd$1
    [ -c "$recovery_node" ] && [ ! -L "$recovery_node" ] || error "Unsafe carrier recovery character node"
    case "$(stat -c '%u:%g:%a' "$recovery_node")" in
        0:0:600|0:0:640|0:0:660) :;; *) error "Unprotected carrier recovery character node";;
    esac
    recovery_dev=$(cat "$recovery_sys/dev")
    printf '%s\n' "$recovery_dev" | grep -Eq '^[0-9]+:[0-9]+$' || error "Invalid carrier recovery rdev"
    [ "$(stat -c '%t:%T' "$recovery_node")" = "$(printf '%x:%x' "${recovery_dev%:*}" "${recovery_dev#*:}")" ] || error "Carrier recovery rdev differs"
    for recovery_ubi in /sys/class/ubi/ubi[0-9]*; do
        [ -e "$recovery_ubi/mtd_num" ] || continue
        [ "$(cat "$recovery_ubi/mtd_num")" != "$1" ] || error "Carrier recovery/target has a borrowed UBI attachment"
    done
    awk -v device="$1" -v name="$recovery_name" '
        $1=="/dev/mtd"device || $1=="/dev/mtdblock"device || $1=="mtd"device || $1=="mtd:"name { bad=1 }
        END { exit bad }' /proc/self/mounts || error "Carrier recovery/target is mounted"
    if [ -e "/sys/class/block/mtdblock$1/dev" ]; then
        recovery_block=$(cat "/sys/class/block/mtdblock$1/dev")
        awk -v device="$recovery_block" '$3==device { bad=1 } END { exit bad }' /proc/self/mountinfo || error "Carrier recovery/target block alias mounted"
    fi
}
recovery_read() {
    # A single private file is reused sequentially. No pipeline status or
    # unpadded prefix hash can turn a short/failed NAND read into success.
    rm -f "$RECOVERY_TXN/readback"
    nanddump --omitoob --bb=skipbad --length "$3" --start "$2" \
        --file "$RECOVERY_TXN/readback" "/dev/mtd$1" \
        > "$RECOVERY_TXN/read.stdout" 2> "$RECOVERY_TXN/read.stderr" || return 1
    [ -f "$RECOVERY_TXN/readback" ] && [ ! -L "$RECOVERY_TXN/readback" ] &&
        [ "$(stat -c '%u:%g:%a:%h' "$RECOVERY_TXN/readback")" = 0:0:600:1 ] &&
        [ "$(wc -c < "$RECOVERY_TXN/readback")" = "$3" ] &&
        [ "$(sha256sum "$RECOVERY_TXN/readback" | cut -d' ' -f1)" = "$4" ]
}
recovery_source_proof() {
    recovery_device 2
    recovery_device 8
    recovery_read 2 0 165888 6723d1677142a02579abb7671c3da2d7c09df416c2dc1c671649e4bf1f458159 || error "Carrier rescue FPGA1 bytes/padding differ"
    recovery_read 8 0x3300000 5890048 242a40b5b86e4b5f1508b600d9b51bf4f540ceefd1907da75421f5b7b64b979a || error "Original raw carrier FIT bytes/padding differ"
}
recovery_destination_proof() {
    recovery_device 6
    recovery_read 6 0 5890048 242a40b5b86e4b5f1508b600d9b51bf4f540ceefd1907da75421f5b7b64b979a || error "Named recovery FIT bytes/padding differ"
}
recovery_device 6
recovery_device 7
[ ! -e /sys/class/ubi/ubi0 ] || error "Carrier UBI0 is already borrowed before phase2"
recovery_source_proof
'''

PROVISION = r'''
# Arm the durable epoch before the first possible erase, including mtd6.
carrier_arm_nand
stage "provision_named_recovery"
recovery_device 6
if recovery_read 6 0 5890048 242a40b5b86e4b5f1508b600d9b51bf4f540ceefd1907da75421f5b7b64b979a; then
    progress 29 "Existing named recovery is exact; no rewrite needed"
else
    # The destination probe replaced scratch. Re-read the pinned untouched
    # source before granting erase/write; the padded snapshot is the input.
    recovery_source_proof
    recovery_device 6
    mtd erase /dev/mtd6 > "$RECOVERY_TXN/erase.stdout" 2> "$RECOVERY_TXN/erase.stderr" || error "Named recovery erase failed"
    nandwrite -p /dev/mtd6 "$RECOVERY_TXN/readback" \
        > "$RECOVERY_TXN/write.stdout" 2> "$RECOVERY_TXN/write.stderr" || error "Named recovery program failed"
    sync
fi
recovery_destination_proof
echo "DCENT_STOCK_PHASE2_READBACK_OK label=recovery bytes=5888772 sha256=ecd346bc2944666b77d689358c338c781e46625fb5546b2919cff1d071ed0767 device=/dev/mtd6"
recovery_device 7
[ ! -e /sys/class/ubi/ubi0 ] || error "Carrier UBI0 changed before target format"
'''
