#!/bin/sh
set -eu

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

test "$#" -eq 2 || die "usage: $0 OUTPUT_DIRECTORY SECURE_BOOT_CERTIFICATE"

output=$1
secure_boot_certificate=$2
prefix=dcent-nano3-authority_0.1.0
disk="$output/$prefix.raw"
timeout_seconds=${DCENT_QEMU_TIMEOUT_SECONDS:-120}
owner=1b6fd298-65e6-4f70-832b-2fcfd62848aa

test -f "$disk" || die "authority disk image is missing: $disk"
test -f "$secure_boot_certificate" || die "Secure Boot certificate is missing"
case "$timeout_seconds" in
    ''|*[!0-9]*) die "DCENT_QEMU_TIMEOUT_SECONDS must be an integer" ;;
esac
test "$timeout_seconds" -ge 60 || die "QEMU timeout must be at least 60 seconds"

temporary=$(mktemp -d)
cleanup() {
    if test -f "$temporary/swtpm.pid"; then
        pid=$(cat "$temporary/swtpm.pid")
        case "$pid" in
            ''|*[!0-9]*) ;;
            *) kill "$pid" 2>/dev/null || true ;;
        esac
    fi
    rm -rf "$temporary"
}
trap cleanup EXIT HUP INT TERM

mkdir -m 0700 "$temporary/tpm"
virt-fw-vars \
    --input /usr/share/OVMF/OVMF_VARS_4M.fd \
    --output "$temporary/OVMF_VARS.fd" \
    --set-pk "$owner" "$secure_boot_certificate" \
    --add-kek "$owner" "$secure_boot_certificate" \
    --add-db "$owner" "$secure_boot_certificate" \
    --secure-boot

qemu-img create -q -f qcow2 -F raw -b "$disk" "$temporary/disk.qcow2"
swtpm socket \
    --tpm2 \
    --tpmstate dir="$temporary/tpm" \
    --ctrl type=unixio,path="$temporary/swtpm.sock" \
    --pid file="$temporary/swtpm.pid" \
    --daemon

set +e
timeout --signal=TERM --kill-after=10 "$timeout_seconds" \
    qemu-system-x86_64 \
    -machine q35,smm=on,accel=tcg \
    -global driver=cfi.pflash01,property=secure,value=on \
    -cpu max \
    -smp 2 \
    -m 2048 \
    -display none \
    -serial stdio \
    -monitor none \
    -no-reboot \
    -net none \
    -drive if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
    -drive if=pflash,format=raw,unit=1,file="$temporary/OVMF_VARS.fd" \
    -drive if=virtio,format=qcow2,file="$temporary/disk.qcow2" \
    -chardev socket,id=chrtpm,path="$temporary/swtpm.sock" \
    -tpmdev emulator,id=tpm0,chardev=chrtpm \
    -device tpm-crb,tpmdev=tpm0 \
    > "$temporary/boot.log" 2>&1
qemu_status=$?
set -e

sed -r 's/\x1B\[[0-9;:]*[[:alpha:]]//g; s/\r$//' "$temporary/boot.log" \
    > "$temporary/boot.clean.log"
cat "$temporary/boot.clean.log"

test "$qemu_status" -eq 124 \
    || die "QEMU exited unexpectedly with status $qemu_status"
grep -Fq 'BdsDxe: starting Boot0001 "UEFI Misc Device"' "$temporary/boot.clean.log" \
    || die "firmware did not accept and start the signed boot path"
grep -Fq 'EXT4-fs (dm-0):' "$temporary/boot.clean.log" \
    || die "dm-verity root filesystem did not mount"
grep -Fq 'dcent-nano3-authority login:' "$temporary/boot.clean.log" \
    || die "authority image did not reach its serial login target"

for forbidden in \
    'Access Denied' \
    'Failed to start' \
    'Dependency failed for' \
    'Timed out waiting for device' \
    'You are in emergency mode' \
    'Kernel panic' \
    'Oops:' \
    'BUG:' \
    'soft lockup' \
    'hard LOCKUP' \
    'general protection fault'
do
    if grep -Fq "$forbidden" "$temporary/boot.clean.log"; then
        die "boot log contains a release-blocking failure: $forbidden"
    fi
done

printf '%s\n' 'nano3-authority-image Secure Boot + TPM QEMU smoke test: PASS'
