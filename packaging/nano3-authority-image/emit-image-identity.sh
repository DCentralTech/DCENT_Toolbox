#!/bin/sh
set -eu

die() {
    echo "nano3-authority-image identity emission failed: $*" >&2
    exit 1
}

if [ "$#" -ne 2 ]; then
    echo "usage: $0 OUTPUT_DIRECTORY IDENTITY_OUTPUT" >&2
    exit 2
fi

output=$1
identity_output=$2
prefix=dcent-nano3-authority_0.1.0

test -d "$output" || die "output directory is unavailable"
case "$identity_output" in
    */*) identity_parent=${identity_output%/*} ;;
    *) identity_parent=. ;;
esac
test -d "$identity_parent" || die "identity output parent is unavailable"

for artifact in \
    "$prefix.build.json" \
    "$prefix.efi" \
    "$prefix.initrd" \
    "$prefix.raw" \
    "$prefix.root-verity.raw" \
    "$prefix.root.raw" \
    "$prefix.roothash" \
    "$prefix.vmlinuz"
do
    test -f "$output/$artifact" || die "required artifact is missing: $artifact"
    test ! -L "$output/$artifact" || die "artifact is a symlink: $artifact"
done

temporary=$(mktemp -d /tmp/dcent-nano3-authority-identity.XXXXXX)
identity_temporary=$(mktemp "$identity_parent/.authority-image-identity.XXXXXX")
cleanup() {
    case "$temporary" in
        /tmp/dcent-nano3-authority-identity.*) rm -rf -- "$temporary" ;;
    esac
    case "$identity_temporary" in
        "$identity_parent"/.authority-image-identity.*) rm -f -- "$identity_temporary" ;;
    esac
}
trap cleanup EXIT HUP INT TERM

root=$temporary/root
mkdir -p "$root"
debugfs -R "rdump / $root" "$output/$prefix.root.raw" >/dev/null 2>&1 \
    || die "root filesystem extraction failed"

for path in \
    usr/bin/tpm2_quote \
    usr/bin/tpm2_checkquote \
    usr/lib/systemd/boot/efi/linuxx64.efi.stub
do
    test -f "$root/$path" || die "required root filesystem path is missing: /$path"
done

cp "$output/$prefix.efi" "$temporary/uki.efi"
objcopy --dump-section ".cmdline=$temporary/cmdline" "$temporary/uki.efi" \
    || die "UKI command-line section is missing"

roothash=$(tr -d '\n' < "$output/$prefix.roothash")
case "$roothash" in
    *[!0-9a-f]*|'') die "verity root hash is not exact lowercase hex" ;;
esac
test "${#roothash}" -eq 64 || die "verity root hash length differs"

rootfs_uuid=$(dumpe2fs -h "$output/$prefix.root.raw" 2>/dev/null \
    | sed -n 's/^Filesystem UUID:[[:space:]]*//p')
test -n "$rootfs_uuid" || die "root filesystem UUID is unavailable"

sfdisk --json "$output/$prefix.raw" > "$temporary/gpt.json"
uki_path=$(chroot "$root" /usr/bin/python3 -I -c \
    'import sys; from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_image_profile import nano3_fixture_k230_monotonic_authority_uki_path as path; print(path(sys.argv[1]))' \
    "$roothash")

OUTPUT="$output" \
PREFIX="$prefix" \
ROOT="$root" \
ROOTFS_UUID="$rootfs_uuid" \
ROOTHASH="$roothash" \
UKI_PATH="$uki_path" \
python3 - "$temporary/gpt.json" "$temporary/cmdline" "$identity_temporary" <<'PY'
import hashlib
import json
import os
import pathlib
import re
import sys
import uuid


def fail(message: str) -> None:
    raise SystemExit(f"authority image identity emission failed: {message}")


def sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def exact_sha256(value: object, context: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        fail(f"{context} is not an exact SHA-256")
    return value


def canonical_uuid(value: object, context: str) -> str:
    if not isinstance(value, str):
        fail(f"{context} is not a UUID")
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        fail(f"{context} is not a UUID")
    canonical = str(parsed)
    if parsed.int == 0 or canonical != value.lower():
        fail(f"{context} is not a canonical nonzero UUID")
    return canonical


output = pathlib.Path(os.environ["OUTPUT"])
prefix = os.environ["PREFIX"]
root = pathlib.Path(os.environ["ROOT"])
metadata_path = output / f"{prefix}.build.json"
try:
    metadata = json.loads(metadata_path.read_text(encoding="ascii"))
except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
    fail(f"build metadata is invalid: {exc}")

required_metadata = {
    "development",
    "image_id",
    "image_version",
    "mkosi_commit",
    "pcr_certificate_sha256",
    "schema",
    "secure_boot_certificate_sha256",
    "source_commit",
    "source_date_epoch",
    "source_mode",
    "source_tree_manifest_sha256",
    "target_snapshot",
    "toolchain_image_id",
    "tools_tree_snapshot",
    "ubuntu_toolchain_snapshot",
}
if not isinstance(metadata, dict) or set(metadata) != required_metadata:
    fail("build metadata fields differ")
if (
    metadata["schema"] != "dcent.nano3.authority-image-build.v1"
    or metadata["image_id"] != "dcent-nano3-authority"
    or metadata["image_version"] != "0.1.0"
    or not isinstance(metadata["development"], bool)
    or metadata["source_mode"]
    != ("working-tree" if metadata["development"] else "commit")
    or re.fullmatch(r"[0-9a-f]{40}", metadata["source_commit"]) is None
):
    fail("build metadata identity differs")

with open(sys.argv[1], "r", encoding="ascii") as stream:
    partition_table = json.load(stream).get("partitiontable")
if not isinstance(partition_table, dict):
    fail("GPT partition table is unavailable")
partitions = partition_table.get("partitions")
if not isinstance(partitions, list):
    fail("GPT partition list is unavailable")
verity_partitions = [item for item in partitions if item.get("name") == "root-x86-64-verity"]
if len(verity_partitions) != 1:
    fail("verity partition identity is ambiguous")
verity_hash_uuid = canonical_uuid(
    verity_partitions[0].get("uuid"), "verity hash partition UUID"
)

rootfs_uuid = canonical_uuid(os.environ["ROOTFS_UUID"], "root filesystem UUID")
roothash = exact_sha256(os.environ["ROOTHASH"], "verity root hash")
uki_path = os.environ["UKI_PATH"]
expected_uki_path = (
    "/EFI/Linux/7508ca8b4f1349999f1154f62c68f55e-"
    "6.12.101+deb13-amd64-" + roothash + ".efi"
)
if uki_path != expected_uki_path:
    fail("UKI path differs from the image contract")

raw_path = output / f"{prefix}.raw"
uki_file = output / f"{prefix}.efi"
rootfs_path = output / f"{prefix}.root.raw"
verity_path = output / f"{prefix}.root-verity.raw"
kernel_path = output / f"{prefix}.vmlinuz"
initrd_path = output / f"{prefix}.initrd"
stub_path = root / "usr/lib/systemd/boot/efi/linuxx64.efi.stub"
quote_path = root / "usr/bin/tpm2_quote"
checkquote_path = root / "usr/bin/tpm2_checkquote"

document = {
    "build": {
        "development": metadata["development"],
        "metadata_sha256": sha256(metadata_path),
        "pcr_signing_certificate_sha256": exact_sha256(
            metadata["pcr_certificate_sha256"], "PCR signing certificate"
        ),
        "secure_boot_signing_certificate_sha256": exact_sha256(
            metadata["secure_boot_certificate_sha256"],
            "Secure Boot signing certificate",
        ),
        "source_commit": metadata["source_commit"],
        "source_tree_manifest_sha256": exact_sha256(
            metadata["source_tree_manifest_sha256"], "source tree manifest"
        ),
    },
    "image": {
        "architecture": "x86_64",
        "base_image_bytes": raw_path.stat().st_size,
        "base_image_sha256": sha256(raw_path),
        "id": metadata["image_id"],
        "model": "x86_64-uefi-systemd-stub-uki-dm-verity.v1",
        "version": metadata["image_version"],
    },
    "rootfs": {
        "image_sha256": sha256(rootfs_path),
        "rootfs_uuid": rootfs_uuid,
        "verity_hash_image_sha256": sha256(verity_path),
        "verity_hash_uuid": verity_hash_uuid,
        "verity_root_hash": roothash,
    },
    "schema": "dcent.nano3.authority-image-release-identity.v1",
    "tpm2_tools": {
        "tpm2_checkquote_path": "/usr/bin/tpm2_checkquote",
        "tpm2_checkquote_sha256": sha256(checkquote_path),
        "tpm2_quote_path": "/usr/bin/tpm2_quote",
        "tpm2_quote_sha256": sha256(quote_path),
        "version": "5.8",
    },
    "unified_kernel_image": {
        "embedded_cmdline_sha256": sha256(pathlib.Path(sys.argv[2])),
        "initrd_sha256": sha256(initrd_path),
        "kernel_sha256": sha256(kernel_path),
        "path": uki_path,
        "sha256": sha256(uki_file),
        "systemd_stub_sha256": sha256(stub_path),
    },
}

payload = json.dumps(
    document,
    sort_keys=True,
    separators=(",", ":"),
    ensure_ascii=True,
    allow_nan=False,
).encode("ascii") + b"\n"
pathlib.Path(sys.argv[3]).write_bytes(payload)
PY

chmod 0444 "$identity_temporary"
mv -f -- "$identity_temporary" "$identity_output"
trap - EXIT HUP INT TERM
rm -rf -- "$temporary"
