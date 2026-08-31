#!/bin/sh
set -eu

die() {
    echo "nano3-authority-image verification failed: $*" >&2
    exit 1
}

if [ "$#" -ne 4 ]; then
    echo "usage: $0 OUTPUT_DIRECTORY SECURE_BOOT_CERTIFICATE PCR_CERTIFICATE TOOLS_TREE" >&2
    exit 2
fi

output=$1
secure_boot_certificate=$2
pcr_certificate=$3
tools_tree=$4
prefix=dcent-nano3-authority_0.1.0

test -d "$output" || die "output directory is unavailable"
test -f "$secure_boot_certificate" || die "Secure Boot certificate is unavailable"
test -f "$pcr_certificate" || die "PCR certificate is unavailable"
test -x "$tools_tree/usr/lib/systemd/systemd-measure" \
    || die "pinned systemd-measure is unavailable"

temporary=$(mktemp -d /tmp/dcent-nano3-authority-verify.XXXXXX)
tools_temporary=$(mktemp -d "$tools_tree/tmp/dcent-nano3-authority-verify.XXXXXX")
cleanup() {
    case "$temporary" in
        /tmp/dcent-nano3-authority-verify.*) rm -rf -- "$temporary" ;;
    esac
    case "$tools_temporary" in
        "$tools_tree"/tmp/dcent-nano3-authority-verify.*)
            rm -rf -- "$tools_temporary"
            ;;
    esac
}
trap cleanup EXIT HUP INT TERM

expected_files='dcent-nano3-authority_0.1.0.authority-deployment.raw
dcent-nano3-authority_0.1.0.build.json
dcent-nano3-authority_0.1.0.changelog
dcent-nano3-authority_0.1.0.efi
dcent-nano3-authority_0.1.0.esp.raw
dcent-nano3-authority_0.1.0.identity.json
dcent-nano3-authority_0.1.0.initrd
dcent-nano3-authority_0.1.0.manifest
dcent-nano3-authority_0.1.0.raw
dcent-nano3-authority_0.1.0.root-verity.raw
dcent-nano3-authority_0.1.0.root.raw
dcent-nano3-authority_0.1.0.roothash
dcent-nano3-authority_0.1.0.var.raw
dcent-nano3-authority_0.1.0.vmlinuz
initrd.cpio.zst'
printf '%s\n' "$expected_files" > "$temporary/expected-files"

for artifact in $expected_files; do
    test -f "$output/$artifact" || die "required artifact is missing: $artifact"
    test ! -L "$output/$artifact" || die "artifact is a symlink: $artifact"
done
test -d "$output/$prefix.repart.d" || die "repart definition output is missing"
test "$(readlink "$output/$prefix")" = "$prefix.raw" \
    || die "disk convenience symlink differs"
test "$(readlink "$output/initrd")" = initrd.cpio.zst \
    || die "initrd convenience symlink differs"

sed -n 's/^[0-9a-f]\{64\}  //p' "$output/SHA256SUMS" \
    > "$temporary/checksummed-files"
cmp -s "$temporary/expected-files" "$temporary/checksummed-files" \
    || die "SHA256SUMS artifact set differs"
(cd "$output" && sha256sum --check --strict SHA256SUMS) \
    || die "artifact checksum verification failed"

SECURE_BOOT_CERTIFICATE="$secure_boot_certificate" \
PCR_CERTIFICATE="$pcr_certificate" \
python3 - "$output/$prefix.build.json" <<'PY'
import hashlib
import json
import os
import pathlib
import re
import sys


def sha256(path: str) -> str:
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


with open(sys.argv[1], "r", encoding="ascii") as stream:
    document = json.load(stream)
required = {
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
if set(document) != required:
    raise SystemExit("build metadata fields differ")
if (
    document["schema"] != "dcent.nano3.authority-image-build.v1"
    or document["image_id"] != "dcent-nano3-authority"
    or document["image_version"] != "0.1.0"
    or document["mkosi_commit"] != "84af20892b61c8e177e391f997ded8b4cb5514f2"
    or document["source_date_epoch"] != 1787461200
    or document["target_snapshot"] != "20260823T000000Z"
    or document["tools_tree_snapshot"] != "20260615T000000Z"
    or document["ubuntu_toolchain_snapshot"] != "20260823T000000Z"
    or document["source_mode"] not in {"commit", "working-tree"}
    or type(document["development"]) is not bool
    or re.fullmatch(r"[0-9a-f]{40}", document["source_commit"]) is None
    or re.fullmatch(r"sha256:[0-9a-f]{64}", document["toolchain_image_id"]) is None
    or re.fullmatch(r"[0-9a-f]{64}", document["source_tree_manifest_sha256"]) is None
):
    raise SystemExit("build metadata identity differs")
if document["development"] != (document["source_mode"] == "working-tree"):
    raise SystemExit("build source mode and development marker differ")
if document["secure_boot_certificate_sha256"] != sha256(
    os.environ["SECURE_BOOT_CERTIFICATE"]
):
    raise SystemExit("Secure Boot certificate metadata differs")
if document["pcr_certificate_sha256"] != sha256(os.environ["PCR_CERTIFICATE"]):
    raise SystemExit("PCR certificate metadata differs")
PY

roothash=$(tr -d '\n' < "$output/$prefix.roothash")
case "$roothash" in
    *[!0-9a-f]*|'') die "verity root hash is not exact lowercase hex" ;;
esac
test "${#roothash}" -eq 64 || die "verity root hash length differs"

sfdisk --json "$output/$prefix.raw" > "$temporary/gpt.json"
OUTPUT="$output" PREFIX="$prefix" ROOTHASH="$roothash" \
python3 - "$temporary/gpt.json" <<'PY'
import json
import os
import sys


def fail(message: str) -> None:
    raise SystemExit(f"GPT verification failed: {message}")


output = os.environ["OUTPUT"]
prefix = os.environ["PREFIX"]
roothash = os.environ["ROOTHASH"]
with open(sys.argv[1], "r", encoding="ascii") as stream:
    table = json.load(stream)["partitiontable"]
if (
    table.get("label") != "gpt"
    or table.get("id") != "89EBF348-EE41-4BA8-8507-0A47B92715CC"
    or table.get("unit") != "sectors"
    or table.get("sectorsize") != 512
    or table.get("firstlba") != 2048
):
    fail("disk header differs")


def hash_guid(value: str) -> str:
    return "-".join((value[:8], value[8:12], value[12:16], value[16:20], value[20:32])).upper()


expected = (
    ("esp", "C12A7328-F81F-11D2-BA4B-00A0C93EC93B", "esp.raw", None,
     "C4EC33E1-ABAB-41C0-984D-7FC79B569A54"),
    ("root-x86-64", "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709", "root.raw", "GUID:60",
     hash_guid(roothash[:32])),
    ("root-x86-64-verity", "2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5", "root-verity.raw", "GUID:60",
     hash_guid(roothash[32:])),
    ("var", "4D21B016-B534-45C2-A9FB-5C16E091FD2D", "var.raw", "GUID:59",
     "EA9FFB72-6FEC-4462-9769-D7A47A8B58B2"),
    ("DCENT_AUTHORITY", "0FC63DAF-8483-4772-8E79-3D69D8477DE4", "authority-deployment.raw", None,
     "0C7C2443-4D9F-44C5-BBE8-D3F7461BC4A9"),
)
partitions = table.get("partitions")
if not isinstance(partitions, list) or len(partitions) != len(expected):
    fail("partition count differs")

disk_path = os.path.join(output, f"{prefix}.raw")
next_sector = 2048
with open(disk_path, "rb", buffering=0) as disk:
    for partition, specification in zip(partitions, expected, strict=True):
        name, partition_type, split_suffix, attributes, partition_uuid = specification
        split_path = os.path.join(output, f"{prefix}.{split_suffix}")
        split_bytes = os.path.getsize(split_path)
        if split_bytes <= 0 or split_bytes % 512:
            fail(f"{name} split artifact size is invalid")
        if (
            partition.get("name") != name
            or partition.get("type") != partition_type
            or partition.get("uuid") != partition_uuid
            or partition.get("attrs") != attributes
            or partition.get("start") != next_sector
            or partition.get("size") != split_bytes // 512
        ):
            fail(f"{name} metadata differs")
        disk.seek(next_sector * 512)
        with open(split_path, "rb", buffering=0) as split:
            remaining = split_bytes
            while remaining:
                count = min(4 * 1024 * 1024, remaining)
                if disk.read(count) != split.read(count):
                    fail(f"{name} bytes differ from the complete image")
                remaining -= count
        next_sector += split_bytes // 512
if table.get("lastlba", 0) < next_sector - 1:
    fail("backup GPT overlaps the final partition")
PY

veritysetup verify \
    "$output/$prefix.root.raw" \
    "$output/$prefix.root-verity.raw" \
    "$roothash" \
    || die "dm-verity verification failed"

e2fsck -fn "$output/$prefix.root.raw" >/dev/null \
    || die "root filesystem check failed"
e2fsck -fn "$output/$prefix.var.raw" >/dev/null \
    || die "var filesystem check failed"
e2fsck -fn "$output/$prefix.authority-deployment.raw" >/dev/null \
    || die "deployment filesystem check failed"
fsck.fat -n "$output/$prefix.esp.raw" >/dev/null \
    || die "ESP filesystem check failed"

filesystem_field() {
    dumpe2fs -h "$1" 2>/dev/null | sed -n "s/^$2:[[:space:]]*//p"
}
test "$(filesystem_field "$output/$prefix.root.raw" 'Filesystem volume name')" = root-x86-64 \
    || die "root filesystem label differs"
test "$(filesystem_field "$output/$prefix.root.raw" 'Filesystem UUID')" = c24ce646-6884-4b6c-82ee-6fca37219006 \
    || die "root filesystem UUID differs"
test "$(filesystem_field "$output/$prefix.root.raw" 'Filesystem state')" = clean \
    || die "root filesystem is not clean"
test "$(filesystem_field "$output/$prefix.var.raw" 'Filesystem volume name')" = var \
    || die "var filesystem label differs"
test "$(filesystem_field "$output/$prefix.var.raw" 'Filesystem UUID')" = a8019438-b649-46ca-aadf-8b00f0ae3e7d \
    || die "var filesystem UUID differs"
test "$(filesystem_field "$output/$prefix.authority-deployment.raw" 'Filesystem volume name')" = DCENT_AUTHORITY \
    || die "deployment filesystem label differs"
test "$(filesystem_field "$output/$prefix.authority-deployment.raw" 'Filesystem UUID')" = 9708256c-03cc-40d5-9873-5dbc4d05da3b \
    || die "deployment filesystem UUID differs"

root=$temporary/root
deployment=$temporary/deployment
mkdir -p "$root" "$deployment"
debugfs -R "rdump / $root" "$output/$prefix.root.raw" >/dev/null 2>&1
debugfs -R "rdump / $deployment" "$output/$prefix.authority-deployment.raw" >/dev/null 2>&1
test -f "$root/etc/fstab" || die "root filesystem extraction failed"

printf '%s\n' \
    'PARTUUID=ea9ffb72-6fec-4462-9769-d7a47a8b58b2 /var ext4 rw,nosuid,nodev,noexec,x-systemd.device-timeout=90s 0 2' \
    'PARTUUID=0c7c2443-4d9f-44c5-bbe8-d3f7461bc4a9 /run/dcent/nano3-authority-input ext4 ro,nosuid,nodev,noexec,nofail,x-systemd.device-timeout=90s 0 2' \
    '/run/dcent/nano3-authority-input/credstore.encrypted /etc/credstore.encrypted none bind,ro,nosuid,nodev,noexec,nofail,x-systemd.requires-mounts-for=/run/dcent/nano3-authority-input 0 0' \
    > "$temporary/expected-fstab"
cmp -s "$temporary/expected-fstab" "$root/etc/fstab" || die "fstab differs"

printf '%s\n' \
    '[Unit]' \
    'RequiresMountsFor=/var/tmp' \
    > "$temporary/expected-resolved-var-dropin"
cmp -s \
    "$temporary/expected-resolved-var-dropin" \
    "$root/etc/systemd/system/systemd-resolved.service.d/10-dcent-var.conf" \
    || die "systemd-resolved /var ordering drop-in differs"

(cd "$root" && sha256sum --check --strict usr/share/dcent/nano3-authority-python-source.sha256) \
    >/dev/null || die "authority Python source manifest differs"
chroot "$root" /usr/bin/python3 -I -c \
    'import dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_package_materializer_main; import dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_dependencies_main; import dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_hardware_main' \
    || die "authority Python imports failed"
chroot "$root" /usr/bin/systemd-analyze verify \
    dcent-nano3-k230-monotonic-authority-materialize.service \
    yubihsm-connector.service \
    ptp4l-nano3-authority.service \
    || die "authority systemd units failed verification"
grep -Fx 'Wants=network-pre.target' \
    "$root/etc/systemd/system/dcent-nano3-k230-monotonic-authority-materialize.service" \
    >/dev/null || die "authority materializer does not pull in network-pre.target"
grep -Fx 'Before=network-pre.target systemd-networkd.service yubihsm-connector.service ptp4l-nano3-authority.service' \
    "$root/etc/systemd/system/dcent-nano3-k230-monotonic-authority-materialize.service" \
    >/dev/null || die "authority materializer network ordering differs"

for forbidden in \
    etc/apt usr/lib/apt usr/lib/dpkg var/lib/apt var/lib/dpkg \
    usr/bin/apt usr/bin/dpkg usr/bin/gcc usr/bin/make usr/bin/curl \
    usr/bin/git usr/bin/pip usr/bin/pip3 usr/bin/sbattach usr/bin/sbsign \
    usr/sbin/dpkg-preconfigure usr/sbin/dpkg-reconfigure \
    usr/sbin/sshd usr/lib/systemd/system/ssh.service
do
    test ! -e "$root/$forbidden" || die "forbidden runtime surface remains: /$forbidden"
done

assert_placeholder() {
    path=$1
    mode=$2
    metadata=$(stat -c '%a:%u:%g:%s' "$root$path")
    test "$metadata" = "$mode:0:0:0" || die "placeholder metadata differs: $path"
}
assert_placeholder /usr/share/dcent/nano3-k230-monotonic-authority-package.ustar 444
assert_placeholder /usr/libexec/dcent/nano3-k230-monotonic-authority 555
assert_placeholder /usr/lib/systemd/system/dcent-nano3-k230-monotonic-authority.service 444
assert_placeholder /etc/dcent/nano3-k230-monotonic-authority.json 440
assert_placeholder /etc/dcent/nano3-k230-monotonic-authority-bootstrap.json 440
assert_placeholder /etc/dcent/nano3-k230-monotonic-authority-image.json 440
assert_placeholder /usr/share/dcent/nano3-authority-image-qualification.json 444
assert_placeholder /etc/dcent/pki/nano3-controller-ca.pem 444
assert_placeholder /etc/dcent/pki/nano3-authority.pem 444
assert_placeholder /etc/dcent/pki/nano3-audit-ca.pem 444
assert_placeholder /etc/dcent/pki/nano3-authority-audit-client.pem 444
assert_placeholder /usr/libexec/dcent/nano3-k230-authority-hardware 555
assert_placeholder /etc/dcent/nano3-k230-authority-hardware.json 440
assert_placeholder /etc/dcent/nano3-k230-monotonic-authority-audit.json 440
assert_placeholder /etc/dcent/nano3-k230-authority-credentials.json 440
assert_placeholder /etc/systemd/network/10-dcent-nano3-authority.network 444

test "$(cat "$root/etc/machine-id")" = 7508ca8b4f1349999f1154f62c68f55e \
    || die "machine ID differs"
test "$(cat "$root/etc/hostname")" = dcent-nano3-authority \
    || die "hostname differs"
test "$(readlink "$root/etc/resolv.conf")" = /run/systemd/resolve/stub-resolv.conf \
    || die "resolver link differs"
awk -F: '$1 == "root" { found = 1; if ($2 !~ /^[!*]/) exit 1 } END { if (!found) exit 1 }' \
    "$root/etc/shadow" || die "root account is not locked"

find "$root/etc/systemd/system/multi-user.target.wants" -mindepth 1 -maxdepth 1 \
    -type l -printf '%f -> %l\n' | LC_ALL=C sort > "$temporary/enabled-units"
printf '%s\n' \
    'dcent-nano3-k230-monotonic-authority-materialize.service -> ../dcent-nano3-k230-monotonic-authority-materialize.service' \
    'systemd-networkd.service -> /usr/lib/systemd/system/systemd-networkd.service' \
    'systemd-resolved.service -> /usr/lib/systemd/system/systemd-resolved.service' \
    > "$temporary/expected-enabled-units"
cmp -s "$temporary/expected-enabled-units" "$temporary/enabled-units" \
    || die "enabled multi-user unit set differs"

test -d "$deployment/credstore.encrypted" || die "credential deployment directory is missing"
test -z "$(find "$deployment/credstore.encrypted" -mindepth 1 -print -quit)" \
    || die "generic image contains credentials"
test ! -e "$deployment/package.ustar" || die "generic image contains an authority package"

cp "$output/$prefix.efi" "$temporary/uki.efi"
for section in linux osrel cmdline initrd uname sbat pcrpkey pcrsig; do
    objcopy --dump-section ".$section=$temporary/$section" "$temporary/uki.efi" \
        || die "UKI section is missing: .$section"
done
cmp -s "$temporary/linux" "$output/$prefix.vmlinuz" || die "UKI kernel differs"
cmp -s "$temporary/initrd" "$output/$prefix.initrd" || die "UKI initrd differs"

EXPECTED_CMDLINE="roothash=$roothash console=ttyS0,115200n8 quiet loglevel=4 rd.systemd.show_status=auto systemd.show_status=auto systemd.gpt_auto_root=1 ro" \
EXPECTED_UNAME=6.12.101+deb13-amd64 \
python3 - "$temporary/cmdline" "$temporary/uname" "$temporary/osrel" "$temporary/sbat" <<'PY'
import os
import sys

cmdline, uname, osrel, sbat = (open(path, "rb").read() for path in sys.argv[1:])
if cmdline != os.environ["EXPECTED_CMDLINE"].encode("ascii") + b"\x00":
    raise SystemExit("UKI kernel command line differs")
if uname != os.environ["EXPECTED_UNAME"].encode("ascii"):
    raise SystemExit("UKI kernel release differs")
for required in (b'IMAGE_ID="dcent-nano3-authority"\n', b'IMAGE_VERSION="0.1.0"\n'):
    if required not in osrel:
        raise SystemExit("UKI os-release identity differs")
if b"systemd-stub.ubuntu,1,Ubuntu,systemd,255.4-1ubuntu8.17," not in sbat:
    raise SystemExit("UKI stub SBAT identity differs")
PY

openssl x509 -in "$pcr_certificate" -pubkey -noout \
    | openssl pkey -pubin -pubout -outform PEM > "$temporary/expected-pcrpkey"
cmp -s "$temporary/expected-pcrpkey" "$temporary/pcrpkey" \
    || die "embedded PCR public key differs from the release certificate"

cp "$temporary/linux" "$tools_temporary/linux"
cp "$temporary/osrel" "$tools_temporary/osrel"
cp "$temporary/cmdline" "$tools_temporary/cmdline"
cp "$temporary/initrd" "$tools_temporary/initrd"
cp "$temporary/uname" "$tools_temporary/uname"
cp "$temporary/sbat" "$tools_temporary/sbat"
cp "$temporary/pcrpkey" "$tools_temporary/pcrpkey"
tools_inside=${tools_temporary#"$tools_tree"}
chroot "$tools_tree" /usr/lib/systemd/systemd-measure policy-digest \
    --linux="$tools_inside/linux" \
    --osrel="$tools_inside/osrel" \
    --cmdline="$tools_inside/cmdline" \
    --initrd="$tools_inside/initrd" \
    --uname="$tools_inside/uname" \
    --sbat="$tools_inside/sbat" \
    --pcrpkey="$tools_inside/pcrpkey" \
    --public-key="$tools_inside/pcrpkey" \
    --bank=sha256 \
    --json=short > "$temporary/recomputed-pcr-policy.json"

PCR_SIGNATURE="$temporary/pcrsig" PCR_POLICY="$temporary/recomputed-pcr-policy.json" \
python3 - <<'PY'
import base64
import json
import os
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

with open(os.environ["PCR_SIGNATURE"], "rb") as stream:
    signed = json.load(stream)
with open(os.environ["PCR_POLICY"], "rb") as stream:
    recomputed = json.load(stream)
entries = signed.get("sha256")
expected = recomputed.get("sha256")
if not isinstance(entries, list) or len(entries) != 4 or not isinstance(expected, list):
    raise SystemExit("PCR policy entry set differs")
key_bytes = open(os.path.join(os.path.dirname(os.environ["PCR_SIGNATURE"]), "pcrpkey"), "rb").read()
key = serialization.load_pem_public_key(key_bytes)
for entry, policy in zip(entries, expected, strict=True):
    if set(entry) != {"pcrs", "pkfp", "pol", "sig"}:
        raise SystemExit("PCR signature fields differ")
    if entry["pcrs"] != [11] or entry["pcrs"] != policy.get("pcrs"):
        raise SystemExit("PCR selection differs")
    if entry["pol"] != policy.get("pol") or entry["pkfp"] != policy.get("pkfp"):
        raise SystemExit("PCR policy digest differs from the UKI")
    if re.fullmatch(r"[0-9a-f]{64}", entry["pkfp"]) is None:
        raise SystemExit("PCR key fingerprint is malformed")
    try:
        key.verify(
            base64.b64decode(entry["sig"], validate=True),
            bytes.fromhex(entry["pol"]),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
    except (InvalidSignature, ValueError) as exc:
        raise SystemExit("PCR policy signature is invalid") from exc
PY

sbverify --cert "$secure_boot_certificate" "$output/$prefix.efi" >/dev/null \
    || die "UKI Secure Boot signature differs"
esp_listing=$temporary/esp-listing
mdir -b -/ -i "$output/$prefix.esp.raw" :: > "$esp_listing"
if grep -Eiq '(^|/)(auto|System\.map-|config-|vmlinuz-|initrd\.img-)' "$esp_listing"; then
    die "ESP contains auto-enrollment or loose kernel artifacts"
fi
uki_path=$(mdir -b -i "$output/$prefix.esp.raw" ::/EFI/Linux)
test "$(printf '%s\n' "$uki_path" | wc -l)" -eq 1 || die "ESP UKI count differs"
profile_uki_path=$(chroot "$root" /usr/bin/python3 -I -c \
    'import sys; from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_image_profile import nano3_fixture_k230_monotonic_authority_uki_path as path; print(path(sys.argv[1]))' \
    "$roothash")
expected_uki_path="::$profile_uki_path"
test "$uki_path" = "$expected_uki_path" || die "ESP UKI path differs"
mcopy -i "$output/$prefix.esp.raw" "$uki_path" "$temporary/esp-uki.efi"
mcopy -i "$output/$prefix.esp.raw" ::/EFI/BOOT/BOOTX64.EFI "$temporary/bootx64.efi"
mcopy -i "$output/$prefix.esp.raw" ::/EFI/systemd/systemd-bootx64.efi "$temporary/systemd-bootx64.efi"
cmp -s "$temporary/esp-uki.efi" "$output/$prefix.efi" || die "ESP UKI bytes differ"
cmp -s "$temporary/bootx64.efi" "$temporary/systemd-bootx64.efi" \
    || die "ESP bootloader copies differ"
sbverify --cert "$secure_boot_certificate" "$temporary/bootx64.efi" >/dev/null \
    || die "systemd-boot Secure Boot signature differs"

sh "$(dirname "$0")/emit-image-identity.sh" \
    "$output" "$temporary/recomputed-image-identity.json"
cmp -s \
    "$output/$prefix.identity.json" \
    "$temporary/recomputed-image-identity.json" \
    || die "authority image release identity differs"
chroot "$root" /usr/bin/python3 -I -c \
    'import sys; from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_image_release import parse_nano3_fixture_k230_monotonic_authority_image_release_identity as parse; parse(sys.stdin.buffer.read())' \
    < "$output/$prefix.identity.json" \
    || die "authority image release identity failed strict parser"

echo "nano3-authority-image verification: PASS"
