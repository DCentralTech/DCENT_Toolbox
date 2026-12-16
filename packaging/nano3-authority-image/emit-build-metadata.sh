#!/bin/sh
set -eu

if [ "$#" -ne 9 ]; then
    echo "usage: $0 OUTPUT SOURCE_ROOT SOURCE_COMMIT SOURCE_MODE TOOLCHAIN_IMAGE_ID SECURE_BOOT_CERT PCR_CERT DEVELOPMENT" >&2
    exit 2
fi

output=$1
source_root=$2
source_commit=$3
source_mode=$4
toolchain_image_id=$5
secure_boot_certificate=$6
pcr_certificate=$7
development=$8
metadata_name=$9

test -d "$output"
test -d "$source_root/packaging/nano3-authority-image"
test -d "$source_root/src/dcent_toolbox"
test -f "$secure_boot_certificate"
test -f "$pcr_certificate"
case "$development" in
    true|false) ;;
    *) echo "development must be true or false" >&2; exit 2 ;;
esac

SOURCE_ROOT="$source_root" \
SOURCE_COMMIT="$source_commit" \
SOURCE_MODE="$source_mode" \
TOOLCHAIN_IMAGE_ID="$toolchain_image_id" \
SECURE_BOOT_CERTIFICATE="$secure_boot_certificate" \
PCR_CERTIFICATE="$pcr_certificate" \
DEVELOPMENT="$development" \
python3 - "$output/$metadata_name" <<'PY'
import hashlib
import json
import os
import os.path
import pathlib
import stat
import sys


def sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


source = pathlib.Path(os.environ["SOURCE_ROOT"])
included_roots = (
    source / "packaging" / "nano3-authority-image",
    source / "src" / "dcent_toolbox",
)
manifest = []
for included_root in included_roots:
    paths = []
    for directory, directories, filenames in os.walk(included_root):
        directories[:] = sorted(
            item
            for item in directories
            if item not in {".build", "__pycache__", "mkosi.tools"}
            and not item.startswith("mkosi.output")
        )
        paths.extend(pathlib.Path(directory) / item for item in sorted(filenames))
    for path in sorted(paths):
        relative = path.relative_to(source).as_posix()
        if path.is_file() and not path.is_symlink():
            manifest.append(
                {
                    "mode": format(stat.S_IMODE(path.stat().st_mode), "04o"),
                    "path": relative,
                    "sha256": sha256(path),
                }
            )
manifest_bytes = json.dumps(
    manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True
).encode("ascii")
document = {
    "development": os.environ["DEVELOPMENT"] == "true",
    "image_id": "dcent-nano3-authority",
    "image_version": "0.1.0",
    "mkosi_commit": "84af20892b61c8e177e391f997ded8b4cb5514f2",
    "pcr_certificate_sha256": sha256(pathlib.Path(os.environ["PCR_CERTIFICATE"])),
    "schema": "dcent.nano3.authority-image-build.v1",
    "source_commit": os.environ["SOURCE_COMMIT"],
    "source_date_epoch": 1787461200,
    "source_mode": os.environ["SOURCE_MODE"],
    "source_tree_manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
    "target_snapshot": "20260823T000000Z",
    "toolchain_image_id": os.environ["TOOLCHAIN_IMAGE_ID"],
    "tools_tree_snapshot": "20260615T000000Z",
    "ubuntu_toolchain_snapshot": "20260823T000000Z",
    "secure_boot_certificate_sha256": sha256(
        pathlib.Path(os.environ["SECURE_BOOT_CERTIFICATE"])
    ),
}
payload = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
pathlib.Path(sys.argv[1]).write_bytes(payload.encode("ascii") + b"\n")
PY
chmod 0444 "$output/$metadata_name"
