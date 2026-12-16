"""Actual card15/card18 custody without devices or live runtime execution."""
import hashlib
import json
from pathlib import Path
import shutil
import struct

import pytest

from dcent_toolbox.core import c43_native_image as media


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def manifest(path):
    return Path(str(path) + ".manifest.json")


def partition(path, index):
    start, sectors, _ = media.PARTITIONS[index]
    with path.open("rb") as stream:
        stream.seek(start * 512)
        return stream.read(sectors * 512)


def copied(source, directory):
    directory.mkdir()
    destination = directory / "dcentos-sd.img"
    shutil.copyfile(source, destination)
    shutil.copyfile(manifest(source), manifest(destination))
    return destination


def replace_partition(path, index, raw, *, rehash=False):
    start, sectors, _ = media.PARTITIONS[index]
    assert len(raw) == sectors * 512
    with path.open("r+b") as stream:
        stream.seek(start * 512)
        stream.write(raw)
    if rehash:
        value = json.loads(manifest(path).read_text(encoding="utf-8"))
        value["image_sha256"] = sha(path.read_bytes())
        value["artifacts"][("boot.vfat", "rootfs.ext2", "data.ext4")[index]] = {"bytes": len(raw), "sha256": sha(raw)}
        manifest(path).write_text(json.dumps(value), encoding="utf-8")


def replace_root_file(raw, name, contents):
    fs = media.ExtFiles(raw)
    number = fs.find(name)
    inode = fs.inode(number)
    size = struct.unpack_from("<I", inode, 4)[0]
    blocks = (size + 4095) // 4096
    assert 0 < len(contents) <= blocks * 4096 and blocks <= 12
    result = bytearray(raw)
    padded = contents + bytes(blocks * 4096 - len(contents))
    for index in range(blocks):
        block = struct.unpack_from("<I", inode, 40 + 4 * index)[0]
        assert block
        result[block * 4096:(block + 1) * 4096] = padded[index * 4096:(index + 1) * 4096]
    struct.pack_into("<I", result, fs.table * 4096 + (number - 1) * fs.inode_size + 4, len(contents))
    return bytes(result)


@pytest.fixture(scope="module")
def versions():
    root = Path(__file__).resolve().parents[3]
    cards = {}
    for version, dirname in ((15, "c43-checkpoint15-reviewed-v1"), (18, "c43-checkpoint18-reviewed-v2")):
        base = root / "projects/dcentos/output" / dirname
        cards[version] = {target: base / target / "dcentos-sd.img" for target in media.TARGETS}
        if not all(path.is_file() for path in cards[version].values()):
            pytest.skip("held actual reviewed C43 card15/card18 images unavailable in standalone checkout")
    return cards


@pytest.fixture(scope="module")
def populated():
    root = Path(__file__).resolve().parents[3]
    receipt = root / "internal development notes"
    if not receipt.is_file():
        pytest.skip("held regular-file populated data fixture receipt unavailable")
    records = json.loads(receipt.read_text(encoding="utf-8"))["fixtures"]
    result = {}
    for record in records:
        path = root / record["path"]
        if not path.is_file():
            pytest.skip("held populated C43 data fixture unavailable")
        raw = path.read_bytes()
        assert len(raw) == record["bytes"] and sha(raw) == record["sha256"]
        result[record["target"]] = raw
    return result


@pytest.mark.parametrize("target", sorted(media.TARGETS))
@pytest.mark.parametrize("version", [15, 18])
def test_both_actual_versions_keep_exact_runtime_and_startup_authority(versions, target, version):
    result = media.validate_native_c43_image(versions[version][target], target)
    expected = media.REVIEWED_RUNTIME_PINS if version == 15 else media.REVIEWED_RUNTIME_PINS_CHECKPOINT18
    assert result["qualified_full_candidate"] is True and result["startup_profile"] == f"checkpoint{version}"
    assert result["runtime"] == expected and result["complete_root_artifact_reviewed"]
    assert result["physical_qualification"] == "pending" and result["release_authentication_verified"] is False


@pytest.mark.parametrize("target", sorted(media.TARGETS))
@pytest.mark.parametrize("operation", ["prepare", "recovery"])
def test_actual_card18_fresh_preparation_and_recovery_preserve_original_bytes(versions, tmp_path, target, operation):
    source = versions[18][target]
    original = sha(source.read_bytes())
    result = media.prepare_c43_media(source, target, operation=operation, output=tmp_path / "prepared")
    assert result["qualified_full_candidate"] and result["startup_profile"] == "checkpoint18"
    assert sha(Path(result["output_image"]).read_bytes()) == original
    assert manifest(Path(result["output_image"])).read_bytes() == manifest(source).read_bytes()
    assert sha(source.read_bytes()) == original


@pytest.mark.parametrize("target", sorted(media.TARGETS))
@pytest.mark.parametrize("previous_version", [15, 18])
def test_actual_update_to_card18_keeps_all_prior_populated_data_bytes(versions, populated, tmp_path, target, previous_version):
    current = copied(versions[previous_version][target], tmp_path / "current")
    original_manifest = manifest(current).read_bytes()
    data = populated[target]
    replace_partition(current, 2, data)
    current_sha = sha(current.read_bytes())
    candidate = versions[18][target]
    result = media.prepare_c43_media(candidate, target, operation="update", current_image=current,
                                     output=tmp_path / "updated")
    updated = Path(result["output_image"])
    assert result["qualified_full_candidate"] and result["data_preserved_byte_exact"] is True
    assert result["startup_profile"] == "checkpoint18"
    assert partition(updated, 2) == data
    assert all(partition(updated, index) == partition(candidate, index) for index in (0, 1))
    assert sha(current.read_bytes()) == current_sha and manifest(current).read_bytes() == original_manifest
    verified = media.validate_native_c43_image(updated, target, current_snapshot=True)
    assert verified["qualified_full_candidate"] and verified["startup_profile"] == "checkpoint18"
    supervisor = media.ExtFiles(partition(updated, 1)).read("etc/init.d/S82dcentrald")
    assert b'DAEMON="/data/dcentrald"' not in supervisor
    assert b'DAEMON="/usr/local/bin/dcentrald"' in supervisor


def test_removing_card18_root_authority_does_not_erase_card15_recovery(versions, monkeypatch, tmp_path):
    monkeypatch.setattr(media, "REVIEWED_ROOT_PINS", {target: (rows[0],) for target, rows in media.REVIEWED_ROOT_PINS.items()})
    target = "am1-s9se"
    assert media.validate_native_c43_image(versions[15][target], target)["qualified_full_candidate"]
    assert not media.validate_native_c43_image(versions[18][target], target)["qualified_full_candidate"]
    with pytest.raises(ValueError, match="reviewed current native"):
        media.prepare_c43_media(versions[18][target], target, output=tmp_path / "refused")
    assert not (tmp_path / "refused").exists()


@pytest.mark.parametrize("name", ["etc/init.d/S12fpga_identity", "etc/init.d/S82dcentrald"])
def test_rehashed_card_cannot_mix_individually_approved_startup_versions(versions, tmp_path, name):
    target = "am1-s9se"
    image = copied(versions[18][target], tmp_path / "mixed")
    old = media.ExtFiles(partition(versions[15][target], 1)).read(name)
    replace_partition(image, 1, replace_root_file(partition(image, 1), name, old), rehash=True)
    with pytest.raises(ValueError, match="startup source differs"):
        media.validate_native_c43_image(image, target)


def test_complete_old_startup_with_new_runtime_and_rehashed_manifest_is_not_an_approved_root(versions, tmp_path):
    target = "am1-s9se"
    image = copied(versions[18][target], tmp_path / "mixed")
    old = media.ExtFiles(partition(versions[15][target], 1))
    raw = partition(image, 1)
    for name in ("etc/init.d/S12fpga_identity", "etc/init.d/S82dcentrald"):
        raw = replace_root_file(raw, name, old.read(name))
    replace_partition(image, 1, raw, rehash=True)
    result = media.validate_native_c43_image(image, target)
    assert result["startup_profile"] == "checkpoint15"
    assert not result["current_native_runtime_reviewed"] and not result["qualified_full_candidate"]
    with pytest.raises(ValueError, match="reviewed current native"):
        media.prepare_c43_media(image, target, output=tmp_path / "refused")
    assert not (tmp_path / "refused").exists()
