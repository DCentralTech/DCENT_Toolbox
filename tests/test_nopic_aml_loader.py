"""Exact installed loader files, rebound mutations, CAS and interruption custody."""
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

import pytest

from dcent_toolbox.core import nopic_aml_loader as loader

ROOT = Path(__file__).resolve().parents[3]
TARGETS = tuple(loader.PROFILES)


@pytest.fixture(scope="module")
def held():
    packages = {}
    for target in TARGETS:
        directory = ROOT / "projects/dcentos/output/i02-nopic-loader-package-validation-v1" / target
        if not directory.exists():
            pytest.skip("retained exact NoPIC loader package absent from standalone export")
        packages[target] = (directory, {name:(directory/name).read_bytes() for name in loader.FILES})
    return packages


def write(directory, files):
    directory.mkdir()
    for name, raw in files.items():
        (directory/name).write_bytes(raw)
    return directory


def variant(files):
    files = dict(files)
    files["LOADER_REVIEW.json"] = json.dumps(json.loads(files["LOADER_REVIEW.json"]), indent=2).encode()+b"\n"
    return files


@pytest.mark.parametrize("target", TARGETS)
def test_actual_target_and_complete_identity(held, target):
    directory, files = held[target]
    report = loader.inspect_package(directory, expected_target=target)
    assert report == loader.inspect_bytes(files, expected_target=target)
    assert report["files"]["nopic-entry.bin"] == loader.PROFILES[target]["entry"]
    assert report["boot_source_archive"] == loader.BOOT_SOURCES[target]
    assert report["package"]["bytes"] == sum(map(len, files.values()))
    alternate = loader.inspect_bytes(variant(files), expected_target=target)
    assert report["package"]["sha256"] != alternate["package"]["sha256"]
    assert report["members"] == alternate["members"]
    assert all(report[key] == value for key, value in loader.BOUNDARIES.items())


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("name", loader.NAMES)
def test_payload_substitution_with_all_self_reported_hashes_rebound(held, target, name):
    files = dict(held[target][1])
    files[name] = files[name][:-1]+bytes([files[name][-1]^1])
    manifest = json.loads(files["LOADER_REVIEW.json"])
    manifest["members"][name] = loader.reader.pin(files[name])
    if name in manifest["runtime_data"]["files"]:
        manifest["runtime_data"]["files"][name] = loader.reader.pin(files[name])
    if name == "nopic-entry.bin": manifest["compiled_runtime"] = loader.reader.pin(files[name])
    if name == "descriptor.bin": manifest["compiled_descriptor"] = loader.reader.pin(files[name])
    files["LOADER_REVIEW.json"] = loader.reader.canonical(manifest)
    with pytest.raises(ValueError):
        loader.inspect_bytes(files, expected_target=target)


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("position", (0,1,2,3,4,5,6,31))
def test_rehashed_command_change(held, target, position):
    files = dict(held[target][1])
    command = files["LOAD_REVIEW.txt"].decode()[:-1].split(" && ")
    command[position] += " extra"
    files["LOAD_REVIEW.txt"] = (" && ".join(command)+"\n").encode()
    manifest = json.loads(files["LOADER_REVIEW.json"])
    manifest["command_text"] = {"name":"LOAD_REVIEW.txt", **loader.reader.pin(files["LOAD_REVIEW.txt"])}
    files["LOADER_REVIEW.json"] = loader.reader.canonical(manifest)
    with pytest.raises(ValueError):
        loader.inspect_bytes(files, expected_target=target)


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("field,value", (("board_target","am3-s19kpro"),("signature",{}),
                                         ("install_admission",True),("outer_contracts",[]),("extra",False)))
def test_metadata_does_not_create_authority(held, target, field, value):
    files = dict(held[target][1])
    manifest = json.loads(files["LOADER_REVIEW.json"])
    manifest[field] = value
    files["LOADER_REVIEW.json"] = loader.reader.canonical(manifest)
    with pytest.raises(ValueError):
        loader.inspect_bytes(files, expected_target=target)


@pytest.mark.parametrize("target", TARGETS)
def test_cross_target_and_classic_entry_refused(held, target):
    foreign = TARGETS[1-TARGETS.index(target)]
    with pytest.raises(ValueError): loader.inspect_bytes(held[target][1], expected_target=foreign)
    files = dict(held[target][1])
    files["nopic-entry.bin"] = (ROOT/"projects/dcentos/output/i02-classic-entry-runtime-v2/classic-entry.bin").read_bytes()
    with pytest.raises(ValueError): loader.inspect_bytes(files, expected_target=target)


@pytest.mark.parametrize("target", TARGETS)
def test_actual_host_update_and_exact_recovery(held, tmp_path, target):
    source, files = held[target]
    old_files = variant(files)
    old = write(tmp_path/"old", old_files)
    digest = loader.inspect_package(old,expected_target=target)["package"]["sha256"]
    transaction = tmp_path/"update"
    report = loader.prepare_host(source,transaction,expected_target=target,original=old,expected_original_sha256=digest)
    assert report["transaction"]["candidate"] != report["transaction"]["original"]
    assert loader.inspect_transaction(transaction,expected_target=target)["transaction"] == report["transaction"]
    output = tmp_path/"recovered"
    restored = loader.recover_host(transaction,output,expected_target=target,expected_original_sha256=digest)
    assert restored["package"]["sha256"] == digest
    assert {name:(output/name).read_bytes() for name in loader.FILES} == old_files
    assert {name:(old/name).read_bytes() for name in loader.FILES} == old_files
    assert {name:(source/name).read_bytes() for name in loader.FILES} == files
    with pytest.raises(ValueError): loader.recover_host(transaction,output,expected_target=target)
    with pytest.raises(ValueError): loader.recover_host(transaction,tmp_path/"wrong",expected_target=target,expected_original_sha256="0"*64)
    assert not (tmp_path/"wrong").exists()
    with pytest.raises(ValueError):
        loader.prepare_host(source,tmp_path/"badcas",expected_target=target,original=old,expected_original_sha256="0"*64)
    assert not (tmp_path/"badcas").exists()


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("stop", ("original_preserved","candidate_written","files_verified","commit_written"))
def test_interrupted_transaction_remains_uncommitted_or_inspectable(held,tmp_path,target,stop):
    source = held[target][0]
    digest = loader.inspect_package(source,expected_target=target)["package"]["sha256"]
    output = tmp_path/"interrupted"
    def fault(at):
        if at == stop: raise OSError("simulated interruption")
    with pytest.raises(OSError):
        loader.prepare_host(source,output,expected_target=target,original=source,expected_original_sha256=digest,fault=fault)
    if stop == "commit_written":
        assert loader.inspect_transaction(output,expected_target=target)["transaction"]["original"]["sha256"] == digest
    else:
        with pytest.raises(ValueError): loader.inspect_transaction(output,expected_target=target)
    assert loader.inspect_package(source,expected_target=target)["package"]["sha256"] == digest


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("where", ("candidate", "original", "commit", "source", "original_input"))
def test_late_mutation_refused(held,tmp_path,target,where):
    source = write(tmp_path/"source",held[target][1])
    original = write(tmp_path/"original-input",held[target][1]) if where == "original_input" else held[target][0]
    digest = loader.inspect_package(original,expected_target=target)["package"]["sha256"]
    output = tmp_path/"late"
    def fault(at):
        if at != "commit_written": return
        if where == "commit": path=output/"COMMITTED.json"
        elif where == "source": path=source/"LOADER_REVIEW.json"
        elif where == "original_input": path=original/"LOADER_REVIEW.json"
        else: path=output/where/"LOADER_REVIEW.json"
        # Valid JSON serialization change exercises exact snapshot custody.
        path.write_bytes(path.read_bytes()+b" ")
    with pytest.raises(ValueError):
        loader.prepare_host(source,output,expected_target=target,original=original,expected_original_sha256=digest,fault=fault)


@pytest.mark.parametrize("target", TARGETS)
def test_prepare_without_original_and_nested_destination(held,tmp_path,target):
    source = held[target][0]
    output = tmp_path/"prepare"
    report = loader.prepare_host(source,output,expected_target=target)
    assert report["transaction"]["operation"] == "prepare-host"
    with pytest.raises(ValueError): loader.recover_host(output,tmp_path/"no-original",expected_target=target)
    with pytest.raises(ValueError): loader.prepare_host(source,source/"nested-new",expected_target=target)
    assert not (source/"nested-new").exists()


def test_fifo_refused_before_reading():
    if not hasattr(os,"mkfifo"): pytest.skip("FIFO unavailable on this host")
    # Repository conftest overrides tmp_path onto /mnt/c; choose real Linux tmp.
    with tempfile.TemporaryDirectory(prefix="dcent-nopic-loader-",dir="/tmp") as temp:
        directory=Path(temp)
        for name in loader.FILES:
            if name != "Image": (directory/name).write_bytes(b"x")
        os.mkfifo(directory/"Image")
        with pytest.raises(ValueError,match="regular"): loader.inspect_package(directory,expected_target=TARGETS[0])


def test_hardlink_refused(tmp_path):
    directory=tmp_path/"package"
    directory.mkdir()
    for name in loader.FILES:
        if name != "Image": (directory/name).write_bytes(b"x")
    original=tmp_path/"unrelated"
    original.write_bytes(b"x")
    os.link(original,directory/"Image")
    with pytest.raises(ValueError,match="regular"): loader.inspect_package(directory,expected_target=TARGETS[0])


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("where", ("output", "source_commit", "source_original"))
def test_recovery_late_changes_are_refused(held,tmp_path,target,where):
    source=held[target][0]
    digest=loader.inspect_package(source,expected_target=target)["package"]["sha256"]
    transaction=tmp_path/"transaction"
    loader.prepare_host(source,transaction,expected_target=target,original=source,expected_original_sha256=digest)
    output=tmp_path/"recovery"
    def fault(at):
        if at != "recovery_verified": return
        path=(output/"LOADER_REVIEW.json" if where == "output" else
              transaction/"COMMITTED.json" if where == "source_commit" else transaction/"original/LOADER_REVIEW.json")
        path.write_bytes(path.read_bytes()+b" ")
    with pytest.raises(ValueError):
        loader.recover_host(transaction,output,expected_target=target,fault=fault)


@pytest.mark.parametrize("name", loader.FILES)
def test_missing_members_refused(held,name):
    files=dict(held[TARGETS[0]][1])
    del files[name]
    with pytest.raises(ValueError): loader.inspect_bytes(files,expected_target=TARGETS[0])


def test_dropped_output_write_is_detected(held,tmp_path,monkeypatch):
    target=TARGETS[0]
    source=held[target][0]
    output=tmp_path/"dropped"
    original_write=loader.reader._write_new
    def drop(path, raw):
        if Path(path).name != "initrd.gz": original_write(path,raw)
    monkeypatch.setattr(loader.reader,"_write_new",drop)
    with pytest.raises(ValueError): loader.prepare_host(source,output,expected_target=target)
    assert not (output/"COMMITTED.json").exists()


def test_symlink_input_refused(tmp_path):
    directory=tmp_path/"symlink-package"
    directory.mkdir()
    for name in loader.FILES:
        if name != "Image": (directory/name).write_bytes(b"x")
    original=tmp_path/"unrelated-symlink-source"
    original.write_bytes(b"x")
    try: (directory/"Image").symlink_to(original)
    except OSError: pytest.skip("host does not permit creating symlinks")
    with pytest.raises(ValueError,match="symlink"): loader.inspect_package(directory,expected_target=TARGETS[0])


@pytest.fixture(scope="module", params=TARGETS)
def review_volume(request, held, tmp_path_factory):
    if not all(shutil.which(tool) for tool in ("mkfs.fat", "mcopy")):
        pytest.skip("standard host FAT32 fixture tools unavailable")
    target = request.param
    directory, files = held[target]
    media = tmp_path_factory.mktemp(target) / "review.fat"
    with media.open("xb") as disk:
        disk.truncate(loader.REVIEW_FAT_BYTES)
    subprocess.run(["mkfs.fat", "-F", "32", "-s", "1", "-n", "NOPICREVIEW", media],
                   check=True, capture_output=True)
    subprocess.run(["mcopy", "-i", media, *(directory / name for name in loader.FILES), "::/"],
                   check=True, capture_output=True)
    return target, media, loader.package_identity(files, target)["sha256"]


def _mbr_review_copy(volume, output, *, extra_partition=False, truncated=False):
    offset = 1024**2
    mbr = bytearray(512)
    struct.pack_into("<B3xB3xII", mbr, 446, 0, 0x0C, offset // 512, loader.REVIEW_FAT_BYTES // 512)
    if extra_partition:
        struct.pack_into("<B3xB3xII", mbr, 462, 0, 0x0C, 1, 1)
    mbr[510:512] = b"\x55\xaa"
    with output.open("xb") as disk:
        disk.write(mbr)
        disk.seek(offset)
        if not truncated:
            with volume.open("rb") as source:
                shutil.copyfileobj(source, disk)
        else:
            disk.write(b"short image")
    return offset


def test_readback_exact_loader_media_matches_directory_custody(review_volume, tmp_path_factory):
    target, volume, pin = review_volume
    wrapped = tmp_path_factory.mktemp(target) / "review.img"
    offset = _mbr_review_copy(volume, wrapped)
    for path, layout, start in ((volume, "flat_fat32", 0), (wrapped, "mbr_partition_1", offset)):
        report = loader.inspect_media(path, expected_target=target, expected_package_sha256=pin)
        assert report["status"] == "local_nopic_loader_media_readback_verified"
        assert report["layout"] == layout and report["fat_offset_bytes"] == start
        assert report["package"]["sha256"] == pin and report["package_pin_verified"] is True
        assert report["board_target"] == target and report["device_contact"] == "none"
        assert report["physical_entry_authorized"] is False and report["persistent_install_authorized"] is False


def test_readback_requires_exact_board_and_saved_package_pin(review_volume):
    target, volume, pin = review_volume
    sibling = next(profile for profile in TARGETS if profile != target)
    with pytest.raises(ValueError, match="loader identity differs"):
        loader.inspect_media(volume, expected_target=sibling, expected_package_sha256=pin)
    with pytest.raises(ValueError, match="differs from the supplied pin"):
        loader.inspect_media(volume, expected_target=target, expected_package_sha256="0" * 64)


def test_readback_rejects_extra_or_truncated_mbr_geometry(review_volume, tmp_path_factory):
    target, volume, pin = review_volume
    directory = tmp_path_factory.mktemp(target)
    clipped, multiple = directory / "clipped.img", directory / "multiple.img"
    _mbr_review_copy(volume, clipped, truncated=True)
    _mbr_review_copy(volume, multiple, extra_partition=True, truncated=True)
    with pytest.raises(ValueError, match="overruns the image"):
        loader.inspect_media(clipped, expected_target=target, expected_package_sha256=pin)
    with pytest.raises(ValueError, match="one bounded FAT32 review partition"):
        loader.inspect_media(multiple, expected_target=target, expected_package_sha256=pin)


def test_readback_rejects_conflicting_fat_allocations(review_volume, tmp_path_factory):
    target, volume, pin = review_volume
    damaged = tmp_path_factory.mktemp(target) / "damaged.fat"
    shutil.copyfile(volume, damaged)
    with damaged.open("r+b") as disk:
        boot = disk.read(512)
        reserved = struct.unpack_from("<H", boot, 14)[0]
        fat_sectors = struct.unpack_from("<I", boot, 36)[0]
        offset = 512 * (reserved + fat_sectors)
        disk.seek(offset)
        byte = disk.read(1)
        disk.seek(offset)
        disk.write(bytes([byte[0] ^ 1]))
    with pytest.raises(ValueError, match="FAT32 copies disagree"):
        loader.inspect_media(damaged, expected_target=target, expected_package_sha256=pin)
