"""Exact installed loader files, rebound mutations, CAS and interruption custody."""
import json
import os
from pathlib import Path
import tempfile
import zlib

import pytest

from dcent_toolbox.core import classic_aml_loader as loader

ROOT = Path(__file__).resolve().parents[3]
TARGETS = tuple(loader.PROFILES)


@pytest.fixture(scope="module")
def held():
    packages = {}
    for target in TARGETS:
        directory = ROOT / "projects/dcentos/output/i02-classic-loader-review-cli-v1/prepared"
        if not directory.exists():
            pytest.skip("retained exact Classic native20 loader package absent from standalone export")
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
    assert report["files"]["classic-entry.bin"] == loader.PROFILES[target]["entry"]
    assert report["candidate"] == {"bytes":37847040,"sha256":"922146965e3dcf2a0e5fed8df65738dc4bd57b2d39d96c5719e93ec48367176d"}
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
    if name in manifest["runtime_data"]["members"]:
        manifest["runtime_data"]["members"][name] = loader.reader.pin(files[name])
    if name == "classic-entry.bin": manifest["compiled_runtime"] = loader.reader.pin(files[name])
    if name == "descriptor.bin": manifest["compiled_descriptor"] = loader.reader.pin(files[name])
    commands=files["LOAD_REVIEW.txt"].decode()[:-1].split(" && ")
    index=loader.NAMES.index(name)
    compared=int.from_bytes(zlib.crc32(files[name]).to_bytes(4,"big"),"little")
    commands[6+index*6]="itest.l *7810200 == "+format(compared,"x")
    files["LOAD_REVIEW.txt"]=(" && ".join(commands)+"\n").encode()
    manifest["command_text"]={"name":"LOAD_REVIEW.txt",**loader.reader.pin(files["LOAD_REVIEW.txt"])}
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


@pytest.mark.parametrize("foreign", ("am3-s19jproa", "am3-s19jproplus", "am3-s19kpro"))
def test_foreign_target_and_nopic_entries_refused(held, foreign):
    target=loader.TARGET
    with pytest.raises(ValueError): loader.inspect_bytes(held[target][1], expected_target=foreign)
    if foreign != "am3-s19kpro":
        files=dict(held[target][1])
        files["classic-entry.bin"]=(ROOT/"projects/dcentos/output"/("i02-nopic-entry-runtime-"+foreign+"-v1")/"nopic-entry.bin").read_bytes()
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
    with tempfile.TemporaryDirectory(prefix="dcent-classic-loader-",dir="/tmp") as temp:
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
