"""Real offline full-p3 factory, host-file publication, reload, and package CLI.

Fixtures are original synthetic GNU newc/gzip/CIMG bytes at registered p3 size;
no miner, held firmware, socket, transport, SDK or framework substitute.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os

import pytest

from dcent_toolbox.cli.commands import package
from dcent_toolbox.core import cv1835_emmc_install_transaction as tx
from dcent_toolbox.core import cv_overlay_package as overlay
from tests.test_cv_minerfs_cimg_adapter import _cpio_root, _stock_component


def _route():
    from dcent_toolbox.core import cv_minerfs_startup_artifact
    return cv_minerfs_startup_artifact


def _sha(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture(scope="module")
def source(tmp_path_factory):
    root = tmp_path_factory.mktemp("cv-full-p3")
    archive = _cpio_root(root)
    capacity = tx.window_by_name("minerfs").size_bytes
    for name in ("factory-root.cpio", "factory-root-extra.cpio"):
        stream = io.BytesIO()
        with gzip.GzipFile(filename=name, fileobj=stream, mode="wb", mtime=1700000000) as handle:
            handle.write(archive)
        first = stream.getvalue()
        original = first + b"\xff" * (capacity - len(first))
        startup = overlay.build_cv_minerfs_startup_payload(original, capacity_bytes=capacity)
        if len(startup.image) % tx.SECTOR:
            break
    assert len(startup.image) % tx.SECTOR
    before = root / "captured-p3.bin"
    before.write_bytes(original)
    component = _stock_component(first + b"\xff" * 257)
    cimg = root / "stock-minerfs.cimg"
    cimg.write_bytes(component)
    return dict(root=root, archive=archive, capacity=capacity, first=first,
                original=original, digest=_sha(original), startup=startup,
                before=before, cimg=cimg, component=component)


def _build_args(source, **changes):
    result = dict(original_minerfs=source["original"], original_minerfs_sha256=source["digest"],
                  admitted_capacity_bytes=source["capacity"], model_key="s19jpro",
                  board_target=overlay.BOARD_TARGET_CV, subtype="CVCtrl_BHB42XXX",
                  expected_dcent_fingerprint="synthetic-dcent-runtime-fingerprint")
    result.update(changes)
    return result


def _file_args(source, **changes):
    result = _build_args(source)
    del result["original_minerfs"]
    result["before_image"] = source["before"]
    result.update(changes)
    return result


def _load_args(source, **changes):
    result = dict(before_image=source["before"], original_minerfs_sha256=source["digest"],
                  admitted_capacity_bytes=source["capacity"])
    result.update(changes)
    return result


def _parse(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", dest="output_format", action="store_const", const="json")
    package.register(parser.add_subparsers(dest="command", required=True))
    return parser.parse_args(["--json", "package", "cv-minerfs-startup"] + argv)


def _common_argv(source):
    return ["--before-image", str(source["before"]), "--expected-before-sha256", source["digest"],
            "--capacity-bytes", str(source["capacity"])]


def _prepare_argv(source, output):
    return ["prepare"] + _common_argv(source) + [
        "--output", str(output), "--model-key", "s19jpro", "--board-target", overlay.BOARD_TARGET_CV,
        "--subtype", "CVCtrl_BHB42XXX", "--expected-dcent-fingerprint", "synthetic-dcent-runtime-fingerprint"]


def test_existing_strict_raw_bridge_still_rejects_the_enriched_cimg_manifest(source):
    component = overlay.build_cv_minerfs_startup_payload_from_cimg(
        source["component"], capacity_bytes=source["capacity"])
    assert component.image == source["startup"].image
    assert component.manifest != source["startup"].manifest
    with pytest.raises(tx.CvEmmcTransactionError, match="source/capacity/target"):
        tx.build_cv_minerfs_startup_install_artifact(component, **_build_args(source))


def test_factory_without_component_is_exact_existing_raw_bridge(source):
    artifact, binding = _route().build_cv_minerfs_artifact(**_build_args(source))
    expected, receipt = tx.build_cv_minerfs_startup_install_artifact(source["startup"], **_build_args(source))
    assert artifact.verified() is artifact
    assert artifact.manifest() == expected.manifest()
    assert artifact.manifest_sha256 == expected.manifest_sha256
    assert artifact.payloads == expected.payloads
    assert binding["raw_bridge"] == receipt
    assert binding["stock_cimg_corroboration"] is None


def test_cimg_corrobates_first_member_without_replacing_the_full_before_image(source):
    artifact, binding = _route().build_cv_minerfs_artifact(
        **_build_args(source), stock_cimg=source["component"])
    assert artifact.payloads["minerfs"].startswith(source["first"])
    assert binding["raw_bridge"]["source_minerfs_sha256"] == source["digest"]
    assert binding["raw_bridge"]["source_minerfs_bytes"] == source["capacity"]
    corroboration = binding["stock_cimg_corroboration"]
    assert corroboration["source_container"]["sha256"] == _sha(source["component"])
    assert corroboration["source_container"]["raw_payload_sha256"] != source["digest"]
    assert corroboration["first_member_matches_before_image_exactly"] is True
    assert corroboration["component_used_as_before_image"] is False
    assert corroboration["source_container"]["authenticated"] is False
    for key in ("authorizes_execution", "authorizes_native_installation", "device_write_performed"):
        assert binding[key] is False
    assert binding["device_contact"] == binding["network_contact"] == "none"


def test_same_decoded_archive_with_different_gzip_header_is_not_exact_source(source):
    alternate = gzip.compress(source["archive"], mtime=0)
    assert gzip.decompress(alternate) == gzip.decompress(source["first"])
    assert alternate != source["first"]
    with pytest.raises(_route().CvMinerfsArtifactError, match="first gzip member differs"):
        _route().build_cv_minerfs_artifact(**_build_args(source), stock_cimg=_stock_component(alternate))


def test_component_crc_is_checked_before_corrobation(source):
    bad = bytearray(source["component"])
    bad[76] ^= 1
    with pytest.raises(_route().CvMinerfsArtifactError, match="CIMG"):
        _route().build_cv_minerfs_artifact(**_build_args(source), stock_cimg=bytes(bad))


@pytest.mark.parametrize("changes", [
    {"admitted_capacity_bytes": True}, {"admitted_capacity_bytes": 1024 * 1024},
    {"original_minerfs_sha256": "0" * 64}, {"original_minerfs_sha256": "F" * 64},
])
def test_factory_keeps_registered_capacity_and_exact_full_source_hash(source, changes):
    with pytest.raises(_route().CvMinerfsArtifactError):
        _route().build_cv_minerfs_artifact(**_build_args(source, **changes))


def test_component_payload_is_never_accepted_as_full_p3_before_image(source):
    partial = source["component"][128:]
    with pytest.raises(_route().CvMinerfsArtifactError, match="complete"):
        _route().build_cv_minerfs_artifact(**_build_args(
            source, original_minerfs=partial, original_minerfs_sha256=_sha(partial)))


def test_partition_tail_replacement_requires_explicit_intent_and_preserves_first_member(source):
    extension = gzip.compress(b"old nonpadding extension", mtime=0)
    prefix = source["first"] + extension
    changed = prefix + b"\xff" * (source["capacity"] - len(prefix))
    args = _build_args(source, original_minerfs=changed, original_minerfs_sha256=_sha(changed))
    with pytest.raises(_route().CvMinerfsArtifactError, match="explicit"):
        _route().build_cv_minerfs_artifact(**args)
    artifact, binding = _route().build_cv_minerfs_artifact(**args, replace_existing_tail=True)
    assert artifact.payloads["minerfs"].startswith(source["first"])
    assert binding["raw_bridge"]["startup_manifest"]["nonpadding_suffix_replaced_explicitly"] is True


def test_component_tail_also_requires_explicit_intent(source):
    component = _stock_component(source["first"] + gzip.compress(b"old component extension", mtime=0))
    with pytest.raises(_route().CvMinerfsArtifactError, match="explicit"):
        _route().build_cv_minerfs_artifact(**_build_args(source), stock_cimg=component)
    _, binding = _route().build_cv_minerfs_artifact(
        **_build_args(source), stock_cimg=component, replace_existing_tail=True)
    assert binding["replace_existing_tail_requested"] is True
    assert binding["raw_bridge"]["startup_manifest"]["nonpadding_suffix_replaced_explicitly"] is False


@pytest.mark.parametrize("with_component", [False, True])
def test_real_package_argparse_prepare_inspect_and_verified_artifact_roundtrip(source, tmp_path, capsys, with_component):
    output = tmp_path / "prepared"
    extra = ["--stock-cimg", str(source["cimg"])] if with_component else []
    args = _parse(_prepare_argv(source, output) + extra)
    assert args.func(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["operation"] == "prepare" and result["state"] == "offline-artifact-verified"
    artifact, binding = _route().load_cv_minerfs_artifact(
        output, **_load_args(source, stock_cimg=source["cimg"] if with_component else None))
    assert artifact.verified() is artifact
    assert set(artifact.payloads) == {"minerfs"}
    expected, receipt = tx.build_cv_minerfs_startup_install_artifact(source["startup"], **_build_args(source))
    assert artifact.manifest() == expected.manifest()
    assert artifact.manifest_sha256 == result["manifest_sha256"] == expected.manifest_sha256
    payload = (output / "minerfs.bin").read_bytes()
    count = (-len(source["startup"].image)) % tx.SECTOR
    assert 0 < count < tx.SECTOR
    assert payload == source["startup"].image + b"\xff" * count
    assert payload == expected.payloads["minerfs"]
    assert binding["raw_bridge"] == receipt
    args = _parse(["inspect", str(output)] + _common_argv(source) + extra)
    assert args.func(args) == 0
    inspected = json.loads(capsys.readouterr().out)
    assert inspected["operation"] == "inspect"
    assert inspected["manifest"] == result["manifest"]
    assert inspected["binding"] == result["binding"]


@pytest.mark.parametrize("flag,value", [("--expected-before-sha256", "0" * 64), ("--capacity-bytes", "1048576")])
def test_real_cli_hash_or_capacity_mismatch_publishes_nothing(source, tmp_path, capsys, flag, value):
    output = tmp_path / "must-not-exist"
    argv = _prepare_argv(source, output)
    argv[argv.index(flag) + 1] = value
    args = _parse(argv)
    assert args.func(args) == 2
    assert not output.exists()
    assert json.loads(capsys.readouterr().out)["state"] == "offline-artifact-refused"


def test_real_cli_output_conflict_preserves_existing_files(source, tmp_path, capsys):
    output = tmp_path / "existing"
    output.mkdir()
    sentinel = output / "minerfs.bin"
    sentinel.write_bytes(b"existing operator artifact")
    args = _parse(_prepare_argv(source, output))
    assert args.func(args) == 2
    assert sentinel.read_bytes() == b"existing operator artifact"
    assert sorted(p.name for p in output.iterdir()) == ["minerfs.bin"]
    assert "already exists" in json.loads(capsys.readouterr().out)["error"]


@pytest.mark.parametrize("filename", ["minerfs.bin", "artifact.json", "startup-binding.json"])
def test_load_reproduces_bytes_and_rejects_tampered_host_artifacts(source, tmp_path, filename):
    output = tmp_path / "prepared"
    _route().prepare_cv_minerfs_artifact(**_file_args(source), output_dir=output)
    target = output / filename
    if filename == "minerfs.bin":
        data = bytearray(target.read_bytes())
        data[-1] ^= 1
        target.write_bytes(data)
    else:
        data = json.loads(target.read_bytes())
        if filename == "artifact.json":
            data["manifest_sha256"] = "0" * 64
        else:
            data["authorizes_native_installation"] = True
        target.write_text(json.dumps(data))
    with pytest.raises(_route().CvMinerfsArtifactError):
        _route().load_cv_minerfs_artifact(output, **_load_args(source))


def test_load_requires_the_original_full_before_image_even_when_changed_padding_keeps_output_equal(source, tmp_path):
    output = tmp_path / "prepared"
    _route().prepare_cv_minerfs_artifact(**_file_args(source), output_dir=output)
    changed = source["original"][:-1] + b"\0"
    before = tmp_path / "different-p3.bin"
    before.write_bytes(changed)
    assert overlay.build_cv_minerfs_startup_payload(changed, capacity_bytes=source["capacity"]).image == source["startup"].image
    with pytest.raises(_route().CvMinerfsArtifactError, match="binding receipt"):
        _route().load_cv_minerfs_artifact(output, **_load_args(
            source, before_image=before, original_minerfs_sha256=_sha(changed)))


def test_load_cannot_silently_drop_the_saved_cimg_identity(source, tmp_path):
    output = tmp_path / "prepared"
    _route().prepare_cv_minerfs_artifact(**_file_args(source, stock_cimg=source["cimg"]), output_dir=output)
    with pytest.raises(_route().CvMinerfsArtifactError, match="binding receipt"):
        _route().load_cv_minerfs_artifact(output, **_load_args(source))


def test_real_cli_refuses_partial_publication_missing_completion_receipt(source, tmp_path, capsys):
    output = tmp_path / "prepared"
    _route().prepare_cv_minerfs_artifact(**_file_args(source), output_dir=output)
    (output / "startup-binding.json").unlink()
    args = _parse(["inspect", str(output)] + _common_argv(source))
    assert args.func(args) == 2
    assert json.loads(capsys.readouterr().out)["state"] == "offline-artifact-refused"


@pytest.mark.parametrize("kind", ["symlink", "directory", "oversize"])
def test_bounded_source_reader_refuses_nonregular_links_and_oversized_inputs(tmp_path, kind):
    path = tmp_path / "input"
    if kind == "symlink":
        target = tmp_path / "real"
        target.write_bytes(b"abcd")
        path.symlink_to(target)
    elif kind == "directory":
        path.mkdir()
    else:
        path.write_bytes(b"abcde")
    with pytest.raises(_route().CvMinerfsArtifactError, match="bounded regular"):
        _route()._read_regular_file(path, limit=4)


def test_bounded_source_reader_detects_real_file_change_during_read(tmp_path, monkeypatch):
    path = tmp_path / "changing.bin"
    path.write_bytes(b"abcd")
    original_read = os.read
    changed = False
    def read_then_change(descriptor, count):
        nonlocal changed
        result = original_read(descriptor, count)
        if result and not changed:
            changed = True
            path.write_bytes(b"abce")
            current = path.stat()
            os.utime(path, ns=(current.st_atime_ns, current.st_mtime_ns + 1000000000))
        return result
    monkeypatch.setattr(os, "read", read_then_change)
    with pytest.raises(_route().CvMinerfsArtifactError, match="changed while reading"):
        _route()._read_regular_file(path, limit=4, exact=4)
    assert changed


def test_real_cli_conflicting_partition_tail_requires_explicit_flag_on_prepare_and_inspect(source, tmp_path, capsys):
    prefix = source["first"] + gzip.compress(b"existing CLI fixture extension", mtime=0)
    changed = prefix + b"\xff" * (source["capacity"] - len(prefix))
    before = tmp_path / "tail-p3.bin"
    before.write_bytes(changed)
    chosen = dict(source, before=before, digest=_sha(changed))
    output = tmp_path / "prepared"
    args = _parse(_prepare_argv(chosen, output))
    assert args.func(args) == 2
    assert "explicit" in json.loads(capsys.readouterr().out)["error"]
    assert not output.exists()
    args = _parse(_prepare_argv(chosen, output) + ["--replace-existing-tail"])
    assert args.func(args) == 0
    prepared = json.loads(capsys.readouterr().out)
    assert prepared["binding"]["replace_existing_tail_requested"] is True
    assert prepared["binding"]["raw_bridge"]["startup_manifest"]["nonpadding_suffix_replaced_explicitly"] is True
    args = _parse(["inspect", str(output)] + _common_argv(chosen) + ["--replace-existing-tail"])
    assert args.func(args) == 0
    assert json.loads(capsys.readouterr().out)["manifest_sha256"] == prepared["manifest_sha256"]


@pytest.mark.parametrize("field,value", [
    ("model_key", ""), ("model_key", 7),
    ("board_target", ""), ("board_target", 7),
    ("subtype", ""), ("subtype", 7),
    ("expected_dcent_fingerprint", ""), ("expected_dcent_fingerprint", 7),
])
def test_factory_identity_domain_matches_the_roundtrip_loader(source, field, value):
    with pytest.raises(_route().CvMinerfsArtifactError):
        _route().build_cv_minerfs_artifact(**_build_args(source, **{field: value}))


def test_real_cli_empty_runtime_fingerprint_is_refused_before_publication(source, tmp_path, capsys):
    output = tmp_path / "must-not-be-published"
    argv = _prepare_argv(source, output)
    argv[argv.index("--expected-dcent-fingerprint") + 1] = ""
    args = _parse(argv)
    assert args.func(args) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "offline-artifact-refused"
    assert "expected_dcent_fingerprint" in result["error"]
    assert not output.exists()
