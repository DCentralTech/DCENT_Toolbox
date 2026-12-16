"""Actual retained NoPIC images, independent source reconstruction, and fault transactions."""
import argparse
import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import struct
import tarfile
import tempfile
import zlib

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nopic_aml_candidate as candidate
from dcent_toolbox.core.published_sysupgrade import SYSUPGRADE_RELEASE_STEMS

ROOT = Path(__file__).resolve().parents[3]
OUTPUT = ROOT / "projects/dcentos/output/beta-enablement-20260907"
TARGETS = tuple(candidate.PROFILES)
PINS = ("bbcc64083371884ac204d4e12227b1be7bf4ed0fcbdb8f99a279e7e3716ce04f",
        "e29df09d5e2818abd005d61d5baab8c3d8e257c2596c17661af9d3c2f68f98d5")


@pytest.fixture(scope="module")
def held():
    values = {}
    for target, digest in zip(TARGETS, PINS):
        path = OUTPUT / ("nopic-" + target + "-install-candidate-v2.tar")
        if not path.exists():
            pytest.skip("retained NoPIC private candidate absent from standalone export")
        raw = path.read_bytes()
        assert candidate.pin(raw) == {"bytes": 36782080, "sha256": digest}
        values[target] = raw
    return values


@pytest.fixture(scope="module")
def blobs(held):
    return candidate.archive_members(held[TARGETS[0]])


def repack(blobs, *, duplicate=None, special=None, mode=None):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:", format=tarfile.USTAR_FORMAT) as archive:
        for name in sorted(blobs) + ([duplicate] if duplicate else []):
            info = tarfile.TarInfo(candidate.PREFIX + name)
            info.size, info.mode = len(blobs[name]), 0o644
            if name == special:
                info.type, info.linkname, info.size = tarfile.SYMTYPE, "outside", 0
            if name == mode:
                info.mode = 0o755
            archive.addfile(info, io.BytesIO(blobs[name]))
    return stream.getvalue()


def rebind(blobs):
    blobs = dict(blobs)
    manifest = json.loads(blobs["CANDIDATE.json"])
    manifest["members"] = {name: candidate.pin(body) for name, body in blobs.items() if name != "CANDIDATE.json"}
    blobs["CANDIDATE.json"] = candidate.canonical(manifest)
    return blobs


@pytest.mark.parametrize("target", TARGETS)
def test_actual_target_source_and_native(held, target):
    report = candidate.inspect_bytes(held[target], expected_target=target)
    assert report["source_archive"] == candidate.PROFILES[target]["source_archive"]
    assert report["source_archive_digest_reconstructed"] is True
    assert report["cpio_entries"] == 1325 and len(report["runtime_sources"]) == 10
    assert report["native_checkpoint"] == 21 and report["ssh_api_evidence_version"] == 4
    assert report["runtime"]["usr/local/bin/dcentrald"]["sha256"] == "f9f87eb6e537dcbde63a2773801965edcfb0c5a7df255c0bd924943441f7fbc8"
    assert report["external_native_source_snapshot_rehashed"] is False
    assert report["ext4_in_candidate"] is False
    assert report["retained_ext4"]["bytes"] == 134217728
    assert all(report[key] == value for key, value in candidate.BOUNDARIES.items())


@pytest.mark.parametrize("name", sorted(candidate.MEMBERS - {"CANDIDATE.json"}))
def test_every_source_member_tamper_refused_after_outer_rehash(blobs, name):
    changed = dict(blobs)
    body = bytearray(changed[name])
    body[-1] ^= 1
    changed[name] = bytes(body)
    with pytest.raises(ValueError):
        candidate.inspect_bytes(repack(rebind(changed)))


@pytest.mark.parametrize("field", tuple(candidate.BOUNDARIES))
def test_reissued_manifest_has_no_authority(blobs, field):
    changed = dict(blobs)
    manifest = json.loads(changed["CANDIDATE.json"])
    manifest["boundaries"][field] = True
    changed["CANDIDATE.json"] = candidate.canonical(manifest)
    with pytest.raises(candidate.NoPicCandidateError, match="authority"):
        candidate.inspect_bytes(repack(changed))


@pytest.mark.parametrize("field,value", [("board_target", TARGETS[1]), ("board_target", "am3-s19kpro"),
    ("schema", "dcentos.classic_aml_install_candidate.v1"), ("platform", "am3-aml-s19jproplus"),
    ("source_archive", {"bytes": 77240320, "sha256": "0" * 64}), ("format", {"entry": "classic"}),
    ("persistent_writer", True)])
def test_identity_and_contract_cannot_be_relabelled(blobs, field, value):
    changed = dict(blobs)
    manifest = json.loads(changed["CANDIDATE.json"])
    manifest[field] = value
    changed["CANDIDATE.json"] = candidate.canonical(manifest)
    with pytest.raises(candidate.NoPicCandidateError):
        candidate.inspect_bytes(repack(changed))


@pytest.mark.parametrize("defect", ["duplicate", "symlink", "mode", "extra", "missing", "trailing", "padding", "duplicate_json"])
def test_archive_envelope_faults(blobs, held, defect):
    changed = dict(blobs)
    if defect == "duplicate":
        raw = repack(changed, duplicate="CANDIDATE.json")
    elif defect == "symlink":
        raw = repack(changed, special="payloads/kernel.gz")
    elif defect == "mode":
        raw = repack(changed, mode="payloads/kernel.gz")
    elif defect == "extra":
        changed["../aml_autoscript"] = b"entry"
        raw = repack(changed)
    elif defect == "missing":
        del changed["payloads/fw-info"]
        raw = repack(changed)
    elif defect == "trailing":
        raw = held[TARGETS[0]] + held[TARGETS[1]]
    elif defect == "padding":
        raw = bytearray(held[TARGETS[0]])
        raw[512 + len(blobs["CANDIDATE.json"])] = 1
        raw = bytes(raw)
    else:
        changed["CANDIDATE.json"] = b'{"schema":1,"schema":2}'
        raw = repack(changed)
    with pytest.raises(ValueError):
        candidate.inspect_bytes(raw)


@pytest.mark.parametrize("defect", ["concatenated", "truncated", "oversized"])
def test_bounded_kernel_transform(blobs, defect):
    changed = dict(blobs)
    raw = changed["payloads/kernel.gz"]
    changed["payloads/kernel.gz"] = raw + gzip.compress(b"extra") if defect == "concatenated" else raw[:-1] if defect == "truncated" else gzip.compress(b"\0" * (candidate.MAX_KERNEL + 1))
    with pytest.raises(ValueError, match="gzip"):
        candidate.inspect_bytes(repack(rebind(changed)))


@pytest.fixture(scope="module")
def alternate(blobs):
    # A different representation of the SAME retained native21 image, not a
    # fabricated later native checkpoint. This gives distinct original/new bytes.
    changed = dict(blobs)
    changed["payloads/kernel.gz"] = gzip.compress(candidate.gunzip(changed["payloads/kernel.gz"], candidate.MAX_KERNEL), compresslevel=6, mtime=1)
    raw = repack(rebind(changed))
    candidate.inspect_bytes(raw, expected_target=TARGETS[0])
    return raw


def test_distinct_representation_update_and_exact_recovery(held, alternate, tmp_path):
    original, new = tmp_path / "original.tar", tmp_path / "new.tar"
    original.write_bytes(held[TARGETS[0]])
    new.write_bytes(alternate)
    assert new.read_bytes() != original.read_bytes()
    result = candidate.prepare_candidate(new, tmp_path / "update", expected_target=TARGETS[0],
        original=original, expected_original_sha256=candidate.sha(held[TARGETS[0]]))
    assert result["transaction"]["operation"] == "update"
    recovered = tmp_path / "recovered.tar"
    candidate.recover_candidate(tmp_path / "update", recovered, expected_target=TARGETS[0])
    assert recovered.read_bytes() == original.read_bytes() == held[TARGETS[0]]
    assert new.read_bytes() == (tmp_path / "update/candidate.tar").read_bytes() == alternate
    with pytest.raises(ValueError):
        candidate.recover_candidate(tmp_path / "update", recovered, expected_target=TARGETS[0])
    assert recovered.read_bytes() == held[TARGETS[0]]


def signed_runtime(key, *, version="development", target=TARGETS[0], target_marker=None,
                   marker_mode=0o644, platform_marker_mode=0o644, installable=False, corrupt_root=False):
    """An owned signed runtime with explicit CPIO and archive roles."""
    board_marker = target if target_marker is None else target_marker
    platform = (candidate.PROFILES[target]["platform"] + "\n").encode()
    cpio = bytearray()
    rows = (("etc", 0o040755, b""), ("etc/dcentos", 0o040755, b""),
            ("etc/dcentos/board_target", 0o100000 | marker_mode, (board_marker + "\n").encode()),
            ("etc/dcentos-platform", 0o100000 | marker_mode, platform),
            ("etc/dcentos/platform", 0o100000 | platform_marker_mode, platform),
            ("etc/fixture-version", 0o100644, version.encode()), ("TRAILER!!!", 0, b""))
    for inode, (name, mode, body) in enumerate(rows, 1):
        encoded = name.encode() + b"\0"
        fields = (inode, mode, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(encoded), 0)
        cpio.extend(b"070701" + b"".join(f"{value:08x}".encode() for value in fields) + encoded)
        cpio.extend(bytes(-len(cpio) % 4) + body + bytes(-len(body) % 4))
    compressed = gzip.compress(cpio, mtime=0)
    header = struct.pack(">7I4B32s", 0x27051956, 0, 0, len(compressed), 0, 0, zlib.crc32(compressed),
                         5, 22, 3, 1, b"Owned NoPIC fixture")
    root = header[:4] + struct.pack(">I", zlib.crc32(header)) + header[8:] + compressed
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    leaves = {"kernel": "kernel", "rootfs": "root", "metadata": "METADATA", "verification_key": "release_ed25519.pub"}
    directory = "sysupgrade-" + target
    blobs = {"kernel": b"owned fixture", "root": root, "METADATA": b"owned NoPIC fixture", "release_ed25519.pub": public}
    manifest = {"schema": 1, "manifest_profile": "dcentos.sysupgrade-authority/v1", "status": "release",
                "product": "DCENT_OS", "family": "antminer", "board_family": "am3", "package_type": "sysupgrade",
                "board": target, "board_target": target, "artifact_maturity": "experimental", "version": version,
                "installable": installable, "target_side_sysupgrade": False, "toolbox": {
                    "install_command": None, "update_command": None, "upload_endpoint": None, "board_target_header": None,
                    "requires_inactive_slot": False, "install_mode": "package_only_denied", "target_side_sysupgrade": False},
                "payloads": {kind: {"path": directory + "/" + leaf, "size": len(blobs[leaf]),
                                      "sha256": candidate.sha(blobs[leaf])} for kind, leaf in leaves.items()}}
    blobs["MANIFEST.json"] = candidate.canonical(manifest)
    blobs["MANIFEST.sig"] = key.sign(blobs["MANIFEST.json"])
    blobs["SHA256SUMS"] = ''.join(f"{candidate.sha(blobs[leaf])}  {leaf}\n" for leaf in leaves.values()).encode()
    if corrupt_root:
        blobs["root"] += b"unexpected"
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:", format=tarfile.USTAR_FORMAT) as archive:
        folder = tarfile.TarInfo(directory)
        folder.type = tarfile.DIRTYPE
        archive.addfile(folder)
        for leaf, value in blobs.items():
            member = tarfile.TarInfo(directory + "/" + leaf)
            member.size = len(value)
            archive.addfile(member, io.BytesIO(value))
    return stream.getvalue(), public.hex()


@pytest.mark.parametrize("target,runtime_schema,transaction_schema,old_marker_mode", [
    (TARGETS[0], candidate.SIGNED_RUNTIME_SCHEMA, candidate.SIGNED_TRANSACTION_SCHEMA, 0o644),
    (TARGETS[0], candidate.SIGNED_RUNTIME_SCHEMA, candidate.SIGNED_TRANSACTION_SCHEMA, 0o755),
    (TARGETS[1], candidate.PLUS120_SIGNED_RUNTIME_SCHEMA, candidate.PLUS120_SIGNED_TRANSACTION_SCHEMA, 0o755),
])
def test_signed_host_update_recovers_original_and_requires_trust_again(
    tmp_path, monkeypatch, target, runtime_schema, transaction_schema, old_marker_mode,
):
    key = Ed25519PrivateKey.generate()
    old, pin = signed_runtime(key, version="older", target=target, marker_mode=old_marker_mode)
    updated, _ = signed_runtime(key, version="newer", target=target)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", pin)
    first, second, transaction = tmp_path / "old.tar", tmp_path / "new.tar", tmp_path / "transaction"
    first.write_bytes(old)
    second.write_bytes(updated)
    assert candidate.inspect_candidate(second, expected_target=target)["schema"] == runtime_schema
    result = candidate.prepare_candidate(second, transaction, expected_target=target,
                                         original=first, expected_original_sha256=candidate.sha(old))
    assert result["transaction"]["schema"] == transaction_schema
    assert result["release_signature_verified"] is True and result["persistent_install_authorized"] is False
    assert (transaction / "candidate.tar").read_bytes() == updated
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", "01" * 32)
    recovered = tmp_path / "recovered.tar"
    with pytest.raises(ValueError, match="signature INVALID"):
        candidate.recover_candidate(transaction, recovered, expected_target=target)
    assert not recovered.exists()
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", pin)
    candidate.recover_candidate(transaction, recovered, expected_target=target)
    assert recovered.read_bytes() == first.read_bytes() == old


@pytest.mark.parametrize("target", TARGETS)
def test_published_folder_stages_exact_signed_nopic_pair(tmp_path, monkeypatch, target):
    key = Ed25519PrivateKey.generate()
    release = tmp_path / "release"
    release.mkdir()
    expected = None
    for board in TARGETS:
        raw, trust = signed_runtime(key, target=board)
        path = release / (SYSUPGRADE_RELEASE_STEMS[board] + "_beta20261002.tar")
        path.write_bytes(raw)
        path.with_suffix(".tar.sig").write_bytes(key.sign(raw))
        if board == target:
            expected = raw
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", trust)
    report = candidate.inspect_candidate(release, expected_target=target)
    assert report["archive"] == candidate.pin(expected)
    output = tmp_path / "prepared"
    prepared = candidate.prepare_candidate(release, output, expected_target=target)
    assert prepared["transaction"]["candidate"] == report["archive"]
    assert prepared["persistent_install_authorized"] is False
    assert {leaf.name for leaf in output.iterdir()} == {"COMMITTED.json", "candidate.tar"}
    assert (output / "candidate.tar").read_bytes() == expected
    assert candidate.inspect_candidate(output / "candidate.tar", expected_target=target) == report


@pytest.mark.parametrize(("defect", "reason"), [
    ("missing", r"Keep the published \.tar\.sig"),
    ("wrong", "failed detached verification"),
    ("sibling", "signed runtime TAR target"),
])
def test_nopic_published_folder_requires_detached_publisher_and_exact_target(
    tmp_path, monkeypatch, defect, reason,
):
    key = Ed25519PrivateKey.generate()
    target = TARGETS[0]
    raw, trust = signed_runtime(key, target=TARGETS[1] if defect == "sibling" else target)
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", trust)
    release = tmp_path / "release"
    release.mkdir()
    archive = release / (SYSUPGRADE_RELEASE_STEMS[target] + "_beta20261002.tar")
    archive.write_bytes(raw)
    if defect != "missing":
        signer = Ed25519PrivateKey.generate() if defect == "wrong" else key
        archive.with_suffix(".tar.sig").write_bytes(signer.sign(raw))
    output = tmp_path / "prepared"
    with pytest.raises(ValueError, match=reason):
        candidate.prepare_candidate(release, output, expected_target=target)
    assert not output.exists()


@pytest.mark.parametrize("target", TARGETS)
def test_recover_pinned_signed_original_without_a_candidate(tmp_path, monkeypatch, target):
    original, trust = signed_runtime(Ed25519PrivateKey.generate(), target=target)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", trust)
    source, recovered = tmp_path / "original.tar", tmp_path / "recovered.tar"
    source.write_bytes(original)

    report = candidate.recover_signed_original(source, recovered, expected_target=target,
                                               expected_original_sha256=candidate.sha(original))
    assert report["status"] == "signed_original_host_file_restored"
    assert report["release_signature_verified"] and report["full_output_readback"]
    assert not report["transaction_verified"] and not report["persistent_install_authorized"]
    assert recovered.read_bytes() == source.read_bytes() == original
    with pytest.raises(ValueError, match="cannot create new regular file"):
        candidate.recover_signed_original(source, recovered, expected_target=target,
                                          expected_original_sha256=candidate.sha(original))
    assert recovered.read_bytes() == original


def test_recover_original_requires_the_supplied_digest_and_refuses_compact(held, tmp_path, monkeypatch):
    raw, trust = signed_runtime(Ed25519PrivateKey.generate())
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", trust)
    source, output = tmp_path / "original.tar", tmp_path / "recovered.tar"
    source.write_bytes(raw)
    with pytest.raises(ValueError, match="SHA256 differs"):
        candidate.recover_signed_original(source, output, expected_target=TARGETS[0],
                                          expected_original_sha256="0" * 64)
    compact = held[TARGETS[0]]
    source.write_bytes(compact)
    with pytest.raises(ValueError, match="publisher-signed NoPIC original"):
        candidate.recover_signed_original(source, output, expected_target=TARGETS[0],
                                          expected_original_sha256=candidate.sha(compact))
    assert not output.exists()


@pytest.mark.parametrize("options,target,error", [
    ({"target_marker": TARGETS[1]}, TARGETS[0], "root identity differs"),
    ({"installable": True}, TARGETS[0], "runtime authority differs"),
    ({"corrupt_root": True}, TARGETS[0], "size does not match"),
    ({}, TARGETS[1], "signed runtime TAR target"),
    ({"target": TARGETS[1]}, TARGETS[0], "signed runtime TAR target"),
    ({"target": TARGETS[1], "target_marker": TARGETS[0]}, TARGETS[1], "root identity differs"),
    ({"target": TARGETS[1], "marker_mode": 0o775}, TARGETS[1], "runtime metadata differs"),
    ({"marker_mode": 0o775}, TARGETS[0], "runtime metadata differs"),
    ({"platform_marker_mode": 0o755}, TARGETS[0], "runtime metadata differs: etc/dcentos/platform"),
])
def test_signed_host_stage_refuses_inconsistent_scope(tmp_path, monkeypatch, options, target, error):
    raw, pin = signed_runtime(Ed25519PrivateKey.generate(), **options)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", pin)
    source = tmp_path / "input.tar"
    source.write_bytes(raw)
    destination = tmp_path / "stage"
    with pytest.raises(ValueError, match=error):
        candidate.prepare_candidate(source, destination, expected_target=target)
    assert not destination.exists()


@pytest.mark.parametrize("fault_at", ["original_preserved", "candidate_written", "files_verified", "commit_written"])
def test_interrupted_update_commit_boundary(held, tmp_path, fault_at):
    path = tmp_path / "original.tar"
    path.write_bytes(held[TARGETS[0]])
    def fault(name):
        if name == fault_at:
            raise RuntimeError("interrupted at " + name)
    with pytest.raises(RuntimeError, match="interrupted"):
        candidate.prepare_candidate(path, tmp_path / "update", expected_target=TARGETS[0], original=path,
            expected_original_sha256=candidate.sha(held[TARGETS[0]]), fault=fault)
    assert path.read_bytes() == held[TARGETS[0]]
    if fault_at == "commit_written":
        candidate.recover_candidate(tmp_path / "update", tmp_path / "recovered.tar", expected_target=TARGETS[0])
        assert (tmp_path / "recovered.tar").read_bytes() == held[TARGETS[0]]
    else:
        with pytest.raises(ValueError, match="complete"):
            candidate.recover_candidate(tmp_path / "update", tmp_path / "recovered.tar", expected_target=TARGETS[0])
        assert not (tmp_path / "recovered.tar").exists()


@pytest.mark.parametrize("defect", ["wrong_cas", "sibling_original", "sibling_candidate", "existing_directory", "missing_target"])
def test_update_refuses_before_mutation(held, tmp_path, defect):
    old, new, output = tmp_path / "old.tar", tmp_path / "new.tar", tmp_path / "update"
    old.write_bytes(held[TARGETS[1]] if defect == "sibling_original" else held[TARGETS[0]])
    new.write_bytes(held[TARGETS[1]] if defect == "sibling_candidate" else held[TARGETS[0]])
    if defect == "existing_directory":
        output.mkdir()
        (output / "sentinel").write_bytes(b"preserved")
    with pytest.raises(ValueError):
        candidate.prepare_candidate(new, output, expected_target=None if defect == "missing_target" else TARGETS[0], original=old,
            expected_original_sha256="0" * 64 if defect == "wrong_cas" else candidate.sha(old.read_bytes()))
    if defect == "existing_directory":
        assert {p.name for p in output.iterdir()} == {"sentinel"}
        assert (output / "sentinel").read_bytes() == b"preserved"
    else:
        assert not output.exists()


@pytest.mark.parametrize("defect", ["candidate", "original", "commit", "sibling_target", "extra_file"])
def test_recovery_revalidates_transaction(held, tmp_path, defect):
    directory = tmp_path / "update"
    directory.mkdir()
    raw = held[TARGETS[0]]
    (directory / "candidate.tar").write_bytes(raw)
    (directory / "original.tar").write_bytes(raw)
    record = {"schema": candidate.TRANSACTION_SCHEMA, "board_target": TARGETS[0], "operation": "update",
              "candidate": candidate.pin(raw), "original": candidate.pin(raw),
              "candidate_manifest": candidate.pin(candidate.archive_members(raw)["CANDIDATE.json"]), "boundaries": candidate.BOUNDARIES}
    if defect in ("candidate", "original"):
        path = directory / (defect + ".tar")
        with path.open("r+b") as stream:
            stream.write(b"changed")
    elif defect == "commit":
        record["persistent_writer"] = True
    elif defect == "extra_file":
        (directory / "unexpected").write_bytes(b"extra")
    (directory / "COMMITTED.json").write_bytes(candidate.canonical(record))
    with pytest.raises(ValueError):
        candidate.recover_candidate(directory, tmp_path / "recovered.tar",
            expected_target=TARGETS[1] if defect == "sibling_target" else TARGETS[0])
    assert not (tmp_path / "recovered.tar").exists()


def test_hardlinked_input_refused(held, tmp_path):
    original = tmp_path / "original.tar"
    original.write_bytes(held[TARGETS[0]])
    os.link(original, tmp_path / "alias.tar")
    with pytest.raises(ValueError, match="single-link"):
        candidate.inspect_candidate(original)


@pytest.mark.skipif(os.name == "nt", reason="POSIX FIFO and symlink fixture")
def test_fifo_and_symlink_refused(tmp_path):
    # Project conftest deliberately overrides tmp_path under the worktree;
    # WSL's /mnt/c does not implement FIFO. Exercise actual POSIX objects.
    with tempfile.TemporaryDirectory(prefix="dcent-nopic-fifo-", dir="/tmp") as directory:
        fifo = Path(directory) / "fifo"
        os.mkfifo(fifo)
        link = Path(directory) / "link"
        link.symlink_to(fifo)
        for path in (fifo, link):
            with pytest.raises(ValueError):
                candidate.inspect_candidate(path)


@pytest.mark.parametrize("fault_at", ["files_verified", "commit_written"])
@pytest.mark.parametrize("filename", ["candidate.tar", "original.tar", "COMMITTED.json"])
def test_final_readback_refuses_mutation_after_initial_verification(held, tmp_path, fault_at, filename):
    source = tmp_path / "held.tar"
    source.write_bytes(held[TARGETS[0]])
    directory = tmp_path / "update"
    def fault(name):
        if name == fault_at:
            path = directory / filename
            if path.exists():
                with path.open("r+b") as stream:
                    stream.write(b"changed")
            else:
                path.write_bytes(b"preexisting foreign commit")
    with pytest.raises(ValueError):
        candidate.prepare_candidate(source, directory, expected_target=TARGETS[0], original=source,
            expected_original_sha256=candidate.sha(held[TARGETS[0]]), fault=fault)
    assert source.read_bytes() == held[TARGETS[0]]
    with pytest.raises(ValueError):
        candidate.recover_candidate(directory, tmp_path / "recovered.tar", expected_target=TARGETS[0])
    assert not (tmp_path / "recovered.tar").exists()


@pytest.mark.parametrize("target", TARGETS)
def test_actual_private_producer_matches_retained_candidate(held, target):
    path = ROOT / "projects/dcentos/scripts/prepare_nopic_aml_install_candidate.py"
    spec = importlib.util.spec_from_file_location("nopic_producer", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    source = (OUTPUT / ("native-" + target + "-private-beta-v1.tar")).read_bytes()
    produced, report = module.compose(source, target)
    assert produced == held[target]
    assert report["source_archive"] == candidate.pin(source)
    with pytest.raises(ValueError, match="source archive pin"):
        module.compose(source, TARGETS[1] if target == TARGETS[0] else TARGETS[0])


def test_cli_target_required_and_transport_flags_absent():
    from dcent_toolbox.cli.commands import package
    parser = argparse.ArgumentParser()
    package.register(parser.add_subparsers())
    for action in ("inspect", "prepare", "update", "recovery", "recover-original"):
        with pytest.raises(SystemExit):
            parser.parse_args(["package", "nopic-candidate", action, "local.tar"])
    with pytest.raises(SystemExit):
        parser.parse_args(["package", "nopic-candidate", "inspect", "local.tar", "--target", TARGETS[0], "--yes"])


def test_generic_inspection_keeps_targets_separate(held, tmp_path):
    from dcent_toolbox.cli.commands import package
    path = tmp_path / "nopic.tar"
    path.write_bytes(held[TARGETS[1]])
    report = package.inspect_package(path)
    assert report["board_target"] == TARGETS[1] and report["valid"] is True
    assert report["package_type"] == "nopic_aml_install_candidate"
    assert report["signature_status"] == "unsigned" and report["slot_fit"] == "unknown"


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("spelling", ["direct", "normalized"])
def test_recovery_cannot_add_output_to_its_source_transaction(held, tmp_path, target, spelling):
    """Use genuine pinned candidates; reject the destination before any write.

    These are local host transaction checks, with no device/boot admission.
    The existing held fixture may skip when its private inputs are unavailable.
    """
    source = tmp_path / "source.tar"
    source.write_bytes(held[target])
    transaction = tmp_path / "transaction"
    candidate.prepare_candidate(source, transaction, expected_target=target, original=source,
        expected_original_sha256=candidate.sha(held[target]))
    before = {path.name: path.read_bytes() for path in transaction.iterdir()}
    assert set(before) == {"COMMITTED.json", "candidate.tar", "original.tar"}
    nested = transaction / "recovered.tar"
    if spelling == "normalized":
        nested = transaction / ".." / transaction.name / "recovered.tar"
    with pytest.raises(candidate.NoPicCandidateError, match="outside transaction directory"):
        candidate.recover_candidate(transaction, nested, expected_target=target)
    assert {path.name: path.read_bytes() for path in transaction.iterdir()} == before
    assert not nested.exists()
    # Sibling destinations remain supported, and the source stays reusable.
    for name in ("recovered-one.tar", "recovered-two.tar"):
        recovered = tmp_path / name
        result = candidate.recover_candidate(transaction, recovered, expected_target=target)
        assert recovered.read_bytes() == held[target]
        assert result["artifact"] == candidate.pin(held[target])
        assert {path.name: path.read_bytes() for path in transaction.iterdir()} == before


CONFIG_FIXTURE_SECRET = "fixture-private-password"


def _operator_config_body(target):
    model = target.removeprefix("am3-")
    return (f'# Operator formatting is retained.\n[mining]\nmodel = "{model}"\n'
            f'[platform]\ntarget = "am3-aml-{model}"\nboard_target = "{target}"\n'
            '[pool]\nurl = "stratum+tcp://fixture.invalid:3333"\nworker = "fixture.worker"\n'
            f'password = "{CONFIG_FIXTURE_SECRET}"\n').encode()


@pytest.fixture(params=TARGETS)
def captured_operator_config(request, tmp_path, monkeypatch):
    target = request.param
    raw, trust = signed_runtime(Ed25519PrivateKey.generate(), target=target)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", trust)
    runtime, source, output = (tmp_path / name for name in ("runtime.tar", "captured.toml", "exported.toml"))
    runtime.write_bytes(raw)
    original = _operator_config_body(target)
    source.write_bytes(original)
    return target, runtime, source, output, original


def _invoke_operator_config(action, fixture, capsys, *, pin=None):
    from dcent_toolbox.cli.commands import package

    target, runtime, source, output, original = fixture
    parser = argparse.ArgumentParser()
    package.register(parser.add_subparsers())
    argv = ["package", "nopic-config", action, str(source), "--runtime", str(runtime),
            "--target", target, "--expected-config-sha256", pin or candidate.sha(original), "--json"]
    if action == "export":
        argv += ["--output", str(output)]
    args = parser.parse_args(argv)
    code = args.func(args)
    captured = capsys.readouterr()
    assert CONFIG_FIXTURE_SECRET not in captured.out + captured.err
    return code, json.loads(captured.out)


def test_operator_config_previews_and_exports_private_bytes(captured_operator_config, capsys):
    target, _, source, output, original = captured_operator_config
    code, receipt = _invoke_operator_config("inspect", captured_operator_config, capsys)
    assert code == 0 and receipt["status"] == "local_nopic_config_verified"
    assert receipt["board_target"] == target
    assert receipt["runtime"]["release_signature_verified"] is True
    assert receipt["capture_source"] == "operator_supplied"
    assert receipt["device_contact"] == "none"
    assert receipt["persistent_install_authorized"] is False
    assert not output.exists()

    code, receipt = _invoke_operator_config("export", captured_operator_config, capsys)
    assert code == 0 and receipt["status"] == "local_nopic_config_exported"
    assert output.read_bytes() == source.read_bytes() == original
    if os.name == "posix":
        assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert receipt["output_readback_verified"]

    code, receipt = _invoke_operator_config("export", captured_operator_config, capsys)
    assert code == 2 and output.read_bytes() == original


@pytest.mark.parametrize("conflict", ["wrong-digest", "malformed", "wrong-model", "wrong-platform", "wrong-board",
                                      "wrong-runtime", "untrusted-runtime", "unsigned-runtime", "symlink-source"])
def test_operator_config_mismatched_or_untrusted_inputs_write_no_output(
    conflict, captured_operator_config, monkeypatch, capsys,
):
    target, runtime, source, output, original = captured_operator_config
    sibling = next(value for value in TARGETS if value != target)
    model, sibling_model = (value.removeprefix("am3-") for value in (target, sibling))
    if conflict == "wrong-runtime":
        alternate, trust = signed_runtime(Ed25519PrivateKey.generate(), target=sibling)
        runtime.write_bytes(alternate)
        monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", trust)
    if conflict == "untrusted-runtime":
        monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", "01" * 32)
    if conflict == "unsigned-runtime":
        runtime.write_bytes(b"ordinary unsigned fixture")
    if conflict == "symlink-source":
        alternate = source.with_name("elsewhere.toml")
        source.rename(alternate)
        source.symlink_to(alternate)
    replacements = {
        "wrong-digest": original + b"# changed\n",
        "malformed": original + b"[[malformed\n",
        "wrong-model": original.replace(f'model = "{model}"'.encode(), f'model = "{sibling_model}"'.encode()),
        "wrong-platform": original.replace(f'target = "am3-aml-{model}"'.encode(),
                                           f'target = "am3-aml-{sibling_model}"'.encode()),
        "wrong-board": original.replace(f'board_target = "{target}"'.encode(),
                                        f'board_target = "{sibling}"'.encode()),
    }
    pin = None
    if conflict in replacements:
        source.write_bytes(replacements[conflict])
        if conflict != "wrong-digest":
            pin = candidate.sha(replacements[conflict])
    code, receipt = _invoke_operator_config("export", captured_operator_config, capsys, pin=pin)
    assert code == 2, (conflict, receipt)
    assert receipt["status"] == "local_nopic_config_refused"
    assert not output.exists()
