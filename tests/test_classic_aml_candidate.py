"""Actual retained candidate, adversarial envelopes, and host recovery faults."""
import argparse
import io
import json
import os
from pathlib import Path
import struct
import tarfile
import tempfile

import pytest

from dcent_toolbox.core import classic_aml_candidate as candidate

ROOT = Path(__file__).resolve().parents[3]
HELD = ROOT / "projects/dcentos/output/beta-enablement-20260907/classic-aml-install-candidate-native17-v1.tar"


@pytest.fixture(scope="module")
def held():
    if not HELD.exists():
        pytest.skip("private retained Classic native17 candidate absent from standalone export")
    raw = HELD.read_bytes()
    assert candidate.sha(raw) == "627fe3c9e9aacd753df9fd0c70217e44df3416631f81f12dcb6338a0c61d5285"
    return raw


@pytest.fixture(scope="module")
def blobs(held):
    return candidate.archive_members(held)


def repack(blobs, *, duplicate=None, special=None):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        names = sorted(blobs)
        if duplicate:
            names.append(duplicate)
        for name in names:
            info = tarfile.TarInfo(candidate.PREFIX + name)
            info.size, info.mode = len(blobs[name]), 0o644
            if name == special:
                info.type, info.linkname, info.size = tarfile.SYMTYPE, "outside", 0
            archive.addfile(info, io.BytesIO(blobs[name]))
    return output.getvalue()


def rebind(blobs):
    blobs = dict(blobs)
    manifest = json.loads(blobs["CANDIDATE.json"])
    manifest["members"] = {name: candidate.pin(body) for name, body in blobs.items()
                           if name not in ("CANDIDATE.json", "SIGNING_REQUEST.json")}
    blobs["CANDIDATE.json"] = candidate.canonical(manifest)
    signing = json.loads(blobs["SIGNING_REQUEST.json"])
    signing["artifact_pin"] = candidate.pin(blobs["CANDIDATE.json"])
    blobs["SIGNING_REQUEST.json"] = candidate.canonical(signing)
    return blobs


def test_actual_compact_candidate(held):
    report = candidate.inspect_bytes(held)
    assert report["archive"]["bytes"] == 37724160
    assert report["container"]["bytes"] == 36962404
    assert report["cpio_entries"] == 1324 and len(report["runtime_sources"]) == 9
    assert report["native_source_manifest_sha256"] == "0a66f7ff6ae0c2105beacbb2f4dffbba28945adbd04c07229c7b1941b5660d37"
    assert report["known_memory_spans"]["fit"][1] == 0x04540064
    assert report["persistence"]["runtime_application_writes_possible"] is True
    assert report["persistence"]["mtd_index"] == 6
    assert report["source_archive_digest_reconstructed"] is False
    for key, value in candidate.BOUNDARIES.items():
        assert report[key] == value


@pytest.mark.parametrize("name", ["CANDIDATE.json", "aml_boot_package.enc", "receipts/native-build.json"])
def test_duplicate_archive_members_rejected(blobs, name):
    with pytest.raises(candidate.ClassicCandidateError, match="duplicate|size bound"):
        candidate.inspect_bytes(repack(blobs, duplicate=name))


@pytest.mark.parametrize("name", ["CANDIDATE.json", "aml_boot_package.enc"])
def test_symlink_archive_members_rejected(blobs, name):
    with pytest.raises(candidate.ClassicCandidateError, match="nonregular"):
        candidate.inspect_bytes(repack(blobs, special=name))


def test_extra_executable_entry_rejected(blobs):
    changed = dict(blobs, aml_autoscript=b"unsafe entry")
    with pytest.raises(candidate.ClassicCandidateError, match="member set"):
        candidate.inspect_bytes(repack(changed))


def test_concatenated_tar_rejected(held):
    with pytest.raises(candidate.ClassicCandidateError, match="padding"):
        candidate.inspect_bytes(held + b"trailing nonzero")


@pytest.mark.parametrize("field", list(candidate.BOUNDARIES))
def test_reissued_manifest_cannot_admit_authority(blobs, field):
    changed = dict(blobs)
    manifest = json.loads(changed["CANDIDATE.json"])
    manifest["boundaries"][field] = True
    changed["CANDIDATE.json"] = candidate.canonical(manifest)
    with pytest.raises(candidate.ClassicCandidateError, match="authority"):
        candidate.inspect_bytes(repack(rebind(changed)))


@pytest.mark.parametrize("offset", [0x10, 0x1110, 0x4028, 0x7000, 0x9000])
def test_container_tamper_survives_outer_rehash_but_not_independent_decode(blobs, offset):
    changed = dict(blobs)
    raw = bytearray(changed["aml_boot_package.enc"])
    raw[offset] ^= 1
    changed["aml_boot_package.enc"] = bytes(raw)
    with pytest.raises(candidate.ClassicCandidateError, match="control|prefix"):
        candidate.inspect_bytes(repack(rebind(changed)))


def test_signing_request_cannot_self_certify(blobs):
    changed = dict(blobs)
    request = json.loads(changed["SIGNING_REQUEST.json"])
    request["signature"] = "pretend signature"
    changed["SIGNING_REQUEST.json"] = candidate.canonical(request)
    with pytest.raises(candidate.ClassicCandidateError, match="signing request"):
        candidate.inspect_bytes(repack(changed))


def test_wrong_geometry_cannot_be_relabelled(blobs):
    changed = dict(blobs)
    manifest = json.loads(changed["CANDIDATE.json"])
    manifest["persistence"]["mtd_index"] = 5
    changed["CANDIDATE.json"] = candidate.canonical(manifest)
    with pytest.raises(candidate.ClassicCandidateError, match="persistence"):
        candidate.inspect_bytes(repack(rebind(changed)))


# Held real vendor v1.2.6 AML boot packages: the exact Classic source
# identity, and one alternate board layout the exact decoder must refuse.
HELD_VENDOR_BOOT_PACKAGES = {
    "s19jpro-aml-v1.2.6": (
        "da95e907334bc620bf8559d939cceb431f4dd23a86b661aee2ed923799e34d9b", True),
    "t21-aml-v1.2.6": (
        "d2a2769fe1f5aa2e83ded53bc14af772ed9b8c879552572cbf0090d60e336644", False),
}
HELD_VENDOR_ROOT = ROOT / "research/extractions/vnish-firmware-2026-05-14-batch"


@pytest.mark.parametrize("name,digest,accepted", [
    (name, digest, accepted)
    for name, (digest, accepted) in sorted(HELD_VENDOR_BOOT_PACKAGES.items())
])
def test_held_real_vendor_boot_package_exact_layout(name, digest, accepted):
    """Real held bytes bound the Classic container decoder's layout law.

    The decoder accepts the exact held Classic source boot package (the pinned
    SOURCE_PACKAGE_SHA; its decoded tail is the FIT the inspector requires)
    and refuses the alternate T21 board's v1.2.6 layout: the Classic layout
    contract is exact-identity, never a generic AML package reader.
    Archive-identity only — no vendor execution or board support follows.
    """
    path = HELD_VENDOR_ROOT / name / "aml_boot_package.enc"
    if not path.is_file():
        pytest.skip(f"held real vendor boot package absent: {path}")
    raw = path.read_bytes()
    assert candidate.sha(raw) == digest
    if accepted:
        assert digest == candidate.SOURCE_PACKAGE_SHA
        decoded = candidate.decode_container(raw)
        fit = decoded[candidate.FIT_OFFSET:]
        assert fit[:4] == b"\xd0\x0d\xfe\xed"
        candidate.parse_fdt(fit)
    else:
        with pytest.raises(candidate.ClassicCandidateError):
            candidate.decode_container(raw)


def test_reissued_uimage_header_rejected(blobs):
    changed = dict(blobs)
    manifest = json.loads(changed["CANDIDATE.json"])
    manifest["source_uimage_header_hex"] = "00" * 64
    changed["CANDIDATE.json"] = candidate.canonical(manifest)
    with pytest.raises(candidate.ClassicCandidateError, match="uImage"):
        candidate.inspect_bytes(repack(rebind(changed)))


def test_reissued_memory_span_rejected(blobs):
    changed = dict(blobs)
    manifest = json.loads(changed["CANDIDATE.json"])
    manifest["known_memory_spans"]["fit"][1] -= 4
    changed["CANDIDATE.json"] = candidate.canonical(manifest)
    with pytest.raises(candidate.ClassicCandidateError, match="memory spans"):
        candidate.inspect_bytes(repack(rebind(changed)))


def test_duplicate_json_and_nonfinite_rejected():
    for raw in (b'{"a":1,"a":2}', b'{"a":NaN}'):
        with pytest.raises(candidate.ClassicCandidateError):
            candidate.object_json(raw)


@pytest.mark.parametrize("raw", [b"", b"\0" * 56, struct.pack(">10I", 0xd00dfeed, 56, 56, 40, 40, 17, 16, 0, 16, 0) + b"\0" * 16])
def test_fdt_bad_headers_rejected(raw):
    with pytest.raises(candidate.ClassicCandidateError):
        candidate.parse_fdt(raw)


def test_gzip_bomb_truncation_and_concatenation():
    import gzip
    raw = gzip.compress(b"x" * 4096)
    for data, limit in ((raw, 100), (raw[:-1], 8192), (raw + raw, 8192)):
        with pytest.raises(candidate.ClassicCandidateError):
            candidate.gunzip(data, limit)


def test_prepare_update_recovery_exact_original(tmp_path, held):
    original, update = tmp_path / "original.tar", tmp_path / "update.tar"
    original.write_bytes(held)
    changed = candidate.archive_members(held)
    manifest = json.loads(changed["CANDIDATE.json"])
    manifest["producer"]["review_note"] = "separately prepared candidate"
    changed["CANDIDATE.json"] = candidate.canonical(manifest)
    update.write_bytes(repack(rebind(changed)))
    prepared = tmp_path / "prepared"
    assert candidate.prepare_candidate(original, prepared)["transaction"]["operation"] == "prepare"
    with pytest.raises(candidate.ClassicCandidateError, match="complete update"):
        candidate.recover_candidate(prepared, tmp_path / "wrong-recovery.tar")
    directory = tmp_path / "transaction"
    report = candidate.prepare_candidate(update, directory, original=original, expected_original_sha256=candidate.sha(held))
    assert report["transaction"]["operation"] == "update"
    restored = tmp_path / "restored.tar"
    assert candidate.recover_candidate(directory, restored)["status"] == "original_host_file_restored"
    assert restored.read_bytes() == original.read_bytes() == held
    assert update.read_bytes() != held
    with pytest.raises(candidate.ClassicCandidateError, match="create new"):
        candidate.recover_candidate(directory, restored)
    assert restored.read_bytes() == held


@pytest.mark.parametrize("stage", ["original_preserved", "candidate_written"])
def test_interrupted_update_never_commits_or_recovers(tmp_path, held, stage):
    artifact = tmp_path / "artifact.tar"
    artifact.write_bytes(held)
    directory = tmp_path / "transaction"
    def fail(at):
        if at == stage:
            raise OSError("injected interruption")
    with pytest.raises(OSError, match="injected"):
        candidate.prepare_candidate(artifact, directory, original=artifact, expected_original_sha256=candidate.sha(held), fault=fail)
    assert not (directory / "COMMITTED.json").exists()
    assert (directory / "original.tar").read_bytes() == held
    with pytest.raises(candidate.ClassicCandidateError):
        candidate.recover_candidate(directory, tmp_path / "recovered.tar")
    assert artifact.read_bytes() == held


def test_bad_original_identity_does_not_create_output(tmp_path, held):
    artifact = tmp_path / "artifact.tar"
    artifact.write_bytes(held)
    with pytest.raises(candidate.ClassicCandidateError, match="compare-and-swap"):
        candidate.prepare_candidate(artifact, tmp_path / "no-output", original=artifact, expected_original_sha256="0" * 64)
    assert not (tmp_path / "no-output").exists()


def test_existing_directory_never_overwritten(tmp_path, held):
    artifact = tmp_path / "artifact.tar"
    artifact.write_bytes(held)
    with pytest.raises(candidate.ClassicCandidateError, match="new output"):
        candidate.prepare_candidate(artifact, tmp_path)
    assert artifact.read_bytes() == held


def test_changed_committed_original_refuses_recovery(tmp_path, held):
    artifact = tmp_path / "artifact.tar"
    artifact.write_bytes(held)
    directory = tmp_path / "transaction"
    candidate.prepare_candidate(artifact, directory, original=artifact, expected_original_sha256=candidate.sha(held))
    with (directory / "original.tar").open("r+b") as stream:
        stream.write(b"x")
    with pytest.raises(candidate.ClassicCandidateError, match="artifacts changed"):
        candidate.recover_candidate(directory, tmp_path / "absent.tar")
    assert not (tmp_path / "absent.tar").exists()


def test_regular_file_boundaries(tmp_path):
    artifact = tmp_path / "file"
    artifact.write_bytes(b"data")
    with pytest.raises(candidate.ClassicCandidateError):
        candidate.regular_bytes(tmp_path)
    with pytest.raises(candidate.ClassicCandidateError, match="size bound"):
        candidate.regular_bytes(artifact, 3)
    with pytest.raises(candidate.ClassicCandidateError, match="namespaces"):
        candidate.regular_bytes(r"\\.\PhysicalDrive0")
    alias = tmp_path / "hardlink"
    os.link(artifact, alias)
    with pytest.raises(candidate.ClassicCandidateError, match="single-link"):
        candidate.regular_bytes(artifact)


def test_fifo_refused_before_open(tmp_path):
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFO unavailable on Windows")
    # The repository's tmp_path fixture intentionally lives on Windows/DrvFS,
    # which cannot create FIFOs. Exercise the actual Linux inode in /tmp.
    with tempfile.TemporaryDirectory(prefix="dcent-classic-fifo-", dir="/tmp") as native:
        fifo = Path(native) / "fifo"
        os.mkfifo(fifo)
        with pytest.raises(candidate.ClassicCandidateError, match="regular"):
            candidate.regular_bytes(fifo)


def test_symlink_parent_refused(tmp_path):
    target, alias = tmp_path / "target", tmp_path / "alias"
    target.mkdir()
    (target / "file").write_bytes(b"data")
    try:
        alias.symlink_to(target, target_is_directory=True)
    except OSError:
        pytest.skip("symlink creation unavailable")
    with pytest.raises(candidate.ClassicCandidateError, match="symlink"):
        candidate.regular_bytes(alias / "file")


def test_cli_exact_dispatch_and_help(held, capsys):
    from dcent_toolbox.cli.commands import package
    parser = argparse.ArgumentParser()
    package.register(parser.add_subparsers())
    args = parser.parse_args(["package", "classic-candidate", "inspect", str(HELD), "--json"])
    assert args.func(args) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["executable_entry_available"] is False
    generic = package.inspect_package(HELD)
    assert generic["valid"] is True and generic["signature_status"] == "unsigned"
    assert generic["candidate"]["persistent_install_authorized"] is False


def test_cli_missing_artifact_fails(tmp_path, capsys):
    from dcent_toolbox.cli.commands import package
    args = argparse.Namespace(classic_action="inspect", path=tmp_path / "missing.tar", output_format="json")
    assert package.run_classic_candidate(args) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "local_candidate_refused"


@pytest.mark.parametrize("spelling", ["direct", "normalized"])
def test_recovery_cannot_add_output_to_its_source_transaction(tmp_path, held, spelling):
    artifact = tmp_path / "artifact.tar"
    artifact.write_bytes(held)
    directory = tmp_path / "transaction"
    candidate.prepare_candidate(artifact, directory, original=artifact,
                                expected_original_sha256=candidate.sha(held))
    before = {path.name: path.read_bytes() for path in directory.iterdir()}
    destination = (directory / "unexpected.tar" if spelling == "direct" else
                   tmp_path / "transaction" / ".." / "transaction" / "unexpected.tar")
    with pytest.raises(candidate.ClassicCandidateError, match="outside transaction"):
        candidate.recover_candidate(directory, destination)
    assert not destination.exists()
    assert {path.name: path.read_bytes() for path in directory.iterdir()} == before
    for ordinal in range(2):
        restored = tmp_path / ("restored-%d.tar" % ordinal)
        result = candidate.recover_candidate(directory, restored)
        assert result["status"] == "original_host_file_restored"
        assert restored.read_bytes() == held
        assert {path.name: path.read_bytes() for path in directory.iterdir()} == before
