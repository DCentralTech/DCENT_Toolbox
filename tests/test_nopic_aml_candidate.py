"""Actual retained NoPIC images, independent source reconstruction, and fault transactions."""
import argparse
import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile

import pytest

from dcent_toolbox.core import nopic_aml_candidate as candidate

ROOT = Path(__file__).resolve().parents[3]
OUTPUT = ROOT / "dcentos/output/beta-enablement-20260907"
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
    path = ROOT / "dcentos/scripts/prepare_nopic_aml_install_candidate.py"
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
    for action in ("inspect", "prepare", "update", "recovery"):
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
