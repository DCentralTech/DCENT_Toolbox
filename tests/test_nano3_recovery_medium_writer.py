# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Hardware-free tests for the Nano 3 recovery-payload medium writer (G4).

The round-trip law under test: payload-build -> medium-compose -> import
reconstructs the exact seven role artifacts byte-for-byte, every physical
claim stays hard-false, and every incomplete/tampered input refuses with the
named gap.  The fixtures reuse the exact payload-contract helpers pinned by
``test_nano3_recovery_payload`` (synthetic exact-profile rootfs UBI kdimg,
pinned test loader), so this suite proves the writer joins onto the same
admitted format — not a parallel one.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
from pathlib import Path

import pytest

from tests.test_nano3_recovery_payload import _expected, _inputs, _sha

from dcent_toolbox.core import nano3_recovery_payload as payload_module
from dcent_toolbox.core import nano3_recovery_medium_writer as subject
from dcent_toolbox.core.k230_flasher import K230FlashError


@pytest.fixture
def loader(monkeypatch: pytest.MonkeyPatch) -> bytes:
    data = b"pinned-test-read-lba-loader"
    monkeypatch.setattr(payload_module, "TRUSTED_READ_LBA_LOADER_SHA256", _sha(data))
    return data


def _medium_parts(loader: bytes, tmp_path: Path):
    inputs = _inputs(loader)
    expected = _expected(inputs)
    image = tmp_path / "nano3-recovery-medium.img"
    composed = subject.compose_nano3_recovery_medium(
        inputs, image, expected_bindings=expected
    )
    manifest_path = Path(str(image) + subject.NANO3_RECOVERY_MEDIUM_MANIFEST_SUFFIX)
    return inputs, expected, image, manifest_path, composed


# ---------------------------------------------------------------------------
# plan
# ---------------------------------------------------------------------------


def test_plan_is_pure_and_deterministic(loader: bytes) -> None:
    inputs = _inputs(loader)
    expected = _expected(inputs)
    first = subject.plan_nano3_recovery_medium(inputs, expected_bindings=expected)
    second = subject.plan_nano3_recovery_medium(inputs, expected_bindings=expected)
    assert first == second
    assert first.medium_image_size_bytes == (
        first.built.immutable_payload_prefix_size_bytes
        + first.built.receipt_journal_size_bytes
    )
    assert first.device_contact == "none"
    assert first.block_device_write == "none"


def test_plan_physical_claims_cannot_be_forged(loader: bytes) -> None:
    plan = subject.plan_nano3_recovery_medium(
        _inputs(loader), expected_bindings=_expected(_inputs(loader))
    )
    for flag in (
        "physical_medium_written",
        "physical_flush_proven",
        "physical_readback_proven",
        "authorizes_device_contact",
        "authorizes_mutation",
    ):
        assert getattr(plan, flag) is False
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(plan, flag, True)
    assert plan.refusals == subject.NANO3_RECOVERY_MEDIUM_REFUSALS
    assert any("physical" in refusal for refusal in plan.refusals)
    assert any("device_flashing" in refusal for refusal in plan.refusals)


def test_plan_reports_the_capsule_medium_floor_honestly(loader: bytes) -> None:
    plan = subject.plan_nano3_recovery_medium(
        _inputs(loader), expected_bindings=_expected(_inputs(loader))
    )
    # The default 64 KiB journal keeps the composed image far below the
    # v1-capsule 128 MiB medium floor — reported, never silently claimed.
    assert plan.capsule_medium_floor_bytes == 128 * 1024 * 1024
    assert plan.meets_capsule_medium_floor is False


# ---------------------------------------------------------------------------
# compose: the host-file emitter
# ---------------------------------------------------------------------------


def test_compose_emits_verified_image_and_bounded_manifest(
    loader: bytes, tmp_path: Path
) -> None:
    inputs, expected, image, manifest_path, composed = _medium_parts(loader, tmp_path)
    assert composed["state"] == "composed"
    assert composed["verified_by_inspector"] is True
    assert composed["device_contact"] == "none"
    assert composed["block_device_write"] == "none"
    assert composed["device_write_authority"] is False
    assert composed["physical_medium_written"] is False
    assert composed["physical_flush_proven"] is False
    assert composed["physical_readback_proven"] is False
    raw = image.read_bytes()
    assert len(raw) == composed["image_bytes"]
    assert hashlib.sha256(raw).hexdigest() == composed["image_sha256"]
    manifest_raw = manifest_path.read_bytes()
    assert 0 < len(manifest_raw) <= subject.NANO3_RECOVERY_MEDIUM_MANIFEST_MAX_BYTES
    document = subject.parse_nano3_recovery_medium_manifest(manifest_raw)
    assert document["image"]["sha256"] == composed["image_sha256"]
    assert document["immutable_prefix"]["size_bytes"] == (
        composed["immutable_prefix"]["size_bytes"]
    )
    assert document["immutable_prefix"]["receipt_journal_status"] == (
        "blank-unverified-reservation"
    )


def test_compose_is_byte_deterministic_across_outputs(
    loader: bytes, tmp_path: Path
) -> None:
    inputs = _inputs(loader)
    expected = _expected(inputs)
    first = tmp_path / "a.img"
    second = tmp_path / "b.img"
    subject.compose_nano3_recovery_medium(inputs, first, expected_bindings=expected)
    subject.compose_nano3_recovery_medium(inputs, second, expected_bindings=expected)
    assert first.read_bytes() == second.read_bytes()
    first_doc = json.loads(
        (Path(str(first) + ".manifest.json")).read_text(encoding="utf-8")
    )
    second_doc = json.loads(
        (Path(str(second) + ".manifest.json")).read_text(encoding="utf-8")
    )
    # The two records may differ only in the fields that name their own
    # emission: the wall-clock stamp and the output's own filename.
    for document in (first_doc, second_doc):
        document.pop("produced_utc")
        document["image"]["filename"] = "<normalized>"
    assert first_doc == second_doc


def test_compose_writes_the_pinned_loader_and_rail_join(
    loader: bytes, tmp_path: Path
) -> None:
    _inputs_set, _expected, _image, _manifest, composed = _medium_parts(loader, tmp_path)
    rail = composed["rail_consumption"]
    assert rail["model"] == "nano3"
    assert rail["loader"]["sha256"] == payload_module.TRUSTED_READ_LBA_LOADER_SHA256
    assert rail["loader"]["sha256_pin"] == payload_module.TRUSTED_READ_LBA_LOADER_SHA256
    rollback = rail["rollback"]
    assert rollback["partitions"] == ["rootfs_1", "rootfs_2"]
    assert rollback["execution_profile"] == "nano3-rootfs-recovery-first-r1"
    assert rail["device_writing"] == "refused-here-separately-gated-kburn-rail"


# ---------------------------------------------------------------------------
# import: the round trip
# ---------------------------------------------------------------------------


def test_import_round_trips_every_role_artifact_byte_exact(
    loader: bytes, tmp_path: Path
) -> None:
    inputs, expected, image, manifest_path, _composed = _medium_parts(loader, tmp_path)
    out = tmp_path / "extracted"
    out.mkdir()
    result = subject.import_nano3_recovery_medium(
        image, manifest_path, out, expected_bindings=expected
    )
    assert result["state"] == "imported"
    assert result["device_contact"] == "none"
    assert result["device_write_authority"] is False
    by_role = {item.role: item.data for item in inputs}
    for row in result["extracted"]:
        extracted = (out / row["filename"]).read_bytes()
        assert extracted == by_role[row["role"]]
        assert row["sha256"] == hashlib.sha256(extracted).hexdigest()
    assert {row["role"] for row in result["extracted"]} == set(
        payload_module.NANO3_RECOVERY_PAYLOAD_ROLE_ORDER
    )


def test_import_with_manifest_record_bindings_matches_caller_bindings(
    loader: bytes, tmp_path: Path
) -> None:
    inputs, expected, image, manifest_path, _composed = _medium_parts(loader, tmp_path)
    out = tmp_path / "extracted"
    out.mkdir()
    from_record = subject.nano3_recovery_expected_bindings_from_record(
        json.loads(manifest_path.read_text(encoding="utf-8"))["expected_bindings"]
    )
    result = subject.import_nano3_recovery_medium(
        image,
        manifest_path,
        out,
        expected_bindings=from_record,
        bindings_source="manifest-record",
    )
    assert result["state"] == "imported"
    assert result["bindings_source"] == "manifest-record"


def test_import_reports_nonblank_journal_as_opaque_unverified(
    loader: bytes, tmp_path: Path
) -> None:
    inputs, expected, image, manifest_path, _composed = _medium_parts(loader, tmp_path)
    raw = bytearray(image.read_bytes())
    prefix_size = _composed["immutable_prefix"]["size_bytes"]
    # Receipts legitimately land in the journal later; the journal is the
    # receipt domain — deliberately outside the prefix hash.
    raw[prefix_size : prefix_size + 16] = b"receipt-domain-1"
    tampered = tmp_path / "tampered.img"
    tampered.write_bytes(bytes(raw))
    document = json.loads(manifest_path.read_text(encoding="utf-8"))
    document["image"]["sha256"] = hashlib.sha256(bytes(raw)).hexdigest()
    tampered_manifest = tmp_path / "tampered.manifest.json"
    tampered_manifest.write_text(json.dumps(document, indent=2), encoding="utf-8")
    out = tmp_path / "extracted-opaque"
    out.mkdir()
    result = subject.import_nano3_recovery_medium(
        tampered, tampered_manifest, out, expected_bindings=expected
    )
    assert result["state"] == "imported"
    assert result["immutable_prefix"]["receipt_journal_status"] == (
        "opaque-unverified-nonblank"
    )
    assert result["physical_readback_proven"] is False


# ---------------------------------------------------------------------------
# inspect
# ---------------------------------------------------------------------------


def test_inspect_reverifies_image_and_manifest(loader: bytes, tmp_path: Path) -> None:
    _inputs, expected, image, manifest_path, composed = _medium_parts(loader, tmp_path)
    result = subject.inspect_nano3_recovery_medium(
        image,
        expected_bindings=expected,
        expected_prefix_size_bytes=composed["immutable_prefix"]["size_bytes"],
        expected_prefix_sha256=composed["immutable_prefix"]["sha256"],
        manifest_path=manifest_path,
    )
    assert result["state"] == "inspected"
    assert result["manifest_verified"] is True
    assert result["image_sha256"] == composed["image_sha256"]
    assert result["immutable_prefix"]["receipt_journal_status"] == (
        "blank-unverified-reservation"
    )


def test_inspect_refuses_when_image_leaves_its_manifest(
    loader: bytes, tmp_path: Path
) -> None:
    _inputs, expected, image, manifest_path, composed = _medium_parts(loader, tmp_path)
    raw = bytearray(image.read_bytes())
    raw[-1] ^= 0xFF
    image.write_bytes(bytes(raw))
    with pytest.raises(subject.Nano3RecoveryMediumWriterError, match="manifest"):
        subject.inspect_nano3_recovery_medium(
            image,
            expected_bindings=expected,
            expected_prefix_size_bytes=composed["immutable_prefix"]["size_bytes"],
            expected_prefix_sha256=composed["immutable_prefix"]["sha256"],
            manifest_path=manifest_path,
        )


def test_inspect_refuses_a_tampered_prefix_even_with_a_matching_manifest(
    loader: bytes, tmp_path: Path
) -> None:
    inputs, expected, image, manifest_path, _composed = _medium_parts(loader, tmp_path)
    del inputs
    raw = bytearray(image.read_bytes())
    entry_offset = _composed["entries"][0]["offset"]
    raw[entry_offset + 64] ^= 0x01
    image.write_bytes(bytes(raw))
    digest = hashlib.sha256(bytes(raw)).hexdigest()
    document = json.loads(manifest_path.read_text(encoding="utf-8"))
    document["image"]["sha256"] = digest
    manifest_path.write_text(json.dumps(document, indent=2), encoding="utf-8")
    with pytest.raises(
        subject.Nano3RecoveryMediumWriterError,
        match="immutable payload prefix SHA-256 mismatch",
    ):
        subject.inspect_nano3_recovery_medium(
            image,
            expected_bindings=expected,
            expected_prefix_size_bytes=document["immutable_prefix"]["size_bytes"],
            expected_prefix_sha256=document["immutable_prefix"]["sha256"],
            manifest_path=manifest_path,
        )


# ---------------------------------------------------------------------------
# refusal: paths and outputs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/dev/sdb", "/dev/disk/by-id/usb-1", "rdisk2"])
def test_compose_refuses_device_like_paths(loader: bytes, path: str) -> None:
    inputs = _inputs(loader)
    expected = _expected(inputs)
    with pytest.raises(subject.Nano3RecoveryMediumWriterError, match="block device"):
        subject.compose_nano3_recovery_medium(
            inputs, Path(path), expected_bindings=expected
        )


def test_compose_refuses_existing_and_symlink_outputs(loader: bytes, tmp_path: Path) -> None:
    inputs = _inputs(loader)
    expected = _expected(inputs)
    existing = tmp_path / "exists.img"
    existing.write_bytes(b"prior")
    with pytest.raises(subject.Nano3RecoveryMediumWriterError, match="already exists"):
        subject.compose_nano3_recovery_medium(
            inputs, existing, expected_bindings=expected
        )
    linked = tmp_path / "linked.img"
    (tmp_path / "target.bin").write_bytes(b"x")
    linked.symlink_to(tmp_path / "target.bin")
    with pytest.raises(subject.Nano3RecoveryMediumWriterError, match="symlink"):
        subject.compose_nano3_recovery_medium(inputs, linked, expected_bindings=expected)
    # A failed compose must not have left a manifest behind either.
    assert not (tmp_path / "exists.img.manifest.json").exists()
    assert not (tmp_path / "linked.img.manifest.json").exists()


def test_compose_refuses_when_manifest_cannot_be_written(
    loader: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inputs = _inputs(loader)
    expected = _expected(inputs)
    image = tmp_path / "doomed.img"

    def exploding_write(path, chunks, *, mode=0o644):
        if str(path).endswith(subject.NANO3_RECOVERY_MEDIUM_MANIFEST_SUFFIX):
            raise OSError("disk full")
        return hashlib.sha256(b"").hexdigest()

    monkeypatch.setattr(subject, "_write_exclusive", exploding_write)
    with pytest.raises(OSError, match="disk full"):
        subject.compose_nano3_recovery_medium(inputs, image, expected_bindings=expected)
    # Fail-closed cleanup: no partial image survives a refused manifest.
    assert not image.exists()
    assert not Path(str(image) + subject.NANO3_RECOVERY_MEDIUM_MANIFEST_SUFFIX).exists()


def test_import_refuses_existing_extraction_targets(loader: bytes, tmp_path: Path) -> None:
    inputs, expected, image, manifest_path, composed = _medium_parts(loader, tmp_path)
    out = tmp_path / "extracted"
    out.mkdir()
    collision = out / composed["entries"][2]["filename"]
    collision.write_bytes(b"pre-existing")
    with pytest.raises(subject.Nano3RecoveryMediumWriterError, match="already exists"):
        subject.import_nano3_recovery_medium(
            image, manifest_path, out, expected_bindings=expected
        )
    # Nothing else was extracted before the collision refused.
    assert list(out.iterdir()) == [collision]


# ---------------------------------------------------------------------------
# refusal: manifest law
# ---------------------------------------------------------------------------


def _tampered_manifest(path: Path, mutate) -> bytes:
    document = json.loads(path.read_text(encoding="utf-8"))
    mutate(document)
    return json.dumps(document, indent=2, sort_keys=True).encode("utf-8")


def test_manifest_with_unknown_section_refuses(loader: bytes, tmp_path: Path) -> None:
    _inputs, _expected, _image, manifest_path, _composed = _medium_parts(loader, tmp_path)
    raw = _tampered_manifest(manifest_path, lambda d: d.__setitem__("extra", True))
    with pytest.raises(subject.Nano3RecoveryMediumWriterError, match="unknown"):
        subject.parse_nano3_recovery_medium_manifest(raw)


def test_manifest_with_tampered_binding_record_refuses(
    loader: bytes, tmp_path: Path
) -> None:
    inputs, expected, image, manifest_path, _composed = _medium_parts(loader, tmp_path)
    del inputs

    def mutate(document: dict) -> None:
        document["expected_bindings"]["artifacts"][2]["sha256"] = (
            hashlib.sha256(b"other").hexdigest()
        )

    raw = _tampered_manifest(manifest_path, mutate)
    tampered = tmp_path / "tampered.manifest.json"
    tampered.write_bytes(raw)
    out = tmp_path / "extracted"
    out.mkdir()
    with pytest.raises(
        subject.Nano3RecoveryMediumWriterError,
        match="differs from the caller-owned expected bindings",
    ):
        subject.import_nano3_recovery_medium(
            image, tampered, out, expected_bindings=expected
        )


def test_manifest_with_authority_claim_refuses(loader: bytes, tmp_path: Path) -> None:
    _inputs, _expected, _image, manifest_path, _composed = _medium_parts(loader, tmp_path)
    raw = _tampered_manifest(
        manifest_path, lambda d: d.__setitem__("physical_medium_written", True)
    )
    with pytest.raises(subject.Nano3RecoveryMediumWriterError, match="exactly false"):
        subject.parse_nano3_recovery_medium_manifest(raw)


@pytest.mark.parametrize(
    "mutate",
    [
        # A sub-floor journal size trips its own bound first...
        lambda d: d["immutable_prefix"].__setitem__("receipt_journal_size_bytes", 3),
        # ...while a drifted offset reaches the geometry equation itself.
        lambda d: d["immutable_prefix"].__setitem__("receipt_journal_offset", 12288),
    ],
    ids=["journal-size-bound", "journal-offset-geometry"],
)
def test_manifest_with_broken_journal_geometry_refuses(
    loader: bytes, tmp_path: Path, mutate
) -> None:
    _inputs, _expected, _image, manifest_path, _composed = _medium_parts(loader, tmp_path)
    raw = _tampered_manifest(manifest_path, mutate)
    with pytest.raises(
        subject.Nano3RecoveryMediumWriterError,
        match="receipt_journal_size_bytes|geometry mismatch",
    ):
        subject.parse_nano3_recovery_medium_manifest(raw)


def test_manifest_bound_and_shape_refusals() -> None:
    with pytest.raises(subject.Nano3RecoveryMediumWriterError, match="bounded"):
        subject.parse_nano3_recovery_medium_manifest(b"x" * (64 * 1024 + 1))
    with pytest.raises(subject.Nano3RecoveryMediumWriterError, match="JSON"):
        subject.parse_nano3_recovery_medium_manifest(b"not-json")
    with pytest.raises(subject.Nano3RecoveryMediumWriterError, match="object"):
        subject.parse_nano3_recovery_medium_manifest(b"[]")


# ---------------------------------------------------------------------------
# refusal: inputs and size bounds
# ---------------------------------------------------------------------------


def _inputs_directory(tmp_path: Path, loader: bytes) -> Path:
    directory = tmp_path / "inputs"
    directory.mkdir()
    for item in _inputs(loader):
        (directory / item.filename).write_bytes(item.data)
    return directory


def test_load_inputs_reads_the_seven_role_files(loader: bytes, tmp_path: Path) -> None:
    directory = _inputs_directory(tmp_path, loader)
    expected = _expected(_inputs(loader))
    inputs = subject.load_nano3_recovery_inputs(directory, expected)
    assert inputs == _inputs(loader)


def test_load_inputs_refuses_incomplete_input_set(loader: bytes, tmp_path: Path) -> None:
    directory = _inputs_directory(tmp_path, loader)
    (directory / "RECOVER.txt").unlink()
    expected = _expected(_inputs(loader))
    with pytest.raises(subject.Nano3RecoveryMediumWriterError, match="instructions"):
        subject.load_nano3_recovery_inputs(directory, expected)


def test_load_inputs_refuses_wrong_size_input(loader: bytes, tmp_path: Path) -> None:
    directory = _inputs_directory(tmp_path, loader)
    (directory / "read-lba.bin").write_bytes(b"short")
    expected = _expected(_inputs(loader))
    with pytest.raises(subject.Nano3RecoveryMediumWriterError, match="loader"):
        subject.load_nano3_recovery_inputs(directory, expected)


@pytest.mark.parametrize("journal_size", [4097, 4095, 8 * 1024 * 1024 + 4096])
def test_compose_refuses_violating_journal_size_bounds(
    loader: bytes, tmp_path: Path, journal_size: int
) -> None:
    inputs = _inputs(loader)
    expected = _expected(inputs)
    with pytest.raises((subject.Nano3RecoveryMediumWriterError, payload_module.Nano3RecoveryPayloadError)):
        subject.compose_nano3_recovery_medium(
            inputs,
            tmp_path / "out.img",
            expected_bindings=expected,
            receipt_journal_size_bytes=journal_size,
        )
    assert not (tmp_path / "out.img").exists()


def test_import_refuses_when_rollback_does_not_plan_onto_the_rail(
    loader: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inputs, expected, image, manifest_path, _composed = _medium_parts(loader, tmp_path)

    def refused(image, model_key, **kwargs):
        raise K230FlashError("no destructive-flash admission profile")

    monkeypatch.setattr(subject, "plan_flash", refused)
    out = tmp_path / "extracted"
    out.mkdir()
    with pytest.raises(
        subject.Nano3RecoveryMediumWriterError, match="does not plan onto the nano3 K230 rail"
    ):
        subject.import_nano3_recovery_medium(
            image, manifest_path, out, expected_bindings=expected
        )
    assert list(out.iterdir()) == []


# ---------------------------------------------------------------------------
# bindings record
# ---------------------------------------------------------------------------


def test_bindings_record_round_trips_exactly(loader: bytes) -> None:
    expected = _expected(_inputs(loader))
    record = subject.nano3_recovery_expected_bindings_record(expected)
    rebuilt = subject.nano3_recovery_expected_bindings_from_record(record)
    assert subject.nano3_recovery_expected_bindings_record(rebuilt) == record
    assert rebuilt == expected


def test_bindings_record_refuses_unknown_and_malformed(loader: bytes) -> None:
    record = subject.nano3_recovery_expected_bindings_record(_expected(_inputs(loader)))
    with pytest.raises(subject.Nano3RecoveryMediumWriterError, match="unknown"):
        subject.nano3_recovery_expected_bindings_from_record({**record, "extra": 1})
    wrong_schema = dict(record)
    wrong_schema["schema"] = "dcent.other.v1"
    with pytest.raises(subject.Nano3RecoveryMediumWriterError, match="schema"):
        subject.nano3_recovery_expected_bindings_from_record(wrong_schema)
    bad_key = json.loads(json.dumps(record))
    bad_key["authorities"][0]["designated_public_key_hex"] = "zz" * 32
    with pytest.raises(subject.Nano3RecoveryMediumWriterError, match="hex"):
        subject.nano3_recovery_expected_bindings_from_record(bad_key)
    truncated = json.loads(json.dumps(record))
    truncated["artifacts"] = truncated["artifacts"][:6]
    with pytest.raises(subject.Nano3RecoveryMediumWriterError, match="seven"):
        subject.nano3_recovery_expected_bindings_from_record(truncated)
