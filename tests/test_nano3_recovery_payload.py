# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Hardware-free tests for the exact Nano 3 recovery-payload contract."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import struct
import zlib
from dataclasses import replace
from functools import lru_cache
from typing import Callable, Optional, Union

import pytest

from dcent_toolbox.core import nano3_recovery_payload as subject
from dcent_toolbox.core.kdimg import KdimgPartSpec, build_kdimg


_IMAGE_INFO = "stock Nano3 rootfs rollback"
_BOARD_INFO = subject.NANO3_RECOVERY_ROLLBACK_BOARD_INFO
_PEB_SIZE = subject.NANO3_ROOTFS_ERASE_BYTES
_VID_OFFSET = subject.NANO3_ROOTFS_UBI_VID_HEADER_OFFSET
_DATA_OFFSET = subject.NANO3_ROOTFS_UBI_DATA_OFFSET
_VTBL_RECORD_SIZE = 172
_VTBL_RECORDS = 128
_VALID_PUBLIC_KEYS = (
    bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
    bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
    bytes.fromhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
)


def _sha(label: Union[str, bytes]) -> str:
    value = label.encode("ascii") if isinstance(label, str) else label
    return hashlib.sha256(value).hexdigest()


def _ubi_crc(data: bytes) -> int:
    return (zlib.crc32(data) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def _ec_header(*, image_sequence: int) -> bytes:
    header = bytearray(64)
    header[:4] = b"UBI#"
    header[4] = 1
    struct.pack_into(">I", header, 16, _VID_OFFSET)
    struct.pack_into(">I", header, 20, _DATA_OFFSET)
    struct.pack_into(">I", header, 24, image_sequence)
    struct.pack_into(">I", header, 60, _ubi_crc(header[:60]))
    return bytes(header)


def _vid_header(*, volume_id: int, logical_number: int, compatibility: int = 0) -> bytes:
    header = bytearray(64)
    header[:4] = b"UBI!"
    header[4] = 1
    header[5] = 1
    header[7] = compatibility
    struct.pack_into(">I", header, 8, volume_id)
    struct.pack_into(">I", header, 12, logical_number)
    struct.pack_into(">Q", header, 40, logical_number + 1)
    struct.pack_into(">I", header, 60, _ubi_crc(header[:60]))
    return bytes(header)


def _volume_table(volume_name: str) -> bytes:
    table = bytearray(_VTBL_RECORD_SIZE * _VTBL_RECORDS)
    name = volume_name.encode("ascii")
    for volume_id in range(_VTBL_RECORDS):
        start = volume_id * _VTBL_RECORD_SIZE
        record = bytearray(_VTBL_RECORD_SIZE)
        if volume_id == 0:
            struct.pack_into(">I", record, 0, subject.NANO3_ROOTFS_UBI_RESERVED_PEBS)
            struct.pack_into(">I", record, 4, 1)
            record[12] = 1
            struct.pack_into(">H", record, 14, len(name))
            record[16 : 16 + len(name)] = name
            record[144] = 1
        struct.pack_into(">I", record, 168, _ubi_crc(record[:168]))
        table[start : start + _VTBL_RECORD_SIZE] = record
    return bytes(table)


@lru_cache(maxsize=2)
def _rootfs_slot(partition_name: str) -> bytes:
    slot_size = dict((name, size) for name, _, size in subject.NANO3_ROOTFS_SLOTS)[partition_name]
    image = bytearray(b"\xff" * slot_size)
    sequence = 100 if partition_name == "rootfs_1" else 200
    table = _volume_table(subject.NANO3_ROOTFS_UBI_VOLUME_NAMES[partition_name])
    payload = b"\x31\x18\x10\x06synthetic-nano3-ubifs"
    for peb_index in range(subject.NANO3_ROOTFS_UBI_POPULATED_PEB_COUNT):
        base = peb_index * _PEB_SIZE
        image[base : base + 64] = _ec_header(image_sequence=sequence)
        if peb_index < 2:
            vid = _vid_header(
                volume_id=0x7FFFEFFF,
                logical_number=peb_index,
                compatibility=5,
            )
            image[base + _DATA_OFFSET : base + _DATA_OFFSET + len(table)] = table
        else:
            vid = _vid_header(volume_id=0, logical_number=peb_index - 2)
            image[base + _DATA_OFFSET : base + _DATA_OFFSET + len(payload)] = payload
        image[base + _VID_OFFSET : base + _VID_OFFSET + 64] = vid
    return bytes(image)


def _rollback(
    *,
    specs: Optional[tuple[KdimgPartSpec, ...]] = None,
    image_info: str = _IMAGE_INFO,
    board_info: str = _BOARD_INFO,
    header_flag: int = 0,
) -> bytes:
    if specs is None:
        specs = (
            KdimgPartSpec(
                "rootfs_1",
                _rootfs_slot("rootfs_1"),
                subject.NANO3_ROOTFS_SLOTS[0][1],
                subject.NANO3_ROOTFS_SLOTS[0][2],
                subject.NANO3_ROOTFS_ERASE_BYTES,
            ),
            KdimgPartSpec(
                "rootfs_2",
                _rootfs_slot("rootfs_2"),
                subject.NANO3_ROOTFS_SLOTS[1][1],
                subject.NANO3_ROOTFS_SLOTS[1][2],
                subject.NANO3_ROOTFS_ERASE_BYTES,
            ),
        )
    return build_kdimg(
        specs,
        image_info=image_info,
        chip_info="k230",
        board_info=board_info,
        flag=header_flag,
    ).data


@pytest.fixture
def loader(monkeypatch: pytest.MonkeyPatch) -> bytes:
    data = b"pinned-test-read-lba-loader"
    monkeypatch.setattr(subject, "TRUSTED_READ_LBA_LOADER_SHA256", _sha(data))
    return data


def _inputs(
    loader: bytes,
    *,
    rollback: Optional[bytes] = None,
    instructions: bytes = b"Hold BOOT. Connect USB. Follow reviewed prompts.\r\n",
    release_key: bytes = _VALID_PUBLIC_KEYS[0],
) -> tuple[subject.Nano3RecoveryPayloadInput, ...]:
    return (
        subject.Nano3RecoveryPayloadInput(
            "rollback", "stock-nano3-rootfs-rollback.kdimg", rollback or _rollback()
        ),
        subject.Nano3RecoveryPayloadInput("loader", "read-lba.bin", loader),
        subject.Nano3RecoveryPayloadInput(
            "recovery-tool", "dcent-nano3-recovery.exe", b"standalone-reviewed-tool"
        ),
        subject.Nano3RecoveryPayloadInput("instructions", "RECOVER.txt", instructions),
        subject.Nano3RecoveryPayloadInput("release-public-key", "release.ed25519.pub", release_key),
        subject.Nano3RecoveryPayloadInput(
            "safety-public-key", "safety.ed25519.pub", _VALID_PUBLIC_KEYS[1]
        ),
        subject.Nano3RecoveryPayloadInput(
            "fixture-public-key", "fixture.ed25519.pub", _VALID_PUBLIC_KEYS[2]
        ),
    )


def _expected(
    inputs: tuple[subject.Nano3RecoveryPayloadInput, ...],
    *,
    board_info: str = _BOARD_INFO,
    image_info: str = _IMAGE_INFO,
) -> subject.Nano3RecoveryPayloadExpectedBindings:
    release_manifest_sha = _sha("signed release manifest")
    artifacts = tuple(
        subject.Nano3RecoveryArtifactExpectedBindings(
            role=item.role,
            filename=item.filename,
            sha256=_sha(item.data),
            size_bytes=len(item.data),
            provenance_label=f"record-label:{item.role}",
            provenance_record_sha256=(
                release_manifest_sha if item.role == "rollback" else _sha(f"{item.role}-provenance")
            ),
        )
        for item in inputs
    )
    by_role = {item.role: item for item in inputs}
    rollback_image = subject.KdImage(by_role["rollback"].data)
    rollback_parts = {item.name: item for item in rollback_image.partitions}
    authorities = tuple(
        subject.Nano3RecoveryAuthorityExpectedBindings(
            role=role,
            algorithm="ed25519",
            key_id="ed25519-sha256:" + _sha(by_role[role].data),
            designated_public_key_bytes=by_role[role].data,
            designated_public_key_sha256=_sha(by_role[role].data),
        )
        for role in subject.NANO3_RECOVERY_AUTHORITY_ROLE_ORDER
    )
    return subject.Nano3RecoveryPayloadExpectedBindings(
        payload_profile_revision=subject.NANO3_RECOVERY_PAYLOAD_PROFILE_REVISION,
        artifacts=artifacts,
        rollback=subject.Nano3RecoveryRollbackExpectedBindings(
            chip_info="k230",
            board_info=board_info,
            image_info=image_info,
            model_profile_revision=subject.NANO3_ROLLBACK_MODEL_PROFILE_REVISION,
            donor_revision="heater-nano3-user-owned-donor-v1",
            donor_sha256=_sha("independently held donor master"),
            release_manifest_sha256=release_manifest_sha,
            rootfs_1_content_size_bytes=rollback_parts["rootfs_1"].content_size,
            rootfs_1_content_sha256=(rollback_parts["rootfs_1"].content_sha256.hex()),
            rootfs_2_content_size_bytes=rollback_parts["rootfs_2"].content_size,
            rootfs_2_content_sha256=(rollback_parts["rootfs_2"].content_sha256.hex()),
        ),
        authorities=authorities,
    )


def _build(
    loader: bytes,
    *,
    inputs: Optional[tuple[subject.Nano3RecoveryPayloadInput, ...]] = None,
    expected: Optional[subject.Nano3RecoveryPayloadExpectedBindings] = None,
) -> subject.Nano3BuiltRecoveryPayload:
    selected = inputs or _inputs(loader)
    return subject.build_nano3_recovery_payload(
        selected,
        expected_bindings=expected or _expected(selected),
    )


def _medium(built: subject.Nano3BuiltRecoveryPayload) -> bytes:
    return built.immutable_payload_prefix_bytes + built.blank_receipt_journal_bytes


def _inspect(
    built: subject.Nano3BuiltRecoveryPayload,
    expected: subject.Nano3RecoveryPayloadExpectedBindings,
    medium: Optional[bytes] = None,
    *,
    digest: Optional[str] = None,
) -> subject.Nano3InspectedRecoveryPayload:
    return subject.inspect_nano3_recovery_payload(
        _medium(built) if medium is None else medium,
        expected_bindings=expected,
        expected_immutable_payload_prefix_size_bytes=(built.immutable_payload_prefix_size_bytes),
        expected_immutable_payload_prefix_sha256=(
            built.immutable_payload_prefix_sha256 if digest is None else digest
        ),
    )


def _canonical(value: object) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    ).encode("ascii")


def _rewrite_index(
    built: subject.Nano3BuiltRecoveryPayload,
    mutate: Callable[[dict[str, object]], None],
) -> tuple[bytes, str]:
    image = bytearray(_medium(built))
    fields = list(subject._HEADER.unpack_from(image))
    index_offset = int(fields[5])
    index_size = int(fields[6])
    prefix_size = int(fields[7])
    index = json.loads(bytes(image[index_offset : index_offset + index_size]))
    mutate(index)
    encoded = _canonical(index)
    assert index_offset + len(encoded) <= subject.NANO3_RECOVERY_PAYLOAD_HEADER_REGION_SIZE
    image[index_offset : subject.NANO3_RECOVERY_PAYLOAD_HEADER_REGION_SIZE] = b"\xff" * (
        subject.NANO3_RECOVERY_PAYLOAD_HEADER_REGION_SIZE - index_offset
    )
    image[index_offset : index_offset + len(encoded)] = encoded
    fields[6] = len(encoded)
    fields[12] = hashlib.sha256(encoded).digest()
    image[: subject._HEADER.size] = subject._HEADER.pack(*fields)
    prefix = bytes(image[:prefix_size])
    return bytes(image), hashlib.sha256(prefix).hexdigest()


def test_build_and_inspect_are_deterministic_and_separate_journal(loader: bytes):
    inputs = _inputs(loader)
    expected = _expected(inputs)
    first = _build(loader, inputs=inputs, expected=expected)
    second = _build(loader, inputs=inputs, expected=expected)
    assert first == second
    assert not hasattr(first, "medium_image_bytes")
    assert first.receipt_journal_offset == first.immutable_payload_prefix_size_bytes
    assert first.blank_receipt_journal_bytes == b"\xff" * first.receipt_journal_size_bytes

    inspected = _inspect(first, expected)
    assert inspected.immutable_payload_prefix_bytes == first.immutable_payload_prefix_bytes
    assert inspected.opaque_unverified_receipt_journal_bytes == first.blank_receipt_journal_bytes
    assert inspected.receipt_journal_status == "opaque-unverified"
    assert inspected.receipt_journal_verified is False
    assert not hasattr(inspected, "medium_image_bytes")


def test_all_authority_physical_and_secret_claims_are_hard_false(loader: bytes):
    built = _build(loader)
    for result in (built, _inspect(built, _expected(_inputs(loader)))):
        assert result.private_key_absence_proven is False
        assert result.secret_absence_proven is False
        assert result.authority_key_usability_proven is False
        assert result.authority_key_possession_proven is False
        assert result.authority_keys_trusted is False
        assert result.provenance_records_verified is False
        assert result.provenance_signatures_verified is False
        assert result.provenance_trusted is False
        assert result.receipt_journal_verified is False
        assert result.physical_medium_written is False
        assert result.physical_flush_proven is False
        assert result.physical_readback_proven is False
        assert result.authorizes_device_contact is False
        assert result.authorizes_mutation is False
        assert result.device_contact == "none"


def test_nonblank_journal_remains_opaque_and_outside_prefix_hash(loader: bytes):
    inputs = _inputs(loader)
    expected = _expected(inputs)
    built = _build(loader, inputs=inputs, expected=expected)
    medium = bytearray(_medium(built))
    medium[built.receipt_journal_offset + 9] = 0x41
    inspected = _inspect(built, expected, bytes(medium))
    assert inspected.immutable_payload_prefix_sha256 == built.immutable_payload_prefix_sha256
    assert inspected.opaque_unverified_receipt_journal_bytes[9] == 0x41
    assert inspected.receipt_journal_verified is False


def test_prefix_tamper_truncation_and_append_fail_closed(loader: bytes):
    inputs = _inputs(loader)
    expected = _expected(inputs)
    built = _build(loader, inputs=inputs, expected=expected)
    medium = bytearray(_medium(built))
    medium[built.entries[0].offset] ^= 1
    with pytest.raises(subject.Nano3RecoveryPayloadError, match="prefix SHA-256"):
        _inspect(built, expected, bytes(medium))
    for malformed in (_medium(built)[:-1], _medium(built) + b"\xff"):
        with pytest.raises(subject.Nano3RecoveryPayloadError, match="geometry"):
            _inspect(built, expected, malformed)


def test_unknown_index_key_overlap_and_path_fail_with_self_consistent_pin(loader: bytes):
    inputs = _inputs(loader)
    expected = _expected(inputs)
    built = _build(loader, inputs=inputs, expected=expected)

    def unknown(index: dict[str, object]) -> None:
        index["unknown"] = "forbidden"

    medium, digest = _rewrite_index(built, unknown)
    with pytest.raises(subject.Nano3RecoveryPayloadError, match="unknown"):
        _inspect(built, expected, medium, digest=digest)

    def overlap(index: dict[str, object]) -> None:
        entries = index["entries"]
        assert isinstance(entries, list)
        entries[1]["offset"] = entries[0]["offset"]

    medium, digest = _rewrite_index(built, overlap)
    with pytest.raises(subject.Nano3RecoveryPayloadError):
        _inspect(built, expected, medium, digest=digest)

    def path(index: dict[str, object]) -> None:
        entries = index["entries"]
        assert isinstance(entries, list)
        entries[0]["filename"] = "../rollback.kdimg"

    medium, digest = _rewrite_index(built, path)
    with pytest.raises(subject.Nano3RecoveryPayloadError, match="portable basename"):
        _inspect(built, expected, medium, digest=digest)


def test_boolean_layout_entry_tamper_and_padding_tamper_fail_closed(loader: bytes):
    inputs = _inputs(loader)
    expected = _expected(inputs)
    built = _build(loader, inputs=inputs, expected=expected)

    def boolean_layout(index: dict[str, object]) -> None:
        layout = index["layout"]
        assert isinstance(layout, dict)
        layout["format_version"] = True

    medium, digest = _rewrite_index(built, boolean_layout)
    with pytest.raises(subject.Nano3RecoveryPayloadError, match="must be an integer"):
        _inspect(built, expected, medium, digest=digest)

    for offset, message in (
        (built.entries[2].offset, "SHA-256 mismatch"),
        (built.entries[-1].offset + built.entries[-1].size_bytes, "padding"),
    ):
        changed = bytearray(_medium(built))
        changed[offset] ^= 1
        changed_prefix = bytes(changed[: built.immutable_payload_prefix_size_bytes])
        with pytest.raises(subject.Nano3RecoveryPayloadError, match=message):
            _inspect(
                built,
                expected,
                bytes(changed),
                digest=hashlib.sha256(changed_prefix).hexdigest(),
            )


def test_duplicate_and_noncanonical_json_fail_closed() -> None:
    duplicate = b'{"schema":"x","schema":"x"}\n'
    with pytest.raises(subject.Nano3RecoveryPayloadError, match="repeats JSON key"):
        subject._decode_canonical_index(duplicate)
    with pytest.raises(subject.Nano3RecoveryPayloadError, match="not canonical"):
        subject._decode_canonical_index(b'{ "schema":"x"}\n')


def test_depth_bomb_is_controlled_error() -> None:
    nested = b'{"entries":' + b"[" * 20 + b"0" + b"]" * 20 + b"}\n"
    with pytest.raises(subject.Nano3RecoveryPayloadError, match="nesting"):
        subject._decode_canonical_index(nested)


def test_inputs_must_be_exact_typed_ordered_tuple(loader: bytes):
    inputs = _inputs(loader)
    expected = _expected(inputs)
    with pytest.raises(subject.Nano3RecoveryPayloadError, match="seven-item tuple"):
        subject.build_nano3_recovery_payload(list(inputs), expected_bindings=expected)  # type: ignore[arg-type]
    with pytest.raises(subject.Nano3RecoveryPayloadError, match="roles/order"):
        subject.build_nano3_recovery_payload(tuple(reversed(inputs)), expected_bindings=expected)


@pytest.mark.parametrize("field", ["sha256", "size_bytes", "provenance_record_sha256"])
def test_independent_artifact_hash_size_and_provenance_are_mandatory(loader: bytes, field: str):
    inputs = _inputs(loader)
    expected = _expected(inputs)
    artifacts = list(expected.artifacts)
    replacement: object = len(inputs[2].data) + 1 if field == "size_bytes" else _sha("wrong")
    artifacts[2] = replace(artifacts[2], **{field: replacement})
    changed = replace(expected, artifacts=tuple(artifacts))
    if field == "provenance_record_sha256":
        built = _build(loader, inputs=inputs, expected=expected)
        with pytest.raises(subject.Nano3RecoveryPayloadError, match="entries differ"):
            _inspect(built, changed)
    else:
        with pytest.raises(subject.Nano3RecoveryPayloadError):
            _build(loader, inputs=inputs, expected=changed)


def test_rollback_board_image_and_profile_are_independently_pinned(loader: bytes):
    inputs = _inputs(loader)
    expected = _expected(inputs)
    for changed in (
        replace(expected.rollback, board_info="other nano3 board"),
        replace(expected.rollback, image_info="other rollback image"),
        replace(expected.rollback, model_profile_revision="nano3-other-profile"),
    ):
        with pytest.raises(subject.Nano3RecoveryPayloadError):
            _build(loader, inputs=inputs, expected=replace(expected, rollback=changed))


@pytest.mark.parametrize("board_info", ["stock nano3s", "not-nano3", "stock nano3 extra"])
def test_rollback_board_identity_is_exact_not_substring(loader: bytes, board_info: str) -> None:
    rollback = _rollback(board_info=board_info)
    inputs = _inputs(loader, rollback=rollback)
    with pytest.raises(subject.Nano3RecoveryPayloadError, match="exact Nano 3"):
        _build(
            loader,
            inputs=inputs,
            expected=_expected(inputs, board_info=board_info),
        )


def test_nonzero_kdimg_header_flag_is_rejected(loader: bytes) -> None:
    rollback = _rollback(header_flag=1)
    inputs = _inputs(loader, rollback=rollback)
    with pytest.raises(subject.Nano3RecoveryPayloadError, match="two V2 partitions"):
        _build(loader, inputs=inputs, expected=_expected(inputs))


@pytest.mark.parametrize(
    ("field_name", "replacement"),
    [
        ("rootfs_1_content_size_bytes", subject.NANO3_ROOTFS_SLOTS[0][2] - 1),
        ("rootfs_1_content_sha256", _sha("wrong-rootfs-1")),
        ("rootfs_2_content_size_bytes", subject.NANO3_ROOTFS_SLOTS[1][2] - 1),
        ("rootfs_2_content_sha256", _sha("wrong-rootfs-2")),
    ],
)
def test_per_slot_content_size_and_sha_are_independently_bound(
    loader: bytes, field_name: str, replacement: object
) -> None:
    inputs = _inputs(loader)
    expected = _expected(inputs)
    changed = replace(expected.rollback, **{field_name: replacement})
    with pytest.raises(subject.Nano3RecoveryPayloadError):
        _build(loader, inputs=inputs, expected=replace(expected, rollback=changed))


@pytest.mark.parametrize("malformation", ["one-byte", "random", "truncated"])
def test_self_hashed_non_ubi_or_incomplete_rootfs_slots_are_rejected(
    loader: bytes, malformation: str
) -> None:
    valid = _rootfs_slot("rootfs_1")
    if malformation == "one-byte":
        first = b"A"
    elif malformation == "random":
        first = b"\xa5" * len(valid)
    else:
        first = valid[: -subject.NANO3_ROOTFS_ERASE_BYTES]
    specs = (
        KdimgPartSpec(
            "rootfs_1",
            first,
            subject.NANO3_ROOTFS_SLOTS[0][1],
            subject.NANO3_ROOTFS_SLOTS[0][2],
            subject.NANO3_ROOTFS_ERASE_BYTES,
        ),
        KdimgPartSpec(
            "rootfs_2",
            _rootfs_slot("rootfs_2"),
            subject.NANO3_ROOTFS_SLOTS[1][1],
            subject.NANO3_ROOTFS_SLOTS[1][2],
            subject.NANO3_ROOTFS_ERASE_BYTES,
        ),
    )
    rollback = _rollback(specs=specs)
    inputs = _inputs(loader, rollback=rollback)
    with pytest.raises(subject.Nano3RecoveryPayloadError, match="rootfs_1|UBI"):
        _build(loader, inputs=inputs, expected=_expected(inputs))


def test_self_hashed_ubi_header_corruption_is_rejected(loader: bytes) -> None:
    corrupt = bytearray(_rootfs_slot("rootfs_1"))
    corrupt[5] = 1
    specs = (
        KdimgPartSpec(
            "rootfs_1",
            bytes(corrupt),
            subject.NANO3_ROOTFS_SLOTS[0][1],
            subject.NANO3_ROOTFS_SLOTS[0][2],
            subject.NANO3_ROOTFS_ERASE_BYTES,
        ),
        KdimgPartSpec(
            "rootfs_2",
            _rootfs_slot("rootfs_2"),
            subject.NANO3_ROOTFS_SLOTS[1][1],
            subject.NANO3_ROOTFS_SLOTS[1][2],
            subject.NANO3_ROOTFS_ERASE_BYTES,
        ),
    )
    rollback = _rollback(specs=specs)
    inputs = _inputs(loader, rollback=rollback)
    with pytest.raises(subject.Nano3RecoveryPayloadError, match="UBI structure"):
        _build(loader, inputs=inputs, expected=_expected(inputs))


def _repair_kdimg_crcs(image: bytearray, *, table_changed: bool = False) -> None:
    if table_changed:
        table = image[
            subject.KDIMG_HEADER_SIZE : subject.KDIMG_HEADER_SIZE
            + 2 * subject.KDIMG_PART_STRUCT_SIZE
        ]
        struct.pack_into("<I", image, 20, zlib.crc32(table) & 0xFFFFFFFF)
    image[4:8] = b"\x00" * 4
    struct.pack_into(
        "<I",
        image,
        4,
        zlib.crc32(image[: subject.KDIMG_HEADER_SIZE]) & 0xFFFFFFFF,
    )


@pytest.mark.parametrize("target", ["header", "partition-table"])
def test_nonzero_kdimg_reserved_bytes_are_rejected(loader: bytes, target: str) -> None:
    rollback = bytearray(_rollback())
    if target == "header":
        rollback[152] = 1
        _repair_kdimg_crcs(rollback)
    else:
        rollback[subject.KDIMG_HEADER_SIZE + 0x68] = 1
        _repair_kdimg_crcs(rollback, table_changed=True)
    inputs = _inputs(loader, rollback=bytes(rollback))
    with pytest.raises(subject.Nano3RecoveryPayloadError, match="reserved bytes"):
        _build(loader, inputs=inputs, expected=_expected(inputs))


def test_nonzero_kdimg_string_tail_is_rejected(loader: bytes) -> None:
    rollback = bytearray(_rollback())
    board_field_start = 88
    terminator = rollback.index(0, board_field_start, board_field_start + 64)
    rollback[terminator + 1] = ord("X")
    _repair_kdimg_crcs(rollback)
    inputs = _inputs(loader, rollback=bytes(rollback))
    with pytest.raises(subject.Nano3RecoveryPayloadError, match="after its NUL"):
        _build(loader, inputs=inputs, expected=_expected(inputs))


def _malicious_specs(
    *,
    first_offset: Optional[int] = None,
    second_offset: Optional[int] = None,
    first_size: Optional[int] = None,
    reversed_order: bool = False,
    extra: bool = False,
) -> tuple[KdimgPartSpec, ...]:
    specs = [
        KdimgPartSpec(
            "rootfs_1",
            _rootfs_slot("rootfs_1"),
            subject.NANO3_ROOTFS_SLOTS[0][1] if first_offset is None else first_offset,
            subject.NANO3_ROOTFS_SLOTS[0][2] if first_size is None else first_size,
            subject.NANO3_ROOTFS_ERASE_BYTES,
        ),
        KdimgPartSpec(
            "rootfs_2",
            _rootfs_slot("rootfs_2"),
            subject.NANO3_ROOTFS_SLOTS[1][1] if second_offset is None else second_offset,
            subject.NANO3_ROOTFS_SLOTS[1][2],
            subject.NANO3_ROOTFS_ERASE_BYTES,
        ),
    ]
    if extra:
        specs.append(KdimgPartSpec("wifi_config", b"password=secret", 0x01000000, 0x1000, 0x1000))
    if reversed_order:
        specs.reverse()
    return tuple(specs)


@pytest.mark.parametrize(
    "specs",
    (
        _malicious_specs(first_offset=0),
        _malicious_specs(second_offset=subject.NANO3_ROOTFS_SLOTS[0][1] + 0x1000),
        _malicious_specs(reversed_order=True),
        _malicious_specs(extra=True),
    ),
)
def test_wrong_offset_overlap_order_and_extra_credential_partition_are_rejected(
    loader: bytes, specs: tuple[KdimgPartSpec, ...]
):
    rollback = _rollback(specs=specs)
    inputs = _inputs(loader, rollback=rollback)
    with pytest.raises(subject.Nano3RecoveryPayloadError):
        _build(loader, inputs=inputs, expected=_expected(inputs))


def test_huge_declared_part_size_is_rejected_without_padding_verification(
    loader: bytes, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(
        subject.KdImage,
        "verify_all",
        lambda _self: pytest.fail("padding verifier must never be called"),
    )
    rollback = _rollback(specs=_malicious_specs(first_size=0xFFFFFFFF))
    inputs = _inputs(loader, rollback=rollback)
    with pytest.raises(subject.Nano3RecoveryPayloadError, match="geometry"):
        _build(loader, inputs=inputs, expected=_expected(inputs))


def test_authority_algorithm_key_id_and_exact_bytes_are_bound(loader: bytes):
    inputs = _inputs(loader)
    expected = _expected(inputs)
    authorities = list(expected.authorities)
    for changed in (
        replace(authorities[0], algorithm="x25519"),
        replace(authorities[0], key_id="ed25519-sha256:" + _sha("wrong")),
        replace(authorities[0], designated_public_key_bytes=b"X" * 32),
    ):
        candidate = list(authorities)
        candidate[0] = changed
        with pytest.raises(subject.Nano3RecoveryPayloadError):
            _build(loader, inputs=inputs, expected=replace(expected, authorities=tuple(candidate)))


@pytest.mark.parametrize(
    "invalid_key",
    [
        b"\x00" * 32,
        b"\x01" + b"\x00" * 31,
        ((1 << 255) - 19).to_bytes(32, "little"),
        b"\xff" * 32,
    ],
)
def test_zero_small_order_and_noncanonical_ed25519_keys_are_rejected(
    loader: bytes, invalid_key: bytes
) -> None:
    inputs = _inputs(loader, release_key=invalid_key)
    with pytest.raises(
        subject.Nano3RecoveryPayloadError,
        match="small-order|non-canonical|curve point",
    ):
        _build(loader, inputs=inputs, expected=_expected(inputs))


def test_deceptive_provenance_label_is_rejected(loader: bytes) -> None:
    inputs = _inputs(loader)
    expected = _expected(inputs)
    artifacts = list(expected.artifacts)
    artifacts[2] = replace(
        artifacts[2], provenance_label="cryptographically-verified-by-trusted-reviewer"
    )
    with pytest.raises(subject.Nano3RecoveryPayloadError, match="neutral label"):
        _build(
            loader,
            inputs=inputs,
            expected=replace(expected, artifacts=tuple(artifacts)),
        )


def test_raw_seed_indistinguishability_and_printable_secret_are_not_overclaimed(loader: bytes):
    designated_seed_like_bytes = bytes.fromhex("58" + "66" * 31)
    inputs = _inputs(
        loader,
        release_key=designated_seed_like_bytes,
        instructions=b"wifi_password=caller-supplied-printable-secret\n",
    )
    built = _build(loader, inputs=inputs, expected=_expected(inputs))
    assert built.private_key_absence_proven is False
    assert built.secret_absence_proven is False
    assert "private-seed-indistinguishable" in built.authorities[0].key_material_semantics


def test_known_textual_private_key_marker_still_fails_closed(loader: bytes):
    inputs = list(_inputs(loader))
    inputs[2] = replace(inputs[2], data=b"-----BEGIN PRIVATE KEY-----\nsecret")
    selected = tuple(inputs)
    with pytest.raises(subject.Nano3RecoveryPayloadError, match="private-key marker"):
        _build(loader, inputs=selected, expected=_expected(selected))


def test_result_flags_cannot_be_forged_through_constructor(loader: bytes):
    built = _build(loader)
    constructor_fields = dataclasses.fields(built)
    assert all(
        not field.init
        for field in constructor_fields
        if field.name.endswith("_proven")
        or field.name.endswith("_trusted")
        or field.name.endswith("_verified")
        or field.name.startswith("authorizes_")
    )
