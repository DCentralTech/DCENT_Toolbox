# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

from dataclasses import FrozenInstanceError
from decimal import Decimal
import gzip
import hashlib
import io
from pathlib import Path
import tarfile

import pytest

from dcent_toolbox.core.apw9_framed_i2c import (
    COMMAND_TO_REPLY_DELAY_US,
    FIXED_REPLY_BYTES,
    GUIDE_MAX_CENTIVOLTS,
    GUIDE_MIN_CENTIVOLTS,
    HELD_APW9_ROOTS,
    I2C_REGISTER_SELECTOR,
    JIG_APW9_IDENTITY_BYTE,
    JIG_PACKED_FPGA_SELECTOR_BYTE,
    LINUX_I2C_ADDRESS_7BIT,
    LOW_LEVEL_MAX_ATTEMPTS,
    REJECTED_MISFILED_SHA256,
    VERSION_QUERY_MAX_CALLS,
    VERSION_QUERY_MAX_WIRE_ATTEMPTS,
    Apw9Command,
    Apw9FrameError,
    additive_checksum16,
    classify_jig_probe_byte,
    classify_reply_attempt,
    dac_code_for_centivolts,
    dac_quantization_step_volts,
    decode_frame,
    decode_reply,
    decode_request,
    encode_request,
    encode_voltage_request_centivolts,
    proof_scope,
    raw_centivolts_to_volts,
    represented_voltage_for_dac_code,
)
from dcent_toolbox.core.held_bitmain_signed_tar_corpus_manifest import (
    HELD_PROFILES,
    inspect_signed_tar,
)
from dcent_toolbox.core.uboot_legacy_image import (
    UbootLegacyLimits,
    parse_uboot_legacy_image,
    require_uboot_legacy_profile,
)


def _reply(opcode: int, payload: bytes = b"\x01\x00") -> bytes:
    body = bytes((6, opcode)) + payload
    return b"\x55\xaa" + body + additive_checksum16(body).to_bytes(2, "little")


def test_exact_held_command_vectors_and_checksum_scope() -> None:
    assert encode_request(Apw9Command.GET_FIRMWARE_VERSION) == bytes.fromhex("55aa04010500")
    assert encode_request(Apw9Command.GET_TYPE_VERSION) == bytes.fromhex("55aa04020600")
    assert encode_request(Apw9Command.SET_VOLTAGE, dac_code=0xC8) == bytes.fromhex(
        "55aa0683c8005101"
    )
    assert additive_checksum16(bytes.fromhex("0683c800")) == 0x0151


@pytest.mark.parametrize(
    ("command", "opcode", "payload"),
    [
        (Apw9Command.GET_FIRMWARE_VERSION, 0x01, b""),
        (Apw9Command.GET_TYPE_VERSION, 0x02, b""),
        (Apw9Command.SET_VOLTAGE, 0x83, b"\x14\x00"),
    ],
)
def test_request_round_trip_is_canonical(command, opcode, payload) -> None:
    kwargs = {"dac_code": payload[0]} if command is Apw9Command.SET_VOLTAGE else {}
    raw = encode_request(command, **kwargs)
    frame = decode_request(raw)
    assert frame.opcode == opcode
    assert frame.payload == payload
    assert frame.length_field == len(raw) - 2
    assert frame.checksum_state == "verified-16-bit-additive-little-endian"
    with pytest.raises(FrozenInstanceError):
        frame.opcode = 0  # type: ignore[misc]


@pytest.mark.parametrize(
    ("raw", "match"),
    [
        (b"", "length"),
        (b"\x55\xaa\x04\x01\x05", "length"),
        (bytes.fromhex("54aa04010500"), "preamble"),
        (bytes.fromhex("55aa05010500"), "length field"),
        (bytes.fromhex("55aa04010501"), "checksum"),
        (bytes.fromhex("55aa03010400"), "length field"),
    ],
)
def test_frame_refusals_fail_closed(raw, match) -> None:
    with pytest.raises(Apw9FrameError, match=match):
        decode_frame(raw)


def test_mutable_or_unbounded_frame_inputs_refuse() -> None:
    with pytest.raises(Apw9FrameError, match="immutable"):
        decode_frame(bytearray(bytes.fromhex("55aa04010500")))  # type: ignore[arg-type]
    with pytest.raises(Apw9FrameError, match="immutable"):
        additive_checksum16(bytearray(b"x"))  # type: ignore[arg-type]
    with pytest.raises(Apw9FrameError, match="bounded"):
        decode_frame(b"\x55\xaa" + bytes(256))


def test_unknown_opcode_can_be_structurally_observed_but_not_admitted_as_request() -> None:
    raw = _reply(0x44, b"\x00\x00")
    assert decode_frame(raw).opcode == 0x44
    with pytest.raises(Apw9FrameError, match="not present"):
        decode_request(raw)
    with pytest.raises(Apw9FrameError, match="not an admitted"):
        encode_request(0x44)


def test_request_shape_and_argument_refusals() -> None:
    with pytest.raises(Apw9FrameError, match="requires"):
        encode_request(Apw9Command.SET_VOLTAGE)
    with pytest.raises(Apw9FrameError, match="cannot carry"):
        encode_request(Apw9Command.GET_FIRMWARE_VERSION, dac_code=1)
    with pytest.raises(Apw9FrameError, match="integer byte"):
        encode_request(Apw9Command.SET_VOLTAGE, dac_code=256)
    with pytest.raises(Apw9FrameError, match="not an admitted"):
        encode_request(True)
    with pytest.raises(Apw9FrameError, match="payload"):
        decode_request(_reply(Apw9Command.SET_VOLTAGE, b"\x14\x01"))


@pytest.mark.parametrize(
    ("command", "value"),
    [
        (Apw9Command.GET_FIRMWARE_VERSION, 0x31),
        (Apw9Command.GET_TYPE_VERSION, 0x09),
    ],
)
def test_version_reply_reports_only_byte_four(command, value) -> None:
    request = encode_request(command)
    analysis = decode_reply(request, _reply(command, bytes((value, 0xA5))))
    assert analysis.reported_value == value
    assert analysis.usable_value is True
    assert analysis.retry_required is False
    assert analysis.reply.payload[1] == 0xA5
    assert analysis.transport_integrity_verified is True
    assert analysis.device_action_success_authorized is False
    assert analysis.telemetry_authority is False


def test_zero_version_is_structurally_valid_but_semantically_retried() -> None:
    request = encode_request(Apw9Command.GET_FIRMWARE_VERSION)
    analysis = decode_reply(request, _reply(Apw9Command.GET_FIRMWARE_VERSION, b"\x00\xff"))
    assert analysis.semantic_state == "zero-value-retry-required"
    assert analysis.reported_value == 0
    assert analysis.usable_value is False
    assert analysis.retry_required is True


def test_set_voltage_reply_is_echo_only_and_never_proves_the_rail_changed() -> None:
    request = encode_request(Apw9Command.SET_VOLTAGE, dac_code=0x14)
    analysis = decode_reply(request, _reply(Apw9Command.SET_VOLTAGE, b"\xde\xad"))
    assert analysis.semantic_state == "framed-echo-only-set-voltage-payload-opaque"
    assert analysis.reported_value is None
    assert analysis.usable_value is False
    assert analysis.device_action_success_authorized is False


@pytest.mark.parametrize(
    ("reply", "match"),
    [
        (_reply(Apw9Command.GET_TYPE_VERSION), "opcode"),
        (bytes.fromhex("55aa04010500"), "eight-byte"),
        (bytes.fromhex("55aa060101000900"), "checksum"),
    ],
)
def test_reply_echo_length_and_checksum_refusals(reply, match) -> None:
    request = encode_request(Apw9Command.GET_FIRMWARE_VERSION)
    with pytest.raises(Apw9FrameError, match=match):
        decode_reply(request, reply)


def test_retry_classifier_models_three_low_level_attempts_without_weakening_decoder() -> None:
    request = encode_request(Apw9Command.GET_FIRMWARE_VERSION)
    first = classify_reply_attempt(request, None, low_level_attempt=1)
    assert first.structural_integrity_accepted is False
    assert first.semantic_value_usable is False
    assert first.retry_required is True
    assert first.retry_layer == "low-level-sender"
    assert first.remaining_low_level_attempts == 2

    malformed = classify_reply_attempt(request, b"bad", low_level_attempt=2)
    assert malformed.structural_integrity_accepted is False
    assert malformed.semantic_value_usable is False
    assert malformed.retry_required is True
    assert malformed.retry_layer == "low-level-sender"
    assert malformed.reason.startswith("malformed-reply:")

    last = classify_reply_attempt(request, None, low_level_attempt=3)
    assert last.retry_required is False
    assert last.retry_layer == "exhausted"
    assert last.remaining_low_level_attempts == 0
    with pytest.raises(Apw9FrameError, match="1..3"):
        classify_reply_attempt(request, None, low_level_attempt=4)
    with pytest.raises(Apw9FrameError, match="not present"):
        classify_reply_attempt(_reply(0x44), None, low_level_attempt=1)

    zero = classify_reply_attempt(
        request,
        _reply(Apw9Command.GET_FIRMWARE_VERSION, b"\x00\x00"),
        low_level_attempt=1,
    )
    assert zero.structural_integrity_accepted is True
    assert zero.semantic_value_usable is False
    assert zero.retry_required is True
    assert zero.retry_layer == "version-getter"
    assert zero.remaining_low_level_attempts == 0


def test_exact_retry_transport_and_address_constants_are_separate() -> None:
    assert LOW_LEVEL_MAX_ATTEMPTS == 3
    assert VERSION_QUERY_MAX_CALLS == 3
    assert VERSION_QUERY_MAX_WIRE_ATTEMPTS == 9
    assert COMMAND_TO_REPLY_DELAY_US == 500_000
    assert FIXED_REPLY_BYTES == 8
    assert LINUX_I2C_ADDRESS_7BIT == 0x10
    assert I2C_REGISTER_SELECTOR == 0x11
    assert JIG_PACKED_FPGA_SELECTOR_BYTE == 0x52
    assert JIG_PACKED_FPGA_SELECTOR_BYTE != LINUX_I2C_ADDRESS_7BIT


def test_probe_classifier_requires_the_exact_positive_marker() -> None:
    positive = classify_jig_probe_byte(JIG_APW9_IDENTITY_BYTE)
    assert positive.apw9_marker_observed is True
    assert positive.classification == "apw9-3600w-marker-observed"
    for value in (0x00, 0xF4, 0xF6, 0xFF):
        negative = classify_jig_probe_byte(value)
        assert negative.apw9_marker_observed is False
        assert negative.apw8_identity_authorized is False
        assert "not-an-authorized-identity" in negative.classification


def test_voltage_curve_units_range_and_quantization_are_bounded() -> None:
    assert GUIDE_MIN_CENTIVOLTS == 1_450
    assert GUIDE_MAX_CENTIVOLTS == 2_100
    assert Decimal("0.02790") < dac_quantization_step_volts() < Decimal("0.02791")
    assert Decimal("21.36") < represented_voltage_for_dac_code(0) < Decimal("21.361")
    assert Decimal("14.244") < represented_voltage_for_dac_code(255) < Decimal("14.245")
    assert dac_code_for_centivolts(1_450) == 245
    assert dac_code_for_centivolts(2_100) == 12
    for refused in (1_449, 2_101):
        with pytest.raises(Apw9FrameError, match="14.5..21.0"):
            dac_code_for_centivolts(refused)

    # Exhaustive pin for every admitted integer-centivolt input.  This catches
    # any later decimal approximation or cast/rounding drift.
    guide_band_codes = bytes(
        dac_code_for_centivolts(value)
        for value in range(GUIDE_MIN_CENTIVOLTS, GUIDE_MAX_CENTIVOLTS + 1)
    )
    assert len(guide_band_codes) == 651
    assert hashlib.sha256(guide_band_codes).hexdigest() == (
        "3698d9cb5cc8281fb355c7c32954b430bfbb0aa2db4371f9cdb2f2ada25725f2"
    )


def test_voltage_encoder_is_pure_and_does_not_claim_write_success() -> None:
    evidence = encode_voltage_request_centivolts(1_800)
    assert evidence.requested_centivolts == 1_800
    assert evidence.dac_code == 120
    assert evidence.frame == bytes.fromhex("55aa068378000101")
    assert evidence.within_first_party_guide_range is True
    assert evidence.hardware_write_authority is False
    assert decode_request(evidence.frame).payload == b"\x78\x00"
    assert raw_centivolts_to_volts(1_800) == Decimal("18")
    with pytest.raises(Apw9FrameError, match="unsigned"):
        raw_centivolts_to_volts(-1)


def test_proof_scope_is_explicitly_non_authorizing_and_telemetry_empty() -> None:
    scope = proof_scope()
    assert scope["device_contact"] == "none"
    assert scope["network_contact"] == "none"
    for field in (
        "i2c_backend_provided",
        "gpio_backend_provided",
        "runtime_authority",
        "hardware_write_authority",
        "install_authority",
        "materialization_authority",
        "model_wide_authority",
        "set_voltage_success_authorized_by_reply",
        "telemetry_authority",
        "writer_authority",
    ):
        assert scope[field] is False
    assert scope["telemetry_commands_proven"] == ()
    assert scope["rejected_t17_misfiled_sha256"] == REJECTED_MISFILED_SHA256


def test_exact_signed_root_profiles_pin_shared_library_and_distinct_jigs() -> None:
    assert tuple(pin.model_claim for pin in HELD_APW9_ROOTS) == (
        "Antminer S17",
        "Antminer S17 Pro",
    )
    assert {pin.libplatform_sha256 for pin in HELD_APW9_ROOTS} == {
        "a1ae931fd9b1a89034139418a60fb433f34f7840a26253eb3efc73c6626c4a53"
    }
    assert {pin.jig_sha256 for pin in HELD_APW9_ROOTS} == {
        "4f367e589aebc5bdd347c76331f8e18940f6563b3469b28f4f788ffafaec24f7",
        "bb00ad8092367f6cf39df447a43dbb9a516d2dc8754ca2db8106adfe889df665",
    }
    assert all(pin.production_trust_authorized is False for pin in HELD_APW9_ROOTS)
    assert {pin.signer_chain_state for pin in HELD_APW9_ROOTS} == {
        "verified-to-separate-held-root-evidence"
    }
    assert {pin.root_evidence_id for pin in HELD_APW9_ROOTS} == {"s17-third-party-carried-root"}
    assert REJECTED_MISFILED_SHA256 not in {pin.bmminer_sha256 for pin in HELD_APW9_ROOTS} | {
        pin.jig_sha256 for pin in HELD_APW9_ROOTS
    }


_REPO_ROOT = Path(__file__).resolve().parents[3]
_HELD_ROOT = _REPO_ROOT / "Latest Bitmain FW"
_HELD_PATHS = tuple(_HELD_ROOT / pin.archive_filename for pin in HELD_APW9_ROOTS)


@pytest.mark.skipif(
    not all(path.is_file() for path in _HELD_PATHS),
    reason="exact operator-held signed S17/S17 Pro roots not present",
)
def test_exact_held_signed_roots_verify_and_contain_only_the_bounded_apw9_anchors() -> None:
    for pin, path in zip(HELD_APW9_ROOTS, _HELD_PATHS):
        report = inspect_signed_tar(path, HELD_PROFILES[path.name], workspace_root=_REPO_ROOT)
        assert report["signature"]["payload_signature_state"] == "verified"
        assert report["signature"]["signer_chain_state"] == (
            "verified-to-separate-held-root-evidence"
        )
        assert report["signature"]["production_trust_authorized"] is False
        assert report["proof_scope"]["install_authority"] is False
        assert report["proof_scope"]["writer_semantics_authority"] is False

        outer = path.read_bytes()
        assert len(outer) == pin.outer_size_bytes
        assert hashlib.sha256(outer).hexdigest() == pin.outer_sha256
        with tarfile.open(fileobj=io.BytesIO(outer), mode="r:gz") as archive:
            nested = archive.extractfile("fw.tar.gz").read()  # type: ignore[union-attr]
        assert len(nested) == pin.nested_size_bytes
        assert hashlib.sha256(nested).hexdigest() == pin.nested_sha256
        with tarfile.open(fileobj=io.BytesIO(nested), mode="r:gz") as archive:
            ramdisk = archive.extractfile("uramdisk.image.gz").read()  # type: ignore[union-attr]
        assert len(ramdisk) == pin.ramdisk_size_bytes
        assert hashlib.sha256(ramdisk).hexdigest() == pin.ramdisk_sha256

        image = require_uboot_legacy_profile(
            parse_uboot_legacy_image(
                ramdisk,
                limits=UbootLegacyLimits(
                    max_total_bytes=14_000_000,
                    max_payload_bytes=14_000_000,
                ),
            ),
            os_id=5,
            architecture_id=2,
            image_type_id=3,
            compression_id=1,
        )
        expanded = gzip.decompress(image.payload)
        assert len(expanded) == pin.expanded_ext2_size_bytes
        assert hashlib.sha256(expanded).hexdigest() == pin.expanded_ext2_sha256
        assert expanded.count(bytes.fromhex("55aa04010500")) == 2
        assert expanded.count(bytes.fromhex("55aa04020600")) == 2
        assert expanded.count(bytes.fromhex("55aa0683")) == 3
        assert expanded.count(b"power type APW9 3600W") == 1
        assert expanded.count(b"echo 0 > /sys/class/gpio/gpio907/value") == 1
        assert expanded.count(b"echo 1 > /sys/class/gpio/gpio907/value") == 1
