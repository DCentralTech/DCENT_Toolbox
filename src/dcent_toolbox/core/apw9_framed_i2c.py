# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure, offline codec for the held S17/S17 Pro APW9 framing evidence.

This module deliberately stops at immutable bytes and semantic observations.  It
does not open an I2C bus, touch GPIO, contact a miner, or claim that a structurally
valid reply proves that a voltage changed.  The wire constants are bounded to the
three commands present in the exact signed S17/S17 Pro roots.

The Linux 7-bit I2C address (``0x10``) and register/selector byte (``0x11``)
come from the shared exact stock ``libplatform.so`` sender.  The jig's packed
FPGA transaction word contains ``0x52``; that field is retained as a distinct
observation and is never exposed as a Linux I2C address.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from enum import IntEnum
from typing import Optional, Tuple, Union


SCHEMA_VERSION = 1

PREAMBLE = b"\x55\xaa"
MIN_FRAME_BYTES = 6
MAX_FRAME_BYTES = 257

LINUX_I2C_ADDRESS_7BIT = 0x10
I2C_REGISTER_SELECTOR = 0x11
JIG_PACKED_FPGA_SELECTOR_BYTE = 0x52
JIG_APW9_IDENTITY_BYTE = 0xF5

LOW_LEVEL_MAX_ATTEMPTS = 3
VERSION_QUERY_MAX_CALLS = 3
VERSION_QUERY_MAX_WIRE_ATTEMPTS = LOW_LEVEL_MAX_ATTEMPTS * VERSION_QUERY_MAX_CALLS
FIXED_REPLY_BYTES = 8
COMMAND_TO_REPLY_DELAY_US = 500_000

# Exact binary64 literals recovered from the shared signed-root library.  Hex
# float notation preserves the IEEE-754 bit patterns rather than reconstructing
# them from rounded decimal display strings.
_DAC_INTERCEPT_F64 = float.fromhex("0x1.7eb4b4aec8d5cp+9")
_DAC_SLOPE_PER_VOLT_F64 = float.fromhex("0x1.1eaaaa7ded6bbp+5")
_CENTIVOLTS_PER_VOLT = Decimal(100)

# First-party APW9 maintenance-guide limits.  The wider mathematical inverse
# of the vendor DAC curve is evidence, not permission to exceed this band.
GUIDE_MIN_CENTIVOLTS = 1_450
GUIDE_MAX_CENTIVOLTS = 2_100

REJECTED_MISFILED_SHA256 = "9283110862c74a7546923915be3a3d639768b56bf769577a47908df704887b8b"


class Apw9FrameError(ValueError):
    """The supplied bytes violate the exact bounded APW9 framing contract."""


class Apw9Command(IntEnum):
    """Commands present in both exact signed S17 and S17 Pro roots."""

    GET_FIRMWARE_VERSION = 0x01
    GET_TYPE_VERSION = 0x02
    SET_VOLTAGE = 0x83


@dataclass(frozen=True)
class Apw9Frame:
    """One checksum-verified immutable frame."""

    raw: bytes
    length_field: int
    opcode: int
    payload: bytes
    checksum: int
    checksum_state: str = "verified-16-bit-additive-little-endian"


@dataclass(frozen=True)
class Apw9Reply:
    """Bounded meaning of one structurally valid reply."""

    request: Apw9Frame
    reply: Apw9Frame
    command: Apw9Command
    semantic_state: str
    reported_value: Optional[int]
    usable_value: bool
    retry_required: bool
    retry_reason: Optional[str]
    transport_integrity_verified: bool = True
    device_action_success_authorized: bool = False
    telemetry_authority: bool = False


@dataclass(frozen=True)
class Apw9ReplyAttempt:
    """Retry-oriented classification without weakening the strict decoder."""

    structural_integrity_accepted: bool
    semantic_value_usable: bool
    retry_required: bool
    retry_layer: str
    reason: str
    analysis: Optional[Apw9Reply]
    remaining_low_level_attempts: int


@dataclass(frozen=True)
class Apw9ProbeObservation:
    """Meaning of the exact jig's one-byte PSU-family probe."""

    raw_byte: int
    apw9_marker_observed: bool
    classification: str
    apw8_identity_authorized: bool = False
    model_wide_authority: bool = False


@dataclass(frozen=True)
class Apw9VoltageEncoding:
    """Guide-bounded set-voltage encoding and its mathematical curve value."""

    requested_centivolts: int
    dac_code: int
    represented_volts: Decimal
    quantization_error_volts: Decimal
    frame: bytes
    within_first_party_guide_range: bool = True
    hardware_write_authority: bool = False


@dataclass(frozen=True)
class HeldApw9RootPin:
    """Exact signed-root and inner-file identities used for this clean-room RE."""

    model_claim: str
    archive_filename: str
    outer_size_bytes: int
    outer_sha256: str
    nested_size_bytes: int
    nested_sha256: str
    ramdisk_size_bytes: int
    ramdisk_sha256: str
    expanded_ext2_size_bytes: int
    expanded_ext2_sha256: str
    bmminer_size_bytes: int
    bmminer_sha256: str
    jig_size_bytes: int
    jig_sha256: str
    libplatform_size_bytes: int
    libplatform_sha256: str
    signer_chain_state: str = "verified-to-separate-held-root-evidence"
    root_evidence_id: str = "s17-third-party-carried-root"
    root_provenance_scope: str = "held-third-party-carried-not-independent-vendor-root"
    production_trust_authorized: bool = False


HELD_APW9_ROOTS: Tuple[HeldApw9RootPin, ...] = (
    HeldApw9RootPin(
        model_claim="Antminer S17",
        archive_filename="Antminer-S17-user-OM-202004271323-sig_5835.tar.gz",
        outer_size_bytes=17_269_095,
        outer_sha256="6adb73b008443e4bc9fcd97e1d7014d95dac6afcb426fe5febcc4f240a62d6b2",
        nested_size_bytes=17_274_127,
        nested_sha256="18e045d1a420825501b68c23212bae3526660c9b3f382f2dc65fa5ab3ac0a17f",
        ramdisk_size_bytes=13_026_172,
        ramdisk_sha256="d33d5cede6d125340c24869aa0a209d8e04c56425713f24c593ae5ce657026cb",
        expanded_ext2_size_bytes=104_857_600,
        expanded_ext2_sha256="6ed450622d27e77e3cc49fc09b9a5ad09a407471573186fb89ba1afb90cc2032",
        bmminer_size_bytes=543_775,
        bmminer_sha256="1404e188d2f307d70e3f4d09b85f1a46ce42b2e0d79a1d8980413886f4f3d592",
        jig_size_bytes=284_767,
        jig_sha256="4f367e589aebc5bdd347c76331f8e18940f6563b3469b28f4f788ffafaec24f7",
        libplatform_size_bytes=109_080,
        libplatform_sha256="a1ae931fd9b1a89034139418a60fb433f34f7840a26253eb3efc73c6626c4a53",
    ),
    HeldApw9RootPin(
        model_claim="Antminer S17 Pro",
        archive_filename="Antminer-S17Pro-user-OM-202004271325-sig_5837.tar.gz",
        outer_size_bytes=17_274_400,
        outer_sha256="3ff8975af5733b6e53e1c91265403ec9a277069146628869a848b04fb7b9f9cc",
        nested_size_bytes=17_278_924,
        nested_sha256="489eca444981f11a6e48451f004ea0ba017f46b4ca1dcf0be58d67e17a0b7108",
        ramdisk_size_bytes=13_030_081,
        ramdisk_sha256="097af9986481e5dbfab155a599b14d2836e883a50865b9fa968fc9af0e819bc9",
        expanded_ext2_size_bytes=104_857_600,
        expanded_ext2_sha256="c9039cc34d1f81ace1884d8471c5392c57cdfc46ec6336cbec03d8238b15324c",
        bmminer_size_bytes=543_775,
        bmminer_sha256="8705b1756c468c5113690ef43ec2f9966dc42d1d226da6038ccdab6f842e26c1",
        jig_size_bytes=284_767,
        jig_sha256="bb00ad8092367f6cf39df447a43dbb9a516d2dc8754ca2db8106adfe889df665",
        libplatform_size_bytes=109_080,
        libplatform_sha256="a1ae931fd9b1a89034139418a60fb433f34f7840a26253eb3efc73c6626c4a53",
    ),
)


def _byte(value: int, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFF:
        raise Apw9FrameError(f"{label} must be an integer byte")
    return value


def additive_checksum16(body: bytes) -> int:
    """Return the exact unsigned 16-bit additive checksum of ``body``."""

    if not isinstance(body, bytes):
        raise Apw9FrameError("checksum input must be one immutable bytes snapshot")
    return sum(body) & 0xFFFF


def _encode_known(command: Apw9Command, payload: bytes) -> bytes:
    if command in (Apw9Command.GET_FIRMWARE_VERSION, Apw9Command.GET_TYPE_VERSION):
        if payload:
            raise Apw9FrameError("version requests must not carry payload bytes")
    elif command is Apw9Command.SET_VOLTAGE:
        if len(payload) != 2 or payload[1] != 0:
            raise Apw9FrameError("set-voltage payload must be exactly <DAC byte> 00")
    else:  # pragma: no cover - exhaustive IntEnum guard
        raise Apw9FrameError("unsupported APW9 command")
    length_field = 4 + len(payload)
    body = bytes((length_field, int(command))) + payload
    checksum = additive_checksum16(body)
    return PREAMBLE + body + checksum.to_bytes(2, "little")


def encode_request(command: Union[Apw9Command, int], *, dac_code: Optional[int] = None) -> bytes:
    """Encode one of the three exact held requests without performing I/O."""

    if isinstance(command, bool):
        raise Apw9FrameError("opcode is not an admitted held APW9 command")
    try:
        known = Apw9Command(command)
    except (TypeError, ValueError) as exc:
        raise Apw9FrameError("opcode is not an admitted held APW9 command") from exc
    if known is Apw9Command.SET_VOLTAGE:
        if dac_code is None:
            raise Apw9FrameError("set-voltage requires a DAC code")
        payload = bytes((_byte(dac_code, "DAC code"), 0))
    else:
        if dac_code is not None:
            raise Apw9FrameError("version request cannot carry a DAC code")
        payload = b""
    return _encode_known(known, payload)


def decode_frame(raw: bytes, *, expected_opcode: Optional[int] = None) -> Apw9Frame:
    """Fail closed on one immutable APW9 request or reply frame."""

    if not isinstance(raw, bytes):
        raise Apw9FrameError("frame input must be one immutable bytes snapshot")
    if not MIN_FRAME_BYTES <= len(raw) <= MAX_FRAME_BYTES:
        raise Apw9FrameError("frame length is outside bounded policy")
    if raw[:2] != PREAMBLE:
        raise Apw9FrameError("frame preamble mismatch")
    length_field = raw[2]
    if length_field < 4 or length_field + 2 != len(raw):
        raise Apw9FrameError("frame length field mismatch")
    opcode = raw[3]
    if expected_opcode is not None and opcode != _byte(expected_opcode, "expected opcode"):
        raise Apw9FrameError("frame opcode mismatch")
    expected_checksum = additive_checksum16(raw[2:-2])
    checksum = int.from_bytes(raw[-2:], "little")
    if checksum != expected_checksum:
        raise Apw9FrameError("frame additive checksum mismatch")
    return Apw9Frame(
        raw=raw,
        length_field=length_field,
        opcode=opcode,
        payload=raw[4:-2],
        checksum=checksum,
    )


def decode_request(raw: bytes) -> Apw9Frame:
    """Decode and exact-shape-check one admitted held request."""

    frame = decode_frame(raw)
    try:
        command = Apw9Command(frame.opcode)
    except ValueError as exc:
        raise Apw9FrameError("request opcode is not present in held APW9 evidence") from exc
    canonical = _encode_known(command, frame.payload)
    if frame.raw != canonical:
        raise Apw9FrameError("request is not the canonical held command shape")
    return frame


def decode_reply(request_raw: bytes, reply_raw: bytes) -> Apw9Reply:
    """Validate exact reply echo/length/checksum and report bounded semantics."""

    request = decode_request(request_raw)
    command = Apw9Command(request.opcode)
    reply = decode_frame(reply_raw, expected_opcode=request.opcode)
    if len(reply.raw) != FIXED_REPLY_BYTES or reply.length_field != 6:
        raise Apw9FrameError("held sender accepts only an eight-byte reply with length field 6")
    if reply.raw[:2] != request.raw[:2]:
        raise Apw9FrameError("reply does not echo the request preamble")

    if command in (Apw9Command.GET_FIRMWARE_VERSION, Apw9Command.GET_TYPE_VERSION):
        value = reply.payload[0]
        usable = value != 0
        return Apw9Reply(
            request=request,
            reply=reply,
            command=command,
            semantic_state="version-byte-observed" if usable else "zero-value-retry-required",
            reported_value=value,
            usable_value=usable,
            retry_required=not usable,
            retry_reason=None if usable else "vendor getter retries a zero version byte",
        )

    return Apw9Reply(
        request=request,
        reply=reply,
        command=command,
        semantic_state="framed-echo-only-set-voltage-payload-opaque",
        reported_value=None,
        usable_value=False,
        retry_required=False,
        retry_reason=None,
    )


def classify_reply_attempt(
    request_raw: bytes,
    reply_raw: Optional[bytes],
    *,
    low_level_attempt: int,
) -> Apw9ReplyAttempt:
    """Map missing/malformed/zero replies to the exact retry boundary."""

    # A missing reply must not let a malformed or unsupported request bypass
    # canonical request admission.
    decode_request(request_raw)
    if (
        isinstance(low_level_attempt, bool)
        or not isinstance(low_level_attempt, int)
        or not 1 <= low_level_attempt <= LOW_LEVEL_MAX_ATTEMPTS
    ):
        raise Apw9FrameError("low-level attempt must be in the exact range 1..3")
    remaining = LOW_LEVEL_MAX_ATTEMPTS - low_level_attempt
    if reply_raw is None:
        return Apw9ReplyAttempt(
            structural_integrity_accepted=False,
            semantic_value_usable=False,
            retry_required=remaining > 0,
            retry_layer="low-level-sender" if remaining > 0 else "exhausted",
            reason="missing-reply",
            analysis=None,
            remaining_low_level_attempts=remaining,
        )
    try:
        analysis = decode_reply(request_raw, reply_raw)
    except Apw9FrameError as exc:
        return Apw9ReplyAttempt(
            structural_integrity_accepted=False,
            semantic_value_usable=False,
            retry_required=remaining > 0,
            retry_layer="low-level-sender" if remaining > 0 else "exhausted",
            reason=f"malformed-reply:{exc}",
            analysis=None,
            remaining_low_level_attempts=remaining,
        )
    retry_layer = "version-getter" if analysis.retry_required else "none"
    return Apw9ReplyAttempt(
        structural_integrity_accepted=True,
        semantic_value_usable=analysis.usable_value,
        retry_required=analysis.retry_required,
        retry_layer=retry_layer,
        reason=analysis.retry_reason or analysis.semantic_state,
        analysis=analysis,
        remaining_low_level_attempts=0,
    )


def classify_jig_probe_byte(raw_byte: int) -> Apw9ProbeObservation:
    """Recognize only the exact positive APW9 marker; do not infer APW8."""

    value = _byte(raw_byte, "jig probe byte")
    if value == JIG_APW9_IDENTITY_BYTE:
        return Apw9ProbeObservation(value, True, "apw9-3600w-marker-observed")
    return Apw9ProbeObservation(
        value,
        False,
        "not-apw9-marker; vendor-jig-fallback-to-apw8-is-not-an-authorized-identity",
    )


def represented_voltage_for_dac_code(dac_code: int) -> Decimal:
    """Return the binary64 mathematical inverse of the vendor DAC curve."""

    code = _byte(dac_code, "DAC code")
    result = (_DAC_INTERCEPT_F64 - float(code)) / _DAC_SLOPE_PER_VOLT_F64
    return Decimal.from_float(result)


def dac_quantization_step_volts() -> Decimal:
    """Return the curve's exact one-code voltage step (about 27.907 mV)."""

    return Decimal.from_float(1.0 / _DAC_SLOPE_PER_VOLT_F64)


def dac_code_for_centivolts(centivolts: int) -> int:
    """Encode a guide-bounded integer-centivolt target using vendor truncation."""

    if isinstance(centivolts, bool) or not isinstance(centivolts, int):
        raise Apw9FrameError("voltage must be an integer number of centivolts")
    if not GUIDE_MIN_CENTIVOLTS <= centivolts <= GUIDE_MAX_CENTIVOLTS:
        raise Apw9FrameError("voltage is outside the first-party APW9 14.5..21.0 V band")
    # This mirrors the ARM sequence: signed-int -> binary64, divide by the
    # exact 100.0 binary64 constant, multiply/subtract using the recovered
    # binary64 literals, then convert toward zero.  Across every integer target
    # in the admitted guide band the nearest integer boundary is >0.0034 code,
    # so fused-vs-non-fused evaluation cannot alter a cast result.
    raw_code = _DAC_INTERCEPT_F64 - ((float(centivolts) / 100.0) * _DAC_SLOPE_PER_VOLT_F64)
    code = int(raw_code)
    return _byte(code, "calculated DAC code")


def encode_voltage_request_centivolts(centivolts: int) -> Apw9VoltageEncoding:
    """Build a pure byte artifact for a guide-bounded target; perform no I/O."""

    code = dac_code_for_centivolts(centivolts)
    represented = represented_voltage_for_dac_code(code)
    requested = Decimal(centivolts) / _CENTIVOLTS_PER_VOLT
    return Apw9VoltageEncoding(
        requested_centivolts=centivolts,
        dac_code=code,
        represented_volts=represented,
        quantization_error_volts=represented - requested,
        frame=encode_request(Apw9Command.SET_VOLTAGE, dac_code=code),
    )


def raw_centivolts_to_volts(raw_centivolts: int) -> Decimal:
    """Mirror the held library's raw/100 helper without claiming acquisition."""

    if (
        isinstance(raw_centivolts, bool)
        or not isinstance(raw_centivolts, int)
        or raw_centivolts < 0
        or raw_centivolts > 0xFFFFFFFF
    ):
        raise Apw9FrameError("raw centivolts must be an unsigned 32-bit integer")
    return Decimal(raw_centivolts) / _CENTIVOLTS_PER_VOLT


def proof_scope() -> dict:
    """Return explicit authority and evidence ceilings for machine consumers."""

    return {
        "classification": "offline-exact-held-s17-s17pro-apw9-frame-evidence-only",
        "device_contact": "none",
        "network_contact": "none",
        "i2c_backend_provided": False,
        "gpio_backend_provided": False,
        "runtime_authority": False,
        "hardware_write_authority": False,
        "install_authority": False,
        "materialization_authority": False,
        "model_wide_authority": False,
        "set_voltage_success_authorized_by_reply": False,
        "telemetry_commands_proven": (),
        "telemetry_authority": False,
        "writer_authority": False,
        "rejected_t17_misfiled_sha256": REJECTED_MISFILED_SHA256,
    }
