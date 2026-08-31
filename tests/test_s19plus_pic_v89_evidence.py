# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ast
from dataclasses import fields, replace
from pathlib import Path

import pytest

import dcent_toolbox.core.s19plus_pic_v89_evidence as evidence_module
from dcent_toolbox.core.s19plus_pic_v89_evidence import (
    S19PlusPicV89EvidenceError,
    S19PlusPicV89EvidenceReceipt,
    inspect_s19plus_pic_v89_evidence,
)

WORKSPACE = Path(__file__).resolve().parents[3]
HELD_ARCHIVE = (
    Path.home()
    / "Downloads"
    / "AMTC Testing Files-20230123T153653Z-001"
    / "AMTC Testing Files"
    / "S19 Testing Files"
    / "S19 PIC.zip"
)
HELD_GUIDE = (
    WORKSPACE
    / "knowledge-base"
    / "extractions"
    / "maintenance-guides"
    / "_text"
    / "s19__S19plus_Maintenance_Guide_1.txt"
)


def _held_bytes() -> tuple[bytes, bytes]:
    if not HELD_ARCHIVE.is_file():
        pytest.skip("held AMTC S19 PIC.zip is outside this checkout")
    if not HELD_GUIDE.is_file():
        pytest.skip("held S19+ maintenance-guide OCR is absent")
    return HELD_ARCHIVE.read_bytes(), HELD_GUIDE.read_bytes()


def _held_receipt() -> S19PlusPicV89EvidenceReceipt:
    return inspect_s19plus_pic_v89_evidence(*_held_bytes())


def test_exact_held_archive_and_guide_admission() -> None:
    receipt = _held_receipt()
    assert receipt.archive_size_bytes == 13_756
    assert receipt.archive_sha256 == (
        "1daec42a97a7ce02d5a0ccd197dc7b3a74785684501484831fef4c28a15427ae"
    )
    assert receipt.guide_size_bytes == 33_449
    assert receipt.guide_sha256 == (
        "bdf578faa16e4aee40d830bd3ad21d5d01904876559869dcebdd5b6ad8dfbbe8"
    )
    assert receipt.payload_sha256 == (
        "aff1b543d0721401163f775cd972e56f0cc65904137644305b0870855f1815d8"
    )
    assert receipt.payload_md5_observation == "7307bafeb807581048951025c71addc9"
    assert receipt.receipt_verified


def test_exact_outer_and_nested_member_receipts() -> None:
    receipt = _held_receipt()
    assert tuple(member.path for member in receipt.members) == (
        "PIC程序/20200101-PIC1704-BM1398-V89.hex",
        "PIC程序/MD5.txt",
        "PIC程序/S19.zip",
        "20200101-PIC1704-BM1398-V89.hex",
    )
    assert tuple(member.local_header_offset for member in receipt.members) == (
        0x28,
        0x199A,
        0x19EB,
        0,
    )
    assert tuple(member.central_header_offset for member in receipt.members) == (
        0x3465,
        0x34E0,
        0x3543,
        0x1968,
    )
    assert tuple(member.data_offset for member in receipt.members) == (
        0x6F,
        0x19C9,
        0x1A1A,
        0x3D,
    )
    assert receipt.members[0].crc32 == receipt.members[3].crc32 == "173dbcd9"
    assert receipt.members[0].sha256 == receipt.members[3].sha256
    assert receipt.nested_payload_byte_identical
    assert receipt.nested_duplicate_verified


def test_intel_hex_checksum_topology_and_exact_ranges() -> None:
    parsed = _held_receipt().intel_hex
    assert (
        parsed.record_count,
        parsed.data_record_count,
        parsed.extended_linear_address_record_count,
        parsed.eof_record_count,
    ) == (422, 420, 1, 1)
    assert parsed.addressed_data_bytes == 6_676
    assert parsed.addressed_program_bytes == 6_672
    assert parsed.addressed_configuration_bytes == 4
    assert tuple(
        (item.start_address, item.end_address_exclusive, item.size_bytes) for item in parsed.ranges
    ) == (
        (0x00000, 0x00004, 4),
        (0x00008, 0x00ADA, 2_770),
        (0x00C00, 0x01000, 1_024),
        (0x013C6, 0x01F00, 2_874),
        (0x1000E, 0x10012, 4),
    )
    assert parsed.ranges[-1].first_bytes_hex == "943ffe1f"
    assert parsed.ranges[-1].sha256 == (
        "e05d7ddcec645e91c53e3f28e874bd2ae7a44c7fa132f52d85845b2f3a1bff93"
    )


def test_version_protocol_and_address_are_not_inferred() -> None:
    parsed = _held_receipt().intel_hex
    assert parsed.version_label == "V89"
    assert parsed.version_label_source == "exact-filename-only"
    assert not parsed.runtime_version_byte_observed
    assert not parsed.pic_protocol_observed
    assert not parsed.pic_i2c_address_observed


def test_exact_static_framing_dispatch_and_version_literal_windows() -> None:
    receipt = _held_receipt()
    dispatch = receipt.static_dispatch
    assert dispatch.ingress_prefix_bytes == (0x55, 0xAA)
    assert dispatch.ingress_compare_word_addresses == (0x0377, 0x037E)
    assert dispatch.response_prefix_bytes == (0x55, 0xAA)
    assert dispatch.response_literal_word_addresses == (0x073F, 0x0743)
    assert dispatch.dispatcher_word_address == 0x0F60
    assert dispatch.recognized_command_bytes == (0x07, 0x15, 0x16, 0x17, 0x3A, 0x3B, 0x3C)
    assert dispatch.handler_word_addresses == (
        0x0B95,
        0x0AB7,
        0x0D98,
        0x0DEB,
        0x0E27,
        0x0E87,
        0x0ED7,
    )
    assert (dispatch.version_response_command_byte, dispatch.version_response_literal_byte) == (
        0x17,
        0x89,
    )
    assert dispatch.version_handler_word_address == 0x0DEB
    assert tuple(
        (window.purpose, window.pic_word_address, window.intel_hex_byte_address)
        for window in dispatch.windows
    ) == (
        ("ingress-prefix-parser", 0x036F, 0x006DE),
        ("response-prefix-writer", 0x073C, 0x00E78),
        ("command-dispatcher", 0x0F60, 0x01EC0),
        ("version-response-literal-handler", 0x0DEB, 0x01BD6),
    )
    assert dispatch.windows[2].sha256 == (
        "aa9d44bfd38202f5ae621301c5e9f3277af9777ee0c5468574cbabf66bdf374a"
    )
    assert dispatch.windows[3].sha256 == (
        "0701adc3101ec1af3ef55ba8828f81f41f0072f27168788fe925f85ca6452ce2"
    )
    assert receipt.static_pic_dispatch_verified


def test_static_dispatch_does_not_infer_actions_transport_or_timing() -> None:
    dispatch = _held_receipt().static_dispatch
    assert not dispatch.command_side_effects_resolved
    assert not dispatch.bus_transport_resolved
    assert not dispatch.bus_address_resolved
    assert not dispatch.request_length_or_checksum_resolved
    assert not dispatch.timeout_or_retry_behavior_resolved


def test_s19plus_guide_association_is_exact_and_narrow() -> None:
    receipt = _held_receipt()
    assert receipt.guide.model_label == "S19+"
    assert receipt.guide.model_label_occurrences == 16
    assert receipt.guide.program_literal == ("Program: 20200101-PIC1704-BM1398-V89.hex")
    assert (receipt.guide.program_literal_byte_offset, receipt.guide.program_literal_line) == (
        13_124,
        642,
    )
    assert receipt.guide.device_literal == ("Open MPLABIPE and select device: PIC16F1704")
    assert (receipt.guide.device_literal_byte_offset, receipt.guide.device_literal_line) == (
        13_426,
        666,
    )
    assert receipt.s19plus_guide_filename_association_verified
    assert receipt.filename_correlation_verified
    assert not receipt.s19plus_package_provenance_verified
    assert not receipt.s19plus_execution_association_verified


def test_all_authority_and_production_claims_remain_false() -> None:
    receipt = _held_receipt()
    false_fields = (
        "filesystem_path_verified",
        "s19plus_package_provenance_verified",
        "s19plus_execution_association_verified",
        "vendor_authenticity_verified",
        "production_safety_verified",
        "device_contact_authorized",
        "pic_programming_authorized",
        "flash_write_authorized",
        "i2c_access_authorized",
        "gpio_access_authorized",
        "psu_access_authorized",
        "fpga_access_authorized",
        "serial_access_authorized",
        "eeprom_write_authorized",
        "fan_control_authorized",
        "mining_authorized",
        "runtime_routing_authorized",
    )
    assert len(false_fields) == 17
    assert all(getattr(receipt, name) is False for name in false_fields)
    assert receipt.caller_supplied_bytes


@pytest.mark.parametrize(
    ("archive", "guide"),
    (
        (bytearray(), b""),
        (memoryview(b""), b""),
        (b"", bytearray()),
    ),
)
def test_inputs_must_be_exact_bytes(archive, guide) -> None:
    with pytest.raises(S19PlusPicV89EvidenceError, match="exact bytes|size mismatch"):
        inspect_s19plus_pic_v89_evidence(archive, guide)


def test_wrong_size_rejects_before_any_container_parse() -> None:
    with pytest.raises(S19PlusPicV89EvidenceError, match="ZIP size mismatch"):
        inspect_s19plus_pic_v89_evidence(b"", b"")
    with pytest.raises(S19PlusPicV89EvidenceError, match="ZIP size mismatch"):
        inspect_s19plus_pic_v89_evidence(bytes(13_757), b"")


def test_same_size_archive_tamper_fails_closed() -> None:
    archive, guide = _held_bytes()
    tampered = archive[:111] + bytes((archive[111] ^ 1,)) + archive[112:]
    with pytest.raises(S19PlusPicV89EvidenceError, match="ZIP SHA-256 mismatch"):
        inspect_s19plus_pic_v89_evidence(tampered, guide)


def test_same_size_guide_tamper_fails_closed() -> None:
    archive, guide = _held_bytes()
    tampered = guide[:642] + bytes((guide[642] ^ 1,)) + guide[643:]
    with pytest.raises(S19PlusPicV89EvidenceError, match="guide OCR SHA-256 mismatch"):
        inspect_s19plus_pic_v89_evidence(archive, tampered)


def test_direct_construction_cannot_mint_trust_or_authority() -> None:
    genuine = _held_receipt()
    direct = S19PlusPicV89EvidenceReceipt(
        expected_archive_locator=genuine.expected_archive_locator,
        archive_size_bytes=genuine.archive_size_bytes,
        archive_sha256=genuine.archive_sha256,
        expected_guide_locator=genuine.expected_guide_locator,
        guide_size_bytes=genuine.guide_size_bytes,
        guide_sha256=genuine.guide_sha256,
        members=genuine.members,
        payload_sha256=genuine.payload_sha256,
        payload_md5_observation=genuine.payload_md5_observation,
        nested_payload_byte_identical=True,
        intel_hex=genuine.intel_hex,
        static_dispatch=genuine.static_dispatch,
        guide=genuine.guide,
    )
    assert not direct.receipt_verified
    assert not direct.archive_identity_verified
    assert not direct.static_pic_dispatch_verified
    assert not direct.s19plus_guide_filename_association_verified
    assert not direct.filename_correlation_verified
    assert not direct.pic_programming_authorized


def test_replace_of_semantic_field_resets_all_minted_trust() -> None:
    genuine = _held_receipt()
    forged = replace(genuine, payload_md5_observation="forged")
    assert forged.payload_md5_observation == "forged"
    assert not forged.receipt_verified
    assert not forged.archive_identity_verified
    assert not forged.member_identity_verified
    assert not forged.s19plus_guide_filename_association_verified
    assert not forged.filename_correlation_verified
    assert not forged.pic_programming_authorized


def test_replace_of_nested_observation_resets_top_level_trust() -> None:
    genuine = _held_receipt()
    forged_guide = replace(genuine.guide, program_literal="forged")
    forged = replace(genuine, guide=forged_guide)
    assert forged.guide.program_literal == "forged"
    assert not forged.receipt_verified
    assert not forged.guide_identity_verified
    assert not forged.s19plus_guide_filename_association_verified


def test_replace_of_static_dispatch_resets_top_level_trust() -> None:
    genuine = _held_receipt()
    forged_dispatch = replace(genuine.static_dispatch, version_response_literal_byte=0)
    forged = replace(genuine, static_dispatch=forged_dispatch)
    assert forged.static_dispatch.version_response_literal_byte == 0
    assert not forged.receipt_verified
    assert not forged.static_pic_dispatch_verified


def test_poisoning_prior_nested_receipt_cannot_affect_future_result() -> None:
    archive, guide = _held_bytes()
    first = inspect_s19plus_pic_v89_evidence(archive, guide)
    object.__setattr__(first.members[0], "sha256", "0" * 64)
    object.__setattr__(first.intel_hex.ranges[0], "sha256", "f" * 64)
    object.__setattr__(first.static_dispatch.windows[0], "sha256", "1" * 64)
    object.__setattr__(first.static_dispatch, "version_response_literal_byte", 0)
    object.__setattr__(first.guide, "program_literal", "forged")
    second = inspect_s19plus_pic_v89_evidence(archive, guide)
    assert second.members[0].sha256 == second.payload_sha256
    assert second.intel_hex.ranges[0].sha256 == (
        "91cd549f0408bbecb5d1c7f546d15cf40d6df3c405d3dbee6b4c4dbd9873144a"
    )
    assert second.guide.program_literal.startswith("Program: 20200101")
    assert second.static_dispatch.windows[0].sha256 == (
        "96da8a4b5844c586e9e09fb6cbb743f42b08e149d8b02fa0d92ac725566f3a9c"
    )
    assert second.static_dispatch.version_response_literal_byte == 0x89
    assert first.members[0] is not second.members[0]
    assert first.intel_hex.ranges[0] is not second.intel_hex.ranges[0]
    assert first.static_dispatch is not second.static_dispatch
    assert first.static_dispatch.windows[0] is not second.static_dispatch.windows[0]


def test_module_global_shadowing_cannot_change_admission_or_output(monkeypatch) -> None:
    archive, guide = _held_bytes()
    saved_inspector = inspect_s19plus_pic_v89_evidence
    baseline = saved_inspector(archive, guide)
    for name in (
        "_CANONICAL",
        "_make_inspector",
        "binascii",
        "hashlib",
        "struct",
        "zlib",
        "ZipMemberObservation",
        "IntelHexRangeObservation",
        "IntelHexObservation",
        "PicCodeWindowObservation",
        "PicStaticDispatchObservation",
        "GuideAssociationObservation",
        "S19PlusPicV89EvidenceReceipt",
    ):
        monkeypatch.setattr(evidence_module, name, ("forged",), raising=False)
    replay = saved_inspector(archive, guide)
    assert replay == baseline
    tampered = archive[:-1] + bytes((archive[-1] ^ 1,))
    with pytest.raises(S19PlusPicV89EvidenceError):
        saved_inspector(tampered, guide)


def test_trust_and_authority_fields_are_not_constructor_settable() -> None:
    init_fields = {item.name for item in fields(S19PlusPicV89EvidenceReceipt) if item.init}
    protected = {
        "receipt_verified",
        "archive_identity_verified",
        "member_identity_verified",
        "nested_duplicate_verified",
        "intel_hex_structure_verified",
        "static_pic_dispatch_verified",
        "guide_identity_verified",
        "filename_correlation_verified",
        "s19plus_guide_filename_association_verified",
        "pic_programming_authorized",
        "flash_write_authorized",
        "i2c_access_authorized",
        "gpio_access_authorized",
        "psu_access_authorized",
        "runtime_routing_authorized",
    }
    assert protected.isdisjoint(init_fields)


def test_source_ast_is_bytes_only_and_has_no_io_or_action_surface() -> None:
    source_path = (
        WORKSPACE
        / "projects"
        / "dcent-toolbox"
        / "src"
        / "dcent_toolbox"
        / "core"
        / "s19plus_pic_v89_evidence.py"
    )
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    imports = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend(("import", alias.name, alias.asname) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imports.append(
                (
                    "from",
                    node.module,
                    tuple((alias.name, alias.asname) for alias in node.names),
                )
            )
    assert imports == [
        ("from", "__future__", (("annotations", None),)),
        ("import", "binascii", None),
        ("import", "hashlib", None),
        ("import", "struct", None),
        ("import", "zlib", None),
        ("from", "dataclasses", (("dataclass", None), ("field", None))),
        ("from", "typing", (("Tuple", None),)),
    ]
    forbidden_calls = {
        "Path",
        "Popen",
        "connect",
        "exec",
        "ioctl",
        "mount",
        "open",
        "read",
        "read_bytes",
        "recv",
        "run",
        "send",
        "socket",
        "system",
        "umount",
        "unlink",
        "write",
        "write_bytes",
    }
    observed = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name):
            observed.add(node.func.id)
        elif isinstance(node.func, ast.Attribute):
            observed.add(node.func.attr)
    assert forbidden_calls.isdisjoint(observed)
