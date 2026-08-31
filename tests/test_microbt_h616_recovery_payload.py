# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ast
from collections import Counter
from dataclasses import fields, replace
import hashlib
import math
from pathlib import Path
import zlib

import pytest

from dcent_toolbox.core import microbt_h616_recovery_payload as subject


WORKSPACE_ROOT = Path(__file__).resolve().parents[3]
HELD_TOOL_ROOT = Path.home() / "Downloads" / "WhatsMinerTool" / "WhatsMinerTool-9.2.1"
HELD_PAYLOAD = HELD_TOOL_ROOT / "data" / subject.H616_NEED_UPGRADE_AGAIN_ARTIFACT.member_name
HELD_TOOL = HELD_TOOL_ROOT / "WhatsMinerTool-customer.exe"
HELD_LOG = HELD_TOOL_ROOT / "log" / "log_20250919_info.log"


def _sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _pe_layout(data: bytes) -> tuple[int, dict[str, tuple[int, int]]]:
    pe_offset = int.from_bytes(data[0x3C:0x40], "little")
    assert data[pe_offset : pe_offset + 4] == b"PE\0\0"
    section_count = int.from_bytes(data[pe_offset + 6 : pe_offset + 8], "little")
    optional_size = int.from_bytes(data[pe_offset + 20 : pe_offset + 22], "little")
    optional_offset = pe_offset + 24
    assert int.from_bytes(data[optional_offset : optional_offset + 2], "little") == 0x10B
    image_base = int.from_bytes(data[optional_offset + 28 : optional_offset + 32], "little")
    section_offset = optional_offset + optional_size
    sections = {}
    for index in range(section_count):
        offset = section_offset + index * 40
        name = data[offset : offset + 8].rstrip(b"\0").decode("ascii")
        rva = int.from_bytes(data[offset + 12 : offset + 16], "little")
        raw_offset = int.from_bytes(data[offset + 20 : offset + 24], "little")
        sections[name] = (rva, raw_offset)
    return image_base, sections


def _qualified_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _qualified_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


@pytest.fixture(scope="module")
def held_data() -> bytes:
    if not HELD_PAYLOAD.is_file():
        pytest.skip("held WhatsMinerTool H616 recovery payload is absent")
    return HELD_PAYLOAD.read_bytes()


@pytest.fixture(scope="module")
def held_receipt(held_data: bytes) -> subject.H616NeedUpgradeAgainReceipt:
    return subject.inspect_h616_need_upgrade_again(held_data)


def test_exact_held_artifact_header_payload_and_shared_parser_receipt(
    held_receipt: subject.H616NeedUpgradeAgainReceipt,
) -> None:
    artifact = subject.H616_NEED_UPGRADE_AGAIN_ARTIFACT
    assert (
        held_receipt.source_size_bytes,
        held_receipt.source_sha256,
        held_receipt.header_size_bytes,
        held_receipt.header_sha256,
        held_receipt.payload_size_bytes,
        held_receipt.payload_sha256,
    ) == (
        11_152_568,
        "e2b407e0e19f5516b500e5c0ae23d9e94c3c414c9049f9ee4d3fc411e13159e2",
        184,
        "47b755579a8a42ba5715f4ed52784a10b4230c46f3e0fae89dbd1cc7428ec277",
        11_152_384,
        "869347444b321139a7abfd0c09e10387df58ef953179d4e25aaf6d1d46eb5f0d",
    )
    assert held_receipt.artifact is artifact
    assert held_receipt.receipt_verified is True
    assert held_receipt.raw_header_hex == artifact.raw_header_hex
    assert held_receipt.raw_header_hex[-8:] == "a69d9649"
    assert held_receipt.raw_header_tail_hex == "a69d9649"
    assert held_receipt.whole_header_crc32_observation_hex == "ffffffff"
    assert held_receipt.whole_header_crc32_observation_verified is True
    assert (
        held_receipt.inner_variant_raw,
        held_receipt.build_unix_observation,
        held_receipt.model_code_raw,
        held_receipt.raw_size_observation,
        held_receipt.encrypted_size_observation,
        held_receipt.raw_payload_hash16_hex,
        held_receipt.encoded_payload_md5_observation_hex,
        held_receipt.version_flag_raw,
        held_receipt.raw_aux_hex,
    ) == (
        0,
        1_711_680_564,
        0,
        11_147_736,
        11_152_384,
        "44dd49779121c8c79fe9a784ec7187fc",
        "44dd49779121c8c79fe9a784ec7187fc",
        1,
        "575bdefc1e1747962497cc8e",
    )
    assert held_receipt.encoded_payload_md5_observation_verified is True


def test_all_five_exact_inner_spans_observe_header_field_equals_payload_md5() -> None:
    data_root = HELD_TOOL_ROOT / "data"
    if any(
        not (data_root / observation.member_name).is_file()
        for observation in subject.ENCODED_PAYLOAD_MD5_OBSERVATIONS
    ):
        pytest.skip("held WhatsMinerTool NeedUpgradeAgain corpus is incomplete")

    source_cache = {}
    consumed_ends: dict[str, list[int]] = {}
    for observation in subject.ENCODED_PAYLOAD_MD5_OBSERVATIONS:
        source = source_cache.setdefault(
            observation.member_name,
            (data_root / observation.member_name).read_bytes(),
        )
        assert len(source) == observation.source_size_bytes
        assert hashlib.sha256(source).hexdigest() == observation.source_sha256
        header_start = observation.header_offset
        header_end = header_start + subject.INNER_HEADER_SIZE
        payload_end = header_end + observation.encoded_payload_size_bytes
        header = source[header_start:header_end]
        payload = source[header_end:payload_end]
        assert hashlib.sha256(header).hexdigest() == observation.header_sha256
        assert hashlib.sha256(payload).hexdigest() == observation.encoded_payload_sha256
        assert int.from_bytes(header[0x20:0x24], "little") == len(payload)
        assert int.from_bytes(header[0x38:0x3C], "little") == observation.version_flag_raw
        assert header[0x24:0x34].hex() == observation.header_field_hex
        assert header[-4:].hex() == observation.raw_header_tail_hex
        assert (
            f"{zlib.crc32(header) & 0xFFFFFFFF:08x}"
            == observation.whole_header_crc32_hex
            == "ffffffff"
        )
        assert (
            hashlib.md5(payload, usedforsecurity=False).hexdigest() == observation.header_field_hex
        )
        consumed_ends.setdefault(observation.member_name, []).append(payload_end)

    assert len(subject.ENCODED_PAYLOAD_MD5_OBSERVATIONS) == 5
    assert {name: ends[-1] for name, ends in consumed_ends.items()} == {
        name: len(source) for name, source in source_cache.items()
    }


def test_every_shared_parser_gap_is_preserved_as_raw_bytes(
    held_receipt: subject.H616NeedUpgradeAgainReceipt,
) -> None:
    observed = tuple(
        (item.start_offset, item.end_offset, item.raw_hex, item.sha256)
        for item in held_receipt.uninterpreted_header_regions
    )
    assert observed == (
        (
            0x10,
            0x14,
            "00000000",
            "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
        ),
        (
            0x18,
            0x1C,
            "00000000",
            "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
        ),
        (
            0x34,
            0x38,
            "00000000",
            "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
        ),
        (
            0x3C,
            0x40,
            "84ca4b87",
            "4ce0948ba8adee4237434895cfd34af945cd44d24f2e4486b99e852f4e777728",
        ),
        (
            0x4C,
            0xB8,
            "0" * 208 + "a69d9649",
            "9189bf4fe0474b3748e135cb46cade6b05ffdaf9ba057d5b348d5db5f9278a8f",
        ),
    )


def test_repeated_blocks_and_entropy_are_exact_observations_not_inference(
    held_data: bytes,
    held_receipt: subject.H616NeedUpgradeAgainReceipt,
) -> None:
    payload = held_data[subject.H616_NEED_UPGRADE_AGAIN_ARTIFACT.header_size_bytes :]
    counts = Counter(payload[index : index + 16] for index in range(0, len(payload), 16))
    probabilities = (count / len(payload) for count in Counter(payload).values())
    entropy = -sum(probability * math.log2(probability) for probability in probabilities)
    assert (
        held_receipt.aligned_block_size_bytes,
        held_receipt.aligned_block_count,
        held_receipt.distinct_aligned_block_count,
        held_receipt.repeated_aligned_block_extra_occurrences,
        held_receipt.repeated_aligned_block_value_count,
        held_receipt.maximum_aligned_block_multiplicity,
        held_receipt.payload_shannon_entropy_bits_per_byte_rounded_6,
    ) == (
        16,
        697_024,
        696_749,
        275,
        3,
        177,
        "7.999954",
    )
    assert len(counts) == held_receipt.distinct_aligned_block_count
    assert sum(count - 1 for count in counts.values()) == 275
    assert sum(count > 1 for count in counts.values()) == 3
    assert max(counts.values()) == 177
    assert f"{entropy:.6f}" == "7.999954"
    assert all(
        not getattr(held_receipt.inference, item.name) for item in fields(held_receipt.inference)
    )


def test_exact_tool_consumer_string_xref_and_log_provenance_is_pinned() -> None:
    evidence = subject.TOOL_CONSUMER_EVIDENCE
    assert (
        evidence.executable_name,
        evidence.executable_size_bytes,
        evidence.executable_sha256,
        evidence.ghidra_program_name,
    ) == (
        "WhatsMinerTool-customer.exe",
        3_589_008,
        "634c55343d3b96d2ba7ad628afec43a2a4424917cc96e30ecb67b04ec76f6a3b",
        "WhatsMinerTool-customer.exe",
    )
    assert tuple(
        (
            item.string_address,
            item.raw_file_offset,
            item.exact_value,
            item.containing_function,
            item.xref_addresses,
        )
        for item in evidence.string_references
    ) == (
        (
            "0x006a2994",
            0x2A1794,
            r"data\whatsminer-h616.NeedUpgradeAgain.bin",
            "FUN_004013b0",
            ("0x00401d29", "0x00401d49"),
        ),
        (
            "0x006afda8",
            0x2AEBA8,
            ".NeedUpgradeAgain.bin",
            "FUN_004aadd0 / FUN_0049d000",
            ("0x004ab2b4", "0x0049d4db"),
        ),
        (
            "0x006affa4",
            0x2AEDA4,
            "CWhatsMinerToolDlg::LoadTargetFwFileInfoForUpgradeAgain",
            "FUN_0049f580",
            ("0x0049f747", "0x0049f7f3"),
        ),
        (
            "0x006b00d0",
            0x2AEED0,
            "NeedUpgradeAgain",
            "FUN_004a8450",
            ("0x004a8f26",),
        ),
    )
    assert evidence.download_observation_line == 32
    assert evidence.download_url_observation.endswith(
        "/whatsminer-M3x-ALL-h616-20231213.21.NeedUpgradeAgain.bin"
    )
    assert evidence.local_member_observation_line == 34
    assert evidence.parse_observation_line == 41
    assert evidence.complete_function_semantics_recovered is False


def test_held_tool_and_log_match_pinned_provenance() -> None:
    if not HELD_TOOL.is_file() or not HELD_LOG.is_file():
        pytest.skip("held WhatsMinerTool executable or retained log is absent")
    evidence = subject.TOOL_CONSUMER_EVIDENCE
    assert HELD_TOOL.stat().st_size == evidence.executable_size_bytes
    assert _sha256_path(HELD_TOOL) == evidence.executable_sha256
    assert HELD_LOG.stat().st_size == evidence.retained_log_size_bytes
    assert _sha256_path(HELD_LOG) == evidence.retained_log_sha256

    lines = HELD_LOG.read_bytes().splitlines()
    assert (
        evidence.download_url_observation.encode("ascii")
        in lines[evidence.download_observation_line - 1]
    )
    assert (
        b"download & callback data\\whatsminer-h616.NeedUpgradeAgain.bin"
        in lines[evidence.local_member_observation_line - 1]
    )
    assert b"ParseUpgradeFirmwareImage:" in lines[evidence.parse_observation_line - 1]
    assert lines[evidence.parse_observation_line - 1].endswith(
        rb"data\whatsminer-h616.NeedUpgradeAgain.bin"
    )


def test_tool_contract_is_length_only_layout_three_and_conditional_full_span() -> None:
    contract = subject.TOOL_CONSUMER_EVIDENCE.parse_selection_contract
    assert (
        contract.direct_inner_magic_raw,
        contract.accepted_second_magic_raw,
        contract.version_flag_raw,
        contract.admitted_layout_code,
    ) == (0x9A5BA57C, 0x8C790AFE, 1, 3)
    assert (
        contract.admitted_header_size_bytes,
        contract.admitted_encoded_size_bytes,
        contract.admitted_total_size_bytes,
    ) == (0xB8, 11_152_384, 11_152_568)
    assert (
        contract.admitted_header_size_bytes + contract.admitted_encoded_size_bytes
        == contract.admitted_total_size_bytes
    )
    assert contract.parser_requires_exact_total_size is True
    assert contract.payload_md5_field_offset == 0x24
    assert contract.payload_md5_field_read_by_parser is False
    assert contract.payload_md5_field_compared_by_parser is False
    assert (
        contract.conditional_selector_type,
        contract.selected_pointer_field_offset,
        contract.selected_size_field_offset,
        contract.selected_span_offset,
        contract.selected_span_size_bytes,
        contract.selected_span_sha256,
    ) == (
        2,
        0x14,
        0x20,
        0,
        11_152_568,
        "e2b407e0e19f5516b500e5c0ae23d9e94c3c414c9049f9ee4d3fc411e13159e2",
    )
    assert contract.selection_is_pre_transport_framing is True
    assert contract.selector_applies_without_runtime_platform_join is False


def test_held_tool_bytes_prove_string_va_xref_and_function_site_mapping() -> None:
    if not HELD_TOOL.is_file():
        pytest.skip("held WhatsMinerTool executable is absent")
    data = HELD_TOOL.read_bytes()
    evidence = subject.TOOL_CONSUMER_EVIDENCE
    image_base, sections = _pe_layout(data)
    assert image_base == evidence.pe_image_base == 0x00400000
    assert (
        sections[".text"]
        == (
            evidence.text_section_rva,
            evidence.text_section_raw_offset,
        )
        == (0x1000, 0x400)
    )
    assert (
        sections[".rdata"]
        == (
            evidence.rdata_section_rva,
            evidence.rdata_section_raw_offset,
        )
        == (0x28D000, 0x28BE00)
    )

    windows_by_va = {item.virtual_address: item for item in evidence.instruction_windows}
    for reference in evidence.string_references:
        raw = reference.exact_value.encode("ascii")
        assert data[reference.raw_file_offset : reference.raw_file_offset + len(raw) + 1] == (
            raw + b"\0"
        )
        derived_va = (
            image_base
            + evidence.rdata_section_rva
            + (reference.raw_file_offset - evidence.rdata_section_raw_offset)
        )
        assert f"0x{derived_va:08x}" == reference.string_address
        encoded_va = derived_va.to_bytes(4, "little")
        for xref in reference.xref_addresses:
            window = windows_by_va[xref]
            assert encoded_va in bytes.fromhex(window.raw_hex)

    for window in evidence.instruction_windows:
        va = int(window.virtual_address, 16)
        derived_offset = evidence.text_section_raw_offset + (
            va - image_base - evidence.text_section_rva
        )
        assert derived_offset == window.raw_file_offset
        raw = bytes.fromhex(window.raw_hex)
        assert data[derived_offset : derived_offset + len(raw)] == raw

    for function in evidence.function_receipts:
        start_va = int(function.start_virtual_address, 16)
        end_va = int(function.end_virtual_address_inclusive, 16)
        assert end_va - start_va + 1 == function.size_bytes
        derived_offset = evidence.text_section_raw_offset + (
            start_va - image_base - evidence.text_section_rva
        )
        assert derived_offset == function.raw_file_offset
        raw = data[derived_offset : derived_offset + function.size_bytes]
        assert len(raw) == function.size_bytes
        assert hashlib.sha256(raw).hexdigest() == function.sha256

    assert {
        (item.function_scope, item.size_bytes, item.sha256) for item in evidence.function_receipts
    } == {
        (
            "FUN_004a57d0-inner-parser",
            2_626,
            "26ce15d7e13cc1539aee3edf43ef772e7fc42f4352343a269eb99984840197ec",
        ),
        (
            "FUN_00463d10-parsed-span-selector",
            866,
            "e42326cbc9290585ba18bec553c69befff7077613f768f0aae9d7e379105ebb0",
        ),
    }

    assert {
        item.virtual_address
        for item in evidence.instruction_windows
        if item.site_scope.endswith("-entry")
    } == {
        "0x004013b0",
        "0x0049d000",
        "0x0049f580",
        "0x004a8450",
        "0x004aadd0",
    }


def test_inspector_is_bytes_only_exact_and_bounded(held_data: bytes) -> None:
    with pytest.raises(TypeError, match="immutable bytes"):
        subject.inspect_h616_need_upgrade_again(bytearray(held_data))  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="immutable bytes"):
        subject.inspect_h616_need_upgrade_again(memoryview(held_data))  # type: ignore[arg-type]
    with pytest.raises(subject.H616RecoveryPayloadError, match="fixed source bound"):
        subject.inspect_h616_need_upgrade_again(b"x" * (subject.MAX_SOURCE_BYTES + 1))
    with pytest.raises(subject.H616RecoveryPayloadError, match="exact held size"):
        subject.inspect_h616_need_upgrade_again(held_data[:-1])

    tampered = bytearray(held_data)
    tampered[-1] ^= 1
    with pytest.raises(subject.H616RecoveryPayloadError, match="exact held digest"):
        subject.inspect_h616_need_upgrade_again(bytes(tampered))


def test_shared_inner_header_parser_is_reused(
    monkeypatch: pytest.MonkeyPatch, held_data: bytes
) -> None:
    original = subject.parse_inner_header
    seen = []

    def recording_parser(header: bytes):  # type: ignore[no-untyped-def]
        seen.append(header)
        return original(header)

    monkeypatch.setattr(subject, "parse_inner_header", recording_parser)
    receipt = subject.inspect_h616_need_upgrade_again(held_data)
    assert seen == [held_data[:184]]
    assert receipt.header_sha256 == subject.H616_NEED_UPGRADE_AGAIN_ARTIFACT.header_sha256


def test_all_inference_and_action_authority_is_immutable_false(
    held_receipt: subject.H616NeedUpgradeAgainReceipt,
) -> None:
    for boundary in (held_receipt.inference, held_receipt.authority):
        descriptors = fields(boundary)
        assert descriptors
        assert all(descriptor.init is False for descriptor in descriptors)
        assert all(getattr(boundary, descriptor.name) is False for descriptor in descriptors)

    receipt_fields = {item.name: item for item in fields(held_receipt)}
    assert receipt_fields["whole_header_crc32_observation_verified"].init is False
    assert receipt_fields["encoded_payload_md5_observation_verified"].init is False
    assert receipt_fields["receipt_verified"].init is False
    assert receipt_fields["artifact"].init is False
    assert receipt_fields["consumer_evidence"].init is False
    assert receipt_fields["inference"].init is False
    assert receipt_fields["authority"].init is False
    with pytest.raises(TypeError, match="unexpected keyword argument"):
        subject.RecoveryActionAuthority(flash_authorized=True)  # type: ignore[call-arg]
    with pytest.raises(ValueError, match="declared with init=False"):
        replace(held_receipt, authority=object())  # type: ignore[arg-type]
    direct_args = {
        item.name: getattr(held_receipt, item.name) for item in fields(held_receipt) if item.init
    }
    direct_receipt = subject.H616NeedUpgradeAgainReceipt(**direct_args)
    assert direct_receipt.whole_header_crc32_observation_verified is False
    assert direct_receipt.encoded_payload_md5_observation_verified is False
    assert direct_receipt.receipt_verified is False
    with pytest.raises(TypeError, match="unexpected keyword argument"):
        subject.H616NeedUpgradeAgainReceipt(
            **direct_args,
            receipt_verified=True,  # type: ignore[call-arg]
        )
    with pytest.raises(TypeError, match="unexpected keyword argument"):
        subject.H616NeedUpgradeAgainReceipt(
            **direct_args,
            encoded_payload_md5_observation_verified=True,  # type: ignore[call-arg]
        )
    with pytest.raises(TypeError, match="unexpected keyword argument"):
        subject.H616NeedUpgradeAgainReceipt(
            **direct_args,
            whole_header_crc32_observation_verified=True,  # type: ignore[call-arg]
        )
    assert replace(held_receipt).whole_header_crc32_observation_verified is False
    assert replace(held_receipt).encoded_payload_md5_observation_verified is False
    assert replace(held_receipt).receipt_verified is False


def test_new_evidence_module_does_not_join_factory_or_runtime_surfaces() -> None:
    source = Path(subject.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imports = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend(("import", item.name) for item in node.names)
        elif isinstance(node, ast.ImportFrom):
            imports.append(("from", node.module, tuple(item.name for item in node.names)))
    assert imports == [
        ("from", "__future__", ("annotations",)),
        ("from", "dataclasses", ("dataclass", "field")),
        ("import", "hashlib"),
        ("from", "typing", ("Final",)),
        ("import", "zlib"),
        (
            "from",
            "dcent_toolbox.parsers.microbt_container",
            ("ContainerError", "INNER_HEADER_SIZE", "parse_inner_header"),
        ),
    ]

    forbidden_roots = {
        "aiohttp",
        "httpx",
        "os",
        "pathlib",
        "requests",
        "shutil",
        "socket",
        "subprocess",
        "urllib",
    }
    forbidden_calls = {
        "open",
        "read",
        "read_bytes",
        "read_text",
        "recv",
        "send",
        "system",
        "unlink",
        "write",
        "write_bytes",
        "write_text",
    }
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _qualified_name(node.func)
        parts = name.split(".")
        assert not parts or parts[0] not in forbidden_roots
        assert not parts or parts[-1] not in forbidden_calls

    assert str(WORKSPACE_ROOT) not in source
