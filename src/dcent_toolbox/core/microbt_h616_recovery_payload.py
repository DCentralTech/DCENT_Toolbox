# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact, denied-action receipt for one held H616 recovery payload.

The admitted bytes are the ``whatsminer-h616.NeedUpgradeAgain.bin`` member
retained by WhatsMinerTool 9.2.1.  This module does no I/O.  It accepts only
immutable bytes matching the exact held size and SHA-256, then delegates the
184-byte header grammar to :func:`microbt_container.parse_inner_header`.

For all five consecutive inner images in the three held ``NeedUpgradeAgain``
members, the 16-byte field at header offset ``0x24`` equals MD5 over exactly
the following ``enc_size`` bytes.  This is an exact corpus observation, not an
authentication claim or a generic format guarantee.  The held tool's parser
does not read or compare the field: it admits the H616 member as direct-inner
layout 3 by exact ``0xb8 + enc_size == total_size`` geometry.  Its conditional
type-2 selector returns that complete header-plus-payload span unchanged to
the later framing boundary.

Every byte currently ignored by the shared parser is preserved as an exact
raw region.  High byte entropy and repeated aligned blocks are observations
over this one artifact; neither observation establishes any cipher mode.  The
distribution label, tool strings, xrefs, and retained log establish consumer
correlation only.  They do not establish generic model binding, a successful
state-path join, target partition, upgrade order, successful execution, or
authority for any action.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from typing import Final
import zlib

from dcent_toolbox.parsers.microbt_container import (
    ContainerError,
    INNER_HEADER_SIZE,
    parse_inner_header,
)

__all__ = [
    "ENCODED_PAYLOAD_MD5_OBSERVATIONS",
    "H616_NEED_UPGRADE_AGAIN_ARTIFACT",
    "H616NeedUpgradeAgainReceipt",
    "H616RecoveryPayloadError",
    "inspect_h616_need_upgrade_again",
]


MAX_SOURCE_BYTES: Final = 12 * 1024 * 1024
_PARSER_UNINTERPRETED_RANGES: Final = (
    (0x10, 0x14),
    (0x18, 0x1C),
    (0x34, 0x38),
    (0x3C, 0x40),
    (0x4C, INNER_HEADER_SIZE),
)


class H616RecoveryPayloadError(ValueError):
    """The exact held-artifact evidence boundary failed closed."""


@dataclass(frozen=True)
class H616RecoveryArtifactPin:
    corpus_label: str
    member_name: str
    size_bytes: int
    sha256: str
    header_size_bytes: int
    header_sha256: str
    payload_size_bytes: int
    payload_sha256: str
    raw_header_hex: str


@dataclass(frozen=True)
class EncodedPayloadMd5Observation:
    member_name: str
    source_size_bytes: int
    source_sha256: str
    header_offset: int
    header_sha256: str
    encoded_payload_size_bytes: int
    encoded_payload_sha256: str
    header_field_hex: str
    raw_header_tail_hex: str
    whole_header_crc32_hex: str
    version_flag_raw: int


ENCODED_PAYLOAD_MD5_OBSERVATIONS: Final = (
    EncodedPayloadMd5Observation(
        member_name="whatsminer-h3.NeedUpgradeAgain.bin",
        source_size_bytes=11_023_048,
        source_sha256="aebdef9642949ee9d88d8a043356d6226ed9ab9e56a5fb9836f4932ce5a023f9",
        header_offset=0,
        header_sha256="b13690733beef711d7b6ddcba73496d5115df35d6d2389b2368d574dca60f06d",
        encoded_payload_size_bytes=5_509_024,
        encoded_payload_sha256="4e5cd499aabcc051f1137aa550b80aff6726324ddaea9961f7f79a575d183f84",
        header_field_hex="2b120664d0c6b775662773a5220ca89e",
        raw_header_tail_hex="583ec19f",
        whole_header_crc32_hex="ffffffff",
        version_flag_raw=0,
    ),
    EncodedPayloadMd5Observation(
        member_name="whatsminer-h3.NeedUpgradeAgain.bin",
        source_size_bytes=11_023_048,
        source_sha256="aebdef9642949ee9d88d8a043356d6226ed9ab9e56a5fb9836f4932ce5a023f9",
        header_offset=0x541058,
        header_sha256="005170341c917dc4feeae97929744a195631ae08e9e37c448ff859f9c76b2c18",
        encoded_payload_size_bytes=5_513_656,
        encoded_payload_sha256="c02c2b1fdcac4a6037b944d2ad635749756530f175e7db8c5a12c1b4d4f6e331",
        header_field_hex="4beb8dd2acace2c84f6b96b526cc7a06",
        raw_header_tail_hex="df35b98c",
        whole_header_crc32_hex="ffffffff",
        version_flag_raw=1,
    ),
    EncodedPayloadMd5Observation(
        member_name="whatsminer-h6os.NeedUpgradeAgain.bin",
        source_size_bytes=12_529_992,
        source_sha256="532f10c49e7c74521df461c12d743ad4d34356ca7bd2f69a2d1c34c10a0746d6",
        header_offset=0,
        header_sha256="b9acfb571386fc0bf9e2c17ccc317b6570de82cff3b9236e12395438e6a011a2",
        encoded_payload_size_bytes=6_262_496,
        encoded_payload_sha256="8e93f9717752361232fa34113ea7508bd92bd503bb236fae35d71cc6a1c8bcdb",
        header_field_hex="807e877d023e12cd35db6417bf63fd01",
        raw_header_tail_hex="0a58cdcb",
        whole_header_crc32_hex="ffffffff",
        version_flag_raw=0,
    ),
    EncodedPayloadMd5Observation(
        member_name="whatsminer-h6os.NeedUpgradeAgain.bin",
        source_size_bytes=12_529_992,
        source_sha256="532f10c49e7c74521df461c12d743ad4d34356ca7bd2f69a2d1c34c10a0746d6",
        header_offset=0x5F8F98,
        header_sha256="de2aea72bf7d012b83bdaa29f2626f888af4e35f444b723a2b93d86991b18447",
        encoded_payload_size_bytes=6_267_128,
        encoded_payload_sha256="f41a29693cb7d59c4a4f79e90f3df5a8084fb1246a69fa4d653af13df7628836",
        header_field_hex="f1c3884e36379bac06fde6be4f336450",
        raw_header_tail_hex="188d2a82",
        whole_header_crc32_hex="ffffffff",
        version_flag_raw=1,
    ),
    EncodedPayloadMd5Observation(
        member_name="whatsminer-h616.NeedUpgradeAgain.bin",
        source_size_bytes=11_152_568,
        source_sha256="e2b407e0e19f5516b500e5c0ae23d9e94c3c414c9049f9ee4d3fc411e13159e2",
        header_offset=0,
        header_sha256="47b755579a8a42ba5715f4ed52784a10b4230c46f3e0fae89dbd1cc7428ec277",
        encoded_payload_size_bytes=11_152_384,
        encoded_payload_sha256="869347444b321139a7abfd0c09e10387df58ef953179d4e25aaf6d1d46eb5f0d",
        header_field_hex="44dd49779121c8c79fe9a784ec7187fc",
        raw_header_tail_hex="a69d9649",
        whole_header_crc32_hex="ffffffff",
        version_flag_raw=1,
    ),
)


H616_NEED_UPGRADE_AGAIN_ARTIFACT: Final = H616RecoveryArtifactPin(
    corpus_label="WhatsMinerTool-9.2.1/data",
    member_name="whatsminer-h616.NeedUpgradeAgain.bin",
    size_bytes=11_152_568,
    sha256="e2b407e0e19f5516b500e5c0ae23d9e94c3c414c9049f9ee4d3fc411e13159e2",
    header_size_bytes=INNER_HEADER_SIZE,
    header_sha256="47b755579a8a42ba5715f4ed52784a10b4230c46f3e0fae89dbd1cc7428ec277",
    payload_size_bytes=11_152_384,
    payload_sha256="869347444b321139a7abfd0c09e10387df58ef953179d4e25aaf6d1d46eb5f0d",
    raw_header_hex=(
        "7ca55b9afe0a798c00000000342c0666000000000000000000000000d819aa00"
        "002caa0044dd49779121c8c79fe9a784ec7187fc000000000100000084ca4b87"
        "575bdefc1e1747962497cc8e0000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000a69d9649"
    ),
)


@dataclass(frozen=True)
class RawHeaderRegion:
    start_offset: int
    end_offset: int
    raw_hex: str
    sha256: str


@dataclass(frozen=True)
class GhidraStringReference:
    string_address: str
    raw_file_offset: int
    exact_value: str
    containing_function: str
    xref_addresses: tuple[str, ...]


@dataclass(frozen=True)
class ExecutableByteWindow:
    site_scope: str
    virtual_address: str
    raw_file_offset: int
    raw_hex: str


@dataclass(frozen=True)
class ExecutableFunctionReceipt:
    function_scope: str
    start_virtual_address: str
    end_virtual_address_inclusive: str
    raw_file_offset: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class ToolParseSelectionContract:
    direct_inner_magic_raw: int
    accepted_second_magic_raw: int
    version_flag_raw: int
    admitted_layout_code: int
    admitted_header_size_bytes: int
    admitted_encoded_size_bytes: int
    admitted_total_size_bytes: int
    parser_requires_exact_total_size: bool
    payload_md5_field_offset: int
    payload_md5_field_read_by_parser: bool
    payload_md5_field_compared_by_parser: bool
    conditional_selector_type: int
    selected_pointer_field_offset: int
    selected_size_field_offset: int
    selected_span_offset: int
    selected_span_size_bytes: int
    selected_span_sha256: str
    selection_is_pre_transport_framing: bool
    selector_applies_without_runtime_platform_join: bool


@dataclass(frozen=True)
class ToolConsumerEvidence:
    corpus_label: str
    executable_name: str
    executable_size_bytes: int
    executable_sha256: str
    ghidra_program_name: str
    pe_image_base: int
    text_section_rva: int
    text_section_raw_offset: int
    rdata_section_rva: int
    rdata_section_raw_offset: int
    string_references: tuple[GhidraStringReference, ...]
    instruction_windows: tuple[ExecutableByteWindow, ...]
    function_receipts: tuple[ExecutableFunctionReceipt, ...]
    parse_selection_contract: ToolParseSelectionContract
    retained_log_name: str
    retained_log_size_bytes: int
    retained_log_sha256: str
    download_observation_line: int
    download_url_observation: str
    local_member_observation_line: int
    parse_observation_line: int
    correlation_scope: str
    complete_function_semantics_recovered: bool = field(default=False, init=False)


TOOL_CONSUMER_EVIDENCE: Final = ToolConsumerEvidence(
    corpus_label="WhatsMinerTool-9.2.1",
    executable_name="WhatsMinerTool-customer.exe",
    executable_size_bytes=3_589_008,
    executable_sha256="634c55343d3b96d2ba7ad628afec43a2a4424917cc96e30ecb67b04ec76f6a3b",
    ghidra_program_name="WhatsMinerTool-customer.exe",
    pe_image_base=0x00400000,
    text_section_rva=0x1000,
    text_section_raw_offset=0x400,
    rdata_section_rva=0x28D000,
    rdata_section_raw_offset=0x28BE00,
    string_references=(
        GhidraStringReference(
            string_address="0x006a2994",
            raw_file_offset=0x2A1794,
            exact_value=r"data\whatsminer-h616.NeedUpgradeAgain.bin",
            containing_function="FUN_004013b0",
            xref_addresses=("0x00401d29", "0x00401d49"),
        ),
        GhidraStringReference(
            string_address="0x006afda8",
            raw_file_offset=0x2AEBA8,
            exact_value=".NeedUpgradeAgain.bin",
            containing_function="FUN_004aadd0 / FUN_0049d000",
            xref_addresses=("0x004ab2b4", "0x0049d4db"),
        ),
        GhidraStringReference(
            string_address="0x006affa4",
            raw_file_offset=0x2AEDA4,
            exact_value="CWhatsMinerToolDlg::LoadTargetFwFileInfoForUpgradeAgain",
            containing_function="FUN_0049f580",
            xref_addresses=("0x0049f747", "0x0049f7f3"),
        ),
        GhidraStringReference(
            string_address="0x006b00d0",
            raw_file_offset=0x2AEED0,
            exact_value="NeedUpgradeAgain",
            containing_function="FUN_004a8450",
            xref_addresses=("0x004a8f26",),
        ),
    ),
    instruction_windows=(
        ExecutableByteWindow(
            site_scope="FUN_004013b0-entry",
            virtual_address="0x004013b0",
            raw_file_offset=0x7B0,
            raw_hex="558bec6aff68e7d7660064a1000000005081ec34010000a1",
        ),
        ExecutableByteWindow(
            site_scope="data-member-xref",
            virtual_address="0x00401d29",
            raw_file_offset=0x1129,
            raw_hex="b894296a00c645fc6a8d4dd0a90000ffff750b0fb7c050e8",
        ),
        ExecutableByteWindow(
            site_scope="data-member-xref",
            virtual_address="0x00401d49",
            raw_file_offset=0x1149,
            raw_hex="6894296a00e87da90000c745d405000000c645fc6ce81431",
        ),
        ExecutableByteWindow(
            site_scope="FUN_0049d000-entry",
            virtual_address="0x0049d000",
            raw_file_offset=0x9C400,
            raw_hex="558bec6aff684cbb670064a1000000005081eca400000056",
        ),
        ExecutableByteWindow(
            site_scope="suffix-xref",
            virtual_address="0x0049d4db",
            raw_file_offset=0x9C8DB,
            raw_hex="0f1005a8fd6a000f1101a1b8fd6a00894110a0bcfd6a0088",
        ),
        ExecutableByteWindow(
            site_scope="FUN_0049f580-entry",
            virtual_address="0x0049f580",
            raw_file_offset=0x9E980,
            raw_hex="558bec6aff6865be670064a1000000005083ec28535657a1",
        ),
        ExecutableByteWindow(
            site_scope="load-target-name-xref",
            virtual_address="0x0049f747",
            raw_file_offset=0x9EB47,
            raw_hex="68a4ff6a006a03e82d1bfbff83c414eb0f8b45d88b7de489",
        ),
        ExecutableByteWindow(
            site_scope="load-target-name-xref",
            virtual_address="0x0049f7f3",
            raw_file_offset=0x9EBF3,
            raw_hex="68a4ff6a006a03e8811afbff83c414ff75ec8d45e0ff75e8",
        ),
        ExecutableByteWindow(
            site_scope="FUN_004a8450-entry",
            virtual_address="0x004a8450",
            raw_file_offset=0xA7850,
            raw_hex="558bec6aff680ecb670064a1000000005081ec2c01000053",
        ),
        ExecutableByteWindow(
            site_scope="need-upgrade-again-xref",
            virtual_address="0x004a8f26",
            raw_file_offset=0xA8326,
            raw_hex="68d0006b0056e84d94190083c40885c0742a2bc683f8ff74",
        ),
        ExecutableByteWindow(
            site_scope="FUN_004aadd0-entry",
            virtual_address="0x004aadd0",
            raw_file_offset=0xAA1D0,
            raw_hex="558bec6aff6879cc670064a1000000005083ec4c5657a118",
        ),
        ExecutableByteWindow(
            site_scope="suffix-xref",
            virtual_address="0x004ab2b4",
            raw_file_offset=0xAA6B4,
            raw_hex="0f1005a8fd6a000f1101a1b8fd6a00894110a0bcfd6a0088",
        ),
        ExecutableByteWindow(
            site_scope="inner-parser-direct-version-dispatch",
            virtual_address="0x004a59fd",
            raw_file_offset=0xA4DFD,
            raw_hex=(
                "81ffb80000000f82570400008b46043dfe0a798c740b3dbd87fa220f8542040000"
                "8b463885c00f8500020000c7422801"
            ),
        ),
        ExecutableByteWindow(
            site_scope="inner-parser-version-one-exact-length",
            virtual_address="0x004a5c29",
            raw_file_offset=0xA5029,
            raw_hex=(
                "83f8010f8555010000c74228030000008972148b462005b80000008942203bc70f84d900000068cc"
            ),
        ),
        ExecutableByteWindow(
            site_scope="inner-parser-observed-field-copies",
            virtual_address="0x004a5d28",
            raw_file_offset=0xA5128,
            raw_hex=(
                "8b4e04bf0100000081f9fe0a798c7509c7422c00000000eb0f8b422c81f9bd87"
                "fa220f44c789422c8b463483e0018942348b460c89833c2a00008b460c8942248b"
                "4608c1e81b8942"
            ),
        ),
        ExecutableByteWindow(
            site_scope="parsed-span-type-one-or-two-selector",
            virtual_address="0x00463e80",
            raw_file_offset=0x63280,
            raw_hex=(
                "8b400850e81723fdff84c00f84850000008b451083f80175508d45f08bce50e80c"
                "beffff8bce8b58108d45f050e8febdffff8b401c8945ece9510100008d45e8508d"
                "4df0e8077efaff83cfff8bc7f00fc1460c4885c00f8f4effffff8b0e568b01ff50"
                "04e941ffffff83f8020f851a0100008d45f08bce50e8b3bdffff8bce8b58148d45"
                "f050e8a5bdffff8b40208945ece9f8000000"
            ),
        ),
    ),
    function_receipts=(
        ExecutableFunctionReceipt(
            function_scope="FUN_004a57d0-inner-parser",
            start_virtual_address="0x004a57d0",
            end_virtual_address_inclusive="0x004a6211",
            raw_file_offset=0xA4BD0,
            size_bytes=2_626,
            sha256="26ce15d7e13cc1539aee3edf43ef772e7fc42f4352343a269eb99984840197ec",
        ),
        ExecutableFunctionReceipt(
            function_scope="FUN_00463d10-parsed-span-selector",
            start_virtual_address="0x00463d10",
            end_virtual_address_inclusive="0x00464071",
            raw_file_offset=0x63110,
            size_bytes=866,
            sha256="e42326cbc9290585ba18bec553c69befff7077613f768f0aae9d7e379105ebb0",
        ),
    ),
    parse_selection_contract=ToolParseSelectionContract(
        direct_inner_magic_raw=0x9A5BA57C,
        accepted_second_magic_raw=0x8C790AFE,
        version_flag_raw=1,
        admitted_layout_code=3,
        admitted_header_size_bytes=0xB8,
        admitted_encoded_size_bytes=11_152_384,
        admitted_total_size_bytes=11_152_568,
        parser_requires_exact_total_size=True,
        payload_md5_field_offset=0x24,
        payload_md5_field_read_by_parser=False,
        payload_md5_field_compared_by_parser=False,
        conditional_selector_type=2,
        selected_pointer_field_offset=0x14,
        selected_size_field_offset=0x20,
        selected_span_offset=0,
        selected_span_size_bytes=11_152_568,
        selected_span_sha256=("e2b407e0e19f5516b500e5c0ae23d9e94c3c414c9049f9ee4d3fc411e13159e2"),
        selection_is_pre_transport_framing=True,
        selector_applies_without_runtime_platform_join=False,
    ),
    retained_log_name="log/log_20250919_info.log",
    retained_log_size_bytes=14_240,
    retained_log_sha256="e86e05adc4e9a808b2bd8af53c00ef47e7c8347e79a029428f9475da8dbc297f",
    download_observation_line=32,
    download_url_observation=(
        "http://39.104.27.132/whatsminertool/"
        "whatsminer-M3x-ALL-h616-20231213.21.NeedUpgradeAgain.bin"
    ),
    local_member_observation_line=34,
    parse_observation_line=41,
    correlation_scope="exact-held-tool-string-xref-and-retained-log-correlation-only",
)


@dataclass(frozen=True)
class RecoveryInferenceBoundary:
    payload_hash_algorithm_established: bool = field(default=False, init=False)
    payload_hash_coverage_established: bool = field(default=False, init=False)
    payload_hash_authentication_established: bool = field(default=False, init=False)
    opaque_header_semantics_established: bool = field(default=False, init=False)
    cipher_mode_established: bool = field(default=False, init=False)
    encryption_boundary_established: bool = field(default=False, init=False)
    key_width_established: bool = field(default=False, init=False)
    model_binding_established: bool = field(default=False, init=False)
    transport_contract_established: bool = field(default=False, init=False)
    target_partition_established: bool = field(default=False, init=False)
    upgrade_order_established: bool = field(default=False, init=False)
    successful_execution_established: bool = field(default=False, init=False)


@dataclass(frozen=True)
class RecoveryActionAuthority:
    runtime_payload_selection_authorized: bool = field(default=False, init=False)
    network_contact_authorized: bool = field(default=False, init=False)
    download_authorized: bool = field(default=False, init=False)
    device_io_authorized: bool = field(default=False, init=False)
    filesystem_io_authorized: bool = field(default=False, init=False)
    external_media_write_authorized: bool = field(default=False, init=False)
    firmware_update_authorized: bool = field(default=False, init=False)
    flash_authorized: bool = field(default=False, init=False)
    installation_authorized: bool = field(default=False, init=False)
    power_control_authorized: bool = field(default=False, init=False)
    mining_authorized: bool = field(default=False, init=False)


@dataclass(frozen=True)
class H616NeedUpgradeAgainReceipt:
    source_size_bytes: int
    source_sha256: str
    header_size_bytes: int
    header_sha256: str
    raw_header_hex: str
    raw_header_tail_hex: str
    whole_header_crc32_observation_hex: str
    payload_size_bytes: int
    payload_sha256: str
    inner_variant_raw: int
    build_unix_observation: int
    model_code_raw: int
    raw_size_observation: int
    encrypted_size_observation: int
    raw_payload_hash16_hex: str
    encoded_payload_md5_observation_hex: str
    version_flag_raw: int
    raw_aux_hex: str
    uninterpreted_header_regions: tuple[RawHeaderRegion, ...]
    aligned_block_size_bytes: int
    aligned_block_count: int
    distinct_aligned_block_count: int
    repeated_aligned_block_extra_occurrences: int
    repeated_aligned_block_value_count: int
    maximum_aligned_block_multiplicity: int
    payload_shannon_entropy_bits_per_byte_rounded_6: str
    whole_header_crc32_observation_verified: bool = field(default=False, init=False)
    encoded_payload_md5_observation_verified: bool = field(default=False, init=False)
    receipt_verified: bool = field(default=False, init=False)
    artifact: H616RecoveryArtifactPin = field(default=H616_NEED_UPGRADE_AGAIN_ARTIFACT, init=False)
    consumer_evidence: ToolConsumerEvidence = field(default=TOOL_CONSUMER_EVIDENCE, init=False)
    inference: RecoveryInferenceBoundary = field(
        default_factory=RecoveryInferenceBoundary, init=False
    )
    authority: RecoveryActionAuthority = field(default_factory=RecoveryActionAuthority, init=False)


_EXPECTED_PARSED_FIELDS: Final = (
    0,
    1_711_680_564,
    0,
    11_147_736,
    11_152_384,
    "44dd49779121c8c79fe9a784ec7187fc",
    1,
    "575bdefc1e1747962497cc8e",
)


def _sha256(data: object) -> str:
    return hashlib.sha256(data).hexdigest()  # type: ignore[arg-type]


def _raw_regions(header: bytes) -> tuple[RawHeaderRegion, ...]:
    regions = []
    for start, end in _PARSER_UNINTERPRETED_RANGES:
        raw = header[start:end]
        regions.append(
            RawHeaderRegion(
                start_offset=start,
                end_offset=end,
                raw_hex=raw.hex(),
                sha256=_sha256(raw),
            )
        )
    return tuple(regions)


def inspect_h616_need_upgrade_again(data: bytes) -> H616NeedUpgradeAgainReceipt:
    """Inspect only the exact held H616 recovery member, without I/O or action."""

    if type(data) is not bytes:
        raise TypeError("H616 recovery payload inspection requires immutable bytes")
    if len(data) > MAX_SOURCE_BYTES:
        raise H616RecoveryPayloadError("H616 recovery payload exceeds the fixed source bound")

    artifact = H616_NEED_UPGRADE_AGAIN_ARTIFACT
    if len(data) != artifact.size_bytes:
        raise H616RecoveryPayloadError("H616 recovery payload size is not the exact held size")

    source_sha256 = _sha256(data)
    if source_sha256 != artifact.sha256:
        raise H616RecoveryPayloadError("H616 recovery payload SHA-256 is not the exact held digest")

    view = memoryview(data)
    header = bytes(view[: artifact.header_size_bytes])
    payload = view[artifact.header_size_bytes :]
    header_sha256 = _sha256(header)
    payload_sha256 = _sha256(payload)
    if header_sha256 != artifact.header_sha256 or header.hex() != artifact.raw_header_hex:
        raise H616RecoveryPayloadError("H616 recovery header bytes do not match the exact receipt")
    whole_header_crc32 = f"{zlib.crc32(header) & 0xFFFFFFFF:08x}"
    if whole_header_crc32 != "ffffffff":
        raise H616RecoveryPayloadError(
            "held complete header does not produce the exact CRC-32 observation"
        )
    if len(payload) != artifact.payload_size_bytes or payload_sha256 != artifact.payload_sha256:
        raise H616RecoveryPayloadError(
            "H616 recovery opaque payload does not match the exact receipt"
        )

    try:
        parsed = parse_inner_header(header)
    except ContainerError as exc:
        raise H616RecoveryPayloadError(
            "shared MicroBT inner-header parser rejected receipt"
        ) from exc

    parsed_fields = (
        parsed.variant,
        parsed.build_unix,
        parsed.model_code,
        parsed.raw_size,
        parsed.enc_size,
        parsed.payload_hash16.hex(),
        parsed.version_flag,
        parsed.aux.hex(),
    )
    if parsed_fields != _EXPECTED_PARSED_FIELDS:
        raise H616RecoveryPayloadError("parsed inner-header fields drift from the exact receipt")
    if parsed.enc_size != len(payload):
        raise H616RecoveryPayloadError(
            "raw encrypted-size observation does not equal held payload size"
        )
    encoded_payload_md5 = hashlib.md5(payload, usedforsecurity=False).hexdigest()
    if encoded_payload_md5 != parsed.payload_hash16.hex():
        raise H616RecoveryPayloadError(
            "held header field does not equal MD5 over the exact encoded payload span"
        )

    receipt = H616NeedUpgradeAgainReceipt(
        source_size_bytes=len(data),
        source_sha256=source_sha256,
        header_size_bytes=len(header),
        header_sha256=header_sha256,
        raw_header_hex=header.hex(),
        raw_header_tail_hex=header[-4:].hex(),
        whole_header_crc32_observation_hex=whole_header_crc32,
        payload_size_bytes=len(payload),
        payload_sha256=payload_sha256,
        inner_variant_raw=parsed.variant,
        build_unix_observation=parsed.build_unix,
        model_code_raw=parsed.model_code,
        raw_size_observation=parsed.raw_size,
        encrypted_size_observation=parsed.enc_size,
        raw_payload_hash16_hex=parsed.payload_hash16.hex(),
        encoded_payload_md5_observation_hex=encoded_payload_md5,
        version_flag_raw=parsed.version_flag,
        raw_aux_hex=parsed.aux.hex(),
        uninterpreted_header_regions=_raw_regions(header),
        aligned_block_size_bytes=16,
        aligned_block_count=697_024,
        distinct_aligned_block_count=696_749,
        repeated_aligned_block_extra_occurrences=275,
        repeated_aligned_block_value_count=3,
        maximum_aligned_block_multiplicity=177,
        payload_shannon_entropy_bits_per_byte_rounded_6="7.999954",
    )
    object.__setattr__(receipt, "whole_header_crc32_observation_verified", True)
    object.__setattr__(receipt, "encoded_payload_md5_observation_verified", True)
    object.__setattr__(receipt, "receipt_verified", True)
    return receipt
