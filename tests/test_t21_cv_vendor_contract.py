# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bounded offline proofs for the held Antminer T21 Cvitek evidence IR."""

from __future__ import annotations

import ast
import gzip
import hashlib
import inspect
import json
import struct
from dataclasses import FrozenInstanceError, fields
from pathlib import Path

import pytest

from dcent_toolbox.core import t21_cv_vendor_contract as subject


REPO_ROOT = Path(__file__).resolve().parents[3]
HELD_BMU = REPO_ROOT / subject.BMU_PATH
GOLDEN_HEADER = bytes(range(0x0C))
GOLDEN_PAYLOAD = bytes(range(0x40, 0x80))
GOLDEN_FRAME_HEX = (
    "55aa2136100100000000000102030405060708090a0b404142434445464748494a"
    "4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a"
    "6b6c6d6e6f707172737475767778797a7b7c7d7e7f963f"
)
# Synthetic frames constructed from the held parser contract. These are decoder
# KATs, not authentic T21 UART captures.
SYNTHETIC_RESULT_SLOT18_HEX = "aa5512345678012a12348d"
SYNTHETIC_RESULT_SLOT31_HEX = "aa55deadbeef01ff000282"
SYNTHETIC_RESULT_REGISTER_HEX = "aa5513680000000000000f"
SYNTHETIC_RESULT_REGISTER_B4_HEX = "aa55800007f82ab4beef0e"
SYNTHETIC_RESULT_REGISTER_TYPE1_HEX = "aa55800007f82ab4beef2b"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fdt_properties(blob: bytes) -> dict[str, dict[str, bytes]]:
    """Return raw properties from a bounded, already hash-pinned test FDT."""

    (
        magic,
        total_size,
        structure_offset,
        strings_offset,
        _reserved_offset,
        _version,
        _last_compatible_version,
        _boot_cpu,
        strings_size,
        structure_size,
    ) = struct.unpack_from(">10I", blob)
    assert magic == 0xD00DFEED
    assert total_size == len(blob)
    structure = blob[structure_offset : structure_offset + structure_size]
    strings = blob[strings_offset : strings_offset + strings_size]
    stack: list[str] = []
    properties: dict[str, dict[str, bytes]] = {}
    cursor = 0

    def align4(value: int) -> int:
        return (value + 3) & ~3

    while cursor < len(structure):
        token = struct.unpack_from(">I", structure, cursor)[0]
        cursor += 4
        if token == 1:  # FDT_BEGIN_NODE
            end = structure.index(0, cursor)
            stack.append(structure[cursor:end].decode("ascii"))
            cursor = align4(end + 1)
        elif token == 2:  # FDT_END_NODE
            stack.pop()
        elif token == 3:  # FDT_PROP
            length, name_offset = struct.unpack_from(">II", structure, cursor)
            cursor += 8
            value = structure[cursor : cursor + length]
            cursor = align4(cursor + length)
            name_end = strings.index(0, name_offset)
            name = strings[name_offset:name_end].decode("ascii")
            path = "/" + "/".join(part for part in stack if part)
            properties.setdefault(path, {})[name] = value
        elif token == 4:  # FDT_NOP
            continue
        elif token == 9:  # FDT_END
            break
        else:
            raise AssertionError(f"unexpected FDT token {token:#x}")
    return properties


@pytest.fixture(scope="module")
def held_bmu() -> bytes:
    if not HELD_BMU.is_file():
        pytest.skip(f"held evidence artifact unavailable: {HELD_BMU}")
    return HELD_BMU.read_bytes()


@pytest.fixture(scope="module")
def held_cv_member(held_bmu: bytes) -> bytes:
    region = subject.CV_SIGNED_MEMBER
    return held_bmu[region.offset : region.end]


@pytest.fixture(scope="module")
def held_cpio(held_cv_member: bytes) -> bytes:
    region = subject.CV_ROOTFS_GZIP
    return gzip.decompress(held_cv_member[region.offset : region.end])


def test_exact_bmu_and_cv_member_receipt(held_bmu: bytes, held_cv_member: bytes) -> None:
    contract = subject.T21_CV_VENDOR_CONTRACT
    assert len(held_bmu) == contract.bmu_size == 0x2CAF8BC
    assert _sha256(held_bmu) == contract.bmu_sha256
    assert contract.cryptographic_signature_verified is False
    assert len(held_cv_member) == contract.signed_member.size == 0xC2697A
    assert _sha256(held_cv_member) == contract.signed_member.sha256
    assert contract.signed_member.end == contract.bmu_size

    for region in (
        contract.signed_member_header,
        contract.signed_member_signature_trailer,
        contract.rootfs_gzip,
        contract.signature_component,
        contract.fit,
    ):
        data = held_cv_member[region.offset : region.end]
        assert len(data) == region.size
        assert _sha256(data) == region.sha256

    assert contract.signed_member_header.end == contract.rootfs_gzip.offset
    assert contract.rootfs_gzip.end == contract.signature_component.offset
    assert contract.signature_component.end == contract.fit.offset
    assert contract.fit.end == contract.signed_member_signature_trailer.offset
    assert contract.signed_member_signature_trailer.end == contract.signed_member.size


def test_rootfs_expansion_and_exact_cpio_members(
    held_cpio: bytes,
) -> None:
    contract = subject.T21_CV_VENDOR_CONTRACT
    assert len(held_cpio) == contract.rootfs_cpio.size == 0x1098600
    assert _sha256(held_cpio) == contract.rootfs_cpio.sha256

    for member in contract.rootfs_members:
        data = held_cpio[member.data_offset : member.data_offset + member.size]
        assert len(data) == member.size, member.path
        assert _sha256(data) == member.sha256, member.path

    for profile in contract.topology_profiles:
        data = held_cpio[profile.cpio_data_offset : profile.cpio_data_offset + profile.size]
        assert len(data) == profile.size, profile.path
        assert _sha256(data) == profile.sha256, profile.path
        decoded = json.loads(data)
        assert decoded["machine"] == profile.machine
        assert decoded["asic"]["asic_id"] == contract.asic
        assert decoded["asic"]["asic_addr"] == hex(contract.asic_address_identity)
        assert decoded["asic"]["asic_addr_interval"] == contract.address_interval
        assert decoded["chain"]["chain_num"] == contract.chain_count
        assert decoded["chain"]["chain_asic_num"] == contract.chips_per_chain
        assert decoded["chain"]["tpl"] == [list(row) for row in contract.serpentine_topology]
        assert decoded["processor"]["type"] == "ZYNQ7007"
        assert decoded["power"]["gpio"] == 907


def test_fit_payload_coordinate_spaces_are_identical(
    held_bmu: bytes,
    held_cv_member: bytes,
) -> None:
    fit_region = subject.CV_FIT
    fit = held_cv_member[fit_region.offset : fit_region.end]
    assert fit[:4] == b"\xd0\x0d\xfe\xed"

    for payload in subject.CV_FIT_PAYLOADS:
        by_fit = fit[payload.fit_offset : payload.fit_offset + payload.size]
        by_member = held_cv_member[
            payload.cv_member_offset : payload.cv_member_offset + payload.size
        ]
        by_bmu = held_bmu[payload.bmu_offset : payload.bmu_offset + payload.size]
        assert by_fit == by_member == by_bmu, payload.name
        assert _sha256(by_fit) == payload.sha256, payload.name
        if payload.format == "FDT":
            assert by_fit[:4] == b"\xd0\x0d\xfe\xed"
        else:
            assert by_fit[:2] == b"\x1f\x8b"


def test_type_one_component_is_not_a_runtime_dtb(held_cv_member: bytes) -> None:
    contract = subject.T21_CV_VENDOR_CONTRACT
    region = contract.signature_component
    component = held_cv_member[region.offset : region.end]
    assert component[:4] != b"\xd0\x0d\xfe\xed"
    for offset in contract.signature_public_key_offsets:
        assert component[offset:].startswith(b"-----BEGIN PUBLIC KEY-----")
    assert contract.selected_fit_configuration is None
    assert contract.rootfs_implied_fit_candidate_is_inference is True


def test_cv1835_emmc_dt_contract_is_extracted_from_held_fit(
    held_cv_member: bytes,
) -> None:
    contract = subject.T21_CV_VENDOR_CONTRACT
    payload = next(item for item in contract.fit_payloads if item.name == "cv1835_miner_emmc")
    dtb = held_cv_member[payload.cv_member_offset : payload.cv_member_offset + payload.size]
    properties = _fdt_properties(dtb)

    assert properties["/"]["compatible"] == b"linux,dummy-virt\0"
    assert properties["/chosen"]["stdout-path"] == b"serial0\0"
    assert struct.unpack(">4I", properties["/memory"]["reg"]) == (
        contract.memory_base >> 32,
        contract.memory_base & 0xFFFFFFFF,
        contract.memory_size >> 32,
        contract.memory_size & 0xFFFFFFFF,
    )
    for node in contract.serial_nodes:
        raw = properties[node.path]
        assert struct.unpack(">4I", raw["reg"])[1::2] == (node.base, node.size)
        assert struct.unpack(">I", raw["clock-frequency"])[0] == node.clock_hz
        assert raw["status"].rstrip(b"\0").decode() == node.status
    for controller in contract.gpio_controllers:
        path = f"/gpio@{controller.base:08x}"
        assert struct.unpack(">4I", properties[path]["reg"])[1::2] == (
            controller.base,
            controller.size,
        )
        child = next(candidate for candidate in properties if candidate.startswith(f"{path}/"))
        assert struct.unpack(">I", properties[child]["snps,nr-gpios"])[0] == controller.width
    for controller in contract.i2c_controllers:
        path = f"/i2c@{controller.base:08x}"
        assert struct.unpack(">4I", properties[path]["reg"])[1::2] == (
            controller.base,
            controller.size,
        )
        assert struct.unpack(">I", properties[path]["clock-frequency"])[0] == (
            controller.raw_clock_frequency_cell
        )
        assert "status" not in properties[path]
    assert properties["/cv-emmc@4300000"]["non-removable"] == b""
    assert struct.unpack(">I", properties["/cv-emmc@4300000"]["bus-width"])[0] == 4
    trips = tuple(
        struct.unpack(">I", values["temperature"])[0]
        for path, values in properties.items()
        if path.startswith("/thermal-zones/soc_thermal_0/trips/")
    )
    assert trips == contract.thermal_trip_millicelsius


def test_uart_module_and_crc_table_are_raw_artifact_pinned(held_cpio: bytes) -> None:
    evidence = subject.CV_UART_TRANS_EVIDENCE
    module = held_cpio[
        evidence.module.data_offset : evidence.module.data_offset + evidence.module.size
    ]
    duplicate = held_cpio[
        evidence.unused_duplicate_module.data_offset : evidence.unused_duplicate_module.data_offset
        + evidence.unused_duplicate_module.size
    ]
    assert _sha256(module) == evidence.module.sha256
    assert _sha256(duplicate) == evidence.unused_duplicate_module.sha256
    assert module != duplicate
    assert evidence.module_vermagic.encode() in module

    text = module[
        evidence.module_text_file_offset : evidence.module_text_file_offset
        + evidence.module_text_size
    ]
    assert len(text) == 0x1448
    for function in evidence.functions:
        assert function.text_offset + function.size <= len(text), function.name

    table = module[
        evidence.crc_table_file_offset : evidence.crc_table_file_offset + evidence.crc_table_size
    ]
    assert evidence.crc_table_section == ".rodata"
    assert len(table) == 0x200
    assert _sha256(table) == evidence.crc_table_sha256
    words = tuple(int.from_bytes(table[index : index + 2], "little") for index in range(0, 16, 2))
    assert words == evidence.crc_table_first_words


def test_bmminer_wrapper_instruction_sites_are_pinned(held_cpio: bytes) -> None:
    evidence = subject.CV_UART_TRANS_EVIDENCE
    bmminer = held_cpio[
        evidence.bmminer.data_offset : evidence.bmminer.data_offset + evidence.bmminer.size
    ]
    assert _sha256(bmminer) == evidence.bmminer.sha256
    # This ELF maps the relevant executable segment at VA = file offset + 0x10000.
    expected_first_instruction = {
        0x47F0C: "bc4603e3",
        0x47F34: "051507e3",
        0x47F50: "264040e3",
        0x48020: "bc3603e3",
        0x4803C: "bc3603e3",
        0x48058: "c23ca0e3",
        0x481F4: "bc3603e3",
        0x48600: "011507e3",
        0x48624: "021507e3",
    }
    observed_wrappers = {
        ioctl.consumer_wrapper_va
        for ioctl in evidence.ioctls
        if ioctl.consumer_wrapper_va is not None
    }
    assert observed_wrappers == set(expected_first_instruction)
    for virtual_address, expected in expected_first_instruction.items():
        offset = virtual_address - 0x10000
        assert bmminer[offset : offset + 4].hex() == expected
    assert (
        bmminer[evidence.bmminer_init_va - 0x10000 : evidence.bmminer_init_va - 0xFFFC].hex()
        == "f0412de9"
    )
    assert (
        bmminer[
            evidence.bmminer_init_call_va - 0x10000 : evidence.bmminer_init_call_va - 0xFFFC
        ].hex()
        == "54e2ffeb"
    )


def test_ioctl_contract_is_closed_and_non_authorizing() -> None:
    evidence = subject.CV_UART_TRANS_EVIDENCE
    assert [item.request for item in evidence.ioctls] == [
        0x40047501,
        0x40047502,
        0x40047503,
        0x40047504,
        0x00007505,
        0x00007506,
        0x00007507,
        0x40047508,
        0x40047509,
        0x4004750A,
    ]
    assert {item.module_dispatch_text_offset for item in evidence.ioctls} == {0x10C0}
    assert evidence.ioctls[3].name == "OBSERVED_NO_OP"
    assert evidence.ioctls[3].consumer_wrapper_va is None
    assert evidence.device_io_authorized is False
    assert evidence.live_dispatch_available is False
    assert subject.LIVE_DISPATCH_AVAILABLE is False


def test_result_path_evidence_is_bounded_and_non_authorizing() -> None:
    evidence = subject.T21_CV_VENDOR_CONTRACT.result_path
    assert evidence == subject.CV_RESULT_EVIDENCE
    assert (
        evidence.module_read_forwarder_text_offset,
        evidence.module_vfs_read_call_text_offset,
        evidence.bmminer_rx_init_va,
        evidence.bmminer_rx_thread_va,
        evidence.bmminer_rx_read_helper_va,
        evidence.bmminer_poll_thread_va,
        evidence.bmminer_ring_parser_va,
        evidence.bmminer_ring_nonempty_predicate_va,
        evidence.bmminer_result_dispatch_va,
        evidence.bmminer_nonce_consumer_va,
        evidence.bmminer_register_consumer_va,
    ) == (
        0x198,
        0x240,
        0x48528,
        0x48368,
        0x48308,
        0x36F98,
        0x48A34,
        0x48B88,
        0x47758,
        0x40630,
        0x409F0,
    )
    assert (evidence.maximum_read_size, evidence.chain_ring_size) == (0x100, 0x800)
    assert (evidence.poll_interval_us, evidence.nonce_backlog_limit) == (10_000, 4095)
    assert evidence.nonce_backlog_entry_size == 0x3C
    assert (evidence.work_history_base, evidence.work_history_entry_size) == (0x1F80C, 0xA8)
    assert evidence.work_history_slots == 32
    assert (evidence.frame_size, evidence.crc_covered_bits) == (11, 67)
    assert evidence.chain_selected_outside_frame is True
    assert evidence.authentic_t21_nonce_capture_held is False
    assert evidence.live_validated is False
    assert evidence.device_io_authorized is False
    assert set(evidence.unresolved_fields) == {
        "job frame[6].bits7:1 semantics",
        "job frame[7].bits3:0 semantics",
        "job frame[10].bits6:5 semantics",
        "register frame[8:10] semantics",
        "physical UART/reset lane mapping",
        "authentic held T21 nonce capture",
        "authentic held T21 register capture",
    }


def test_result_path_sites_are_pinned_to_held_binaries(held_cpio: bytes) -> None:
    uart = subject.CV_UART_TRANS_EVIDENCE
    bmminer = held_cpio[uart.bmminer.data_offset : uart.bmminer.data_offset + uart.bmminer.size]
    module = held_cpio[uart.module.data_offset : uart.module.data_offset + uart.module.size]
    assert _sha256(bmminer) == uart.bmminer.sha256
    assert _sha256(module) == uart.module.sha256

    # The relevant ARM32 ET_EXEC segment maps file offset = VA - 0x10000.
    pinned_functions = (
        (0x4761C, 0x0CC, "6c61e2c37b85462634ca58e26083f77a05e115e9d5d34a8f27681617e513e987"),
        (0x47758, 0x278, "4d356039724730a421e750ae69b82dcfb084588e8da6b907ff175cfb5a669a83"),
        (0x48308, 0x05C, "841ff3f6e9eaadf1c70d1a2ea9fadf500e9c4938c1e3b39e471d52d876784ed3"),
        (0x48368, 0x0E4, "4aefb9e12cefb3432ae6844d35a366df59f952268fe21d179658cadaaa31a5f3"),
        (0x48A34, 0x150, "f6cd3e630840985b0197129f41b6a6fe33dc55b0a1aec785a6c38e5544bf4778"),
        (0x48B88, 0x020, "273886b57d07276bccf8b8a3b179dea960677e647633e8fd99a7e732d54d874e"),
        (0x40630, 0x3C0, "736d97913586411a09a1562ee3816ce049a738b29e3785378ac31bd407447e98"),
        (0x409F0, 0x294, "a9b292d44af988467a4d312dddabfb55bd33a0e84b63d8ca0459990312f29c74"),
        (0x47948, 0x040, "959e8fdedf5a9625be5374622303d576230d920e1247e566d43e3e916c8089d3"),
        (0x40060, 0x25C, "b597428feccfcf9028020634b2070d5fa7107f17ffa75ab09dc001f76d1e89c8"),
        (0x3F8C8, 0x1D4, "24d1e46e2a5073c0be4565ab8386b78a9c6b560bb87010a97917e3936c9800bd"),
        (0x427A4, 0x074, "40ac4b0c2c2ecec37de96de3d7e6d76555cc6f050409cfee7e260c8bf428ee4c"),
    )
    for virtual_address, size, expected_sha256 in pinned_functions:
        offset = virtual_address - 0x10000
        assert _sha256(bmminer[offset : offset + size]) == expected_sha256

    # Exact semantic windows expose the 67-bit CRC selection/comparison and
    # slot/nonce/version reconstruction to review, not only opaque hashes.
    assert bmminer[0x37780:0x377B4].hex() == (
        "030050e14370a0133370a003f60a00eb0710a0e1000050e30400a0e10650d405"
        "0850d4159cffffeb1f5005e2055050e00150a013"
    )
    assert bmminer[0x377D0:0x37818].hex() == (
        "0410d4e5a830a0e305c0d4e5bc0603e3012001e2260040e3080090e5a110a0e1"
        "8223a0e100e094e5ac2082e1b6c0d4e11170dde53eefbfe6c221a0e1bccfbfe6"
        "1170c6e7930202e0"
    )
    # Held static register-record construction site 0x47948 within dispatcher
    # 0x47758.  The pure decoder only models bytes and an address class; it cannot
    # dispatch or reproduce the consumer's external state transitions.
    assert bmminer[0x37948:0x37988].hex() == (
        "0820d4e51330dde50500d4e5d2c2e1e70410d4e51230c4e7002094e59c32c6e7"
        "9f33c7e71100cde5322fbfe61210cde514208de51330cde510008de219e4ffeb"
    )
    # These short held-static windows prove only branch selection: rejection
    # of nonzero register type bits, callback table keys/targets, and the
    # register-0x40 runtime gate.  Queue publication, lazy-init effects,
    # callback state changes, and B4 conversion remain deliberately unmodeled.
    assert bmminer[0x30A5C:0x30AC4].hex() == (
        "0330d5e5600013e31600000a283706e30c3040e3003093e5030053e3f4ffff9a"
        "006095e50250d5e54c96ffeb0010a0e10500a0e1f06f01fad82605e30630a0e1"
        "0a2040e3021ba0e300008de508008de20048ffeb0420a0e108108de20300a0e3"
        "090c00ebe2ffffea"
    )
    assert bmminer[0x30AC4:0x30B40].hex() == (
        "f8c70ae30cc040e33c20dce5000052e378330413673040131200001a9c319fe5"
        "011b83e20420a3e5010053e1fcffff1a783304e3a41702e3673040e3c8280fe3"
        "032040e3041040e3402283e5d01283e50110a0e3202283e5242283e5282283e5"
        "2c2283e53c10cce5004193e7000054e31200000a0500a0e134ff2fe1"
    )
    assert bmminer[0x30BE0:0x30C44].hex() == (
        "001096e504e095e5011081e234c0d7e5813186e004e083e503e0d5e55ee0e4e7"
        "08e0c3e502e0d5e509e0c3e501e0d5e540005ee301c08c130ae0c3e500005ce3"
        "00c0d5e55cc0e3e70bc0c3e5e7ffff0a000051e1012082e2001086e5082086e5"
        "00408685"
    )

    # `uart_trans.ko` is AArch64 ET_REL: .text begins at file offset 0x68.
    assert _sha256(module[0x200:0x368]) == (
        "860d3c55e8dae469d2f5f928a8edc2f520904d5479b654e758d00633773d61b3"
    )
    assert module[0x3458:0x3470].hex() == ("40020000000000001b010000860000000000000000000000")
    assert module[0x2E70:0x2E88].hex() == ("0d0200001000000000000000000000000000000000000000")
    assert module[0x3215:0x321E] == b"vfs_read\x00"


def test_result_crc_and_high_slot_synthetic_known_answers() -> None:
    slot18 = bytes.fromhex(SYNTHETIC_RESULT_SLOT18_HEX)
    assert _sha256(slot18) == "4f3f614319432418f7f5f0a12a66a063f22a26cb3a4e3d5cb55a3a1f5933a0e3"
    assert subject.bitmain_crc5_bits(slot18[2:], 67) == 0x0D
    assert subject.bitmain_crc5_bits(slot18[2:], 72) == 0
    classified = subject.classify_t21_cv_result_frame(slot18)
    assert classified.kind is subject.T21CvResultKind.JOB_NONCE
    assert classified.raw_body == slot18[2:]
    assert classified.raw_trailer_reserved_bits == 0
    assert classified.crc5 == 0x0D

    decoded = subject.decode_t21_cv_nonce_frame(slot18)
    assert decoded.nonce == 0x12345678
    assert decoded.raw_slot_midstate == 0x01
    assert decoded.raw_slot_auxiliary_bits == 0
    assert decoded.raw_result == 0x2A
    assert decoded.raw_result_low_nibble == 0x0A
    assert decoded.work_slot_index == 18
    assert decoded.work_slot_tag == 0x90
    assert decoded.version_raw == 0x1234
    assert decoded.version_bits == 0x02468000
    assert decoded.work_history_offset == 0x203DC
    assert decoded.crc5 == 0x0D

    slot31 = bytes.fromhex(SYNTHETIC_RESULT_SLOT31_HEX)
    assert _sha256(slot31) == "acc4c8bcccd55ef8af114587d59f82a9acbbeb8b2b20070013341040c717746d"
    maximum = subject.decode_t21_cv_nonce_frame(slot31)
    assert maximum.nonce == 0xDEADBEEF
    assert maximum.work_slot_index == 31
    assert maximum.work_slot_tag == 0xF8
    assert maximum.raw_result_low_nibble == 0x0F
    assert maximum.work_history_offset == 0x20C64
    assert maximum.crc5 == 0x02


def test_register_result_is_classified_but_nonce_semantics_are_refused() -> None:
    frame = bytes.fromhex(SYNTHETIC_RESULT_REGISTER_HEX)
    assert _sha256(frame) == "de1b333358b40a9da02fcde0a3685707bcaa6ca747b192ead5247a69da68e554"
    classified = subject.classify_t21_cv_result_frame(frame)
    assert classified.kind is subject.T21CvResultKind.REGISTER
    assert classified.crc5 == 0x0F
    decoded = subject.decode_t21_cv_register_frame(frame)
    assert decoded.register_value == 0x13680000
    assert decoded.chip_address_raw == 0
    assert decoded.register_address == 0
    assert decoded.raw_auxiliary == b"\x00\x00"
    assert decoded.register_type_bits == 0
    assert decoded.raw_trailer_reserved_bits == 0
    assert decoded.crc5 == 0x0F
    assert decoded.address_class is subject.T21CvRegisterAddressClass.UNSPECIALIZED
    with pytest.raises(ValueError, match="not classified as a job/nonce"):
        subject.decode_t21_cv_nonce_frame(frame)


def test_register_decoder_synthetic_b4_and_type_classes_are_offline_metadata() -> None:
    frame = bytes.fromhex(SYNTHETIC_RESULT_REGISTER_B4_HEX)
    assert _sha256(frame) == "8b140e38f63da35913addfe6a6b590c261fa94e29a0e65855eeaaaf990723e42"
    assert subject.bitmain_crc5_bits(frame[2:], 67) == 0x0E
    assert subject.bitmain_crc5_bits(frame[2:], 72) == 0
    decoded = subject.decode_t21_cv_register_frame(frame)
    assert decoded.register_value == 0x800007F8
    assert decoded.chip_address_raw == 0x2A
    assert decoded.register_address == 0xB4
    assert decoded.raw_auxiliary == b"\xbe\xef"
    assert decoded.register_type_bits == 0
    assert decoded.raw_trailer_reserved_bits == 0
    assert decoded.crc5 == 0x0E
    assert decoded.address_class is subject.T21CvRegisterAddressClass.TEMPERATURE_B4_CANDIDATE

    type_one = bytes.fromhex(SYNTHETIC_RESULT_REGISTER_TYPE1_HEX)
    assert _sha256(type_one) == "6571504025c7ba8472c198f75e4422eb3f947f5cb61372f47ce6112562b856f1"
    assert subject.bitmain_crc5_bits(type_one[2:], 72) == 0
    rejected = subject.decode_t21_cv_register_frame(type_one)
    assert rejected.register_value == 0x800007F8
    assert rejected.raw_auxiliary == b"\xbe\xef"
    assert rejected.register_type_bits == 1
    assert rejected.raw_trailer_reserved_bits == 0x20
    assert rejected.crc5 == 0x0B
    assert rejected.address_class is subject.T21CvRegisterAddressClass.TYPE_REJECTED


@pytest.mark.parametrize(
    ("register_address", "expected_class"),
    [
        (0x88, subject.T21CvRegisterAddressClass.RAW_SNAPSHOT_CANDIDATE),
        (0x89, subject.T21CvRegisterAddressClass.RAW_SNAPSHOT_CANDIDATE),
        (0x8A, subject.T21CvRegisterAddressClass.RAW_SNAPSHOT_CANDIDATE),
        (0x8B, subject.T21CvRegisterAddressClass.RAW_SNAPSHOT_CANDIDATE),
        (0x90, subject.T21CvRegisterAddressClass.RAW_SNAPSHOT_CANDIDATE),
        (0x40, subject.T21CvRegisterAddressClass.REGISTER_40_EXTERNAL_STATE_REQUIRED),
        (0x1C, subject.T21CvRegisterAddressClass.UNSPECIALIZED),
    ],
)
def test_register_address_class_metadata_is_conservative(
    register_address: int,
    expected_class: subject.T21CvRegisterAddressClass,
) -> None:
    frame = bytearray.fromhex(SYNTHETIC_RESULT_REGISTER_HEX)
    frame[7] = register_address
    frame[10] = subject.bitmain_crc5_bits(bytes(frame[2:]), 67)
    decoded = subject.decode_t21_cv_register_frame(bytes(frame))
    assert decoded.address_class is expected_class


def test_register_decoder_refuses_job_frames_and_crc_corruption() -> None:
    with pytest.raises(ValueError, match="not classified as a register"):
        subject.decode_t21_cv_register_frame(bytes.fromhex(SYNTHETIC_RESULT_SLOT18_HEX))

    frame = bytearray.fromhex(SYNTHETIC_RESULT_REGISTER_B4_HEX)
    frame[10] ^= 1
    with pytest.raises(ValueError, match="CRC5"):
        subject.decode_t21_cv_register_frame(bytes(frame))


def test_result_reserved_bits_are_preserved_and_crc_covered() -> None:
    frame = bytearray.fromhex(SYNTHETIC_RESULT_SLOT18_HEX)
    frame[10] = 0xE0
    frame[10] |= subject.bitmain_crc5_bits(bytes(frame[2:]), 67)
    classified = subject.classify_t21_cv_result_frame(bytes(frame))
    assert classified.kind is subject.T21CvResultKind.JOB_NONCE
    assert classified.raw_trailer_reserved_bits == 0x60

    frame[10] ^= 0x20
    with pytest.raises(ValueError, match="CRC5"):
        subject.classify_t21_cv_result_frame(bytes(frame))


@pytest.mark.parametrize("mutation", ["length", "preamble", "payload", "crc"])
def test_result_decoder_fails_closed_on_corruption(mutation: str) -> None:
    frame = bytearray.fromhex(SYNTHETIC_RESULT_SLOT18_HEX)
    if mutation == "length":
        frame.pop()
    elif mutation == "preamble":
        frame[0] ^= 1
    elif mutation == "payload":
        frame[4] ^= 1
    else:
        frame[10] ^= 1
    with pytest.raises(ValueError):
        subject.classify_t21_cv_result_frame(bytes(frame))


@pytest.mark.parametrize("bit_len", [-1, 73, True, 67.0, "67"])
def test_result_crc_rejects_invalid_bit_lengths(bit_len: object) -> None:
    with pytest.raises(ValueError, match="bit_len"):
        subject.bitmain_crc5_bits(bytes(9), bit_len)  # type: ignore[arg-type]


def test_crc_and_synthetic_work_frame_known_answer() -> None:
    assert subject.crc16_ccitt_false(b"123456789") == 0x29B1
    slot_evidence = subject.CV_UART_TRANS_EVIDENCE.work_slot_tag
    assert (
        slot_evidence.timer_slot_load_text_offset,
        slot_evidence.timer_shift_text_offset,
        slot_evidence.parse_builder_call_text_offset,
        slot_evidence.one_shot_slot_load_text_offset,
        slot_evidence.one_shot_shift_text_offset,
        slot_evidence.one_shot_builder_call_text_offset,
        slot_evidence.one_shot_uart_send_text_offset,
        slot_evidence.shift_bits,
        slot_evidence.maximum_slot_index,
        slot_evidence.chain_is_frame_field,
    ) == (0x0D60, 0x0D6C, 0x0C08, 0x0FC8, 0x0FD4, 0x100C, 0x1028, 3, 31, False)
    assert all("=chain" not in item for item in subject.CV_UART_TRANS_EVIDENCE.frame_layout)
    frame = subject.encode_t21_cv_uart_trans_work_frame(
        2,
        GOLDEN_HEADER,
        GOLDEN_PAYLOAD,
    )
    assert len(frame) == subject.T21_CV_OUTER_FRAME_SIZE == 88
    assert frame.hex() == GOLDEN_FRAME_HEX
    assert _sha256(frame) == "50cb8edffbc68a1e3afef375bbf13b52112d49a9b722db44d00e8ba45f66e341"
    decoded = subject.decode_t21_cv_uart_trans_work_frame(frame)
    assert decoded.work_slot_index == 2
    assert decoded.work_slot_tag == 0x10
    assert decoded.header == GOLDEN_HEADER
    assert decoded.payload == GOLDEN_PAYLOAD
    assert decoded.crc16 == 0x963F


@pytest.mark.parametrize("work_slot_index", [-1, 32, 256, True, 1.0, "1"])
def test_encoder_rejects_invalid_work_slot_index(work_slot_index: object) -> None:
    with pytest.raises(ValueError, match="work slot"):
        subject.encode_t21_cv_uart_trans_work_frame(  # type: ignore[arg-type]
            work_slot_index, GOLDEN_HEADER, GOLDEN_PAYLOAD
        )


@pytest.mark.parametrize(
    ("header", "payload", "message"),
    [
        (b"short", GOLDEN_PAYLOAD, "header"),
        (bytearray(GOLDEN_HEADER), GOLDEN_PAYLOAD, "header"),
        (GOLDEN_HEADER, b"short", "payload"),
        (GOLDEN_HEADER, bytearray(GOLDEN_PAYLOAD), "payload"),
    ],
)
def test_encoder_rejects_wrong_typed_or_sized_payloads(
    header: object,
    payload: object,
    message: str,
) -> None:
    with pytest.raises(ValueError, match=message):
        subject.encode_t21_cv_uart_trans_work_frame(0, header, payload)  # type: ignore[arg-type]


@pytest.mark.parametrize("mutation", ["length", "preamble", "command", "slot", "reserved", "crc"])
def test_decoder_fails_closed_on_corruption(mutation: str) -> None:
    frame = bytearray(subject.encode_t21_cv_uart_trans_work_frame(2, GOLDEN_HEADER, GOLDEN_PAYLOAD))
    if mutation == "length":
        frame.pop()
    elif mutation == "preamble":
        frame[0] ^= 1
    elif mutation == "command":
        frame[2] ^= 1
    elif mutation == "slot":
        frame[4] |= 1
    elif mutation == "reserved":
        frame[6] = 1
    else:
        frame[40] ^= 1
    with pytest.raises(ValueError):
        subject.decode_t21_cv_uart_trans_work_frame(bytes(frame))


def test_baud_mapping_is_exact_and_rejects_coercion() -> None:
    assert {
        baud: subject.termios_code_for_baud(baud)
        for baud, _ in subject.CV_UART_TRANS_EVIDENCE.baud_termios_map
    } == {
        115_200: 0x1002,
        1_000_000: 0x1008,
        3_125_000: 0x100A,
        3_000_000: 0x100D,
        6_000_000: 0x1007,
    }
    for rejected in (0, 115_201, True, 115_200.0, "115200"):
        with pytest.raises(ValueError):
            subject.termios_code_for_baud(rejected)  # type: ignore[arg-type]


def test_topology_and_quarantine_are_explicit() -> None:
    contract = subject.T21_CV_VENDOR_CONTRACT
    assert len(contract.serpentine_topology) == 12
    assert all(len(row) == 9 for row in contract.serpentine_topology)
    assert sorted(value for row in contract.serpentine_topology for value in row) == list(
        range(1, 109)
    )
    assert contract.chain_count == 3
    assert contract.chips_per_chain == 108
    assert contract.domains_per_chain == 12
    assert contract.chips_per_domain == 9
    assert contract.address_interval == 2
    assert contract.selected_fit_configuration is None
    assert {fact.field for fact in contract.quarantined_facts} >= {
        "topol.processor.type",
        "topol.power.gpio",
        "gpio412.polarity",
        "reset_lane_mapping",
        "selected_fit_configuration",
    }


def test_every_mutating_or_live_authority_is_false() -> None:
    contract = subject.T21_CV_VENDOR_CONTRACT
    for descriptor in fields(contract.authority):
        if descriptor.name == "live_validation_required":
            assert getattr(contract.authority, descriptor.name) is True
        else:
            assert getattr(contract.authority, descriptor.name) is False
    assert all(not signal.mutation_authorized for signal in contract.gpio_signals)
    assert all(not write.mutation_authorized for write in contract.pinmux_writes)
    assert all(not channel.mutation_authorized for channel in contract.pwm_channels)
    assert all(not write.execution_authorized for write in contract.vendor_update_writes)
    assert all(not item.authorizes_io for item in contract.i2c_addresses)
    assert all(not fact.authorizes_mutation for fact in contract.quarantined_facts)

    with pytest.raises(FrozenInstanceError):
        contract.bmu_size = 0  # type: ignore[misc]


def _assert_ast_has_no_io(source: str) -> None:
    tree = ast.parse(source)
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module is not None:
            imported_roots.add(node.module.split(".")[0])
        elif isinstance(node, ast.Import):
            imported_roots.update(alias.name.split(".")[0] for alias in node.names)
    allowed_import_roots = {"__future__", "dataclasses", "enum", "typing"}
    assert not (imported_roots - allowed_import_roots)

    forbidden_names = {"open", "exec", "eval", "compile", "__import__", "input"}
    forbidden_attributes = {
        "connect",
        "create_connection",
        "ioctl",
        "open",
        "popen",
        "read",
        "read_bytes",
        "read_text",
        "recv",
        "recvfrom",
        "run",
        "send",
        "sendall",
        "sendto",
        "socket",
        "system",
        "write",
        "write_bytes",
        "write_text",
    }
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name):
            assert node.func.id not in forbidden_names
        if isinstance(node.func, ast.Attribute):
            assert node.func.attr.lower() not in forbidden_attributes


def test_module_has_no_file_device_network_or_process_io_calls() -> None:
    source = inspect.getsource(subject)
    _assert_ast_has_no_io(source)
    tree = ast.parse(source)
    imported_roots = {
        node.module.split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module is not None
    }
    assert imported_roots == {"__future__", "dataclasses", "enum", "typing"}


@pytest.mark.parametrize("source", ["import os\n", "os.read(0, 1)\n"])
def test_no_io_guard_rejects_direct_import_and_raw_fd_read(source: str) -> None:
    with pytest.raises(AssertionError):
        _assert_ast_has_no_io(source)
