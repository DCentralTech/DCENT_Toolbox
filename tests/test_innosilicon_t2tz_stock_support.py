# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import tarfile
from dataclasses import asdict, fields, replace
from pathlib import Path

import pytest

import dcent_toolbox.core.innosilicon_t2tz_stock_support as support_module
from dcent_toolbox.core.innosilicon_t2tz_stock_support import (
    T2tzStockSupportElfLayoutObservation,
    T2tzStockSupportEvidenceError,
    T2tzStockSupportEvidenceReceipt,
    decode_t2tz_stock_support_elf32_layout,
    inspect_t2tz_stock_support_evidence,
)

WORKSPACE = Path(__file__).resolve().parents[3]
INTERNAL_CORPUS_ROOT = WORKSPACE / "knowledge-base"
HELD_OUTER = (
    INTERNAL_CORPUS_ROOT / "firmware-archive" / "vnish-farm-2026-05-01" / "inno-t2tz-stock.tar.gz"
)
NAMES = ("dm-monitor", "dm_fanset", "dm_test", "power_upgrade")
EXPECTED = {
    "dm-monitor": (
        1_060_596,
        "9f04bf498fb96fec3ba4e776c0c20efc50e28a053ab91c420fa9acd8e9cc8947",
    ),
    "dm_fanset": (
        193_192,
        "dcc5810dc70a34a371d5483d89aa5dc30e92667b6aeca9c26d6b98178d7be837",
    ),
    "dm_test": (
        193_196,
        "b6c55f52b089c61d4324cf67b866cb1de2157343d0ded140dc93fa3a832dafe9",
    ),
    "power_upgrade": (
        197_292,
        "c169576fbaf50ae84f63ce0e39c2e15dcbf35ee7275139d160059f8440849ad0",
    ),
}


@pytest.fixture(scope="module")
def held_support_bytes(tmp_path_factory: pytest.TempPathFactory) -> dict[str, bytes]:
    if not INTERNAL_CORPUS_ROOT.is_dir():
        pytest.skip("internal knowledge-base corpus is absent from the public export")
    if not HELD_OUTER.is_file():
        pytest.fail("internal corpus is present but the held T2Tz stock parent is missing")
    if shutil.which("ubireader_extract_files") is None:
        pytest.skip("ubireader_extract_files is unavailable for the held UBI KAT")

    outer = HELD_OUTER.read_bytes()
    assert len(outer) == 30_940_159
    assert hashlib.sha256(outer).hexdigest() == (
        "ca88925bf064a81172c901c165651384270557a4056fde0bbed6dfa7c6d0e052"
    )
    with tarfile.open(fileobj=io.BytesIO(outer), mode="r:gz") as archive:
        member = archive.getmember("fw.tar.gz")
        assert member.size == 30_947_125
        extracted = archive.extractfile(member)
        assert extracted is not None
        nested = extracted.read()
    assert hashlib.sha256(nested).hexdigest() == (
        "ece4dd4b400bc5f8fc8788e4632509dad669d8d6d10ae89123e83fc8a2cb8934"
    )
    with tarfile.open(fileobj=io.BytesIO(nested), mode="r:gz") as archive:
        member = archive.getmember("rootfs.ubi")
        assert member.size == 42_205_184
        extracted = archive.extractfile(member)
        assert extracted is not None
        rootfs = extracted.read()
    assert hashlib.sha256(rootfs).hexdigest() == (
        "81a59f0d4e4bed3efbc401d67d711f83d2dce2003227aff3958f6ae3f6eef199"
    )

    extraction_root = tmp_path_factory.mktemp("t2tz-stock-support-rootfs")
    rootfs_path = extraction_root / "rootfs.ubi"
    output_path = extraction_root / "files"
    rootfs_path.write_bytes(rootfs)
    environment = dict(os.environ)
    environment["PYTHONIOENCODING"] = "utf-8"
    subprocess.run(
        ["ubireader_extract_files", "-o", str(output_path), str(rootfs_path)],
        check=True,
        capture_output=True,
        env=environment,
        text=True,
    )
    result = {}
    for name in NAMES:
        candidates = tuple(output_path.glob(f"*/rootfs/usr/bin/{name}"))
        assert len(candidates) == 1
        data = candidates[0].read_bytes()
        expected_size, expected_sha = EXPECTED[name]
        assert len(data) == expected_size
        assert hashlib.sha256(data).hexdigest() == expected_sha
        result[name] = data
    return result


def _inspect(data: dict[str, bytes]):
    return inspect_t2tz_stock_support_evidence(*(data[name] for name in NAMES))


def _synthetic_elf32() -> bytes:
    data = bytearray(0x278)
    identity = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
    struct.pack_into(
        "<16sHHIIIIIHHHHHH",
        data,
        0,
        identity,
        2,
        40,
        1,
        0x10100,
        52,
        0x200,
        0,
        52,
        32,
        1,
        40,
        3,
        2,
    )
    struct.pack_into("<IIIIIIII", data, 52, 1, 0, 0x10000, 0x10000, 0x1A0, 0x1A0, 5, 0x1000)
    data[0x100:0x110] = bytes(range(16))
    names = b"\x00.text\x00.shstrtab\x00"
    data[0x180 : 0x180 + len(names)] = names
    struct.pack_into("<IIIIIIIIII", data, 0x228, 1, 1, 6, 0x10100, 0x100, 16, 0, 0, 4, 0)
    struct.pack_into("<IIIIIIIIII", data, 0x250, 7, 3, 0, 0, 0x180, len(names), 0, 0, 1, 0)
    return bytes(data)


def test_bounded_synthetic_elf32_decoder_and_negative_geometry() -> None:
    synthetic = _synthetic_elf32()
    layout = decode_t2tz_stock_support_elf32_layout(synthetic)
    assert layout.structure_decoded is True
    assert layout.held_binary_verified is False
    assert layout.hardware_association_verified is False
    assert layout.device_contact_authorized is False
    assert layout.runtime_authorized is False
    assert layout.entry_virtual_address == 0x10100
    assert layout.program_header_count == 1
    assert [(item.file_offset, item.virtual_address) for item in layout.load_segments] == [
        (0, 0x10000)
    ]
    by_name = {item.name: item for item in layout.sections}
    assert by_name[".text"].sha256 == hashlib.sha256(bytes(range(16))).hexdigest()

    direct = T2tzStockSupportElfLayoutObservation(
        size_bytes=1,
        sha256="0" * 64,
        entry_virtual_address=0,
        program_header_offset=0,
        program_header_count=0,
        section_header_offset=0,
        section_header_count=0,
        section_name_table_index=0,
        load_segments=(),
        sections=(),
    )
    assert direct.structure_decoded is False
    assert replace(layout, entry_virtual_address=0).structure_decoded is False

    for mutation in (
        synthetic[:51],
        synthetic[:4] + b"\x02" + synthetic[5:],
        synthetic[:48] + struct.pack("<H", 129) + synthetic[50:],
        b"\x7fELF" + b"\x00" * (2 * 1024 * 1024 - 3),
    ):
        with pytest.raises(T2tzStockSupportEvidenceError):
            decode_t2tz_stock_support_elf32_layout(mutation)

    class BytesSubclass(bytes):
        pass

    with pytest.raises(T2tzStockSupportEvidenceError, match="exact bytes"):
        decode_t2tz_stock_support_elf32_layout(BytesSubclass(synthetic))


def test_exact_held_parent_members_elf_receipts_and_static_provenance(
    held_support_bytes: dict[str, bytes],
) -> None:
    receipt = _inspect(held_support_bytes)
    assert receipt.profile_id == "innosilicon-t2tz-stock-v3.1.9-support-elf-set"
    assert (receipt.outer_size_bytes, receipt.outer_sha256) == (
        30_940_159,
        "ca88925bf064a81172c901c165651384270557a4056fde0bbed6dfa7c6d0e052",
    )
    assert (receipt.nested_firmware_size_bytes, receipt.nested_firmware_sha256) == (
        30_947_125,
        "ece4dd4b400bc5f8fc8788e4632509dad669d8d6d10ae89123e83fc8a2cb8934",
    )
    assert (receipt.rootfs_size_bytes, receipt.rootfs_sha256) == (
        42_205_184,
        "81a59f0d4e4bed3efbc401d67d711f83d2dce2003227aff3958f6ae3f6eef199",
    )
    assert [item.name for item in receipt.binaries] == list(NAMES)
    assert [item.entry_virtual_address for item in receipt.binaries] == [
        0x122F4,
        0x11BC4,
        0x11D6C,
        0x12190,
    ]
    assert [item.main_virtual_address for item in receipt.binaries] == [
        0x11D60,
        0x119D0,
        0x11A00,
        0x11BD8,
    ]
    for binary in receipt.binaries:
        data = held_support_bytes[binary.name]
        assert struct.unpack_from("<I", data, binary.main_literal_file_offset)[0] == (
            binary.main_virtual_address
        )
        for section in binary.sections:
            raw = data[section.file_offset : section.file_offset + section.size_bytes]
            assert hashlib.sha256(raw).hexdigest() == section.sha256
        for window in binary.windows:
            raw = data[window.file_offset : window.file_offset + window.size_bytes]
            assert hashlib.sha256(raw).hexdigest() == window.sha256
            assert raw[:16].hex() == window.first_bytes_hex
            assert raw[-16:].hex() == window.last_bytes_hex
        for observation in binary.strings:
            encoded = observation.string_text.encode("ascii") + b"\x00"
            assert (
                data[observation.string_file_offset : observation.string_file_offset + len(encoded)]
                == encoded
            )
            xref = data[observation.xref_file_offset : observation.xref_file_offset + 16]
            assert hashlib.sha256(xref).hexdigest() == observation.xref_window_sha256
            assert xref.hex() == observation.xref_window_hex

    monitor = receipt.binaries[0]
    assert {item.purpose for item in monitor.windows} == {
        "main",
        "watchdog-thread",
        "fan-controller",
        "thermal-update",
        "psu-voltage",
        "psu-power",
        "psu-current",
        "asic-result-dispatch",
        "asic-nonce-dispatch",
        "hub-result-reader",
        "spi-result-reader",
    }
    assert {item.purpose for item in receipt.binaries[3].strings} >= {
        "firmware-hex-path",
        "stop-miner-command",
        "progress-one-command",
        "send-upgrade-command-log",
        "restart-miner-command",
    }


def test_shared_fan_duty_window_is_independently_byte_identical(
    held_support_bytes: dict[str, bytes],
) -> None:
    receipt = _inspect(held_support_bytes)
    values = []
    for name, offset, virtual in receipt.shared_fan_duty_locations:
        assert virtual == offset + 0x10000
        value = held_support_bytes[name][
            offset : offset + receipt.shared_fan_duty_window_size_bytes
        ]
        assert hashlib.sha256(value).hexdigest() == receipt.shared_fan_duty_window_sha256
        values.append(value)
    assert len(values) == 4
    assert all(item == values[0] for item in values[1:])
    assert receipt.shared_fan_duty_window_sha256 == (
        "aa6f1bb56a69893914c205746b5ef1bcc34b5c5b7e3c5b862e432133c49897e9"
    )


def test_exact_inspector_rejects_each_tampered_wrong_type_and_oversized_input(
    held_support_bytes: dict[str, bytes],
) -> None:
    ordered = [held_support_bytes[name] for name in NAMES]
    for index, original in enumerate(ordered):
        tampered = ordered.copy()
        changed = bytearray(original)
        changed[len(changed) // 2] ^= 1
        tampered[index] = bytes(changed)
        with pytest.raises(T2tzStockSupportEvidenceError, match="size/SHA"):
            inspect_t2tz_stock_support_evidence(*tampered)
    with pytest.raises(T2tzStockSupportEvidenceError, match="exact bytes"):
        inspect_t2tz_stock_support_evidence(memoryview(ordered[0]), *ordered[1:])
    with pytest.raises(T2tzStockSupportEvidenceError, match="2 MiB"):
        inspect_t2tz_stock_support_evidence(b"\x00" * (2 * 1024 * 1024 + 1), *ordered[1:])


def test_direct_replace_global_builtin_and_prior_output_poisoning_cannot_mint(
    held_support_bytes: dict[str, bytes], monkeypatch: pytest.MonkeyPatch
) -> None:
    inspector = inspect_t2tz_stock_support_evidence
    genuine = _inspect(held_support_bytes)
    direct = T2tzStockSupportEvidenceReceipt(
        profile_id="forged",
        expected_outer_locator="forged",
        outer_size_bytes=0,
        outer_sha256="f" * 64,
        nested_firmware_member="forged",
        nested_firmware_size_bytes=0,
        nested_firmware_sha256="f" * 64,
        rootfs_member="forged",
        rootfs_size_bytes=0,
        rootfs_sha256="f" * 64,
        binaries=(),
        shared_fan_duty_window_sha256="f" * 64,
        shared_fan_duty_window_size_bytes=0,
        shared_fan_duty_locations=(),
        evidence_limits=(),
    )
    assert direct.receipt_verified is False
    assert direct.exact_binary_set_verified is False
    forged_replace = replace(genuine, profile_id="forged")
    assert forged_replace.receipt_verified is False
    assert forged_replace.exact_binary_set_verified is False

    object.__setattr__(genuine.binaries[0], "sha256", "f" * 64)
    object.__setattr__(genuine.binaries[0].windows[0], "purpose", "forged")
    object.__setattr__(genuine.binaries[3].strings[0], "string_text", "forged")
    for name in (
        "T2tzStockSupportBinaryObservation",
        "T2tzStockSupportElfSegmentObservation",
        "T2tzStockSupportElfSectionObservation",
        "T2tzStockSupportWindowObservation",
        "T2tzStockSupportStringXrefObservation",
        "T2tzStockSupportEvidenceReceipt",
        "T2tzStockSupportEvidenceError",
        "bytes",
        "type",
        "len",
        "tuple",
        "zip",
        "sum",
        "any",
        "hashlib",
        "struct",
        "_CANONICAL",
    ):
        monkeypatch.setattr(support_module, name, lambda *args, **kwargs: "forged", raising=False)
    fresh = inspector(*(held_support_bytes[name] for name in NAMES))
    assert fresh.receipt_verified is True
    assert fresh.binaries[0].sha256 == EXPECTED["dm-monitor"][1]
    assert fresh.binaries[0].windows[0].purpose == "main"
    assert fresh.binaries[3].strings[0].string_text.endswith("power_upgrade.c")
    assert fresh.binaries[0] is not genuine.binaries[0]
    assert fresh.binaries[0].windows[0] is not genuine.binaries[0].windows[0]


def test_exact_receipt_has_only_static_identity_trust_and_all_authority_false(
    held_support_bytes: dict[str, bytes],
) -> None:
    receipt = _inspect(held_support_bytes)
    expected_true = {
        "caller_supplied_bytes",
        "receipt_verified",
        "exact_binary_set_verified",
        "elf_layout_verified",
        "static_window_receipts_verified",
        "shared_code_identity_verified",
    }
    boolean_values = {
        item.name: getattr(receipt, item.name)
        for item in fields(receipt)
        if item.type == "bool" or isinstance(getattr(receipt, item.name), bool)
    }
    assert {name for name, value in boolean_values.items() if value} == expected_true
    assert all(not value for name, value in boolean_values.items() if name.endswith("authorized"))
    assert receipt.held_container_chain_verified is False
    assert receipt.t2tz_physical_model_association_verified is False
    assert receipt.g9_board_association_verified is False
    assert receipt.g19_board_association_verified is False
    assert any("GN-series" in item for item in receipt.evidence_limits)


def test_exact_canonical_receipt_render_is_stable(held_support_bytes: dict[str, bytes]) -> None:
    receipt = _inspect(held_support_bytes)
    rendered = json.dumps(asdict(receipt), sort_keys=True, separators=(",", ":")).encode()
    assert len(rendered) > 10_000
    assert hashlib.sha256(rendered).hexdigest() == (
        "cce3dd89dcf733fde4cafd718b029dd6fe8b4a340ba69521741bb0f758872856"
    )


def test_source_ast_is_pure_and_has_no_io_device_process_or_network_surface() -> None:
    source_path = (
        WORKSPACE
        / "projects"
        / "dcent-toolbox"
        / "src"
        / "dcent_toolbox"
        / "core"
        / "innosilicon_t2tz_stock_support.py"
    )
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    allowed_imports = {
        "__future__",
        "builtins",
        "hashlib",
        "struct",
        "dataclasses",
        "types",
        "typing",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert {alias.name.split(".")[0] for alias in node.names} <= allowed_imports
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] in allowed_imports
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in {"open", "exec", "eval", "compile", "__import__"}
            elif isinstance(node.func, ast.Attribute):
                assert node.func.attr not in {
                    "open",
                    "read",
                    "read_bytes",
                    "read_text",
                    "write",
                    "write_bytes",
                    "write_text",
                    "connect",
                    "send",
                    "recv",
                    "run",
                    "Popen",
                    "system",
                }
