# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ast
import hashlib
import io
import os
import shutil
import subprocess
import tarfile
from dataclasses import fields, replace
from pathlib import Path

import pytest

import dcent_toolbox.core.innosilicon_t2tz_stock_job as stock_job_module
from dcent_toolbox.core.innosilicon_t2tz_stock_job import (
    T2tzStockCgminerEvidenceError,
    T2tzStockCgminerEvidenceReceipt,
    T2tzStockJobFrameError,
    T2tzStockJobFrameObservation,
    compute_t2tz_stock_job_crc,
    decode_t2tz_stock_job_frame,
    encode_t2tz_stock_job_frame,
    inspect_t2tz_stock_cgminer_evidence,
    select_t2tz_stock_compact_word,
)

WORKSPACE = Path(__file__).resolve().parents[3]
INTERNAL_CORPUS_ROOT = WORKSPACE / "knowledge-base"
HELD_OUTER = (
    INTERNAL_CORPUS_ROOT / "firmware-archive" / "vnish-farm-2026-05-01" / "inno-t2tz-stock.tar.gz"
)

EXPECTED_FRAME = bytes.fromhex(
    "ac5a7f7e7d7c7b7a797877767574737271706f6e6d6c6b6a6968676665646362"
    "61605f5e5d5c5b5a595857565554535251504f4e4d4c4b4a4948474645444342"
    "41403f3e3d3c3b3a393837363534333231302f2e2d2c2b2a2928272625242322"
    "21201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a0908070605040302"
    "0100112233445566778899aabbcc00000000ffff001dffffffff000000007f94"
)


@pytest.fixture(scope="module")
def held_cgminer_bytes(tmp_path_factory: pytest.TempPathFactory) -> bytes:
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
        fw_file = archive.extractfile("fw.tar.gz")
        assert fw_file is not None
        fw = fw_file.read()
    assert len(fw) == 30_947_125
    assert hashlib.sha256(fw).hexdigest() == (
        "ece4dd4b400bc5f8fc8788e4632509dad669d8d6d10ae89123e83fc8a2cb8934"
    )
    with tarfile.open(fileobj=io.BytesIO(fw), mode="r:gz") as archive:
        rootfs_file = archive.extractfile("rootfs.ubi")
        assert rootfs_file is not None
        rootfs = rootfs_file.read()
    assert len(rootfs) == 42_205_184
    assert hashlib.sha256(rootfs).hexdigest() == (
        "81a59f0d4e4bed3efbc401d67d711f83d2dce2003227aff3958f6ae3f6eef199"
    )

    extraction_root = tmp_path_factory.mktemp("t2tz-stock-rootfs")
    rootfs_path = extraction_root / "rootfs.ubi"
    output_path = extraction_root / "files"
    rootfs_path.write_bytes(rootfs)
    environment = dict(os.environ)
    environment["PYTHONIOENCODING"] = "utf-8"
    subprocess.run(
        [
            "ubireader_extract_files",
            "-o",
            str(output_path),
            str(rootfs_path),
        ],
        check=True,
        capture_output=True,
        env=environment,
        text=True,
    )
    candidates = tuple(output_path.glob("*/rootfs/usr/bin/cgminer"))
    assert len(candidates) == 1
    executable = candidates[0].read_bytes()
    assert len(executable) == 2_366_896
    assert hashlib.sha256(executable).hexdigest() == (
        "1720540ebff59e847a34bac4d6faa341047b49ab577c8a8780a7386436d0ea72"
    )
    return executable


def _synthetic_frame() -> bytes:
    return encode_t2tz_stock_job_frame(
        job_id=10,
        chip_id=0x5A,
        midstate0=bytes(range(0, 32)),
        midstate1=bytes(range(32, 64)),
        midstate2=bytes(range(64, 96)),
        midstate3=bytes(range(96, 128)),
        work_data_words_16_to_18=(0x11223344, 0x55667788, 0x99AABBCC),
        compact_word=0x1D00FFFF,
    )


def test_exact_held_parent_rootfs_executable_and_elf_receipt(held_cgminer_bytes: bytes) -> None:
    receipt = inspect_t2tz_stock_cgminer_evidence(held_cgminer_bytes)
    assert receipt.profile_id == "innosilicon-t2tz-stock-v3.1.9-cgminer-job"
    assert (receipt.outer_size_bytes, receipt.outer_sha256) == (
        30_940_159,
        "ca88925bf064a81172c901c165651384270557a4056fde0bbed6dfa7c6d0e052",
    )
    assert (receipt.rootfs_size_bytes, receipt.rootfs_sha256) == (
        42_205_184,
        "81a59f0d4e4bed3efbc401d67d711f83d2dce2003227aff3958f6ae3f6eef199",
    )
    assert (receipt.executable_size_bytes, receipt.executable_sha256) == (
        2_366_896,
        "1720540ebff59e847a34bac4d6faa341047b49ab577c8a8780a7386436d0ea72",
    )
    assert (receipt.elf_class, receipt.elf_endianness, receipt.elf_machine) == (
        "ELF32",
        "little-endian",
        "ARM",
    )
    assert receipt.receipt_verified
    assert receipt.executable_identity_verified
    assert receipt.elf_layout_verified


def test_exact_function_template_table_and_symbol_receipts(held_cgminer_bytes: bytes) -> None:
    receipt = inspect_t2tz_stock_cgminer_evidence(held_cgminer_bytes)
    assert tuple(
        (row.purpose, row.file_offset, row.virtual_address) for row in receipt.windows
    ) == (
        ("swab256", 0x383F0, 0x483F0),
        ("create_job", 0x38C14, 0x48C14),
        ("set_work", 0x38FC4, 0x48FC4),
        ("CRC16_2", 0x3DF54, 0x4DF54),
        ("mcompat_cmd_write_job", 0x5FA88, 0x6FA88),
        ("s_jobinit", 0x7EE14, 0x8EE14),
        ("difficulty-compact-table", 0x7EEB4, 0x8EEB4),
        ("CRC16_2-nibble-table", 0x7F8A6, 0x8F8A6),
    )
    assert receipt.windows[1].sha256 == (
        "f000ed824ac81cbc6754daaa5ea9d10ff670adb24297df145722900796e30477"
    )
    assert receipt.windows[5].sha256 == (
        "9dcf57cafbd135f9ecf4cfa9335fdc04aa36bfff8c1774c4071be0e1c2f4a098"
    )
    assert tuple((row.name, row.virtual_address, row.size_bytes) for row in receipt.symbols) == (
        ("swab256", 0x483F0, 100),
        ("s_jobinit", 0x8EE14, 160),
        ("set_work", 0x48FC4, 456),
        ("CRC16_2", 0x4DF54, 124),
        ("create_job", 0x48C14, 612),
        ("mcompat_cmd_write_job", 0x6FA88, 96),
        ("opt_diff", 0xA9658, 4),
    )
    assert receipt.function_windows_verified
    assert receipt.symbol_debug_identity_verified
    assert receipt.job_grammar_verified


def test_held_create_job_field_crc_and_literal_windows_are_byte_exact(
    held_cgminer_bytes: bytes,
) -> None:
    assert held_cgminer_bytes[0x38C4C:0x38CB4].hex() == (
        "0060c4e5e01085e20170c4e5020084e2e3fdffebc01085e2220084e2e0fdffeb"
        "a01085e2420084e2ddfdffeb801085e2620084e2dafdffeb590bdfed403095e5e0"
        "8bb4ee333fbfe6823084e5443095e510faf1ee333fbfe6863084e5483095e5333f"
        "bfe68a3084e5"
    )
    assert held_cgminer_bytes[0x38D94:0x38DE4].hex() == (
        "0010a0e3a020a0e30d00a0e1ad2dffeb0010a0e301208de00430a0e10100f3e7"
        "0130d3e50100c2e50130cde7021081e29e0051e3f6ffff1a0d00a0e15f1400eb"
        "2034a0e19f00c4e50400a0e19e30c4e5"
    )
    assert held_cgminer_bytes[0x7EE14:0x7EEB4] == (
        bytes(146) + bytes.fromhex("ffff001dffffffff000000000000")
    )
    assert held_cgminer_bytes[0x7EEB4:0x7EEF8].hex() == (
        "ffff001dff7f001dff5f001dff3f001dff1f001dff0f001dff07001dff06001d"
        "ff05001dff04001dff03001dff02001d7f02001dff01001dffff001cff7f001c"
        "ffff3f1b"
    )
    assert held_cgminer_bytes[0x7F8A6:0x7F8C6].hex() == (
        "000001cc01d8001401f0003c002801e401a0006c007801b40050019c01880044"
    )


def test_exact_debug_source_and_build_identity(held_cgminer_bytes: bytes) -> None:
    debug = inspect_t2tz_stock_cgminer_evidence(held_cgminer_bytes).debug_identity
    assert debug.source_name == "dragonmint_t1.c"
    assert debug.source_name_file_offsets == (0x7F007, 0x17C205, 0x1AAAD4, 0x23A0B3)
    assert debug.backend_source_name == "driver-SPI-dragonmint-t1.c"
    assert debug.backend_source_name_file_offsets == (0x7B71E, 0x17A663, 0x1AA2C6, 0x239D50)
    assert debug.build_directory.endswith("inno_t2tzsoc/output/build/cgminer-custom")
    assert debug.build_directory_file_offsets == (0x1A46EA, 0x1AAB49, 0x1AADDB)
    assert debug.symtab_sha256 == (
        "c336d97b14fb62fa1ca07ebc4f29a7c5ea0c719d50ed2334353e83e63f4b8ccc"
    )
    assert debug.debug_info_sha256 == (
        "ebded23fd0ccab8442e8cc1af596f52369db8f73468b5975c6a064f9811490d3"
    )


def test_synthetic_frame_is_an_exact_known_answer_and_round_trips() -> None:
    frame = _synthetic_frame()
    assert frame == EXPECTED_FRAME
    assert hashlib.sha256(frame).hexdigest() == (
        "f6cd9484d1cd7e586efec1c7c51f421a60f1ccf7e04a987b9a847f820a7dc5e1"
    )
    assert compute_t2tz_stock_job_crc(frame[:158]) == 0x7F94
    decoded = decode_t2tz_stock_job_frame(frame)
    assert (decoded.job_id, decoded.header_low_nibble, decoded.chip_id) == (10, 12, 0x5A)
    assert decoded.midstate0 == bytes(range(0, 32))
    assert decoded.midstate1 == bytes(range(32, 64))
    assert decoded.midstate2 == bytes(range(64, 96))
    assert decoded.midstate3 == bytes(range(96, 128))
    assert decoded.work_data_words_16_to_18 == (0x11223344, 0x55667788, 0x99AABBCC)
    assert decoded.compact_word == 0x1D00FFFF
    assert decoded.stored_crc16 == decoded.computed_crc16 == 0x7F94
    assert decoded.frame_grammar_verified and decoded.crc_verified


def test_compact_selector_reproduces_exact_threshold_and_opt_diff_tables() -> None:
    thresholds = (131_072, 65_536, 32_767, 16_383, 8_191, 4_095, 2_047, 1_023, 511, 255)
    threshold_words = (
        0x1B007FFF,
        0x1B00FFFF,
        0x1B01FFFF,
        0x1B03FFFF,
        0x1B07FFFF,
        0x1B0FFFFF,
        0x1B1FFFFF,
        0x1B3FFFFF,
        0x1C007FFF,
        0x1C00FFFF,
    )
    for threshold, word in zip(thresholds, threshold_words):
        assert select_t2tz_stock_compact_word(threshold + 1, 0) == word
    opt_words = (
        0x1D00FFFF,
        0x1D007FFF,
        0x1D005FFF,
        0x1D003FFF,
        0x1D001FFF,
        0x1D000FFF,
        0x1D0007FF,
        0x1D0006FF,
        0x1D0005FF,
        0x1D0004FF,
        0x1D0003FF,
        0x1D0002FF,
        0x1D00027F,
        0x1D0001FF,
        0x1C00FFFF,
        0x1C007FFF,
        0x1B3FFFFF,
    )
    assert tuple(select_t2tz_stock_compact_word(0, index) for index in range(1, 18)) == opt_words
    assert select_t2tz_stock_compact_word(131_072, 0) == 0x1B00FFFF
    assert select_t2tz_stock_compact_word(255, 0) == 0x1D0001FF
    assert select_t2tz_stock_compact_word(float("nan"), 14) == 0x1D0001FF


@pytest.mark.parametrize(
    ("offset", "value", "message"),
    (
        (0x00, 0x00, "header low nibble"),
        (0x8E, 0x01, "reserved"),
        (0x96, 0x00, "fixed bytes"),
        (0x9A, 0x01, "CRC-prefix tail"),
        (0x9F, 0x00, "CRC16"),
    ),
)
def test_decoder_rejects_field_and_crc_tampering(offset: int, value: int, message: str) -> None:
    tampered = bytearray(EXPECTED_FRAME)
    tampered[offset] = value
    with pytest.raises(T2tzStockJobFrameError, match=message):
        decode_t2tz_stock_job_frame(bytes(tampered))


def test_decoder_rejects_type_length_and_crc_valid_unknown_compact() -> None:
    with pytest.raises(T2tzStockJobFrameError, match="exact bytes"):
        decode_t2tz_stock_job_frame(bytearray(EXPECTED_FRAME))
    with pytest.raises(T2tzStockJobFrameError, match="size mismatch"):
        decode_t2tz_stock_job_frame(EXPECTED_FRAME[:-1])
    tampered = bytearray(EXPECTED_FRAME)
    tampered[0x92:0x96] = (0x12345678).to_bytes(4, "little")
    crc = compute_t2tz_stock_job_crc(bytes(tampered[:158]))
    tampered[158:160] = crc.to_bytes(2, "big")
    with pytest.raises(T2tzStockJobFrameError, match="compact word"):
        decode_t2tz_stock_job_frame(bytes(tampered))


def test_encoder_bounds_are_strict() -> None:
    common = dict(
        job_id=1,
        chip_id=2,
        midstate0=bytes(32),
        midstate1=bytes(32),
        midstate2=bytes(32),
        midstate3=bytes(32),
        work_data_words_16_to_18=(1, 2, 3),
        compact_word=0x1D0001FF,
    )
    with pytest.raises(T2tzStockJobFrameError, match="job_id"):
        encode_t2tz_stock_job_frame(**(common | {"job_id": 16}))
    with pytest.raises(T2tzStockJobFrameError, match="chip_id"):
        encode_t2tz_stock_job_frame(**(common | {"chip_id": -1}))
    with pytest.raises(T2tzStockJobFrameError, match="midstate0"):
        encode_t2tz_stock_job_frame(**(common | {"midstate0": bytes(31)}))
    with pytest.raises(T2tzStockJobFrameError, match="3-tuple"):
        encode_t2tz_stock_job_frame(**(common | {"work_data_words_16_to_18": [1, 2, 3]}))
    with pytest.raises(T2tzStockJobFrameError, match="compact word"):
        encode_t2tz_stock_job_frame(**(common | {"compact_word": 0}))


def test_direct_construction_and_replace_cannot_mint_trust_or_authority(
    held_cgminer_bytes: bytes,
) -> None:
    genuine = inspect_t2tz_stock_cgminer_evidence(held_cgminer_bytes)
    direct_values = {
        item.name: getattr(genuine, item.name)
        for item in fields(T2tzStockCgminerEvidenceReceipt)
        if item.init
    }
    direct = T2tzStockCgminerEvidenceReceipt(**direct_values)
    assert not direct.receipt_verified
    assert not direct.executable_identity_verified
    assert not direct.mining_authorized
    forged = replace(genuine, executable_sha256="f" * 64)
    assert not forged.receipt_verified
    assert not forged.job_grammar_verified
    assert not forged.work_dispatch_authorized

    decoded = decode_t2tz_stock_job_frame(EXPECTED_FRAME)
    frame_values = {
        item.name: getattr(decoded, item.name)
        for item in fields(T2tzStockJobFrameObservation)
        if item.init
    }
    direct_frame = T2tzStockJobFrameObservation(**frame_values)
    assert not direct_frame.frame_grammar_verified
    assert not direct_frame.crc_verified
    forged_frame = replace(decoded, chip_id=0)
    assert not forged_frame.frame_grammar_verified
    assert not forged_frame.crc_verified


def test_prior_receipt_poisoning_does_not_affect_future_output(held_cgminer_bytes: bytes) -> None:
    first = inspect_t2tz_stock_cgminer_evidence(held_cgminer_bytes)
    object.__setattr__(first.windows[0], "sha256", "f" * 64)
    object.__setattr__(first.symbols[0], "virtual_address", 0)
    object.__setattr__(first.debug_identity, "source_name", "forged")
    object.__setattr__(first, "profile_id", "forged")
    second = inspect_t2tz_stock_cgminer_evidence(held_cgminer_bytes)
    assert second.profile_id == "innosilicon-t2tz-stock-v3.1.9-cgminer-job"
    assert second.windows[0].sha256 == (
        "69e1f2d8a466375c4d5030a835a9aee52101e8d025dbe1f06289ba192acdd21f"
    )
    assert second.symbols[0].virtual_address == 0x483F0
    assert second.debug_identity.source_name == "dragonmint_t1.c"
    assert first.windows[0] is not second.windows[0]
    assert first.symbols[0] is not second.symbols[0]
    assert first.debug_identity is not second.debug_identity


def test_global_and_builtin_shadowing_cannot_change_admission_or_codec(
    held_cgminer_bytes: bytes, monkeypatch
) -> None:
    saved_inspector = inspect_t2tz_stock_cgminer_evidence
    saved_encoder = encode_t2tz_stock_job_frame
    saved_decoder = decode_t2tz_stock_job_frame
    baseline_receipt = saved_inspector(held_cgminer_bytes)
    baseline_frame = _synthetic_frame()
    for name in (
        "_CANONICAL",
        "_make_contract",
        "hashlib",
        "struct",
        "T2tzStockCgminerEvidenceError",
        "T2tzStockJobFrameError",
        "T2tzStockElfWindowObservation",
        "T2tzStockElfSymbolObservation",
        "T2tzStockDebugIdentityObservation",
        "T2tzStockCgminerEvidenceReceipt",
        "T2tzStockJobFrameObservation",
        "bytes",
        "bytearray",
        "int",
        "float",
        "tuple",
        "len",
        "type",
        "range",
        "zip",
        "enumerate",
        "reversed",
        "object",
    ):
        monkeypatch.setattr(stock_job_module, name, ("forged",), raising=False)
    assert saved_inspector(held_cgminer_bytes) == baseline_receipt
    replay = saved_encoder(
        job_id=10,
        chip_id=0x5A,
        midstate0=bytes(range(0, 32)),
        midstate1=bytes(range(32, 64)),
        midstate2=bytes(range(64, 96)),
        midstate3=bytes(range(96, 128)),
        work_data_words_16_to_18=(0x11223344, 0x55667788, 0x99AABBCC),
        compact_word=0x1D00FFFF,
    )
    assert replay == baseline_frame
    assert saved_decoder(replay).crc_verified
    tampered = held_cgminer_bytes[:-1] + bytes((held_cgminer_bytes[-1] ^ 1,))
    with pytest.raises(T2tzStockCgminerEvidenceError):
        saved_inspector(tampered)


def test_public_crc_function_code_poison_cannot_change_encoder_or_decoder() -> None:
    public_crc = stock_job_module.compute_t2tz_stock_job_crc
    original_code = public_crc.__code__
    original_defaults = public_crc.__defaults__
    original_keyword_defaults = public_crc.__kwdefaults__

    def make_zero_crc():
        forced_result = 0

        def zero_crc(prefix):
            if forced_result is forced_result:
                return 0
            return 0

        return zero_crc

    zero_crc = make_zero_crc()
    assert len(zero_crc.__code__.co_freevars) == len(public_crc.__code__.co_freevars)
    try:
        public_crc.__code__ = zero_crc.__code__
        public_crc.__defaults__ = ("forged-default",)
        public_crc.__kwdefaults__ = {"forged_keyword_default": True}
        assert public_crc(EXPECTED_FRAME[:158]) == 0
        frame = _synthetic_frame()
        assert frame == EXPECTED_FRAME
        decoded = decode_t2tz_stock_job_frame(frame)
        assert decoded.stored_crc16 == decoded.computed_crc16 == 0x7F94
        assert decoded.frame_grammar_verified and decoded.crc_verified
    finally:
        public_crc.__code__ = original_code
        public_crc.__defaults__ = original_defaults
        public_crc.__kwdefaults__ = original_keyword_defaults


def test_all_provenance_runtime_and_action_authority_remains_false(
    held_cgminer_bytes: bytes,
) -> None:
    receipt = inspect_t2tz_stock_cgminer_evidence(held_cgminer_bytes)
    false_fields = (
        "held_container_chain_verified",
        "vendor_signature_verified",
        "vendor_authenticity_verified",
        "stock_runtime_capture_verified",
        "gn_series_association_verified",
        "asic_model_identity_verified",
        "topology_verified",
        "transport_verified",
        "result_frame_verified",
        "pll_init_verified",
        "psu_behavior_verified",
        "fan_thermal_behavior_verified",
        "watchdog_behavior_verified",
        "device_contact_authorized",
        "mining_authorized",
        "work_dispatch_authorized",
        "serial_access_authorized",
        "spi_access_authorized",
        "gpio_access_authorized",
        "psu_access_authorized",
        "fan_control_authorized",
        "update_authorized",
        "recovery_authorized",
        "runtime_routing_authorized",
    )
    assert len(false_fields) == 24
    assert all(getattr(receipt, name) is False for name in false_fields)
    frame = decode_t2tz_stock_job_frame(EXPECTED_FRAME)
    assert not frame.stock_cgminer_origin_verified
    assert not frame.live_work_verified
    assert not frame.device_contact_authorized
    assert not frame.mining_authorized
    assert not frame.work_dispatch_authorized


def test_source_ast_is_pure_bounded_and_has_no_io_or_action_surface() -> None:
    source_path = (
        WORKSPACE
        / "projects"
        / "dcent-toolbox"
        / "src"
        / "dcent_toolbox"
        / "core"
        / "innosilicon_t2tz_stock_job.py"
    )
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    imports = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend(("import", alias.name, alias.asname) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imports.append(
                ("from", node.module, tuple((alias.name, alias.asname) for alias in node.names))
            )
    assert imports == [
        ("from", "__future__", (("annotations", None),)),
        ("import", "hashlib", None),
        ("import", "struct", None),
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


def test_trust_and_authority_fields_are_not_constructor_settable() -> None:
    evidence_init = {item.name for item in fields(T2tzStockCgminerEvidenceReceipt) if item.init}
    frame_init = {item.name for item in fields(T2tzStockJobFrameObservation) if item.init}
    assert {
        "receipt_verified",
        "executable_identity_verified",
        "job_grammar_verified",
        "mining_authorized",
        "work_dispatch_authorized",
        "runtime_routing_authorized",
    }.isdisjoint(evidence_init)
    assert {
        "frame_grammar_verified",
        "crc_verified",
        "mining_authorized",
        "work_dispatch_authorized",
    }.isdisjoint(frame_init)
