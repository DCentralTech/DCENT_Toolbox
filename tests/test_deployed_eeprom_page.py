"""Held and hostile tests for the bounded deployed-EEPROM page verifier."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import pytest

import dcent_toolbox.core.deployed_eeprom_page as deployed_eeprom_page
from dcent_toolbox.cli.commands import controlboard_route
from dcent_toolbox.core.deployed_eeprom_page import (
    DeployedEepromPageError,
    verify_deployed_eeprom_page,
)
from dcent_toolbox.core.eeprom_decoder import xxtea_decrypt_bytes, xxtea_encrypt_bytes


ROOT = Path(__file__).resolve().parents[3]
CORPUS = (
    ROOT
    / "docs"
    / "dev"
    / "2026-08-01-epic-umcos-re-armada"
    / "evidence"
    / "epic-eeprom-matched-samples-20.json"
)
CORPUS_SIZE = 87_755
CORPUS_SHA256 = "958a3a3ab8269dd3ebfd684b600c3e3ed9f325e3177f7fcd817ee495b1264909"
KEY_1 = bytes.fromhex("7451ed7c7b5cd872174fe0790a15e4f5")

PAGE_SHA256 = {
    "A3HB70501|fmt=1|keyver=65": "6273e804f2f2ceb0da7719f33c3a32acb41f01a5f881db26710fbb685375fd53",
    "A3HB70601|fmt=1|keyver=65": "c721a1015d909b31355904f23593728189b4bff0a56642b030ff8ccb14cf49e9",
    "A3HB70701|fmt=1|keyver=65": "d0606263e84bab3e3220b2d62b14782964e9e42a0a18c25790837c6ff3a1a4ea",
    "BHB42601|fmt=4|keyver=17": "de77d7f8666cfe49a1f7f7a1f8f3f0156ffc15dbe09995a64d9d64842cefb41c",
    "BHB42603|fmt=4|keyver=17": "b359b3f34c374ce699fd09d2cafac0e96e9a92ac0f1fcd802dba15e48c5c3891",
    "BHB42612|fmt=4|keyver=17": "91f360ca8a231366bf7d92d0f766bce2e59c533e65e8cc12ef2131d20634769d",
    "BHB42631|fmt=4|keyver=17": "7844721325c2d7abee6e3bcaf53dbbe334ce02a0adea38a4171e282d799592b7",
    "BHB42641|fmt=4|keyver=17": "c9ae01c9f3277919d8f9473e163ba837cde2b0991075a05bda0cfa6e80309358",
    "BHB42651|fmt=4|keyver=17": "12cd71fcc09bca773a3aa443796de51c993602a1eb769cc086bdbfcbcf46c06f",
    "BHB42701|fmt=4|keyver=17": "19e2502c763568900159db7daf05de4e458dd379cb9eeeb425956926f287a2e5",
    "BHB42801|fmt=4|keyver=17": "534d6a64d9e0b05625ba61fd4e0462e06b8ccec4db8ad23d4e38e400547b1283",
    "BHB42831|fmt=4|keyver=17": "b34fcaa61369a89b6abf3036fdd2e513af7296c9e07871ad3d9e6770549214e5",
    "BHB56801|fmt=4|keyver=17": "b61ddf6bf0c831ca4b9e8e838e47fdca85677ddf8599684e870bada47f4ac69a",
    "BHB56801|fmt=5|keyver=17": "970ff6c8058f57f180957a5b06581b70a842c99551d0ee2304a3a8e9ce072633",
    "BHB56804|fmt=5|keyver=17": "52f302fae16541e0d17c91d6f9bb32d2818de8f15d4a048f46ee7ab28fff5a61",
    "BHB56902|fmt=5|keyver=17": "c338b5bd3d62c521324a3e0ebddb5d38e8229053f7b67de26d83648678e8a100",
    "BHB56903|fmt=5|keyver=17": "662500f62bff4e41934909b095b84e439f6e0778f701002d745d79c92dcee0c3",
    "BHB68603|fmt=5|keyver=17": "83baae35cd70f069f55f89290ccdf25db35e3f09a04b6a6d6d31ae15a12f4bdf",
    "BHB68606|fmt=5|keyver=17": "4d62362c012bbd2ac1446f189b931c8bdb11d16c1512d207bf96d1bfb5cd08c5",
    "BHB68701|fmt=5|keyver=17": "694ebea91720b39e82d788d0fbe26cec1167312b51f96290d13ab58b0876d15a",
}


def _load_corpus() -> dict[str, dict]:
    blob = CORPUS.read_bytes()
    assert len(blob) == CORPUS_SIZE
    assert hashlib.sha256(blob).hexdigest() == CORPUS_SHA256
    parsed = json.loads(blob)
    assert isinstance(parsed, dict)
    return parsed


def _held_page(name: str) -> bytes:
    return bytes(_load_corpus()[name]["raw_data"])


def _replace_encrypted_region(raw: bytes, start: int, end: int, plaintext: bytes) -> bytes:
    changed = bytearray(raw)
    changed[start:end] = xxtea_encrypt_bytes(plaintext, KEY_1)
    return bytes(changed)


@pytest.fixture
def stock_route_with_pages(tmp_path, capsys):
    parser = argparse.ArgumentParser()
    controlboard_route.register(parser.add_subparsers(dest="command"))

    def run(pages, *, board="amlogic", variant="C76", soc="A113D", extra=()):
        fingerprint = tmp_path / "fingerprint.json"
        fingerprint.write_text(json.dumps({"results": [{
            "ip": "192.0.2.10", "success": True, "fingerprint_state": "target_observed_identified",
            "proof_scope": "target_observed_identified", "board_type": board,
            "board_variant": variant, "soc": soc, "miner_model": "Antminer S19j Pro",
        }]}), encoding="utf-8")
        argv = ["controlboard-route", "--fingerprint-json", str(fingerprint), "--source-firmware", "stock"]
        for i, raw in enumerate(pages):
            path = tmp_path / f"board-{i}.bin"
            path.write_bytes(raw)
            argv.extend(("--hashboard-eeprom", str(path)))
        args = parser.parse_args([*argv, *extra])
        args.output_format = "json"
        status = args.func(args)
        return status, json.loads(capsys.readouterr().out)

    return run


@pytest.mark.parametrize(("board", "variant", "soc", "code", "target"), [
    ("amlogic", "C76", "A113D", "BHB42601", "amlogic-s19j"),
    ("amlogic", "C81", "A113D", "BHB42603", "am3-s19jpro-nopic-bhb42603"),
    ("amlogic", "C81", "A113D", "BHB42631", "am3-s19jpro-nopic-bhb42631"),
    ("bbb", "C78", "AM335x", "BHB42631", "am3-bb-s19jpro-nopic"),
])
def test_stock_route_uses_held_eeprom_and_independent_controller(stock_route_with_pages, board, variant, soc, code, target):
    name = f"{code}|fmt=4|keyver=17"
    rc, report = stock_route_with_pages([_held_page(name)], board=board, variant=variant, soc=soc)
    assert rc == 0 and report["identity"]["board_target"] == target
    assert report["identity"]["hashboard"] == code
    assert report["hashboard_eeprom_evidence"] == [{
        "board_name": code, "format_version": 4, "page_sha256": PAGE_SHA256[name],
        "integrity_status": "region1_region2_crc5_verified_not_authenticated", "authenticated": False,
    }]
    assert report["selector_authorizes_execution"] is False


@pytest.mark.parametrize(("case", "reason"), [
    ("mixed", "conflicting observations"), ("duplicate", "duplicates an earlier page"),
    ("bad_crc", "CRC5 mismatch"), ("format1", "CRC5-checked"),
    ("oversize", "bounded regular file"), ("crossed_manual", "conflicting observations"),
])
def test_stock_route_refuses_unusable_eeprom_before_opening_artifact(
    stock_route_with_pages, case, reason, monkeypatch,
):
    from dcent_toolbox.core import amlogic_native_sd

    classic = _held_page("BHB42601|fmt=4|keyver=17")
    pages = [classic]
    options = ["--classic-release", "never-opened"]
    if case == "mixed":
        pages.append(_held_page("BHB42631|fmt=4|keyver=17"))
    elif case == "duplicate":
        pages.append(classic)
    elif case == "bad_crc":
        region1 = bytearray(xxtea_decrypt_bytes(classic[2:98], KEY_1))
        region1[95] ^= 1
        pages = [_replace_encrypted_region(classic, 2, 98, bytes(region1))]
    elif case == "format1":
        pages = [_held_page("A3HB70501|fmt=1|keyver=65")]
    elif case == "oversize":
        pages = [classic + b"\x00"]
    elif case == "crossed_manual":
        options.extend(("--hashboard", "BHB42631"))

    monkeypatch.setattr(amlogic_native_sd, "inspect_native_card",
                        lambda *values: pytest.fail("Artifacts opened after an EEPROM refusal"))
    rc, report = stock_route_with_pages(pages, extra=options)
    assert rc == 2 and report["selected"] is False
    assert any(reason in detail for detail in report["blockers"])


def test_held_corpus_pin_and_page_identity_set_are_exact():
    corpus = _load_corpus()

    assert len(corpus) == 20
    assert set(corpus) == set(PAGE_SHA256)
    assert {record["format_version"] for record in corpus.values()} == {1, 4, 5}
    assert sum(record["format_version"] == 1 for record in corpus.values()) == 3
    assert sum(record["format_version"] == 4 for record in corpus.values()) == 10
    assert sum(record["format_version"] == 5 for record in corpus.values()) == 7
    for name, record in corpus.items():
        raw = bytes(record["raw_data"])
        assert len(raw) == 256
        assert hashlib.sha256(raw).hexdigest() == PAGE_SHA256[name]


def test_all_held_pages_verify_and_match_expected_fields():
    corpus = _load_corpus()

    for name, expected in corpus.items():
        raw = bytes(expected["raw_data"])
        got = verify_deployed_eeprom_page(raw)
        assert got.page_sha256 == PAGE_SHA256[name]
        assert got.format_version == expected["format_version"]
        assert got.board_name == expected["board_name"]
        assert got.authenticated is False
        assert got.model_identity_authority is False
        assert got.admission_authority is False
        assert got.tuning_authority is False
        assert got.write_authority is False
        assert got.device_io is False

        if got.format_version == 1:
            assert got.provenance == "format1_plaintext_board_name_only"
            assert got.algorithm is None
            assert got.key_index is None
            assert got.key_provenance == "not_applicable_format1"
            assert got.board_information is None
            assert got.factory_parameters is None
            assert got.sweep_information is None
            assert got.integrity_status == "body_not_verifiable_key_not_held"
            continue

        board = got.board_information
        params = got.factory_parameters
        assert board is not None
        assert params is not None
        assert got.algorithm == "xxtea"
        assert got.key_index == 1
        assert got.key_provenance == "held_corpus_17_of_17"
        assert board.board_serial_no == expected["board_serial_no"]
        assert board.chip_die == expected["chip_die"]
        assert board.chip_marking == expected["chip_marking"]
        assert board.chip_bin == expected["chip_bin"]
        assert board.ft_version == expected["ft_version"]
        assert board.pcb_version == expected["pcb_version"]
        assert board.bom_version == expected["bom_version"]
        assert board.asic_sensor_type == expected["asic_sensor_type"]
        assert board.asic_sensor_addr == expected["asic_sensor_addr"]
        assert board.pic_sensor_type == expected["pic_sensor_type"]
        assert board.pic_sensor_addr == expected["pic_sensor_addr"]
        assert board.chip_tech == expected["chip_tech"]
        assert board.factory_job == expected["factory_job"]
        assert board.pt1_result == expected["pt1_result"]
        assert board.pt1_count == expected["pt1_count"]
        assert board.crc5.stored == expected["board_info_crc"]
        assert board.crc5.matched is True
        assert board.crc5.authenticated is False
        assert params.default_voltage_millivolts == expected["default_volt"]
        assert params.default_voltage_centivolts * 10 == expected["default_volt"]
        assert params.default_frequency_mhz == expected["default_clk"]
        assert params.nonce_rate == expected["nonce_rate"]
        assert params.pcb_warmup_temp_c == expected["pcb_warmup_temp"]
        assert params.pcb_cooldown_temp_c == expected["pcb_cooldown_temp"]
        assert params.test_version == expected["test_version"]
        assert params.test_standard == expected["test_standard"]
        assert params.pt2_result == expected["pt2_result"]
        assert params.pt2_count == expected["pt2_count"]
        assert params.crc5.stored == expected["param_info_crc"]
        assert params.crc5.matched is True

        if got.format_version == 4:
            assert got.format4_region3_erased is True
            assert got.sweep_information is None
        else:
            sweep = got.sweep_information
            assert got.format4_region3_erased is None
            assert sweep is not None
            assert sweep.sweep_hashrate == expected["sweep_hashrate"]
            assert sweep.sweep_frequency_base_mhz == expected["sweep_freq_base"]
            assert sweep.sweep_frequency_step_mhz == expected["sweep_freq_step"]
            assert list(sweep.sweep_level) == expected["sweep_level"]
            assert sweep.sweep_result == expected["sweep_result"]
            assert sweep.reserved == expected["reserved"]
            assert sweep.crc5.stored == expected["sweep_info_crc"]
            assert sweep.crc5.matched is True


@pytest.mark.parametrize("bad", [bytearray(256), memoryview(bytes(256)), "00" * 256])
def test_refuses_mutable_or_non_bytes_inputs(bad):
    with pytest.raises(DeployedEepromPageError, match="immutable bytes"):
        verify_deployed_eeprom_page(bad)


@pytest.mark.parametrize("length", [0, 255, 257])
def test_refuses_any_non_page_length(length):
    with pytest.raises(DeployedEepromPageError, match="exactly 256"):
        verify_deployed_eeprom_page(bytes(length))


def test_refuses_unknown_format_algorithm_and_key_index():
    base = bytearray(_held_page("BHB42601|fmt=4|keyver=17"))

    unknown_format = bytearray(base)
    unknown_format[0] = 6
    with pytest.raises(DeployedEepromPageError, match="unsupported format"):
        verify_deployed_eeprom_page(bytes(unknown_format))

    bad_algorithm = bytearray(base)
    bad_algorithm[1] = 0x21
    with pytest.raises(DeployedEepromPageError, match="algorithm nibble"):
        verify_deployed_eeprom_page(bytes(bad_algorithm))

    bad_key = bytearray(base)
    bad_key[1] = 0x14
    with pytest.raises(DeployedEepromPageError, match="key index 4"):
        verify_deployed_eeprom_page(bytes(bad_key))


def test_refuses_non_ascii_decrypted_identity_before_crc_claim():
    raw = _held_page("BHB42601|fmt=4|keyver=17")
    region1 = bytearray(xxtea_decrypt_bytes(raw[2:98], KEY_1))
    region1[60] = 0x80
    hostile = _replace_encrypted_region(raw, 2, 98, bytes(region1))

    with pytest.raises(DeployedEepromPageError, match="board_name is not printable ASCII"):
        verify_deployed_eeprom_page(hostile)


def test_refuses_hidden_data_after_identity_nul():
    raw = _held_page("BHB42601|fmt=4|keyver=17")
    region1 = bytearray(xxtea_decrypt_bytes(raw[2:98], KEY_1))
    region1[60:69] = b"BHB\x00EVILX"
    hostile = _replace_encrypted_region(raw, 2, 98, bytes(region1))

    with pytest.raises(DeployedEepromPageError, match="after its NUL terminator"):
        verify_deployed_eeprom_page(hostile)


@pytest.mark.parametrize(
    "board", ["BHB56804", "BHB56902", "BHB56903", "BHB68603", "BHB68701"]
)
def test_verifies_exact_dashed_name_with_crc(board):
    raw = _held_page(f"{board}|fmt=5|keyver=17")
    region1 = bytearray(xxtea_decrypt_bytes(raw[2:98], KEY_1))
    region1[60:69] = (board + "-").encode("ascii")
    region1[95] = deployed_eeprom_page._bitmain_crc5(raw[:2] + region1[:95])
    changed = _replace_encrypted_region(raw, 2, 98, bytes(region1))

    evidence = verify_deployed_eeprom_page(changed)
    assert evidence.board_name == board + "-"
    assert not evidence.model_identity_authority
    assert not evidence.admission_authority

    region1[95] ^= 1
    with pytest.raises(DeployedEepromPageError, match="board-information CRC5 mismatch"):
        verify_deployed_eeprom_page(_replace_encrypted_region(raw, 2, 98, bytes(region1)))


@pytest.mark.parametrize("board", [b"BHB56904-", b"BHB68703-", b"BHB5690-2", b"BHB56902_"])
def test_refuses_uncataloged_punctuation_even_with_a_valid_crc(board):
    raw = _held_page("BHB56903|fmt=5|keyver=17")
    region1 = bytearray(xxtea_decrypt_bytes(raw[2:98], KEY_1))
    region1[60:69] = board
    region1[95] = deployed_eeprom_page._bitmain_crc5(raw[:2] + region1[:95])
    with pytest.raises(DeployedEepromPageError, match="implausible decrypted board_name"):
        verify_deployed_eeprom_page(_replace_encrypted_region(raw, 2, 98, bytes(region1)))


def test_refuses_each_stored_crc5_mismatch():
    format4 = _held_page("BHB42601|fmt=4|keyver=17")
    region1 = bytearray(xxtea_decrypt_bytes(format4[2:98], KEY_1))
    region1[95] ^= 1
    with pytest.raises(DeployedEepromPageError, match="board-information CRC5 mismatch"):
        verify_deployed_eeprom_page(_replace_encrypted_region(format4, 2, 98, bytes(region1)))

    region2 = bytearray(xxtea_decrypt_bytes(format4[98:114], KEY_1))
    region2[15] ^= 1
    with pytest.raises(DeployedEepromPageError, match="factory-parameter CRC5 mismatch"):
        verify_deployed_eeprom_page(_replace_encrypted_region(format4, 98, 114, bytes(region2)))

    format5 = _held_page("BHB56903|fmt=5|keyver=17")
    region3 = bytearray(xxtea_decrypt_bytes(format5[114:250], KEY_1))
    region3[135] ^= 1
    with pytest.raises(DeployedEepromPageError, match="sweep CRC5 mismatch"):
        verify_deployed_eeprom_page(_replace_encrypted_region(format5, 114, 250, bytes(region3)))


def test_refuses_non_erased_format4_region3():
    raw = bytearray(_held_page("BHB42601|fmt=4|keyver=17"))
    raw[114] = 0

    with pytest.raises(DeployedEepromPageError, match="format-4 region 3"):
        verify_deployed_eeprom_page(bytes(raw))


def test_sentinel_is_reported_but_never_treated_as_authentication():
    raw = bytearray(_held_page("BHB56903|fmt=5|keyver=17"))
    raw[255] = 0

    evidence = verify_deployed_eeprom_page(bytes(raw))

    assert evidence.end_sentinel_present is False
    assert evidence.authenticated is False
    assert evidence.integrity_status.endswith("not_authenticated")


def test_format1_never_decodes_or_infers_body_fields():
    raw = _held_page("A3HB70501|fmt=1|keyver=65")

    evidence = verify_deployed_eeprom_page(raw)
    again = verify_deployed_eeprom_page(raw)

    assert evidence.to_dict() == again.to_dict()
    assert evidence.board_name == "A3HB70501"
    assert evidence.board_information is None
    assert evidence.factory_parameters is None
    assert evidence.sweep_information is None
    assert evidence.provenance == "format1_plaintext_board_name_only"


def test_refuses_implausible_format1_plaintext_identity():
    raw = bytearray(_held_page("A3HB70501|fmt=1|keyver=65"))
    raw[1:16] = b"BHB70501\x00".ljust(15, b"\x00")

    with pytest.raises(DeployedEepromPageError, match="implausible format-1"):
        verify_deployed_eeprom_page(bytes(raw))


def test_uniform_hostile_pages_fail_with_the_public_error_type():
    for value in range(256):
        with pytest.raises(DeployedEepromPageError):
            verify_deployed_eeprom_page(bytes([value]) * 256)


def test_public_api_exposes_no_encoder_path_device_or_writer():
    public = set(deployed_eeprom_page.__all__)

    assert public == {
        "BoardInformation",
        "Crc5Evidence",
        "DeployedEepromPageError",
        "DeployedEepromPageEvidence",
        "FactoryParameters",
        "PAGE_SIZE",
        "SweepInformation",
        "verify_deployed_eeprom_page",
    }
    assert not any(
        token in name.lower()
        for name in public
        for token in ("encode", "install", "path", "device", "write")
    )
