"""Android/AMLSECU wizard routing; synthetic public-format bytes, no device.

The header follows the captured be6c19 boot dialect, with scaled 0x800-byte
regions to avoid a firmware-corpus dependency. It contains no key material.
"""
import struct
from types import SimpleNamespace

import pytest

from dcent_toolbox.tui.widgets.bmu_wizard import (
    BmuWizard,
    SCHEME_AML_BOOT,
    SCHEME_UNKNOWN,
    detect_bmu_scheme,
)


def _write_android_boot(path, magic=b"ANDROID!"):
    blob = bytearray(0x2000)
    blob[:8] = magic
    struct.pack_into(
        "<10I", blob, 8,
        0x800, 0x1080000, 0x800, 0x1000000, 0x800, 0xF00000,
        0x100, 0x800, 0, 0,
    )
    blob[64:80] = b"init=/sbin/init\0"
    blob[0x400:0x408] = b"AMLSECU!"
    struct.pack_into("<II", blob, 0x408, 0x905, 3)
    blob[0x410:0x420] = b"2024020217275410"
    selector = bytes.fromhex(
        "5dc75d64bec75d4feb52c46d9bcc374cdb2f627fc6574b064d03f35032f925e8"
    )
    for index in range(3):
        at = 0x420 + index * 0x60
        struct.pack_into("<5I", blob, at, (index + 1) * 0x800,
                         0x600, 0x800, 0x800, 0x800)
        blob[at + 0x40:at + 0x60] = selector
    path.write_bytes(blob)
    return path


@pytest.mark.parametrize("magic", [b"ANDROID!", b"MNUDAID!"])
def test_detect_android_amlsecu_is_distinct_from_legacy(tmp_path, magic):
    path = _write_android_boot(tmp_path / "boot.data", magic)
    assert detect_bmu_scheme(path) == SCHEME_AML_BOOT


@pytest.mark.parametrize("kind", ["missing-stamp", "truncated-stamp"])
def test_android_without_complete_secure_stamp_is_unknown(tmp_path, kind):
    path = _write_android_boot(tmp_path / "boot.data")
    blob = bytearray(path.read_bytes())
    if kind == "missing-stamp":
        blob[0x400:0x408] = bytes(8)
    else:
        del blob[0x404:]
    path.write_bytes(blob)
    assert detect_bmu_scheme(path) == SCHEME_UNKNOWN


def test_android_metadata_uses_verified_layout_not_legacy_parser(tmp_path, monkeypatch):
    def legacy_must_not_run(*args, **kwargs):
        raise AssertionError("legacy offset-zero parser was called")

    monkeypatch.setattr(
        "dcent_toolbox.bmu.decrypt_s21.parse_amlsecu", legacy_must_not_run
    )
    path = _write_android_boot(tmp_path / "boot.data")
    wizard = BmuWizard(initial_path=path)
    wizard.state.scheme = detect_bmu_scheme(path)
    wizard._run_parse()
    wizard._run_verify()
    assert [row["variant_name"] for row in wizard.state.parse_rows] == [
        "kernel_wrapped_region", "ramdisk_wrapped_region", "second_wrapped_region"
    ]
    assert [row["part_size"] for row in wizard.state.parse_rows] == [2048] * 3
    assert not any(row["is_signed"] for row in wizard.state.parse_rows)
    assert wizard.state.verify_overall == "DESCRIBED_METADATA_ONLY"
    assert "not established" in wizard.state.verify_summary


def test_android_metadata_refuses_inconsistent_component_spans(tmp_path):
    path = _write_android_boot(tmp_path / "boot.data")
    blob = bytearray(path.read_bytes())
    struct.pack_into("<I", blob, 0x420 + 0x60, 0x1010)
    path.write_bytes(blob)
    wizard = BmuWizard(initial_path=path)
    wizard.state.scheme = SCHEME_AML_BOOT
    wizard._run_parse()
    wizard._run_verify()
    assert wizard.state.parse_rows == []
    assert "component mapping is incomplete" in wizard.state.parse_summary
    assert wizard.state.verify_overall == "FAIL"
    assert not wizard._build_final_result().ok


def test_android_inspection_finishes_without_decrypt_or_save(tmp_path, monkeypatch):
    path = _write_android_boot(tmp_path / "boot.data")
    wizard = BmuWizard(initial_path=path)
    wizard.state.scheme = SCHEME_AML_BOOT
    wizard._run_parse()
    wizard._run_verify()
    results = []
    monkeypatch.setattr(wizard, "dismiss", results.append)

    def no_next_stage(*args, **kwargs):
        raise AssertionError("metadata route entered decrypt/save")

    monkeypatch.setattr(wizard, "_advance", no_next_stage)
    monkeypatch.setattr(wizard, "_run_decrypt", no_next_stage)
    monkeypatch.setattr(wizard, "_do_save", no_next_stage)
    wizard._btn_verify_next(SimpleNamespace(stop=lambda: None))
    assert len(results) == 1
    result = results[0]
    assert result.ok and result.proof_scope == "local_artifact_only"
    assert result.device_contact == "none" and result.targets == []
    assert "DESCRIBED_METADATA_ONLY" in result.summary
    assert wizard.state.saved_files == [] and wizard.state.decrypt_summary == ""
    assert not wizard._output_dir().exists()


def test_android_failed_recheck_cannot_reuse_parsed_success(tmp_path):
    path = _write_android_boot(tmp_path / "boot.data")
    wizard = BmuWizard(initial_path=path)
    wizard.state.scheme = SCHEME_AML_BOOT
    wizard._run_parse()
    assert len(wizard.state.parse_rows) == 3
    blob = bytearray(path.read_bytes())
    struct.pack_into("<I", blob, 0x420 + 0x60, 0x1010)
    path.write_bytes(blob)
    wizard._run_verify()
    assert wizard.state.verify_overall == "FAIL"
    assert not wizard._build_final_result().ok


def test_android_done_refuses_old_verified_success_after_truncation(tmp_path, monkeypatch):
    path = _write_android_boot(tmp_path / "boot.data")
    wizard = BmuWizard(initial_path=path)
    wizard.state.scheme = SCHEME_AML_BOOT
    wizard._run_parse()
    wizard._run_verify()
    assert wizard.state.verify_overall == "DESCRIBED_METADATA_ONLY"
    assert wizard._build_final_result().ok
    previous_rows = list(wizard.state.parse_rows)
    assert len(previous_rows) == 3

    # Keep both complete identifying magics, but remove the minimum header,
    # signature slot and component bodies. Detection alone must not preserve
    # the earlier complete-layout verdict.
    path.write_bytes(path.read_bytes()[:0x408])
    assert detect_bmu_scheme(path) == SCHEME_AML_BOOT
    wizard._run_verify()
    assert wizard.state.verify_overall == "FAIL"
    assert "image too small for AMLSECU header+signature" in wizard.state.verify_summary
    # Stale parse rows intentionally remain: the final verdict must reject
    # despite these previously successful rows and the earlier success tag.
    assert wizard.state.parse_rows == previous_rows

    results = []
    monkeypatch.setattr(wizard, "dismiss", results.append)

    def forbidden_next_stage(*args, **kwargs):
        raise AssertionError("failed metadata recheck entered decrypt/save")

    monkeypatch.setattr(wizard, "_advance", forbidden_next_stage)
    monkeypatch.setattr(wizard, "_run_decrypt", forbidden_next_stage)
    monkeypatch.setattr(wizard, "_do_save", forbidden_next_stage)
    wizard._btn_verify_next(SimpleNamespace(stop=lambda: None))
    assert len(results) == 1
    result = results[0]
    assert not result.ok and result.proof_ladder_state == "failed"
    assert result.device_contact == "none" and result.targets == []
    assert "verify=FAIL" in result.summary
    assert wizard.state.saved_files == [] and not wizard._output_dir().exists()
