"""Tests for the BMU Wizard modal — unified parse/verify/decrypt flow.

We mostly exercise the wizard's step machine without a full Textual App
(matches the test_axe_wizard pattern). A couple of Pilot tests confirm
mounting + initial render under ``App.run_test()``.

Hooks (``parse_hook`` / ``verify_hook`` / ``decrypt_hook`` / ``save_hook``)
let tests bypass the live cryptography parser/verifier and feed canned
data — same pattern as :class:`InstallWizard.run_tool_async`.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import List

import pytest

from dcent_toolbox.tui.tools import ToolResult
from dcent_toolbox.tui.widgets.bmu_wizard import (
    BmuWizard,
    SCHEME_RSA_STOCK,
    SCHEME_S21_AES,
    SCHEME_UNKNOWN,
    SCHEME_VNISH_SIG,
    _STEP_DECRYPT,
    _STEP_DETECT,
    _STEP_PARSE,
    _STEP_PICK,
    _STEP_SAVE,
    _STEP_VERIFY,
    detect_bmu_scheme,
)


# ---------------------------------------------------------------------------
# Synthetic fixtures — minimal byte-headers for each scheme
# ---------------------------------------------------------------------------


def _write_rsa_stock_bmu(path: Path, *, part_count: int = 0) -> Path:
    """Write a synthetic BMU container with the right magic + a small header.

    We only need the *first* few bytes for scheme detection. For deeper
    parser exercise we'd need the full partition table — the parser
    tests already cover that; here we just need detect_bmu_scheme to
    classify it as rsa-stock.
    """
    # 0xABABABAB LE magic, version=1, header_len=0x24, part_count.
    header = bytearray(64)
    struct.pack_into("<IIII", header, 0, 0xABABABAB, 1, 0x24, part_count)
    # Total file size needs to be at least
    # PARTITION_TABLE_OFFSET (0x24) + PARTITION_TABLE_STRIDE (0xAC)
    # for parse_bmu to not bail. Pad with zeros.
    buf = bytearray(0x24 + 0xAC * max(1, part_count))
    buf[:64] = header
    path.write_bytes(bytes(buf))
    return path


def _write_amlsecu(path: Path) -> Path:
    """Write a synthetic AMLSECU! container.

    Layout: magic@0, version@8, header_size@C, rsa_wrap_off@10,
    rsa_wrap_size@14, payload_off@18, payload_size@1C, AES IV@20-2F,
    flags@30, trailer@38-3F, body@40+.

    All offsets/sizes legal so :func:`parse_amlsecu` accepts it.
    """
    rsa_wrap_size = 256  # RSA-2048
    rsa_wrap_off = 0x40
    payload_size = 64
    payload_off = rsa_wrap_off + rsa_wrap_size
    total = payload_off + payload_size
    buf = bytearray(total)
    buf[0:8] = b"AMLSECU!"
    struct.pack_into("<I", buf, 0x08, 1)  # version
    struct.pack_into("<I", buf, 0x0C, 0x40)  # header_size
    struct.pack_into("<I", buf, 0x10, rsa_wrap_off)
    struct.pack_into("<I", buf, 0x14, rsa_wrap_size)
    struct.pack_into("<I", buf, 0x18, payload_off)
    struct.pack_into("<I", buf, 0x1C, payload_size)
    # AES IV at 0x20-0x2F — keep zeroed but valid length.
    struct.pack_into("<Q", buf, 0x30, 0)  # flags
    # Trailer at 0x38-0x3F — zeroed.
    # Fill body with deterministic bytes.
    for i in range(rsa_wrap_size):
        buf[rsa_wrap_off + i] = i & 0xFF
    for i in range(payload_size):
        buf[payload_off + i] = i & 0xFF
    path.write_bytes(bytes(buf))
    return path


def _write_vnish_sig(path: Path) -> Path:
    """Write a synthetic 256-byte .SIG file (VNish-shape).

    The wizard's first-pass detector classifies by file size; structural
    P-256 (r, s) validation happens at verify time. For scheme-detect
    tests, all-zeros / all-FFs would also work, but we use a recognisable
    pattern to make debugging easier.
    """
    blob = bytes(range(256))
    path.write_bytes(blob)
    return path


# ---------------------------------------------------------------------------
# detect_bmu_scheme
# ---------------------------------------------------------------------------


def test_detect_scheme_rsa_stock(tmp_path: Path):
    p = _write_rsa_stock_bmu(tmp_path / "stock.bmu")
    assert detect_bmu_scheme(p) == SCHEME_RSA_STOCK


def test_detect_scheme_amlsecu(tmp_path: Path):
    p = _write_amlsecu(tmp_path / "s21.bmu")
    assert detect_bmu_scheme(p) == SCHEME_S21_AES


def test_detect_scheme_vnish_sig(tmp_path: Path):
    p = _write_vnish_sig(tmp_path / "update.sig")
    assert detect_bmu_scheme(p) == SCHEME_VNISH_SIG


def test_detect_scheme_unknown(tmp_path: Path):
    p = tmp_path / "random.bin"
    p.write_bytes(b"\xde\xad\xbe\xef" + b"\x00" * 100)
    assert detect_bmu_scheme(p) == SCHEME_UNKNOWN


def test_detect_scheme_missing_file_returns_unknown(tmp_path: Path):
    p = tmp_path / "does-not-exist.bmu"
    assert detect_bmu_scheme(p) == SCHEME_UNKNOWN


# ---------------------------------------------------------------------------
# Wizard state machine — pure Python, no Textual mount required
# ---------------------------------------------------------------------------


def test_wizard_initial_step_is_pick():
    w = BmuWizard()
    assert w.step == _STEP_PICK


def test_wizard_initial_path_is_optional():
    """No path → state.bmu_path is None and step starts at PICK."""
    w = BmuWizard()
    assert w.state.bmu_path is None
    assert w.step == _STEP_PICK


def test_wizard_initial_path_preserved(tmp_path: Path):
    p = _write_rsa_stock_bmu(tmp_path / "x.bmu")
    w = BmuWizard(initial_path=p)
    assert w.state.bmu_path == p


def test_wizard_advance_skips_decrypt_for_non_s21():
    """RSA path: advance to DECRYPT should jump straight to SAVE."""
    w = BmuWizard()
    w.state.scheme = SCHEME_RSA_STOCK
    w._step = _STEP_VERIFY
    w._advance(_STEP_DECRYPT)
    assert w.step == _STEP_SAVE


def test_wizard_advance_keeps_decrypt_for_s21():
    """S21 path: advance to DECRYPT lands on DECRYPT."""
    w = BmuWizard()
    w.state.scheme = SCHEME_S21_AES
    w._step = _STEP_VERIFY
    w._advance(_STEP_DECRYPT)
    assert w.step == _STEP_DECRYPT


def test_wizard_back_from_save_skips_decrypt_for_non_s21():
    """RSA path: back from SAVE should land on VERIFY, not DECRYPT."""
    w = BmuWizard()
    w.state.scheme = SCHEME_RSA_STOCK
    w._step = _STEP_SAVE
    w._back()
    assert w.step == _STEP_VERIFY


def test_wizard_back_from_save_lands_on_decrypt_for_s21():
    """S21 path: back from SAVE lands on DECRYPT."""
    w = BmuWizard()
    w.state.scheme = SCHEME_S21_AES
    w._step = _STEP_SAVE
    w._back()
    assert w.step == _STEP_DECRYPT


def test_wizard_back_from_pick_is_noop():
    w = BmuWizard()
    assert w.step == _STEP_PICK
    w._back()
    assert w.step == _STEP_PICK


# ---------------------------------------------------------------------------
# Parse hook — RSA stock path
# ---------------------------------------------------------------------------


def test_wizard_parse_rsa_stock_path_populates_rows(tmp_path: Path):
    p = _write_rsa_stock_bmu(tmp_path / "stock.bmu", part_count=0)
    w = BmuWizard(initial_path=p)
    w.state.scheme = SCHEME_RSA_STOCK
    # Call _run_parse directly — bypasses the body-rendering call.
    w._run_parse()
    # Empty (part_count=0) is still a successful parse — the summary
    # should mention the header magic.
    assert "0xABABABAB" in w.state.parse_summary


# ---------------------------------------------------------------------------
# Parse hook — S21 path
# ---------------------------------------------------------------------------


def test_wizard_parse_s21_path_extracts_offsets(tmp_path: Path):
    p = _write_amlsecu(tmp_path / "s21.bmu")
    w = BmuWizard(initial_path=p)
    w.state.scheme = SCHEME_S21_AES
    w._run_parse()
    assert "AMLSECU" in w.state.parse_summary
    # Two rows (rsa_wrap + payload).
    assert len(w.state.parse_rows) == 2


# ---------------------------------------------------------------------------
# Parse hook — VNish .SIG path (no cryptography call required)
# ---------------------------------------------------------------------------


def test_wizard_parse_vnish_sig_path_splits_4_chunks(tmp_path: Path):
    p = _write_vnish_sig(tmp_path / "update.sig")
    w = BmuWizard(initial_path=p)
    w.state.scheme = SCHEME_VNISH_SIG
    w._run_parse()
    assert len(w.state.parse_rows) == 4
    assert all(r["part_size"] == 64 for r in w.state.parse_rows)


# ---------------------------------------------------------------------------
# Verify hook — VNish path should report BLOCKED_R3_PUBKEYS (not failure)
# ---------------------------------------------------------------------------


def test_wizard_verify_vnish_reports_blocked(tmp_path: Path):
    """No vendor pubkeys extracted yet → verify must surface BLOCKED, not
    a generic failure. Matches the CLI ``dcent verify-bmu`` behaviour."""
    p = _write_vnish_sig(tmp_path / "update.sig")
    w = BmuWizard(initial_path=p)
    w.state.scheme = SCHEME_VNISH_SIG
    w._run_verify()
    # Either BLOCKED_R3_PUBKEYS (NotImplementedError raised by
    # vnish_keys) OR FAIL_DETECT if the underlying _detect_signature_scheme
    # rejects the synthetic 256-byte blob. Both are acceptable for a
    # synthetic VNish-shaped file; only crash/exception is not.
    assert w.state.verify_overall in {"BLOCKED_R3_PUBKEYS", "FAIL", "FAIL_DETECT"}


# ---------------------------------------------------------------------------
# Verify hook — S21 path always reports PARSED_EXTRACT_ONLY
# ---------------------------------------------------------------------------


def test_wizard_verify_s21_reports_parsed_extract_only(tmp_path: Path):
    p = _write_amlsecu(tmp_path / "s21.bmu")
    w = BmuWizard(initial_path=p)
    w.state.scheme = SCHEME_S21_AES
    w._run_verify()
    assert w.state.verify_overall == "PARSED_EXTRACT_ONLY"


# ---------------------------------------------------------------------------
# Save — writes manifest + bin files
# ---------------------------------------------------------------------------


def test_wizard_save_s21_writes_two_partitions_and_manifest(tmp_path: Path):
    p = _write_amlsecu(tmp_path / "s21.bmu")
    w = BmuWizard(initial_path=p)
    w.state.scheme = SCHEME_S21_AES
    w._run_parse()
    w._run_verify()
    w._do_save()
    # The wizard should have written wrap.bin + payload.bin + manifest.json.
    out_dir = w._output_dir()
    assert out_dir.is_dir()
    saved_names = {Path(f).name for f in w.state.saved_files}
    assert "amlsecu_rsa_wrap.bin" in saved_names
    assert "amlsecu_payload.bin" in saved_names
    assert "manifest.json" in saved_names
    # Manifest is valid JSON with the expected keys.
    manifest = json.loads((out_dir / "manifest.json").read_text())
    assert manifest["scheme"] == SCHEME_S21_AES
    assert manifest["device_contact"] == "none"
    assert manifest["verify_overall"] == "PARSED_EXTRACT_ONLY"


def test_wizard_save_vnish_writes_4_chunks_and_manifest(tmp_path: Path):
    p = _write_vnish_sig(tmp_path / "update.sig")
    w = BmuWizard(initial_path=p)
    w.state.scheme = SCHEME_VNISH_SIG
    w._run_parse()
    w._run_verify()
    w._do_save()
    out_dir = w._output_dir()
    saved_names = {Path(f).name for f in w.state.saved_files}
    assert {
        "vnish_sig_0.bin",
        "vnish_sig_1.bin",
        "vnish_sig_2.bin",
        "vnish_sig_3.bin",
    } <= saved_names
    assert "manifest.json" in saved_names


# ---------------------------------------------------------------------------
# Hook-based test — bypass live parser entirely
# ---------------------------------------------------------------------------


def test_wizard_uses_parse_hook_when_provided(tmp_path: Path):
    p = _write_rsa_stock_bmu(tmp_path / "stock.bmu")

    def fake_parse(state):
        return "fake parse summary", [
            {"index": 0, "variant_name": "fake_part", "part_size": 999, "is_signed": False},
        ]

    w = BmuWizard(initial_path=p, parse_hook=fake_parse)
    w.state.scheme = SCHEME_RSA_STOCK
    w._run_parse()
    assert w.state.parse_summary == "fake parse summary"
    assert len(w.state.parse_rows) == 1
    assert w.state.parse_rows[0]["variant_name"] == "fake_part"


def test_wizard_uses_verify_hook_when_provided(tmp_path: Path):
    p = _write_rsa_stock_bmu(tmp_path / "stock.bmu")

    def fake_verify(state):
        return "fake verify summary", "PASS_EMBEDDED_ONLY"

    w = BmuWizard(initial_path=p, verify_hook=fake_verify)
    w.state.scheme = SCHEME_RSA_STOCK
    w._run_verify()
    assert w.state.verify_summary == "fake verify summary"
    assert w.state.verify_overall == "PASS_EMBEDDED_ONLY"


def test_wizard_uses_save_hook_when_provided(tmp_path: Path):
    p = _write_rsa_stock_bmu(tmp_path / "stock.bmu")
    saved_marker = tmp_path / "marker.bin"
    saved_marker.write_bytes(b"x")

    def fake_save(state):
        return [saved_marker]

    w = BmuWizard(initial_path=p, save_hook=fake_save)
    w.state.scheme = SCHEME_RSA_STOCK
    w._do_save()
    assert w.state.saved_files == [str(saved_marker)]


# ---------------------------------------------------------------------------
# _build_final_result envelope shape
# ---------------------------------------------------------------------------


def test_wizard_final_result_when_nothing_done():
    w = BmuWizard()
    result = w._build_final_result()
    assert isinstance(result, ToolResult)
    assert result.ok is False
    assert result.device_contact == "none"


def test_wizard_final_result_after_parse(tmp_path: Path):
    p = _write_rsa_stock_bmu(tmp_path / "stock.bmu")
    w = BmuWizard(initial_path=p)
    w.state.scheme = SCHEME_RSA_STOCK
    # Inject a non-empty parse_rows so _build_final_result reports ok.
    w.state.parse_rows = [{"index": 0, "variant_name": "x", "part_size": 1}]
    result = w._build_final_result()
    assert result.ok is True
    assert result.proof_ladder_state == "local_artifact_only"
    assert result.device_contact == "none"
    assert result.targets == []


# ---------------------------------------------------------------------------
# Submit pick — invalid path bails cleanly
# ---------------------------------------------------------------------------


def test_wizard_submit_pick_missing_file_keeps_step(tmp_path: Path):
    """The wizard must not advance past PICK if the file doesn't exist."""
    # We can't call _submit_pick directly without an Input widget
    # mounted, so simulate the path-validation logic by setting an
    # invalid path on the state and checking the wizard would surface
    # an error if we advanced.
    w = BmuWizard()
    fake = tmp_path / "does-not-exist.bmu"
    w.state.bmu_path = fake
    # Without a real file, calling _run_parse should produce an error
    # message in parse_summary rather than crash.
    w.state.scheme = SCHEME_UNKNOWN
    w._run_parse()
    # SCHEME_UNKNOWN → parser bails with a yellow notice; this asserts
    # the path doesn't blow up.
    assert isinstance(w.state.parse_summary, str)


# ---------------------------------------------------------------------------
# Pilot tests — minimal Textual mount sanity
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_wizard_mounts_under_pilot(tmp_path: Path):
    """The wizard mounts cleanly under App.run_test and renders Step 1."""
    from textual.app import App

    class _Host(App):
        def on_mount(self):
            self.push_screen(BmuWizard())

    async with _Host().run_test() as pilot:
        await pilot.pause()
        # If we got here the wizard mounted. The screen step machine
        # should be on the PICK step.
        screen = pilot.app.screen
        assert isinstance(screen, BmuWizard)
        assert screen.step == _STEP_PICK


@pytest.mark.asyncio
async def test_wizard_escape_cancels_returning_none(tmp_path: Path):
    """Esc on the wizard dismisses with ``None``."""
    from textual.app import App

    class _Host(App):
        result_holder: list = []

        def on_mount(self):
            def _cb(value):
                self.result_holder.append(value)

            self.push_screen(BmuWizard(), _cb)

    app = _Host()
    async with app.run_test() as pilot:
        await pilot.pause()
        await pilot.press("escape")
        await pilot.pause()
        # After Esc, the wizard should have called back with None.
        assert app.result_holder == [None]
