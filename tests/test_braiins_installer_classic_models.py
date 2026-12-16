# SPDX-License-Identifier: GPL-3.0-only
"""Classic SSH-package identity stays separate from C43 native SD media.

All SSH/package responses are authored fixtures. No vendor script is executed.
"""
import asyncio
from unittest.mock import AsyncMock

import pytest

from dcent_toolbox.core import braiins_installer as installer


class AuthoredSession:
    def __init__(self, model, controller="XILINX", package_model=None, layout="8bc020c6db888c7e8062fbbd4a6fb2a6"):
        self.model = model
        self.controller = controller
        self.package_model = package_model
        self.layout = layout
        self.uploads = []
        self.commands = []
        self.streamed = []
        self.closed = False

    async def connect(self):
        pass

    async def upload_bytes(self, data, path, mode):
        self.uploads.append((path, data, mode))

    async def exec_command(self, command, timeout):
        self.commands.append(command)
        if command == f"sh {installer._REMOTE_STAGING}/preflight.sh":
            identity = f"CTRL_BD={self.controller}\nMODEL={self.model}\n"
            if self.package_model is not None:
                identity += f"PACKAGE_MODEL={self.package_model}\n"
            if self.layout is not None:
                identity += f"MTD_LAYOUT={self.layout}\n"
            return 0, identity + (
                f"MTD_COUNT=3\nTMP_FREE=100000\nHWID={self.model}\nCGMINER_CONF=yes\n"
            )
        assert command == f"mkdir -p {installer._REMOTE_STAGING}"
        return 0, ""

    async def exec_streaming(self, command, on_line, timeout):
        self.streamed.append(command)
        assert command.endswith("'yes'")  # Only authored dry-run success is used.
        on_line("AUTHORED fixture response; no vendor code execution")
        return 0, "AUTHORED fixture response"

    def close(self):
        self.closed = True


@pytest.mark.parametrize("model", [
    "Antminer S9", "Antminer S9i", "Antminer S9j", "Antminer R4",
    "S9", "S9i", "S9j", "R4", "  aNtMiNeR   s9I  ",
    "Antminer S9 (vnish 3.9.0)", "S9 (vnish 3.9.0)",
])
def test_classic_preflight_preserves_named_full_bare_and_case_variants(model):
    session = AuthoredSession(model)
    ok, hwid, error = asyncio.run(installer._preflight_check(session))
    assert ok is True and hwid.strip() == model.strip() and error == ""
    assert session.streamed == []
    assert len(session.uploads) == 1 and session.uploads[0][0].endswith("/preflight.sh")


@pytest.mark.parametrize("model", [
    "Antminer S9 SE", "Antminer S9k", "S9se", "S9k", "Antminer S9 Hydro",
    "Antminer S9+", "Antminer R40", "unknown S9", "UNKNOWN", "",
    "Antminer S9 13.5T", "Antminer S9i 14T", "Antminer R4 8.6T",
    "Antminer S9i (vnish 3.9.0)", "Antminer S9 (other 3.9.0)",
    "Antminer S9 (vnish 3.9.0) extra", "Antminer S9 SE (vnish 3.9.0)",
])
def test_other_SKUs_or_unknown_labels_do_not_match_classic_package(model):
    ok, _, error = asyncio.run(installer._preflight_check(AuthoredSession(model)))
    assert ok is False
    assert "classic S9 SSH package" in error


def _pipeline(monkeypatch, tmp_path, session):
    monkeypatch.setattr(installer, "SSHSession", lambda *args, **kwargs: session)
    monkeypatch.setattr(installer, "resolve_package_path", lambda *args, **kwargs: tmp_path / "AUTHORED.tar.gz")
    # Isolate model admission. Real package authentication is unchanged, not
    # bypassed in production; this provider returns explicitly authored bytes.
    monkeypatch.setattr(installer, "_extract_package", lambda path: installer._PackageContents(
        firmware={"stage1.sh": b"AUTHORED DATA; never executed"}, system={}))
    stage = AsyncMock()
    monkeypatch.setattr(installer, "_stage_files", stage)
    return stage


@pytest.mark.parametrize("model,target", [("Antminer S9 SE", "am1-s9se"), ("Antminer S9k", "am1-s9k")])
@pytest.mark.parametrize("dry_run", [False, True])
def test_C43_pipeline_refuses_before_package_staging_stage1_or_reboot(monkeypatch, tmp_path, model, target, dry_run):
    session = AuthoredSession(model)
    stage = _pipeline(monkeypatch, tmp_path, session)
    result = asyncio.run(installer.install_braiins("192.0.2.1", "AUTHORED", dry_run=dry_run))
    assert result.success is False and result.reboot_sent is False
    assert f"dcent sdcard c43 prepare --board-target {target} --image <image>" in result.error
    stage.assert_not_awaited()
    assert session.streamed == [] and session.closed is True
    assert session.commands == [f"mkdir -p {installer._REMOTE_STAGING}", f"sh {installer._REMOTE_STAGING}/preflight.sh"]
    assert len(session.uploads) == 1 and session.uploads[0][0].endswith("/preflight.sh")


@pytest.mark.parametrize("model", ["Antminer S9", "Antminer S9i", "Antminer S9j", "Antminer R4", "Antminer S9 (vnish 3.9.0)"])
def test_classic_pipeline_still_reaches_existing_authored_dry_run(monkeypatch, tmp_path, model):
    session = AuthoredSession(model)
    stage = _pipeline(monkeypatch, tmp_path, session)
    result = asyncio.run(installer.install_braiins("192.0.2.1", "AUTHORED", dry_run=True))
    assert result.success is True and result.reboot_sent is False
    stage.assert_awaited_once()
    assert len(session.streamed) == 1 and session.closed is True


def test_other_controller_gate_still_precedes_even_classic_model():
    ok, _, error = asyncio.run(installer._preflight_check(AuthoredSession("Antminer S9", "AMLOGIC")))
    assert ok is False and "control board" in error


@pytest.mark.parametrize("board_name,package_model", [
    ("Antminer S9 13.5T", "Antminer S9"),
    ("UNKNOWN", "Antminer S9j"),
    ("custom display label", "Antminer S9 (vnish 1.2.3)"),
])
def test_vendor_model_source_preserves_classic_routes_with_different_display_labels(board_name, package_model):
    session = AuthoredSession(board_name, package_model=package_model)
    ok, hwid, error = asyncio.run(installer._preflight_check(session))
    assert ok is True and hwid == board_name and error == ""
    script = session.uploads[0][1].decode()
    assert 'PACKAGE_MODEL=$(sed -n \'2p\' /usr/bin/compile_time 2>/dev/null)' in script
    assert len(script.encode()) < installer._CMD_BUFFER_LIMIT


@pytest.mark.parametrize("board_name,package_model,target", [
    ("Antminer S9 SE", "Antminer S9", "am1-s9se"),
    ("Antminer S9k", "Antminer S9", "am1-s9k"),
    ("Antminer S9 SE (vnish 1.2.3)", "Antminer S9", "am1-s9se"),
    ("Antminer S9", "Antminer S9k", "am1-s9k"),
])
def test_known_C43_identity_conflict_still_stops_before_package_staging(monkeypatch, tmp_path, board_name, package_model, target):
    session = AuthoredSession(board_name, package_model=package_model)
    stage = _pipeline(monkeypatch, tmp_path, session)
    result = asyncio.run(installer.install_braiins("192.0.2.1", "AUTHORED", dry_run=False))
    assert result.success is False and result.reboot_sent is False
    assert f"--board-target {target}" in result.error
    stage.assert_not_awaited()
    assert session.streamed == []


def test_unsupported_package_identity_is_not_hidden_by_classic_display_label():
    ok, _, error = asyncio.run(installer._preflight_check(
        AuthoredSession("Antminer S9", package_model="Antminer S19")))
    assert ok is False and "Antminer S19" in error


@pytest.mark.parametrize("board_name,package_model", [
    ("Antminer S9 13.5T", "Antminer S9"),
    ("UNKNOWN", "Antminer S9j"),
])
def test_package_supported_identity_reaches_authored_dry_run_with_different_label(monkeypatch, tmp_path, board_name, package_model):
    session = AuthoredSession(board_name, package_model=package_model)
    stage = _pipeline(monkeypatch, tmp_path, session)
    result = asyncio.run(installer.install_braiins("192.0.2.1", "AUTHORED", dry_run=True))
    assert result.success is True and result.reboot_sent is False
    stage.assert_awaited_once()
    assert len(session.streamed) == 1 and session.closed is True


def test_C43_with_deceptive_version_suffix_never_stages_package(monkeypatch, tmp_path):
    session = AuthoredSession("Antminer S9 SE (vnish 3.9.0)")
    stage = _pipeline(monkeypatch, tmp_path, session)
    result = asyncio.run(installer.install_braiins("192.0.2.1", "AUTHORED", dry_run=True))
    assert result.success is False and result.reboot_sent is False
    stage.assert_not_awaited()
    assert session.streamed == [] and session.closed is True


@pytest.mark.parametrize("layout", ["8bc020c6db888c7e8062fbbd4a6fb2a6", "dbed76afa7bff618ddea25b0c4ba69a7"])
def test_both_original_package_layouts_preserve_classic_dry_run(monkeypatch, tmp_path, layout):
    session = AuthoredSession("Antminer S9", layout=layout)
    stage = _pipeline(monkeypatch, tmp_path, session)
    result = asyncio.run(installer.install_braiins("192.0.2.1", "AUTHORED", dry_run=True))
    assert result.success is True and result.reboot_sent is False
    stage.assert_awaited_once()
    assert len(session.streamed) == 1 and session.closed is True
    script = session.uploads[0][1].decode()
    assert "cat /proc/mtd 2>/dev/null | md5sum 2>/dev/null | awk '{print $1}'" in script
    assert len(script.encode()) < installer._CMD_BUFFER_LIMIT


@pytest.mark.parametrize("layout", [None, "", "d41d8cd98f00b204e9800998ecf8427e", "not-a-layout", "8BC020C6DB888C7E8062FBBD4A6FB2A6"])
@pytest.mark.parametrize("dry_run", [False, True])
def test_unadmitted_or_missing_layout_never_stages_helpers(monkeypatch, tmp_path, layout, dry_run):
    session = AuthoredSession("Antminer S9", layout=layout)
    stage = _pipeline(monkeypatch, tmp_path, session)
    result = asyncio.run(installer.install_braiins("192.0.2.1", "AUTHORED", dry_run=dry_run))
    assert result.success is False and result.reboot_sent is False
    assert "NAND layout is not admitted by the classic S9 SSH package" in result.error
    assert "Unsupported miner" not in result.error
    stage.assert_not_awaited()
    assert session.streamed == [] and session.closed is True
    assert session.commands == [f"mkdir -p {installer._REMOTE_STAGING}", f"sh {installer._REMOTE_STAGING}/preflight.sh"]
    assert len(session.uploads) == 1 and session.uploads[0][0].endswith("/preflight.sh")


@pytest.mark.parametrize("model,target", [("Antminer S9i", "am1-s9i"), ("Antminer S9j", "am1-s9j")])
def test_other_layout_points_known_classic_native_models_to_inspection_only(model, target):
    ok, _, error = asyncio.run(installer._preflight_check(AuthoredSession(model, layout="unknown")))
    assert ok is False
    assert f"dcent sdcard native prepare --board-target {target} --image <image>" in error
    assert "--output" not in error and "--device" not in error
