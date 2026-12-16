# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Exact recovery-reference guidance; no held archive, boot or device operation."""
from __future__ import annotations

import argparse
import re
import shlex
from types import SimpleNamespace
import json

import pytest

from dcent_toolbox.cli import app, commands
from dcent_toolbox.cli.commands import recovery, sdcard
from dcent_toolbox.core.am2_xilinx_recovery import AM2_XILINX_RECOVERY_PROFILES
from dcent_toolbox.unlocks.sd_card_builder import JUMPER_GUIDE, get_jumper_guide


@pytest.mark.parametrize("label,profile", [
    ("S21 Hydro XIL", "am2-xil-s21-hydro"),
    ("Antminer S21 Hydro Xilinx", "am2-xil-s21-hydro"),
    ("s21-hydro-xil", "am2-xil-s21-hydro"),
    ("am2-xil-s21-hydro", "am2-xil-s21-hydro"),
    ("T21 XIL", "am2-xil-t21"),
    ("Antminer T21 Xilinx", "am2-xil-t21"),
    ("t21-xil", "am2-xil-t21"),
    ("am2-xil-t21", "am2-xil-t21"),
])
def test_exact_labels_lead_to_existing_no_output_recovery_reference(label, profile, monkeypatch, capsys):
    guide = get_jumper_guide(label)
    assert guide["recovery_profile"] == profile
    assert guide["supported"] is False
    assert guide["jumper"] == "" and guide["selector_positions_verified"] is False
    assert "Xilinx" in guide["location"] and "Amlogic" not in guide["location"]
    assert f"dcent recovery xilinx {profile} --json" in guide["notes"]
    assert "--execute" not in guide["notes"] and "--output" not in guide["notes"]
    assert "NAND installer" in guide["notes"] and "unverified" in guide["notes"]
    # Exercise the exact emitted full command, including trailing global --json,
    # through the real app/registration/handler. The archive reader alone is an
    # explicitly authored missing-source stub; materialization remains forbidden.
    command = re.search(r"dcent recovery xilinx [a-z0-9-]+ --json", guide["notes"])
    assert command is not None
    calls = []

    def analyzer(target, source):
        calls.append((target, source))
        assert AM2_XILINX_RECOVERY_PROFILES[target].dcent_build_target == ""
        return SimpleNamespace(state="exact-source-missing", to_dict=lambda: {
            "state": "exact-source-missing", "target": target,
            "device_contact": "none", "authored_route_witness": True,
        })

    def forbidden(*args, **kwargs):
        raise AssertionError("emitted verification command must not materialize output")

    monkeypatch.setattr(commands, "COMMANDS", [recovery])
    monkeypatch.setattr(recovery, "analyze_am2_xilinx_recovery", analyzer)
    monkeypatch.setattr(recovery, "prepare_am2_xilinx_recovery_artifact", forbidden)
    monkeypatch.setenv("DCENT_NO_BANNER", "1")
    with pytest.raises(SystemExit) as refused:
        app.main(shlex.split(command.group(0))[1:])
    assert refused.value.code == 2
    assert calls == [(profile, None)]
    assert json.loads(capsys.readouterr().out)["result"] == {
        "state": "exact-source-missing", "target": profile,
        "device_contact": "none", "authored_route_witness": True,
    }



@pytest.mark.parametrize("label", ["S21 Hydro XIL", "T21 XIL"])
@pytest.mark.parametrize("fmt", ["json", "table"])
def test_real_guide_rendering_retains_recovery_ceiling(label, fmt, monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        raise AssertionError("guide must not inspect or materialize recovery media")

    monkeypatch.setattr(recovery, "run_xilinx", forbidden)
    sdcard.run_guide(argparse.Namespace(model=label, output_format=fmt))
    text = capsys.readouterr().out
    assert "dcent recovery xilinx" in text
    assert "JP4" not in text and "pins 3-4" not in text
    if fmt == "json":
        result = json.loads(text)["result"]
        assert result["success"] is False
        assert result["guide_state"] == "unsupported_model"
        assert result["proof_scope"] == "local_reference_only"
        assert result["guide"]["recovery_profile"] in {"am2-xil-s21-hydro", "am2-xil-t21"}
    else:
        assert "Step" not in text and "NAND installer" in text


def test_profiles_are_exact_vendor_recovery_not_dcent_install_targets():
    expected = {
        "am2-xil-t21": ("Antminer T21", "4c15687ff62148d2f7750e7ec2a1ed3d92505e7de9980643546af2a13cd80e45"),
        "am2-xil-s21-hydro": ("Antminer S21 Hydro", "f5806a51bdc012ccb8275795da1eef4118c6c84674e7e9648956121ce74b9162"),
    }
    for name, (model, image_hash) in expected.items():
        profile = AM2_XILINX_RECOVERY_PROFILES[name]
        assert profile.target == name and profile.model == model
        assert profile.image_sha256 == image_hash and profile.source_form == "raw-disk"
        assert profile.default_raw_relative and profile.dcent_build_target == ""


@pytest.mark.parametrize("label", [
    "S21", "S21 Hydro", "S21 Pro XIL", "T21", "T21 CV1835", "T21 XIL unverified",
])
def test_ambiguous_or_unregistered_labels_do_not_borrow_exact_recovery_profile(label):
    guide = get_jumper_guide(label)
    assert "recovery_profile" not in guide
    assert "dcent recovery xilinx" not in guide["notes"]
    if label != "T21 CV1835":
        assert guide["supported"] is False
        assert guide["jumper"] == ""
        assert "Identify the exact control-board family" in guide["location"]
        assert "controlboard-route --evidence" in guide["notes"]


@pytest.mark.parametrize("label", ["S19 Pro"])
def test_existing_classic_zynq_references_remain_unchanged(label):
    guide = get_jumper_guide(label)
    assert guide["supported"] is True and guide["jumper"] == "JP4"
    assert "recovery_profile" not in guide


@pytest.mark.parametrize("label", ["S9", "S9i", "Antminer S9", "T9+"])
def test_plain_s9_family_labels_refuse_until_board_classified(label):
    """SD-ADV-H2: S9/T9-family units shipped on two control boards (Xilinx
    AM1 and C5/Cyclone V); a bare model label cannot green-light JP4 advice."""
    guide = get_jumper_guide(label)
    assert guide["supported"] is False
    assert guide["discriminator"] == "s9-board-class-required"
    assert guide["jumper"] == ""
    assert "Cyclone" in guide["notes"] and "ctrl_bd" in guide["notes"]
    assert "controlboard-route" in guide["notes"]
    assert "recovery_profile" not in guide


@pytest.mark.parametrize("label", ["S9 C5", "S9i Cyclone V", "Antminer S9 c5-board"])
def test_c5_cyclone_s9_labels_refuse_with_named_discriminator(label):
    guide = get_jumper_guide(label)
    assert guide["supported"] is False
    assert guide["discriminator"] == "s9-c5-cyclone-v"
    assert guide["jumper"] == ""
    assert "f2472535d46f6f9e28a2e68dff57300779b3fa9b3f766903c4429220b7b29496"[:16] in guide["notes"]
    assert "soc_system.rbf" in guide["sd_boot"]


@pytest.mark.parametrize("label", ["am1-s9i", "am1-s9", "S9 XILINX", "am1-t9plus"])
def test_am1_classified_s9_labels_keep_scoped_jp4_guide(label):
    guide = get_jumper_guide(label)
    assert guide["supported"] is True
    assert guide["jumper"] == "JP4"
    assert guide["board_class"] == "xilinx-zynq-7010-am1"
    assert "Cyclone V" in guide["notes"] and "Scoped" in guide["notes"]


def test_s9_jumper_guide_matches_the_proven_discipline_not_pin_numbers():
    """SD-ADV-L5: the classic S9/S9i rows state the evidenced JP4-LEFT
    discipline and never claim fixed pin numbers the atlas evidence does
    not establish."""
    for model in ("S9", "S9i"):
        guide = JUMPER_GUIDE[model]
        assert guide["jumper"] == "JP4"
        assert "LEFT" in guide["sd_boot"]
        for field in ("sd_boot", "nand_boot", "notes", "location"):
            assert "1-2" not in guide[field] and "3-4" not in guide[field]
        assert "per controller" in guide["sd_boot"] or "per-controller" in guide["notes"]
