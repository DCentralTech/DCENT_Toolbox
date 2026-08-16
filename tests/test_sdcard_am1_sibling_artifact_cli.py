# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import argparse
import json

from dcent_toolbox.cli.commands import sdcard


def test_missing_bundle_refuses_without_device_or_write_authority(tmp_path, capsys) -> None:
    rc = sdcard.run_am1_sibling_artifact(
        argparse.Namespace(
            board_target="am1-s11",
            control_board="xilinx-7010",
            bundle=str(tmp_path / "missing"),
            output=None,
            size=64,
            output_format="json",
        )
    )

    payload = json.loads(capsys.readouterr().out)["result"]
    assert rc == 2
    assert payload["state"] == "refused"
    assert payload["artifact_build_authorized"] is False
    assert payload["external_media_write_authorized"] is False
    assert payload["operator_boot_authorized"] is False
    assert payload["persistent_install_authorized"] is False
    assert payload["device_contact"] == "none"
    assert payload["network_contact"] == "none"


def test_parser_exposes_every_exact_am1_sibling_target() -> None:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command")
    sdcard.register(subparsers)

    action = next(
        action
        for action in subparsers.choices["sdcard"]._actions
        if isinstance(action, argparse._SubParsersAction)
    )
    target_parser = action.choices["am1-sibling-artifact"]
    target_action = next(
        item for item in target_parser._actions if item.dest == "board_target"
    )
    assert set(target_action.choices) == {"am1-s11", "am1-s15", "am1-t15"}
