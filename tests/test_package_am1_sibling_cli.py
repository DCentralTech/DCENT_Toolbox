"""CLI coverage for host-only AM1 sibling boot evidence."""

from __future__ import annotations

import argparse
import json

from dcent_toolbox.cli.commands import package


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", dest="output_format", action="store_const", const="json")
    subparsers = parser.add_subparsers(dest="command", required=True)
    package.register(subparsers)
    return parser


def test_held_s11_gap_is_visible_without_contact(capsys) -> None:
    args = _parser().parse_args(["--json", "package", "am1-sibling-evidence", "am1-s11"])

    assert args.func(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "held-corpus-evidence-gap"
    assert set(result["known_control_boards"]) == {"xilinx-7010", "xilinx-7007"}
    ledger = {item["facet"]: item for item in result["evidence_ledger"]}
    assert ledger["boot_container_7007"]["sha256"] == (
        "e7353cb4a4b06434f3fc36b203fb0c794c54dc70491d319c23b0df3bfdaab222"
    )
    facets = {item["facet"]: item["state"] for item in result["proof_facets"]}
    assert facets["sd_load_contract"] == "proven"
    assert facets["physical_sd_selector"] == "missing"
    assert result["builder_authorized"] is False
    assert result["block_device_write_authorized"] is False
    assert result["device_contact"] == "none"
    assert result["network_contact"] == "none"


def test_unsafe_or_missing_bundle_is_typed_refusal(tmp_path, capsys) -> None:
    args = _parser().parse_args(
        [
            "--json",
            "package",
            "am1-sibling-evidence",
            "am1-s15",
            "--bundle",
            str(tmp_path / "missing"),
            "--control-board-id",
            "ctrl-c43",
        ]
    )

    assert args.func(args) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "evidence-refused"
    assert result["builder_authorized"] is False
    assert result["block_device_write_authorized"] is False
    assert result["device_contact"] == "none"
