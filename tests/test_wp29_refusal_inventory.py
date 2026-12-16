"""Exercise the public route explanation before checking the independent RG-41 inventory."""

import argparse
import json
import runpy
from pathlib import Path

from rich.console import Console


def test_registered_install_refusal_sites_have_a5_behavior(capsys):
    from dcent_toolbox.cli.commands import install

    route = "amlogic-vnish-rootfs_window_lab"
    install._handle_route_explain_only(argparse.Namespace(route=route), Console(), "json")
    explained = json.loads(capsys.readouterr().out)["route"]
    assert explained["route_id"] == route
    assert "restore_verified" in explained["route_choice_guidance"]
    root = Path(__file__).resolve().parents[3]
    gate = runpy.run_path(str(root / "projects/dcentos/scripts/check_install_refusal_inventory.py"))
    gate["check_sites"](root)
    gate["self_test"]()
