# SPDX-License-Identifier: GPL-3.0-only
"""Check the published catalog, signed model roster and proposed guided-install guard."""
from dataclasses import replace
from pathlib import Path
import shutil
import subprocess

from dcent_toolbox.core import guided_install as guide
from dcent_toolbox.core import k230_nano3s_sdk as nano3s_sdk
from dcent_toolbox.core.k230_release_manifest import (
    K230_AVALONQ_PLACEHOLDER_SCHEMA,
    K230_RELEASE_PROFILES,
)
from .test_b8_nano3s_owner_ack import owner_version
from .test_b8_nano3s_owner_ack import ROOT, PATCH


def test_missing_route_and_separate_stock_authority():
    assert "nano3s" in K230_RELEASE_PROFILES
    nano3s_profile = K230_RELEASE_PROFILES["nano3s"]
    assert len(nano3s_profile.slots) == 14
    assert (nano3s_profile.data_offset, nano3s_profile.data_size) == nano3s_sdk.WINDOWS["data"]
    assert "avalonq" not in K230_RELEASE_PROFILES
    assert K230_AVALONQ_PLACEHOLDER_SCHEMA["status"] == "fail_closed_awaiting_donor_master"
    assert not guide.route_rows_for_board("avalon-nano3s")
    for origin in ("stock", "dcentos", ""):
        for consent in (False, True):
            assert not guide.compat_verdict("avalon-nano3s", origin, accept_risk=consent).allowed


def test_non_executable_row_refuses_even_with_consent(tmp_path, monkeypatch):
    gui = owner_version("dcent_toolbox.core.guided_install", tmp_path, "This Nano 3S catalog entry")
    monkeypatch.setattr(gui, "_catalog_path", guide._catalog_path)
    real = gui.route_row_for_model("s9")
    assert real.executable_lane
    for method in ("first_install_and_self_update", "self_update_only", "inspect_only"):
        pending = replace(real, board_target="avalon-nano3s", canonical_board_target="avalon-nano3s",
                          install_route=method, executable_lane=False, blocked_reason="")
        monkeypatch.setattr(gui, "route_row_for_model", lambda _: pending)
        monkeypatch.setattr(gui, "_matrix_row_for", lambda _: (object(), None))
        for source in ("stock", "dcentos"):
            decision = gui.compat_verdict("avalon-nano3s", source, accept_risk=True)
            assert not decision.allowed and decision.state == "refused"
            assert any("no executable install route" in message for message in decision.reasons)


def test_wp50_offline_sku_parser(tmp_path):
    rel = Path("projects/dcentos/scripts/hw-acceptance")
    staged = tmp_path / rel
    (staged / "lib").mkdir(parents=True)
    (staged / "fixtures").symlink_to(ROOT / rel / "fixtures", target_is_directory=True)
    shutil.copyfile(ROOT / rel / "skus.conf", staged / "skus.conf")
    for name in ("lib/accept_parse.sh", "test_accept_parse.sh"):
        source = rel / name
        shutil.copyfile(ROOT / source, tmp_path / source)
        patch = PATCH.parent / "WP-50" / (str(source).replace("/", "__") + ".WP-50.patch")
        if subprocess.run(["git", "apply", "--reverse", "--check", "--no-index", patch],
                          cwd=tmp_path, capture_output=True).returncode:
            subprocess.run(["git", "apply", "--no-index", patch], cwd=tmp_path, check=True)
    subprocess.run(["sh", staged / "test_accept_parse.sh"], cwd=staged,
                   env={"PATH": "/usr/bin:/bin", "TMPDIR": str(tmp_path)}, check=True, capture_output=True)
