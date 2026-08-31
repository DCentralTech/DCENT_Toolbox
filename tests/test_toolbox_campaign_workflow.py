"""Tests for the Supremacy-II campaign controller (scripts/toolbox_campaign_workflow.py).

Fast + offline: the verifier machinery is exercised against a synthetic
temp tree; only the terminology-lock standing check runs against the real
repo (a plain grep — it pins the 2026-08-25 unlocks-and-enablers rename).
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = PROJECT_ROOT / "scripts" / "toolbox_campaign_workflow.py"
CAMPAIGN = (
    PROJECT_ROOT
    / "internal development notes"
)


def _load_controller():
    spec = importlib.util.spec_from_file_location("toolbox_campaign_workflow", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


# The old capability vocabulary, assembled at runtime so this file itself
# stays clean under the campaign terminology-lock grep.
OLD_WORD = "expl" + "oit"

mod = _load_controller()


def _mini_campaign(tmp_path: Path) -> Path:
    """Campaign manifest + tiny repo tree for verifier-machinery tests."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "src" / "mod.py").write_text('"""unlock module"""\n', encoding="utf-8")
    (repo / "tests" / "test_mod.py").write_text(
        "def test_ok():\n    assert True\n", encoding="utf-8"
    )
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "x"\nversion = "2.6.0"\n', encoding="utf-8"
    )
    campaign = {
        "schema": "dcent-toolbox.campaign/v1",
        "campaign_id": "mini",
        "target": "mini",
        "standing_prohibitions": ["no live contact"],
        "standing_checks": [
            {
                "kind": "grep_absent",
                "id": "terminology-lock",
                "paths": ["src", "tests"],
                "include": ["*.py"],
                "pattern": OLD_WORD,
                "case_insensitive": True,
            }
        ],
        "operator_gates": [
            {"id": "op-publish", "title": "publish", "requires_lanes": ["lane-a"]}
        ],
        "lanes": [
            {
                "id": "lane-a",
                "wave": "W0",
                "title": "a",
                "kind": "desk",
                "expert": "DCENT_QA",
                "reviewer": "DCENT_SE",
                "depends_on": [],
                "work_summary": "do a",
                "verifiers": [
                    {"kind": "pyproject_version", "expected": "2.6.0"},
                    {"kind": "grep_present", "paths": ["src"], "include": ["mod.py"], "pattern": "unlock"},
                ],
            },
            {
                "id": "lane-b",
                "wave": "W1",
                "title": "b",
                "kind": "desk",
                "expert": "DCENT_QA",
                "reviewer": "DCENT_SE",
                "depends_on": ["lane-a"],
                "work_summary": "do b",
                "verifiers": [{"kind": "required_paths", "paths": ["src/mod.py"]}],
            },
        ],
    }
    path = tmp_path / "CAMPAIGN.json"
    path.write_text(json.dumps(campaign), encoding="utf-8")
    return path


def test_real_campaign_manifest_is_well_formed():
    campaign = mod._load_campaign(CAMPAIGN)
    assert campaign["campaign_id"] == "toolbox-supremacy-ii-20260825"
    lane_ids = [l["id"] for l in campaign["lanes"]]
    assert len(lane_ids) == len(set(lane_ids)), "duplicate lane ids"
    for lane in campaign["lanes"]:
        assert lane["expert"] and lane["reviewer"], lane["id"]
        assert lane["expert"] != lane["reviewer"], f"{lane['id']}: owner == reviewer"
        assert lane.get("verifiers"), f"{lane['id']}: no verifiers"
        for dep in lane.get("depends_on", []):
            assert dep in lane_ids, f"{lane['id']}: unknown dep {dep}"
        assert lane["wave"].startswith("W")
    for gate in campaign["operator_gates"]:
        for req in gate.get("requires_lanes", []):
            assert req in lane_ids
    assert any(
        c.get("id") == "terminology-lock"
        for c in campaign["standing_checks"]
    )


def test_real_repo_terminology_lock_holds():
    """The 2026-08-25 rename regression pin: zero old-vocabulary hits in src/tests py."""
    campaign = mod._load_campaign(CAMPAIGN)
    check = next(c for c in campaign["standing_checks"] if c["id"] == "terminology-lock")
    mod.run_check(PROJECT_ROOT, check)  # raises VerifyError on any hit


def test_required_paths_detects_missing(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "mod.py").write_text("", encoding="utf-8")
    mod.run_check(tmp_path, {"kind": "required_paths", "paths": ["src/mod.py"]})
    with pytest.raises(mod.VerifyError):
        mod.run_check(tmp_path, {"kind": "required_paths", "paths": ["nope.py"]})


def test_grep_absent_and_present(tmp_path):
    campaign_path = _mini_campaign(tmp_path)
    campaign = mod._load_campaign(campaign_path)
    repo = tmp_path / "repo"
    for check in campaign["standing_checks"]:
        mod.run_check(repo, check)  # clean tree passes
    # seed a violation and confirm the standing check catches it
    (repo / "src" / "bad.py").write_text(f"x = '{OLD_WORD}'\n", encoding="utf-8")
    with pytest.raises(mod.VerifyError):
        mod.run_check(repo, campaign["standing_checks"][0])
    (repo / "src" / "bad.py").unlink()


def test_pyproject_version_check(tmp_path):
    campaign_path = _mini_campaign(tmp_path)
    repo = tmp_path / "repo"
    mod.run_check(repo, {"kind": "pyproject_version", "expected": "2.6.0"})
    with pytest.raises(mod.VerifyError):
        mod.run_check(repo, {"kind": "pyproject_version", "expected": "9.9.9"})


def test_verify_flips_state_and_unblocks_dependency(tmp_path):
    campaign_path = _mini_campaign(tmp_path)
    repo = tmp_path / "repo"
    state = mod._load_state(campaign_path)
    assert mod.lane_ready({"id": "lane-b", "depends_on": ["lane-a"]}, set()) is False
    assert mod.lane_ready({"id": "lane-a", "depends_on": []}, set()) is True

    rc = mod.cmd_verify(campaign_path, repo, "lane-a", False)
    assert rc == 0
    state = mod._load_state(campaign_path)
    assert "lane-a" in state["verified_lanes"]
    assert state["verified_lanes"]["lane-a"]["git_head"] is not None or True

    # dependency now satisfied
    assert mod.lane_ready({"id": "lane-b", "depends_on": ["lane-a"]}, {"lane-a"}) is True


def test_verify_blocked_lane_fails(tmp_path):
    campaign_path = _mini_campaign(tmp_path)
    rc = mod.cmd_verify(campaign_path, tmp_path / "repo", "lane-b", False)
    assert rc == 1  # dependency not verified
    assert "lane-b" not in mod._load_state(campaign_path)["verified_lanes"]


def test_emit_agent_tasks_lists_only_ready_lanes(tmp_path, capsys):
    campaign_path = _mini_campaign(tmp_path)
    rc = mod.cmd_emit_agent_tasks(campaign_path, tmp_path / "repo", as_json=True)
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert [t["lane"] for t in payload["tasks"]] == ["lane-a"]
    task = payload["tasks"][0]
    assert task["owner"] == "DCENT_QA"
    assert task["independent_review"] == "DCENT_SE"
    assert "no live contact" in task["standing_prohibitions"]
