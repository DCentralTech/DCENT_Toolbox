#!/usr/bin/env python3
"""Supremacy-II campaign controller for DCENT_Toolbox.

Dynamic multi-expert agent-wave driver in the house pattern (see
internal development notes): the
campaign manifest (TOOLBOX_CAMPAIGN.json) declares lanes with owners,
reviewers, dependencies, and machine verifiers. This controller derives
which lanes are READY (dependencies verified, lane not yet verified),
emits per-lane agent task cards (owner + independent reviewer), and
flips a lane to verified ONLY when its verifiers plus the campaign's
standing checks pass on a fresh run. No lane may be marked complete by
assertion.

The controller is offline-only: it never contacts a miner, never
publishes, and grants no authority (contact_policy in the manifest).
Live-hardware validation and publishing are operator gates.

Usage (from the dcent-toolbox project root):

    python scripts/toolbox_campaign_workflow.py status
    python scripts/toolbox_campaign_workflow.py emit-agent-tasks [--json]
    python scripts/toolbox_campaign_workflow.py verify --lane <lane-id>
    python scripts/toolbox_campaign_workflow.py verify --all
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CAMPAIGN = (
    PROJECT_ROOT
    / "internal development notes"
)
STATE_FILENAME = "CAMPAIGN_STATE.json"
PYTEST_TIMEOUT_S = 20 * 60


class VerifyError(RuntimeError):
    """A verifier or standing check failed (message is user-facing)."""


def _load_campaign(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != "dcent-toolbox.campaign/v1":
        raise VerifyError(f"unexpected campaign schema: {data.get('schema')!r}")
    return data


def _load_state(campaign_path: Path) -> dict:
    state_path = campaign_path.parent / STATE_FILENAME
    if not state_path.exists():
        return {"verified_lanes": {}}
    return json.loads(state_path.read_text(encoding="utf-8"))


def _save_state(campaign_path: Path, state: dict) -> None:
    state_path = campaign_path.parent / STATE_FILENAME
    state_path.write_text(
        json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _iter_files(repo_root: Path, scoped: dict) -> list[Path]:
    """Expand a verifier path scope ({paths, include}) to concrete files."""
    include = scoped.get("include") or ["*.py"]
    out: list[Path] = []
    for rel in scoped.get("paths", []):
        base = repo_root / rel
        if base.is_file():
            out.append(base)
            continue
        if not base.is_dir():
            continue
        for pattern in include:
            out.extend(p for p in base.rglob(pattern) if p.is_file())
    return sorted(set(out))


def _grep_hits(repo_root: Path, check: dict, pattern: str) -> list[str]:
    flags = re.IGNORECASE if check.get("case_insensitive") else 0
    rx = re.compile(pattern, flags)
    hits: list[str] = []
    for f in _iter_files(repo_root, check):
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if rx.search(text):
            hits.append(str(f.relative_to(repo_root)))
    return hits


def run_check(repo_root: Path, check: dict) -> None:
    """Run one verifier/standing check; raise VerifyError on failure."""
    kind = check.get("kind")
    label = check.get("id", kind)

    if kind == "required_paths":
        missing = [
            rel for rel in check["paths"] if not (repo_root / rel).exists()
        ]
        if missing:
            raise VerifyError(f"[{label}] missing required paths: {missing}")

    elif kind == "grep_absent":
        hits = _grep_hits(repo_root, check, check["pattern"])
        if hits:
            raise VerifyError(
                f"[{label}] forbidden pattern {check['pattern']!r} found in "
                f"{len(hits)} file(s): {hits[:10]}"
            )

    elif kind == "grep_present":
        files = _iter_files(repo_root, check)
        rx = re.compile(
            check["pattern"],
            re.IGNORECASE if check.get("case_insensitive") else 0,
        )
        if not files:
            raise VerifyError(f"[{label}] scope matched no files")
        if not any(rx.search(f.read_text(encoding="utf-8", errors="replace")) for f in files):
            raise VerifyError(
                f"[{label}] required pattern {check['pattern']!r} not found"
            )

    elif kind == "pyproject_version":
        pyproject = (repo_root / "pyproject.toml").read_text(encoding="utf-8")
        m = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.MULTILINE)
        got = m.group(1) if m else None
        if got != check["expected"]:
            raise VerifyError(
                f"[{label}] pyproject version is {got!r}, expected "
                f"{check['expected']!r}"
            )

    elif kind == "ruff_zero":
        proc = subprocess.run(
            [sys.executable, "-m", "ruff", "check", *check.get("paths", ["src", "tests"])],
            cwd=str(repo_root), capture_output=True, text=True,
        )
        if proc.returncode != 0:
            raise VerifyError(
                f"[{label}] ruff findings present:\n{proc.stdout.strip()}"
            )

    elif kind in ("pytest_run", "pytest_collect"):
        args = check.get("args") or ["tests"]
        cmd = [sys.executable, "-m", "pytest", "--no-header", "-q"]
        if kind == "pytest_collect":
            cmd.append("--collect-only")
        cmd.extend(args)
        try:
            proc = subprocess.run(
                cmd, cwd=str(repo_root), capture_output=True, text=True,
                timeout=PYTEST_TIMEOUT_S,
            )
        except subprocess.TimeoutExpired:
            raise VerifyError(f"[{label}] pytest timed out after {PYTEST_TIMEOUT_S}s")
        if proc.returncode != 0:
            tail = (proc.stdout or "").strip().splitlines()[-15:]
            raise VerifyError(f"[{label}] pytest failed:\n" + "\n".join(tail))

    else:
        raise VerifyError(f"[{label}] unknown check kind: {kind!r}")


def lane_ready(lane: dict, verified: set[str]) -> bool:
    return lane["id"] not in verified and all(
        dep in verified for dep in lane.get("depends_on", [])
    )


def cmd_status(campaign_path: Path, repo_root: Path) -> int:
    campaign = _load_campaign(campaign_path)
    state = _load_state(campaign_path)
    verified = set(state.get("verified_lanes", {}))

    print(f"campaign: {campaign['campaign_id']}")
    print(f"target:   {campaign['target']}\n")

    standing_ok = True
    for check in campaign.get("standing_checks", []):
        try:
            run_check(repo_root, check)
            print(f"  standing OK    {check.get('id', check['kind'])}")
        except VerifyError as exc:
            standing_ok = False
            print(f"  standing FAIL  {exc}")
    if not standing_ok:
        print("\nStanding checks failing — no lane may be verified until they pass.")
        return 1

    print("\nlanes:")
    for lane in campaign["lanes"]:
        if lane["id"] in verified:
            mark = "verified"
        elif lane_ready(lane, verified):
            mark = "READY"
        else:
            missing = [d for d in lane.get("depends_on", []) if d not in verified]
            mark = f"blocked (needs {missing})"
        print(f"  [{lane['wave']}] {lane['id']:<34} {mark}")

    print("\noperator gates (never controller-executed):")
    for gate in campaign.get("operator_gates", []):
        missing = [l for l in gate.get("requires_lanes", []) if l not in verified]
        mark = "READY for operator" if not missing else f"blocked (needs {missing})"
        print(f"  {gate['id']:<38} {mark}")
    return 0


def cmd_emit_agent_tasks(campaign_path: Path, repo_root: Path, as_json: bool) -> int:
    campaign = _load_campaign(campaign_path)
    state = _load_state(campaign_path)
    verified = set(state.get("verified_lanes", {}))

    tasks = []
    for lane in campaign["lanes"]:
        if not lane_ready(lane, verified):
            continue
        tasks.append(
            {
                "lane": lane["id"],
                "wave": lane["wave"],
                "title": lane["title"],
                "owner": lane["expert"],
                "independent_review": lane["reviewer"],
                "work_summary": lane["work_summary"],
                "verifiers": lane.get("verifiers", []),
                "depends_on": lane.get("depends_on", []),
                "standing_prohibitions": campaign["standing_prohibitions"],
                "protocol": (
                    "Owner works on branch supremacy-2/<lane-id> (git worktree, "
                    "removed at end of run). Independent reviewer re-runs "
                    "`verify --lane` WITHOUT editing owner outputs. Lane flips "
                    "to verified only on a fresh controller pass."
                ),
            }
        )
    if as_json:
        print(json.dumps({"campaign": campaign["campaign_id"], "tasks": tasks}, indent=2))
    elif not tasks:
        print("No ready lanes (all verified or dependency-blocked).")
    else:
        for t in tasks:
            print(f"[{t['wave']}] {t['lane']} — owner {t['owner']}, review {t['independent_review']}")
            print(f"    {t['title']}")
    return 0


def cmd_verify(campaign_path: Path, repo_root: Path, lane_id: str | None, verify_all: bool) -> int:
    campaign = _load_campaign(campaign_path)
    state = _load_state(campaign_path)
    verified = set(state.get("verified_lanes", {}))

    targets = [l for l in campaign["lanes"] if l["id"] == lane_id] if lane_id else (
        campaign["lanes"] if verify_all else []
    )
    if not targets:
        raise VerifyError("specify --lane <id> or --all")

    # Standing checks gate everything.
    for check in campaign.get("standing_checks", []):
        run_check(repo_root, check)

    failures: list[str] = []
    for lane in targets:
        if not lane_ready(lane, verified) and lane["id"] not in verified:
            failures.append(
                f"{lane['id']}: dependencies not verified: "
                f"{[d for d in lane.get('depends_on', []) if d not in verified]}"
            )
            continue
        try:
            for check in lane.get("verifiers", []):
                run_check(repo_root, check)
        except VerifyError as exc:
            failures.append(f"{lane['id']}: {exc}")
            continue
        state.setdefault("verified_lanes", {})[lane["id"]] = {
            "verified_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "git_head": _git_head(repo_root),
        }
        print(f"VERIFIED {lane['id']}")

    _save_state(campaign_path, state)
    if failures:
        for f in failures:
            print(f"FAIL {f}", file=sys.stderr)
        return 1
    return 0


def _git_head(repo_root: Path) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=str(repo_root),
            capture_output=True, text=True, timeout=30,
        )
        return proc.stdout.strip() if proc.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--campaign", type=Path, default=DEFAULT_CAMPAIGN)
    parser.add_argument("--repo-root", type=Path, default=PROJECT_ROOT)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    emit = sub.add_parser("emit-agent-tasks")
    emit.add_argument("--json", action="store_true", dest="as_json")
    verify = sub.add_parser("verify")
    verify.add_argument("--lane")
    verify.add_argument("--all", action="store_true", dest="verify_all")
    args = parser.parse_args(argv)

    try:
        if args.cmd == "status":
            return cmd_status(args.campaign, args.repo_root)
        if args.cmd == "emit-agent-tasks":
            return cmd_emit_agent_tasks(args.campaign, args.repo_root, args.as_json)
        if args.cmd == "verify":
            return cmd_verify(args.campaign, args.repo_root, args.lane, args.verify_all)
    except VerifyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
