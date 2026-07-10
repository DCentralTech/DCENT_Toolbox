"""Phase 1C (2026-05-15) — CV1835 toolbox install surface tests.

CV1835 (Cvitek/Sophgo, BM1362 + PIC1704 voltage controller) is the
only DCENT_OS-targeted control-board family with zero live hardware
on the D-Central bench. Phase 1C lays down the install surface:

  1. `board_fingerprint.SOC_PATTERNS` recognises cv1835 sysfs evidence.
  2. `preflight.detect_board_family` returns "cv1835" on cvitek.
  3. `core/cv1835_artifact_state.py` exists — read-only classifier.
  4. `iter_install_support_facts()` registers `cv1835-s19jpro-emmc-lab`.
  5. CLI flag `--accept-cv1835-emmc-lab` plumbs through to the plan.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from dcent_toolbox.core import installer
from dcent_toolbox.core.installer import (
    InstallPlan,
    create_install_plan,
)
from dcent_toolbox.core.cv1835_artifact_state import (
    inspect_cv1835_artifact_state,
)
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.preflight import (
    MinerState,
    detect_board_family,
    detect_board_target,
)
from dcent_toolbox.exploits.board_fingerprint import SOC_PATTERNS, BoardType


# ---------------------------------------------------------------------------
# Fingerprint — CV1835 sysfs evidence is recognised.
# ---------------------------------------------------------------------------


def test_soc_patterns_includes_cvitek_aliases():
    """All Cvitek/Sophgo aliases must map to BoardType.CVITEK."""
    for token in ("cvitek", "cv183", "cv181", "sophgo", "mars", "cvi-base"):
        assert SOC_PATTERNS[token] is BoardType.CVITEK


def test_detect_board_family_returns_cv1835_for_cvitek_soc():
    state = MinerState(
        arch="aarch64",
        soc="cv1835",
        model="Antminer S19j Pro",
        hwid="cvctrl",
    )
    assert detect_board_family(state) == "cv1835"


def test_detect_board_target_for_cv1835_s19jpro():
    state = MinerState(
        arch="aarch64",
        soc="cv1835",
        model="Antminer S19j Pro",
        hwid="cvctrl-s19jpro",
    )
    assert detect_board_target(state) == "cv1835-s19jpro"


# ---------------------------------------------------------------------------
# Artifact state classifier.
# ---------------------------------------------------------------------------


def _write_manifest(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def test_inspect_cv1835_artifact_state_none(tmp_path):
    miner = Miner(ip="10.0.0.200", model="Antminer S19j Pro")
    state, guidance = inspect_cv1835_artifact_state(miner, tmp_path)
    assert state == "none"
    assert "No CV1835" in guidance


def test_inspect_cv1835_artifact_state_baseline_only(tmp_path):
    miner = Miner(ip="10.0.0.200", model="Antminer S19j Pro", mac="aa:bb:cc:dd:ee:ff")
    _write_manifest(
        tmp_path / "cv1835_baseline_manifest.json",
        {"miner_ip": "10.0.0.200", "mac": "aa:bb:cc:dd:ee:ff", "board_target": "cv1835-s19jpro"},
    )
    state, _ = inspect_cv1835_artifact_state(miner, tmp_path)
    assert state == "baseline_only"


def test_inspect_cv1835_artifact_state_recovery_verified(tmp_path):
    miner = Miner(ip="10.0.0.200", model="Antminer S19j Pro", mac="aa:bb:cc:dd:ee:ff")
    _write_manifest(
        tmp_path / "cv1835_baseline_manifest.json",
        {"miner_ip": "10.0.0.200", "mac": "aa:bb:cc:dd:ee:ff", "board_target": "cv1835-s19jpro"},
    )
    _write_manifest(
        tmp_path / "cv1835_recovery_manifest.json",
        {
            "miner_ip": "10.0.0.200",
            "mac": "aa:bb:cc:dd:ee:ff",
            "board_target": "cv1835-s19jpro",
            "recovery_proof": {"verified": True},
        },
    )
    state, _ = inspect_cv1835_artifact_state(miner, tmp_path)
    assert state == "recovery_verified"


def test_inspect_cv1835_artifact_state_restore_verified(tmp_path):
    miner = Miner(ip="10.0.0.200", model="Antminer S19j Pro", mac="aa:bb:cc:dd:ee:ff")
    _write_manifest(
        tmp_path / "cv1835_baseline_manifest.json",
        {"miner_ip": "10.0.0.200", "mac": "aa:bb:cc:dd:ee:ff", "board_target": "cv1835-s19jpro"},
    )
    _write_manifest(
        tmp_path / "cv1835_restore_manifest.json",
        {
            "miner_ip": "10.0.0.200",
            "mac": "aa:bb:cc:dd:ee:ff",
            "board_target": "cv1835-s19jpro",
            "restore_proof": {"verified": True},
            "round_trips": 3,
        },
    )
    state, _ = inspect_cv1835_artifact_state(miner, tmp_path)
    assert state == "restore_verified"


def test_inspect_cv1835_artifact_state_mismatched_ip(tmp_path):
    miner = Miner(ip="10.0.0.200", model="Antminer S19j Pro")
    _write_manifest(
        tmp_path / "cv1835_baseline_manifest.json",
        {"miner_ip": "10.0.99.99", "board_target": "cv1835-s19jpro"},
    )
    state, _ = inspect_cv1835_artifact_state(miner, tmp_path)
    assert state == "mismatch"


# ---------------------------------------------------------------------------
# InstallSupportFact registration.
# ---------------------------------------------------------------------------


def test_phase1c_cv1835_install_support_fact_registered():
    """The new InstallSupportFact must be discoverable in the support matrix."""
    facts = installer.iter_install_support_facts()
    route_ids = [f.route_id for f in facts]
    assert "cv1835-s19jpro-emmc-lab" in route_ids
    fact = next(f for f in facts if f.route_id == "cv1835-s19jpro-emmc-lab")
    assert fact.board_family == "cv1835"
    assert fact.board_target == "cv1835-s19jpro"
    assert fact.install_method == "runtime"
    assert "root-ssh" in fact.required_capabilities
    assert fact.proof_scope == "exact_target_lab_only"


# ---------------------------------------------------------------------------
# Plumbing — accept_cv1835_emmc_lab kwarg flows into the plan.
# ---------------------------------------------------------------------------


class _FakeSSHSession:
    user = "root"
    password = "root"
    is_connected = True

    def __init__(self, output: str):
        self.output = output

    async def upload_bytes(self, data: bytes, remote_path: str, mode: int = 0o644):
        pass

    async def exec_command(self, cmd: str, timeout: float = 30.0):
        return 0, self.output

    def close(self):
        pass


def _cv1835_gather_output() -> str:
    lines = [
        "KERNEL_VER=4.9.38-cv1835",
        "HOSTNAME=miner",
        "ARCH=aarch64",
        "MAC=aa:bb:cc:dd:ee:ff",
        "FW_TYPE=stock",
        "FW_VER=stock",
        "SOC=cv1835",
        "UIO_COUNT=0",
        "MTD_COUNT=0",
        "HAS_UBI=no",
        "HAS_FLASH_ERASE=yes",
        "HAS_NANDWRITE=no",
        "HAS_UBIUPDATEVOL=no",
        "HAS_UBIFORMAT=no",
        "HAS_NANDDUMP=no",
        "HAS_SHA256SUM=yes",
        "TMP_FREE_KB=180000",
        "RAM_MB=512",
        "NAND_BLOCK0=ok",
        "HWID=cvctrl-s19jpro",
        "MODEL=Antminer S19j Pro",
        "GATHER_DONE",
    ]
    return "\n".join(lines) + "\n"


def test_create_install_plan_accept_cv1835_emmc_lab_kwarg_flows(monkeypatch, tmp_path):
    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _FakeSSHSession(_cv1835_gather_output())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)

    plan = asyncio.run(
        create_install_plan(
            Miner(ip="10.0.0.200"),
            package=None,
            accept_cv1835_emmc_lab=True,
        )
    )
    assert plan.cv1835_emmc_lab_accepted is True
    assert plan.board_family == "cv1835"


def test_create_install_plan_cv1835_dry_run_evidence_gap_default(monkeypatch, tmp_path):
    """Without the accept flag and with no live evidence, the planner
    classifies CV1835 as evidence-gap (the route default outcome)."""
    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _FakeSSHSession(_cv1835_gather_output())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)

    plan = asyncio.run(
        create_install_plan(Miner(ip="10.0.0.200"), package=None)
    )
    assert plan.cv1835_emmc_lab_accepted is False
    assert plan.board_family == "cv1835"
    # Without bench evidence, plan must remain non-supported.
    assert plan.planner_outcome != "supported"


# ---------------------------------------------------------------------------
# Phase 2C (2026-05-15) — CV1835 sibling-SKU install facts.
#
# The CV1835 classifier emits 5 carriers but Phase 1C only registered
# `cv1835-s19jpro`. The other 4 (`cv1835-s19kpro`, `cv1835-s19xp`,
# `cv1835-t21`, `cv1835-s21`) fell through the planner silently because
# `_canonical_board_target` collapsed every `cv1835-*` string into an
# `amlogic-*` (or `unknown`) target so NO cv1835 fact ever matched —
# the "silent classifier→route mismatch" the v2 preparedness sweep
# flagged (`audits/axis-toolbox.md` §4.4/§5, `audits/cv1835.md` §3.4).
# Phase 2C: (1) preserve all 5 `cv1835-*` canonical targets,
# (2) register the 4 sibling evidence-gap facts mirroring s19jpro.
# ---------------------------------------------------------------------------


# All 7 CV1835 board_targets the classifier can emit. Phase 2C
# registered 4 siblings (s19kpro / s19xp / t21 / s21); Phase 2K
# (Completeness-C03 + QA-F003, 2026-05-15) added the final 2 so the
# classifier output set is fully covered: `cv1835-t19` (W12.6 PIC1704
# sealed-trait CV-only variant — registered ALONGSIDE t21, both kept)
# and `cv1835-s19i` (CV S19i sub-SKU that previously resolved to
# `unknown` and fell through silently).
ALL_CV1835_BOARD_TARGETS = (
    "cv1835-s19jpro",
    "cv1835-s19kpro",
    "cv1835-s19xp",
    "cv1835-s19i",
    "cv1835-t19",
    "cv1835-t21",
    "cv1835-s21",
)

# The 6 sibling facts (the proven s19jpro is excluded — the task
# explicitly does not change the s19jpro route itself). Phase 2C
# shipped the first 4; Phase 2K added t19 + s19i.
PHASE2C_SIBLING_BOARD_TARGETS = (
    "cv1835-s19kpro",
    "cv1835-s19xp",
    "cv1835-s19i",
    "cv1835-t19",
    "cv1835-t21",
    "cv1835-s21",
)


@pytest.mark.parametrize("board_target", ALL_CV1835_BOARD_TARGETS)
def test_phase2c_canonical_board_target_preserves_cv1835(board_target):
    """REGRESSION: the canonicaliser must NOT collapse cv1835-* targets
    into amlogic-*/unknown. Before Phase 2C, `cv1835-s19jpro` resolved
    to `amlogic-s19j`, `cv1835-s21` to `amlogic-s21`, `cv1835-t21` to
    `unknown` — so the planner never matched ANY cv1835 fact."""
    assert installer._canonical_board_target(board_target) == board_target


@pytest.mark.parametrize("board_target", ALL_CV1835_BOARD_TARGETS)
def test_phase2c_every_cv1835_board_target_has_an_install_fact(board_target):
    """All 5 classifier carriers must now resolve to a registered fact."""
    facts = installer.iter_install_support_facts()
    by_target = {
        f.board_target: f for f in facts if f.board_family == "cv1835"
    }
    assert board_target in by_target, (
        f"CV1835 classifier emits {board_target} but no InstallSupportFact "
        f"is registered — it would fall through the planner silently."
    )
    fact = by_target[board_target]
    assert fact.route_id == f"{board_target}-emmc-lab"
    assert fact.board_family == "cv1835"


def test_phase2c_cv1835_sibling_install_support_facts_registered():
    """The 4 new sibling facts mirror the proven s19jpro template
    VERBATIM (same gate, method, capabilities, proof scope)."""
    facts = installer.iter_install_support_facts()
    by_id = {f.route_id: f for f in facts}

    template = by_id["cv1835-s19jpro-emmc-lab"]

    for board_target in PHASE2C_SIBLING_BOARD_TARGETS:
        route_id = f"{board_target}-emmc-lab"
        assert route_id in by_id, f"missing sibling fact {route_id}"
        fact = by_id[route_id]
        # Mirror the s19jpro template exactly (task: "mirroring the
        # existing cv1835-s19jpro-emmc-lab fact as the template").
        assert fact.source_firmware == template.source_firmware
        assert fact.board_family == "cv1835"
        assert fact.board_target == board_target
        assert fact.planner_outcome == "evidence-gap"
        assert fact.install_method == template.install_method == "runtime"
        assert fact.required_capabilities == template.required_capabilities
        assert "root-ssh" in fact.required_capabilities
        assert "cv1835-emmc-proven" in fact.required_capabilities
        assert "persistent-install" in fact.required_capabilities
        assert fact.transports == template.transports
        assert fact.local_inputs == template.local_inputs
        assert fact.proof_scope == "exact_target_lab_only"
        # Evidence-gap gate must be explicit in the notes so the
        # operator/RE knows a bench unit is required.
        assert "EVIDENCE-GAP" in fact.notes
        assert "bench" in fact.notes.lower()
        assert "--accept-cv1835-emmc-lab" in fact.notes
        assert "DCENT_CV1835_EMMC_PROVEN=1" in fact.notes


def test_phase2c_exactly_seven_cv1835_facts():
    """No accidental dupes / no extra CV1835 SKU leaked in. Phase 2K
    raised the CV1835 fact set from 5 → 7 (added t19 + s19i so the
    classifier output set is fully covered; t21 is kept alongside
    t19 — both are distinct SKUs)."""
    facts = installer.iter_install_support_facts()
    cv = sorted(f.route_id for f in facts if f.board_family == "cv1835")
    assert cv == sorted(
        f"{t}-emmc-lab" for t in ALL_CV1835_BOARD_TARGETS
    )
    assert len(cv) == len(set(cv)) == 7


def test_phase2c_s19jpro_route_unchanged():
    """Boundary: Phase 2C must NOT mutate the proven s19jpro route."""
    fact = next(
        f
        for f in installer.iter_install_support_facts()
        if f.route_id == "cv1835-s19jpro-emmc-lab"
    )
    # These are the exact assertions Phase 1C's
    # test_phase1c_cv1835_install_support_fact_registered pins.
    assert fact.board_family == "cv1835"
    assert fact.board_target == "cv1835-s19jpro"
    assert fact.install_method == "runtime"
    assert "root-ssh" in fact.required_capabilities
    assert fact.proof_scope == "exact_target_lab_only"
    assert fact.proof == (
        "tests:test_phase1c_cv1835_install_support_fact_registered",
    )


def _cv1835_sibling_gather_output(hwid: str, model: str) -> str:
    lines = [
        "KERNEL_VER=4.9.38-cv1835",
        "HOSTNAME=miner",
        "ARCH=aarch64",
        "MAC=aa:bb:cc:dd:ee:ff",
        "FW_TYPE=stock",
        "FW_VER=stock",
        "SOC=cv1835",
        "UIO_COUNT=0",
        "MTD_COUNT=0",
        "HAS_UBI=no",
        "HAS_FLASH_ERASE=yes",
        "HAS_NANDWRITE=no",
        "HAS_UBIUPDATEVOL=no",
        "HAS_UBIFORMAT=no",
        "HAS_NANDDUMP=no",
        "HAS_SHA256SUM=yes",
        "TMP_FREE_KB=180000",
        "RAM_MB=512",
        "NAND_BLOCK0=ok",
        f"HWID={hwid}",
        f"MODEL={model}",
        "GATHER_DONE",
    ]
    return "\n".join(lines) + "\n"


@pytest.mark.parametrize(
    "hwid,model,expected_target",
    [
        ("cvctrl-s19kpro", "Antminer S19K Pro", "cv1835-s19kpro"),
        ("cvctrl-s19xp", "Antminer S19 XP", "cv1835-s19xp"),
        ("cvctrl-t21", "Antminer T21", "cv1835-t21"),
        ("cvctrl-s21", "Antminer S21", "cv1835-s21"),
    ],
)
def test_phase2c_sibling_planner_resolves_named_route_not_fallthrough(
    monkeypatch, hwid, model, expected_target
):
    """End-to-end: a CV1835 sibling-SKU unit must resolve to its NAMED
    `cv1835-*-emmc-lab` route and surface the evidence-gap fact (not a
    silent generic `stock-cv1835-*` fallthrough)."""

    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _FakeSSHSession(_cv1835_sibling_gather_output(hwid, model))

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)

    plan = asyncio.run(
        create_install_plan(Miner(ip="10.0.0.200"), package=None)
    )

    assert plan.board_family == "cv1835"
    assert plan.board_target == expected_target
    # The named route resolves — NOT a generic fallthrough id.
    assert plan.route_id == f"{expected_target}-emmc-lab"
    # The planner matched the evidence-gap sibling fact.
    matched = installer._matched_install_support_fact(plan)
    assert matched is not None
    assert matched.route_id == f"{expected_target}-emmc-lab"
    assert matched.planner_outcome == "evidence-gap"
    # No bench unit + accept flag → never supported, never live write.
    assert plan.cv1835_emmc_lab_accepted is False
    assert plan.planner_outcome != "supported"
    assert plan.planner_outcome != "runtime-only"
    # The named target is in planner evidence so an operator/RE knows
    # exactly which route is evidence-gap.
    assert f"target:{expected_target}" in plan.planner_evidence


@pytest.mark.parametrize(
    "hwid,model,expected_target",
    [
        ("cvctrl-s19kpro", "Antminer S19K Pro", "cv1835-s19kpro"),
        ("cvctrl-s19xp", "Antminer S19 XP", "cv1835-s19xp"),
        ("cvctrl-t21", "Antminer T21", "cv1835-t21"),
        ("cvctrl-s21", "Antminer S21", "cv1835-s21"),
    ],
)
def test_phase2c_sibling_accept_flag_plumbs_but_stays_non_supported(
    monkeypatch, hwid, model, expected_target
):
    """Even WITH --accept-cv1835-emmc-lab, a sibling SKU with no bench
    evidence must NOT promote to supported (double-gate intact: the
    accept flag alone is insufficient without restore-verified evidence
    + DCENT_CV1835_EMMC_PROVEN)."""

    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _FakeSSHSession(_cv1835_sibling_gather_output(hwid, model))

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)

    plan = asyncio.run(
        create_install_plan(
            Miner(ip="10.0.0.200"),
            package=None,
            accept_cv1835_emmc_lab=True,
        )
    )
    assert plan.cv1835_emmc_lab_accepted is True
    assert plan.board_target == expected_target
    assert plan.route_id == f"{expected_target}-emmc-lab"
    assert plan.planner_outcome != "supported"


# ---------------------------------------------------------------------------
# Phase 2K (SE-F3, 2026-05-15) — the previously-dead
# `cv1835_emmc_lab_accepted` field is now wired into the planner. The
# double-gate (env DCENT_CV1835_EMMC_PROVEN=1 + --accept-cv1835-emmc-lab
# flag) injects the `cv1835-emmc-proven` capability — but the the project docs
# "double-gate" claim is only TRUE if the route STILL cannot promote to
# supported without a bench unit (no restore-verified artifact / no >=3
# eMMC round-trip proof exists; 0/1 CV1835 hardware across R3-R10).
# ---------------------------------------------------------------------------


def test_phase2k_se_f3_capability_not_injected_without_env(monkeypatch):
    """Flag alone (no env) must NOT inject `cv1835-emmc-proven`."""

    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _FakeSSHSession(_cv1835_gather_output())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)
    monkeypatch.delenv("DCENT_CV1835_EMMC_PROVEN", raising=False)

    plan = asyncio.run(
        create_install_plan(
            Miner(ip="10.0.0.200"),
            package=None,
            accept_cv1835_emmc_lab=True,
        )
    )
    assert plan.cv1835_emmc_lab_accepted is True
    assert "cv1835-emmc-proven" not in plan.available_capabilities
    assert "cv1835:emmc-proven-gate-not-armed" in plan.planner_evidence
    assert plan.planner_outcome != "supported"


def test_phase2k_se_f3_capability_not_injected_without_flag(monkeypatch):
    """Env alone (no flag) must NOT inject `cv1835-emmc-proven`."""

    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _FakeSSHSession(_cv1835_gather_output())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)
    monkeypatch.setenv("DCENT_CV1835_EMMC_PROVEN", "1")

    plan = asyncio.run(
        create_install_plan(Miner(ip="10.0.0.200"), package=None)
    )
    assert plan.cv1835_emmc_lab_accepted is False
    assert "cv1835-emmc-proven" not in plan.available_capabilities
    assert plan.planner_outcome != "supported"


def test_phase2k_se_f3_double_gate_armed_but_route_still_not_supported(monkeypatch):
    """SE-F3 load-bearing: env + flag BOTH set arms the double-gate and
    injects `cv1835-emmc-proven` — but the route STILL stays
    non-supported (no bench unit ⇒ no restore-verified proof). This is
    what makes the the project docs 'double-gate' claim actually true: the
    capability is necessary-but-not-sufficient, and no live destructive
    write path is reachable."""

    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _FakeSSHSession(_cv1835_gather_output())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)
    monkeypatch.setenv("DCENT_CV1835_EMMC_PROVEN", "1")

    plan = asyncio.run(
        create_install_plan(
            Miner(ip="10.0.0.200"),
            package=None,
            accept_cv1835_emmc_lab=True,
        )
    )
    # Double-gate armed: capability injected + evidence recorded.
    assert plan.cv1835_emmc_lab_accepted is True
    assert "cv1835-emmc-proven" in plan.available_capabilities
    assert "cv1835:emmc-proven-gate(env+flag)" in plan.planner_evidence
    assert "cv1835:double-gate-armed-but-no-bench-unit" in plan.planner_evidence
    # ...but the route is STILL not supported (the necessary-but-not-
    # sufficient contract). No live write path.
    assert plan.planner_outcome != "supported"
    assert plan.planner_outcome != "runtime-only"
    assert plan.method is None or plan.method != installer.InstallMethod.AMLOGIC_ROOTFS_WINDOW


# ---------------------------------------------------------------------------
# Phase 2K (Completeness-C03 + QA-F003, 2026-05-15) — the final 2
# CV1835 sub-SKU facts: `cv1835-t19` (W12.6 PIC1704 sealed-trait
# CV-only variant — registered ALONGSIDE t21, NOT replacing it) and
# `cv1835-s19i` (CV S19i sub-SKU that previously resolved to `unknown`
# and silently fell through with no named missing route).
# ---------------------------------------------------------------------------


def test_phase2k_c03_t19_canonical_target_distinct_from_t21():
    """Completeness-C03: `cv1835-t19` must resolve to its OWN canonical
    target (NOT collapse into `cv1835-t21` or `unknown`)."""
    assert installer._canonical_board_target("cv1835-t19") == "cv1835-t19"
    # t21 is untouched — both SKUs coexist (do not remove t21).
    assert installer._canonical_board_target("cv1835-t21") == "cv1835-t21"


def test_phase2k_qa_f003_s19i_canonical_target_no_longer_unknown():
    """QA-F003: before this fix `cv1835-s19i` resolved to `unknown` and
    fell through silently. It must now resolve to `cv1835-s19i` and
    must NOT be misrouted into the s19k/s19j/s19xp buckets."""
    assert installer._canonical_board_target("cv1835-s19i") == "cv1835-s19i"
    # No cross-contamination with the more-specific S19 sub-SKUs.
    assert installer._canonical_board_target("cv1835-s19jpro") == "cv1835-s19jpro"
    assert installer._canonical_board_target("cv1835-s19kpro") == "cv1835-s19kpro"
    assert installer._canonical_board_target("cv1835-s19xp") == "cv1835-s19xp"


def test_phase2k_c03_t19_classifier_emits_cv1835_t19():
    state = MinerState(
        arch="aarch64",
        soc="cv1835",
        model="Antminer T19",
        hwid="cvctrl-t19",
    )
    assert detect_board_target(state) == "cv1835-t19"


def test_phase2k_qa_f003_s19i_classifier_emits_cv1835_s19i():
    """The classifier must emit `cv1835-s19i` instead of silently
    returning `unknown` — this is the exact gap QA-F003 flagged."""
    state = MinerState(
        arch="aarch64",
        soc="cv1835",
        model="Antminer S19i",
        hwid="cvctrl-s19i",
    )
    assert detect_board_target(state) == "cv1835-s19i"


def test_phase2k_c03_qa_f003_both_facts_registered_alongside_t21():
    """Both new evidence-gap facts must be registered, mirroring the
    s19jpro template VERBATIM, WITHOUT removing the existing t21
    fact (C-03: register t19 ALONGSIDE t21, do not remove t21)."""
    facts = installer.iter_install_support_facts()
    by_id = {f.route_id: f for f in facts}

    # C-03: t21 still present (not removed) AND t19 newly added.
    assert "cv1835-t21-emmc-lab" in by_id
    assert "cv1835-t19-emmc-lab" in by_id
    # QA-F003: s19i fact present.
    assert "cv1835-s19i-emmc-lab" in by_id

    template = by_id["cv1835-s19jpro-emmc-lab"]
    for route_id, board_target in (
        ("cv1835-t19-emmc-lab", "cv1835-t19"),
        ("cv1835-s19i-emmc-lab", "cv1835-s19i"),
    ):
        fact = by_id[route_id]
        assert fact.source_firmware == template.source_firmware
        assert fact.board_family == "cv1835"
        assert fact.board_target == board_target
        assert fact.planner_outcome == "evidence-gap"
        assert fact.install_method == template.install_method == "runtime"
        assert fact.required_capabilities == template.required_capabilities
        assert fact.proof_scope == "exact_target_lab_only"
        assert "EVIDENCE-GAP" in fact.notes
        assert "--accept-cv1835-emmc-lab" in fact.notes
        assert "DCENT_CV1835_EMMC_PROVEN=1" in fact.notes


def test_phase2k_c03_qa_f003_cv1835_fact_set_is_exactly_seven():
    """The full CV1835 fact set must be exactly the 7 classifier
    outputs: s19jpro + s19kpro + s19xp + s19i + t19 + t21 + s21."""
    facts = installer.iter_install_support_facts()
    cv = sorted(f.board_target for f in facts if f.board_family == "cv1835")
    assert cv == sorted(
        [
            "cv1835-s19jpro",
            "cv1835-s19kpro",
            "cv1835-s19xp",
            "cv1835-s19i",
            "cv1835-t19",
            "cv1835-t21",
            "cv1835-s21",
        ]
    )
    assert len(cv) == 7


@pytest.mark.parametrize(
    "hwid,model,expected_target",
    [
        ("cvctrl-t19", "Antminer T19", "cv1835-t19"),
        ("cvctrl-s19i", "Antminer S19i", "cv1835-s19i"),
    ],
)
def test_phase2k_c03_qa_f003_planner_resolves_named_route_not_fallthrough(
    monkeypatch, hwid, model, expected_target
):
    """End-to-end: a T19 / S19i CV unit resolves to its NAMED
    `cv1835-*-emmc-lab` evidence-gap route — no silent fall-through."""

    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _FakeSSHSession(_cv1835_sibling_gather_output(hwid, model))

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)

    plan = asyncio.run(
        create_install_plan(Miner(ip="10.0.0.200"), package=None)
    )
    assert plan.board_family == "cv1835"
    assert plan.board_target == expected_target
    assert plan.route_id == f"{expected_target}-emmc-lab"
    matched = installer._matched_install_support_fact(plan)
    assert matched is not None
    assert matched.route_id == f"{expected_target}-emmc-lab"
    assert matched.planner_outcome == "evidence-gap"
    assert plan.planner_outcome != "supported"


