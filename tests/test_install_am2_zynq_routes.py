"""W19-followup-2: planner runtime-only resolution for am2 Zynq sub-variants.

Wave 19 added `zynq-am2-bm1398` (S19 Pro) and `zynq-am2-bm1362`
(S19j Pro Zynq) PROFILE_TABLE entries to
`dcentrald-api/src/routes/restore_to_stock.rs`. The parallel toolbox
work is install-side route resolution for the same am2 sub-variants:
the detector must produce a distinct `board_target` for each, the
canonicalization layer must accept the new strings, and the planner
must resolve `runtime-only` (not `evidence-gap`) when a local
`--runtime-binary` is present.

These tests are the test-backed proofs cited by the new
`InstallSupportFact` rows added in `core/installer.py` for:
- `braiinsos-am2-s19pro-runtime`
- `braiinsos-am2-s19jpro-zynq-runtime`

The tests are parallel to (and modeled after) the existing
`test_create_install_plan_runtime_only_for_am2_when_runtime_binary_present`
test in `tests/test_install.py`. They are kept in a separate file
because that test file is currently corrupted on disk (NUL bytes); the
existing test still loads from its `__pycache__/.pyc`. Touching the
corrupted source would lose the original tests, so the new tests live
here.

Memory rule citations:
- — lab unit single-board mining target.
- — chain UART
  RX=0 cold-boot blocker on S19j Pro Zynq.
- — am2 Zynq sub-variants
  share the am2 family but require distinct board_targets.
"""

from __future__ import annotations

import asyncio

import pytest

from dcent_toolbox.core import installer
from dcent_toolbox.core.dcentos_install_matrix import policy_for
from dcent_toolbox.core.installer import (
    InstallPlan,
    _canonical_board_family,
    _canonical_board_target,
    _runtime_service_recovery_plan,
    create_install_plan,
    execute_install,
    resume_install,
)
from dcent_toolbox.core.miner import FirmwareType, Miner
from dcent_toolbox.core.preflight import detect_board_family, detect_board_target, MinerState
from dcent_toolbox.core.stage1_builder import InstallMethod


# ---------------------------------------------------------------------------
# Local helpers (mirror the helpers from the original tests/test_install.py
# without depending on it — that file is currently corrupted on disk).
# ---------------------------------------------------------------------------


def _make_gather_output(
    *,
    firmware_type: str,
    model: str,
    hwid: str,
    uio_count: int,
    arch: str = "armv7l",
    soc: str = "zynq",
    firmware_version: str = "22.08.1-plus",
    hostname: str = "miner",
    mac: str = "aa:bb:cc:dd:ee:ff",
    mtd_count: int = 5,
) -> str:
    """Build a GATHER_STATE_CMD-shaped output string for parse_miner_state.

    The shape mirrors `dcent_toolbox.core.preflight.GATHER_STATE_CMD`'s
    stdout: KEY=value lines plus a terminating GATHER_DONE marker.
    """
    lines = [
        "KERNEL_VER=4.4.0-xilinx",
        f"HOSTNAME={hostname}",
        f"ARCH={arch}",
        f"MAC={mac}",
        f"FW_TYPE={firmware_type}",
        f"FW_VER={firmware_version}",
        f"SOC={soc}",
        f"UIO_COUNT={uio_count}",
        f"MTD_COUNT={mtd_count}",
        # No HAS_UBI block — am2 runtime-only path doesn't need UBI here.
        "HAS_UBI=no",
        "HAS_FLASH_ERASE=yes",
        "HAS_NANDWRITE=yes",
        "HAS_UBIUPDATEVOL=yes",
        "HAS_UBIFORMAT=yes",
        "HAS_NANDDUMP=yes",
        "HAS_SHA256SUM=yes",
        "TMP_FREE_KB=180000",
        "RAM_MB=512",
        "NAND_BLOCK0=ok",
        f"HWID={hwid}",
        f"MODEL={model}",
        "GATHER_DONE",
    ]
    return "\n".join(lines) + "\n"


class _FakeSSHSession:
    """Minimal SSH session double matching the shape installer expects."""

    user = "root"
    password = "root"
    is_connected = True

    def __init__(self, output: str, exit_code: int = 0):
        self.output = output
        self.exit_code = exit_code
        self.uploaded: list[tuple] = []
        self.closed = False

    async def connect(self):
        return None

    async def upload_bytes(self, data: bytes, remote_path: str, mode: int = 0o644):
        self.uploaded.append((data, remote_path, mode))

    async def exec_command(self, cmd: str, timeout: float = 30.0):
        return self.exit_code, self.output

    def close(self):
        self.closed = True


def _make_runtime_binary(tmp_path) -> str:
    """Drop a fake `dcentrald` runtime binary on disk and return its path."""
    binary = tmp_path / "dcentrald"
    binary.write_bytes(b"runtime-binary")
    return str(binary)


# ---------------------------------------------------------------------------
# Detector unit tests — preflight.detect_board_target must disambiguate
# am2 sub-variants WITHOUT regressing the existing am2-s17 case.
# ---------------------------------------------------------------------------


def test_detect_board_target_for_s19pro_am2_zynq():
    """S19 Pro Zynq am2 BM1398 → `am2-s19pro`."""
    state = MinerState(
        arch="armv7l",
        soc="zynq",
        model="Antminer S19 Pro",
        hwid="am2-s19pro",
        uio_count=19,
    )
    assert detect_board_family(state) == "am2"
    assert detect_board_target(state) == "am2-s19pro"


def test_detect_board_target_for_s19jpro_am2_zynq():
    """S19j Pro Zynq am2 BM1362 → `am2-s19jpro-zynq`."""
    state = MinerState(
        arch="armv7l",
        soc="zynq",
        model="Antminer S19j Pro",
        hwid="am2",
        uio_count=19,
    )
    assert detect_board_family(state) == "am2"
    assert detect_board_target(state) == "am2-s19jpro-zynq"


def test_detect_board_target_s19j_checked_before_s19():
    """The S19j check must fire BEFORE the S19 Pro check so a unit
    reporting "Antminer S19j Pro" is NOT mis-routed to am2-s19pro.
    """
    state = MinerState(
        arch="armv7l",
        soc="zynq",
        # Has both s19j and s19 substrings; s19j must win.
        model="Antminer S19j Pro",
        hwid="am2",
        uio_count=19,
    )
    assert detect_board_target(state) == "am2-s19jpro-zynq"


def test_detect_board_target_existing_am2_s17_unchanged():
    """The existing am2-s17 detector must still resolve to am2-s17."""
    state = MinerState(
        arch="armv7l",
        soc="zynq",
        model="Antminer S17",
        hwid="am2-s17",
        uio_count=19,
    )
    assert detect_board_family(state) == "am2"
    assert detect_board_target(state) == "am2-s17"


def test_detect_board_target_am2_unknown_fallback_intact():
    """An am2 board with no recognisable model/hwid still falls back to
    `unknown` — the new branches catch S19 Pro / S19j before the
    catch-all but do not consume every am2 input.
    """
    state = MinerState(
        arch="armv7l",
        soc="zynq",
        model="",
        hwid="am2",
        uio_count=19,
    )
    # Family is am2 but no recognisable sub-variant signal.
    assert detect_board_family(state) == "am2"
    assert detect_board_target(state) == "unknown"


# ---------------------------------------------------------------------------
# BraiinsOS bosminer-model resolution (2026-05-16)
#
# ROOT CAUSE pinned here: a BraiinsOS S19j Pro Zynq (am2) does NOT
# populate /config/CONF_MINER_TYPE, so GATHER_STATE leaves `state.model`
# empty. With empty model AND empty hwid the classifier fell through to
# the generic `uio_count <= 16` Zynq heuristic and mis-bucketed the live
# lab unit unit as `am1`/`unknown` (package targets am2-s19j → BLOCKER).
# BraiinsOS DOES expose an authoritative model via `bosminer model -d`
# (`bosminer_detected_model`) + /etc/bosminer.toml (`bosminer_toml_model`),
# both already captured by GATHER_STATE. The classifiers now resolve the
# model from those when CONF_MINER_TYPE is empty — additive (state.model
# still wins first), so every CONF_MINER_TYPE target is unaffected.
# ---------------------------------------------------------------------------


def test_braiinsos_s19jpro_resolves_am2_via_bosminer_detected_model():
    """Live lab unit shape: BraiinsOS S19j Pro Zynq, empty CONF_MINER_TYPE,
    `bosminer model -d` → 'Antminer S19J Pro'. Must classify am2 /
    am2-s19jpro-zynq (NOT the old am1/unknown mis-bucket)."""
    state = MinerState(
        arch="armv7l",
        soc="0x3",            # Zynq SoC id, as live lab unit reports
        model="",             # BraiinsOS does not write CONF_MINER_TYPE
        hwid="",
        uio_count=12,         # would hit the am1 `uio<=16` heuristic
        firmware_type="braiinsos",
        bosminer_detected_model="Antminer S19J Pro",
        bosminer_toml_model="Antminer S19J Pro",
    )
    assert detect_board_family(state) == "am2"
    assert detect_board_target(state) == "am2-s19jpro-zynq"


def test_bosminer_toml_model_used_when_detected_model_absent():
    """Resolution falls through to bosminer_toml_model when the live
    `bosminer model -d` probe produced nothing (older bosminer)."""
    state = MinerState(
        arch="armv7l",
        soc="0x3",
        model="",
        hwid="",
        uio_count=12,
        firmware_type="braiinsos",
        bosminer_detected_model="",
        bosminer_toml_model="Antminer S19j Pro",
    )
    assert detect_board_family(state) == "am2"
    assert detect_board_target(state) == "am2-s19jpro-zynq"


def test_conf_miner_type_still_wins_over_bosminer_hint_additive():
    """ADDITIVE GUARANTEE: an explicit /config/CONF_MINER_TYPE must STILL
    take precedence over the bosminer hint, so every target that already
    classified off state.model is byte-for-byte unaffected."""
    state = MinerState(
        arch="armv7l",
        soc="zynq",
        model="Antminer S17",          # explicit CONF_MINER_TYPE
        hwid="am2-s17",
        uio_count=19,
        bosminer_detected_model="Antminer S19j Pro",  # must NOT override
    )
    assert detect_board_family(state) == "am2"
    assert detect_board_target(state) == "am2-s17"


def test_no_bosminer_hint_keeps_zynq_generation_unresolved():
    """A UIO count proves Zynq, not AM1 versus AM2.

    A live AM2 S19j Pro has reported 12 UIO devices, so the former
    ``uio<=16 => am1`` fallback could select the wrong storage writer when
    model/HWID evidence was absent. Keep the generation unresolved.
    """
    state = MinerState(
        arch="armv7l",
        soc="zynq",
        model="",
        hwid="",
        uio_count=12,
        bosminer_detected_model="",
        bosminer_toml_model="",
    )
    assert detect_board_family(state) == "zynq-unknown"


def test_s19j_model_without_controller_evidence_never_implies_am2():
    """S19j Pro exists with Xilinx, BB, Amlogic, and CV controllers."""
    state = MinerState(
        arch="",
        soc="",
        model="Antminer S19j Pro",
        hwid="",
        uio_count=0,
    )

    assert detect_board_family(state) == "unknown"
    assert detect_board_target(state) == "unknown"


def test_am1_s9_siblings_keep_exact_targets_instead_of_inheriting_s9_writer():
    expected = {
        "Antminer S9i": "am1-s9i",
        "Antminer S9j": "am1-s9j",
        "Antminer S9k": "am1-s9k",
        "Antminer S9D": "am1-s9d",
        "Antminer T9+": "am1-t9plus",
    }
    for model, target in expected.items():
        state = MinerState(
            arch="armv7l",
            soc="0x2",
            model=model,
            hwid="",
            uio_count=0,
        )
        assert detect_board_family(state) == "am1"
        assert detect_board_target(state) == target


# ---------------------------------------------------------------------------
# Canonicalization unit tests — _canonical_board_target must round-trip the
# new canonical strings AND map raw inputs forward.
# ---------------------------------------------------------------------------


def test_canonical_board_target_am2_s19pro_round_trip():
    """`am2-s19pro` is canonical-already and must round-trip cleanly."""
    assert _canonical_board_target("am2-s19pro") == "am2-s19pro"
    # Raw "s19pro" forward-compat.
    assert _canonical_board_target("s19pro") == "am2-s19pro"


def test_canonical_board_target_am2_s19jpro_zynq_round_trip():
    """`am2-s19jpro-zynq` is canonical and aliases are forward-compat."""
    assert _canonical_board_target("am2-s19jpro-zynq") == "am2-s19jpro-zynq"
    # Forward-compat aliases.
    assert _canonical_board_target("am2-s19jpro") == "am2-s19jpro-zynq"
    assert _canonical_board_target("s19jpro-zynq") == "am2-s19jpro-zynq"
    assert _canonical_board_target("s19j-zynq") == "am2-s19jpro-zynq"


def test_canonical_board_target_does_not_collide_with_amlogic_or_am3_bb():
    """The new am2 Zynq targets must not collide with the Amlogic (am3-aml)
    or BeagleBone (am3-bb) S19j Pro targets.
    """
    # am3-bb is its own canonicalization branch (W12-A).
    assert _canonical_board_target("am3-bb-s19jpro") == "am3-bb-s19jpro"
    assert _canonical_board_target("am3-bb") == "am3-bb"
    # Amlogic S19j (without the -zynq suffix and not matched by am2 branch).
    assert _canonical_board_target("amlogic-s19j") == "amlogic-s19j"
    # And the existing am2-s17 must still canonicalize.
    assert _canonical_board_target("am2-s17") == "am2-s17"


def test_canonical_board_family_for_am2_sub_variants():
    """All am2 sub-variants must share the `am2` board_family — only
    the board_target differs.
    """
    assert _canonical_board_family("am2") == "am2"
    # The full canonical board_target string still maps to the family
    # via the `startswith("am2")` branch.
    assert _canonical_board_family("am2-s19pro") == "am2"
    assert _canonical_board_family("am2-s19jpro-zynq") == "am2"
    assert _canonical_board_family("am2-s17") == "am2"


# ---------------------------------------------------------------------------
# Planner integration tests — create_install_plan must resolve runtime-only
# for am2 S19 Pro Zynq AND am2 S19j Pro Zynq when a runtime binary is
# present. These are the tests cited as "proof" by the new
# InstallSupportFact rows.
# ---------------------------------------------------------------------------


def test_create_install_plan_runtime_only_for_am2_s19pro_when_runtime_binary_present(
    monkeypatch, tmp_path
):
    """S19 Pro Zynq am2 + --runtime-binary → planner runtime-only."""

    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _FakeSSHSession(
            _make_gather_output(
                firmware_type="braiinsos",
                model="Antminer S19 Pro",
                hwid="am2-s19pro",
                uio_count=19,
            )
        )

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)

    plan = asyncio.run(
        create_install_plan(
            Miner(ip="192.168.1.99"),
            package=None,
            runtime_binary_path=_make_runtime_binary(tmp_path),
        )
    )

    assert plan.board_family == "am2"
    assert plan.board_target == "am2-s19pro"
    assert plan.route_id == "braiinsos-am2-s19pro-runtime"
    assert plan.planner_outcome == "runtime-only"
    assert plan.planner_reason == (
        "Runtime validation can be run now. Persistent flash is a "
        "separate guarded lab route that requires restore-verified "
        "evidence and --accept-am2-persistent-lab --i-have-recovery."
    )
    assert plan.required_capabilities == ["auth-ssh", "runtime-install"]
    assert "auth-ssh" in plan.available_capabilities
    assert "runtime-install" in plan.available_capabilities
    assert plan.missing_capabilities == []


def test_am2_s19jpro_zynq_runtime_recovery_uses_xil_quiet_handoff():
    plan = InstallPlan(
        miner=Miner(ip="203.0.113.109"),
        method=None,
        source_firmware="braiinsos",
        board_family="am2",
        board_target="am2-s19jpro-zynq",
    )

    recovery = _runtime_service_recovery_plan(plan)

    assert recovery.label == "XIL quiet bosminer handoff"
    assert "xil_prepare_dcentos_quiet.sh" in recovery.stop_cmd
    assert "kill -9" not in recovery.stop_cmd
    assert "killall" not in recovery.stop_cmd
    assert recovery.restart_cmd.startswith("/tmp/xil_quiet_stop.sh")


def test_create_install_plan_runtime_only_for_am2_s19jpro_zynq_when_runtime_binary_present(
    monkeypatch, tmp_path
):
    """S19j Pro Zynq am2 + --runtime-binary → planner runtime-only.

    Critically asserts the resolved target is `am2-s19jpro-zynq` (NOT
    `amlogic-s19j` or `am3-bb-s19jpro`). Three distinct S19j Pro
    targets exist; the am2 family gate alone disambiguates them.
    """

    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _FakeSSHSession(
            _make_gather_output(
                firmware_type="braiinsos",
                model="Antminer S19j Pro",
                # Zynq-am2 distinguishing signal: HWID contains "am2"
                # and uio_count >= 19. detect_board_family() then
                # returns "am2", and the new detector branch maps this
                # to am2-s19jpro-zynq (not amlogic-s19j).
                hwid="am2",
                uio_count=19,
            )
        )

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)

    plan = asyncio.run(
        create_install_plan(
            Miner(ip="192.168.1.99"),
            package=None,
            runtime_binary_path=_make_runtime_binary(tmp_path),
        )
    )

    assert plan.board_family == "am2"
    assert plan.board_target == "am2-s19jpro-zynq"
    # MUST NOT be the Amlogic S19j route — that would pick up
    # vnish-amlogic-s19j-evidence-gap or ship the Amlogic planner state.
    assert plan.board_target != "amlogic-s19j"
    assert plan.board_target != "am3-bb-s19jpro"
    assert plan.route_id == "braiinsos-am2-s19jpro-zynq-runtime"
    assert plan.planner_outcome == "runtime-only"
    assert "quiet handoff" in plan.planner_reason
    assert "Persistent flash is a separate guarded lab route" in plan.planner_reason
    assert plan.runtime_args == ["--s19j-hybrid"]
    assert plan.required_capabilities == ["auth-ssh", "runtime-install"]
    assert "auth-ssh" in plan.available_capabilities
    assert "runtime-install" in plan.available_capabilities
    assert plan.missing_capabilities == []


def test_create_install_plan_runtime_only_for_am2_s19jpro_zynq_dcentos_source_when_runtime_binary_present(
    monkeypatch, tmp_path
):
    """DCENT_OS-source S19j Pro Zynq am2 + --runtime-binary → runtime-only.

    XIL lab unit production-readiness sibling of the braiinsos runtime test
    directly above. The lab unit unit was persistently flashed with
    DCENT_OS, so its `firmware_type` is now "dcentos" (NOT "braiinsos").
    This proves the dcentos-source sibling fact
    (`dcentos-am2-s19jpro-zynq-runtime`) makes the SAFE, NON-destructive
    (stage-to-/tmp, NO NAND write) runtime validation of a candidate
    `dcentrald` reachable on an already-DCENT_OS am2 unit. The dcentos
    source firmware is the ONLY difference vs the braiinsos route: same
    runtime_args (`--s19j-hybrid`), same XIL quiet-handoff planner_reason
    substrings, same required_capabilities. Persistent install stays
    blocked behind the unchanged restore-verified +
    --accept-am2-persistent-lab --i-have-recovery gate.
    """

    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _FakeSSHSession(
            _make_gather_output(
                firmware_type="dcentos",
                model="Antminer S19j Pro",
                # Same Zynq-am2 distinguishing signal as the braiinsos
                # test: HWID contains "am2" and uio_count >= 19, so
                # detect_board_target() resolves am2-s19jpro-zynq. The
                # detector is firmware-agnostic; only the source fact
                # gating differs by firmware_type.
                hwid="am2",
                uio_count=19,
            )
        )

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)

    plan = asyncio.run(
        create_install_plan(
            Miner(ip="192.168.1.99"),
            package=None,
            runtime_binary_path=_make_runtime_binary(tmp_path),
        )
    )

    assert plan.board_family == "am2"
    assert plan.board_target == "am2-s19jpro-zynq"
    # MUST NOT be the Amlogic S19j route nor the BB route.
    assert plan.board_target != "amlogic-s19j"
    assert plan.board_target != "am3-bb-s19jpro"
    # The dcentos-source sibling route — NOT the braiinsos one.
    assert plan.route_id == "dcentos-am2-s19jpro-zynq-runtime"
    assert plan.route_id != "braiinsos-am2-s19jpro-zynq-runtime"
    assert plan.planner_outcome == "runtime-only"
    # Same XIL quiet-handoff contract text as the braiinsos route
    # (`_is_xil_quiet_runtime` is keyed on board_target, firmware-agnostic).
    assert "quiet handoff" in plan.planner_reason
    assert "Persistent flash is a separate guarded lab route" in plan.planner_reason
    assert plan.runtime_args == ["--s19j-hybrid"]
    assert plan.required_capabilities == ["auth-ssh", "runtime-install"]
    assert "auth-ssh" in plan.available_capabilities
    assert "runtime-install" in plan.available_capabilities
    assert plan.missing_capabilities == []
    # Runtime-only is NON-destructive: no persistent flash method committed.
    assert plan.method is None
    assert plan.execution_mode == "runtime_only"


# ---------------------------------------------------------------------------
# Q1.4E (2026-05-15) — am2 S19j Pro Zynq persistent-lab route tests.
#
# DevOps Q1 finding 4E adds a NEW `braiinsos-am2-s19jpro-zynq-persistent-lab`
# InstallSupportFact modeled after the AM3-BB rootfs-window pattern. The
# fact must NOT win against the existing runtime-only fact unless ALL of
# these gates are satisfied at planning time:
#
#   1. `--accept-am2-persistent-lab --i-have-recovery` flag (→ accept_am2_persistent_beta=True
#      kwarg on `create_install_plan`).
#   2. `artifact_state == "restore_verified"` for this exact unit.
#   3. `root-ssh` in plan.available_capabilities.
#   4. serial/SD recovery is staged (`am2_recovery_staged=True`).
#
# These tests pin those historical gates and the stronger runtime-closure
# boundary: even all historical gates cannot bind a first-install method.
# ---------------------------------------------------------------------------


def _persistent_lab_plan_skeleton(artifact_state="none", root_ssh=False, accepted=False):
    """Build an InstallPlan in the post-planner state used by
    `_matched_install_support_fact`. Bypasses the SSH/gather path."""
    plan = InstallPlan(
        miner=Miner(ip="203.0.113.109"),
        method=None,
        source_firmware="braiinsos",
        board_family="am2",
        board_target="am2-s19jpro-zynq",
    )
    plan.am2_persistent_beta_accepted = accepted
    plan.am2_recovery_staged = accepted
    plan.artifact_state = artifact_state
    plan.available_capabilities = ["auth-ssh"]
    if root_ssh:
        plan.available_capabilities.append("root-ssh")
    return plan


def test_persistent_lab_route_fact_is_registered():
    """The candidate stays discoverable without claiming executability."""
    facts = installer.iter_install_support_facts()
    route_ids = [f.route_id for f in facts]
    assert "braiinsos-am2-s19jpro-zynq-persistent-lab" in route_ids
    fact = next(f for f in facts if f.route_id == "braiinsos-am2-s19jpro-zynq-persistent-lab")
    assert fact.planner_outcome == "evidence-gap"
    assert fact.install_method == ""
    assert "root-ssh" in fact.required_capabilities
    assert "restore-verified" in fact.required_capabilities
    assert "recovery-staged" in fact.required_capabilities
    assert (
        installer.AM2_VENDOR_FIRST_INSTALL_CAPSULE_CAPABILITY
        in fact.required_capabilities
    )
    assert fact.proof_scope == "exact_target_lab_only"


def test_typed_policy_blocks_am2_vendor_supported_promotion_but_keeps_evidence_gap():
    common = {
        "board_family": "am2",
        "board_target": "am2-s19jpro-zynq",
        "route_id": "test-am2-route",
        "install_method": "target_sysupgrade",
    }
    vendor_supported = installer.InstallSupportFact(
        source_firmware="braiinsos",
        planner_outcome="supported",
        **common,
    )
    vendor_evidence_gap = installer.InstallSupportFact(
        source_firmware="braiinsos",
        planner_outcome="evidence-gap",
        **common,
    )
    dcentos_self_update = installer.InstallSupportFact(
        source_firmware="dcentos",
        planner_outcome="supported",
        **common,
    )

    assert not installer._install_fact_allowed_by_enablement(vendor_supported)
    assert installer._install_fact_allowed_by_enablement(vendor_evidence_gap)
    assert installer._install_fact_allowed_by_enablement(dcentos_self_update)


# ---------------------------------------------------------------------------
# 2026-08-02 — the absent-policy branch fails CLOSED.
#
# It used to read `if policy is None: return fact.board_family != "cv1835"`,
# i.e. every board family absent from the generated enablement matrix was
# treated as install-AUTHORIZED, with one hardcoded exception. These tests pin
# the replacement: an unregistered board has no authorization and must never
# inherit one by default.
# ---------------------------------------------------------------------------


def _unregistered_fact(**overrides) -> "installer.InstallSupportFact":
    base = {
        "source_firmware": "braiinsos",
        "board_family": "am2",
        # No such row exists in the generated matrix — verified by the
        # `policy_for(...) is None` assertion in each test below.
        "board_target": "am2-s99nonexistent",
        "route_id": "test-unregistered-route",
        "planner_outcome": "supported",
        "install_method": "target_sysupgrade",
    }
    base.update(overrides)
    return installer.InstallSupportFact(**base)


def test_absent_policy_denies_an_executable_install_claim() -> None:
    """An unregistered board_target cannot authorize a writer.

    This is the inverted form of the old fail-open default. `target_sysupgrade`
    names a real writer, the target has no `BoardDesc` row, so there is no
    typed statement that installing onto it is permitted — and "no statement"
    is not "permitted".
    """
    fact = _unregistered_fact()
    assert policy_for(fact.board_target) is None, "test premise: target is unregistered"
    assert not installer._install_fact_allowed_by_enablement(fact)


@pytest.mark.parametrize(
    "board_target",
    [
        "am1-s99nonexistent",
        "am2-s99nonexistent",
        "am3-s99nonexistent",
        "bcb100-s99nonexistent",
        "cv1835-s99nonexistent",
    ],
)
def test_absent_policy_denies_writers_across_every_governed_namespace(
    board_target: str,
) -> None:
    """The deny is not bcb100-specific and not cv1835-specific.

    Every DCENT_OS control-board target namespace the matrix enumerates is
    covered, derived from the matrix rather than from a hand-maintained list.
    """
    family = board_target.split("-", 1)[0]
    fact = _unregistered_fact(board_target=board_target, board_family=family)
    assert policy_for(board_target) is None
    assert not installer._install_fact_allowed_by_enablement(fact)


def test_absent_policy_keeps_only_pure_signposts() -> None:
    """An unknown Antminer identity may not gain target-contact authority."""
    signpost = _unregistered_fact(
        install_method="", planner_outcome="evidence-gap"
    )
    runtime = _unregistered_fact(
        install_method="runtime", planner_outcome="runtime-only"
    )
    assert installer._install_fact_allowed_by_enablement(signpost)
    assert not installer._install_fact_allowed_by_enablement(runtime)


def test_absent_policy_denies_every_cv1835_fact_including_signposts() -> None:
    """CV1835's family-level refusal is retained on purpose.

    It is NOT made redundant by the namespace deny above: the canonicaliser
    emits seven `cv1835-*` sub-SKUs and only `cv1835-s19jpro` has a registered
    row, so six of the seven have no typed policy at all. A CV1835 signpost
    must not get in on the strength of the matrix's silence.
    """
    for install_method, planner_outcome in (
        ("", "evidence-gap"),
        ("runtime", "runtime-only"),
        ("target_sysupgrade", "supported"),
    ):
        fact = _unregistered_fact(
            board_family="cv1835",
            board_target="cv1835-s19i",
            install_method=install_method,
            planner_outcome=planner_outcome,
        )
        assert policy_for("cv1835-s19i") is None
        assert not installer._install_fact_allowed_by_enablement(fact), install_method


def test_am1_s9_stock_nand_resolves_to_the_registered_am1_s9_policy() -> None:
    """`am1-s9-stock-nand` is the same AM1/S9 Zynq board as `am1-s9`.

    Before the fail-closed flip this pseudo-target had no policy and its
    `vnish-am1-s9-stock_phase1` writer was admitted by the fail-OPEN default.
    It is now resolved to the registered `am1-s9` row, so the route is governed
    by a real typed policy instead of by the matrix's silence — and it would
    lose its lane if that row were ever denied. Without this the fail-closed
    flip would have silently retired a shipping S9 install route.
    """
    assert installer._POLICY_TARGET_ALIASES["am1-s9-stock-nand"] == "am1-s9"
    assert policy_for("am1-s9-stock-nand") is None
    assert policy_for("am1-s9") is not None
    route_ids = {f.route_id for f in installer.iter_install_support_facts()}
    assert "vnish-am1-s9-stock_phase1" in route_ids


def test_create_install_plan_am2_s19jpro_zynq_persistent_lab_requires_all_gates():
    """Without the accept flag, the matched fact stays runtime-only even
    when artifact_state is restore_verified and root SSH is present."""
    plan = _persistent_lab_plan_skeleton(
        artifact_state="restore_verified",
        root_ssh=True,
        accepted=False,
    )
    fact = installer._matched_install_support_fact(plan)
    assert fact is not None
    # Without --accept-am2-persistent-lab --i-have-recovery, the persistent-lab fact must NOT win.
    assert fact.route_id == "braiinsos-am2-s19jpro-zynq-runtime"


def test_am2_operator_actions_emit_only_canonical_persistent_lab_vocabulary():
    facts = [
        fact
        for fact in installer.iter_install_support_facts()
        if fact.board_family == "am2"
    ]
    assert facts
    assert all(
        "--accept-am2-persistent-beta" not in fact.local_inputs
        for fact in facts
    )
    assert any(
        "--accept-am2-persistent-lab" in fact.local_inputs
        for fact in facts
    )

    plan = InstallPlan(
        miner=Miner(ip="203.0.113.109"),
        method=None,
        source_firmware="dcentos",
        board_family="am2",
        board_target="am2-s19jpro-zynq",
        artifact_dir="artifacts/am2",
        available_capabilities=["auth-ssh"],
        guarded_action_command=(
            "dcent install 203.0.113.109 -f <signed-sysupgrade.tar> "
            "--artifact-dir artifacts/am2 --accept-am2-persistent-lab "
            "--i-have-recovery --yes"
        ),
    )
    action = plan.persistent_action
    assert "--accept-am2-persistent-lab" in action.argv
    assert "--accept-am2-persistent-beta" not in action.argv

    _, guidance, command = installer._guarded_action(plan)
    assert "persistent lab" in guidance.lower()
    assert "prepare-am2-persistent-lab" in command
    assert "persistent-beta" not in command


def test_persistent_lab_route_requires_restore_verified_artifact():
    """With the accept flag but no restore_verified evidence, the route stays
    runtime-only — operator opt-in alone does not bypass the artifact gate."""
    plan = _persistent_lab_plan_skeleton(
        artifact_state="none",
        root_ssh=True,
        accepted=True,
    )
    fact = installer._matched_install_support_fact(plan)
    assert fact is not None
    assert fact.route_id == "braiinsos-am2-s19jpro-zynq-runtime"


def test_persistent_lab_route_requires_root_ssh():
    """With the accept flag and restore_verified evidence but no root SSH,
    the route stays runtime-only."""
    plan = _persistent_lab_plan_skeleton(
        artifact_state="restore_verified",
        root_ssh=False,
        accepted=True,
    )
    fact = installer._matched_install_support_fact(plan)
    assert fact is not None
    assert fact.route_id == "braiinsos-am2-s19jpro-zynq-runtime"


def test_persistent_lab_route_requires_recovery_staged():
    plan = _persistent_lab_plan_skeleton(
        artifact_state="restore_verified",
        root_ssh=True,
        accepted=True,
    )
    plan.am2_recovery_staged = False
    fact = installer._matched_install_support_fact(plan)
    assert fact is not None
    assert fact.route_id == "braiinsos-am2-s19jpro-zynq-runtime"


def test_braiinsos_am2_first_install_remains_evidence_gap_with_all_historical_gates():
    """Historical gates select the candidate but cannot promote it."""
    plan = _persistent_lab_plan_skeleton(
        artifact_state="restore_verified",
        root_ssh=True,
        accepted=True,
    )
    fact = installer._matched_install_support_fact(plan)
    assert fact is not None
    assert fact.route_id == "braiinsos-am2-s19jpro-zynq-persistent-lab"
    assert fact.planner_outcome == "evidence-gap"
    assert fact.install_method == ""


def test_create_install_plan_accept_am2_persistent_beta_kwarg_flows_through(
    monkeypatch, tmp_path
):
    """Plumbing test: `accept_am2_persistent_beta=True` reaches the plan and
    is reflected in `plan.am2_persistent_beta_accepted`."""

    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _FakeSSHSession(
            _make_gather_output(
                firmware_type="braiinsos",
                model="Antminer S19j Pro",
                hwid="am2",
                uio_count=19,
            )
        )

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="203.0.113.109"),
            package=None,
            runtime_binary_path=_make_runtime_binary(tmp_path),
            accept_am2_persistent_beta=True,
            am2_recovery_staged=True,
        )
    )
    assert plan.am2_persistent_beta_accepted is True
    # Without artifact_state=restore_verified and root_ssh, the planner
    # still routes runtime-only — gate is opt-in, not opt-out.
    assert plan.board_target == "am2-s19jpro-zynq"


# ---------------------------------------------------------------------------
# Phase 4 (2026-06-07) — am2 Zynq LuxOS / VNish persistent-lab EVIDENCE-GAP
# routes. Only DCENT_OS-source self-update is executable. Similar vendor UBI
# layouts do not prove runtime closure or persistent-state migration. These
# tests pin that the four vendor facts are:
#   * registered + observable (truthful classifier output)
#   * `planner_outcome="evidence-gap"` (NOT "supported")
#   * carrying no install method and the same missing capsule capability
# And that a live luxos/vnish am2 install plan is FAIL-CLOSED: evidence-gap
# with NO flash method committed, never auto-executed.
# ---------------------------------------------------------------------------


_VENDOR_AM2_FIRST_INSTALL_CAPS = (
    "auth-ssh",
    "root-ssh",
    "backup",
    "restore-verified",
    "recovery-staged",
    "target-sysupgrade-first-install-capsule",
    "persistent-install",
)


def _fact_by_route_id(route_id: str):
    facts = installer.iter_install_support_facts()
    return next((f for f in facts if f.route_id == route_id), None)


def test_luxos_am2_s19jpro_zynq_persistent_lab_route_registered():
    fact = _fact_by_route_id("luxos-am2-s19jpro-zynq-persistent-lab")
    assert fact is not None
    assert fact.source_firmware == "luxos"
    assert fact.board_family == "am2"
    assert fact.board_target == "am2-s19jpro-zynq"
    # EVIDENCE-GAP — not "supported": the route is observable but the
    # planner never commits a flash method off it.
    assert fact.planner_outcome == "evidence-gap"
    assert fact.install_method == ""
    assert fact.required_capabilities == _VENDOR_AM2_FIRST_INSTALL_CAPS
    assert fact.proof_scope == "exact_target_lab_only"


def test_luxos_am2_s19pro_zynq_persistent_lab_route_registered():
    fact = _fact_by_route_id("luxos-am2-s19pro-zynq-persistent-lab")
    assert fact is not None
    assert fact.source_firmware == "luxos"
    assert fact.board_family == "am2"
    assert fact.board_target == "am2-s19pro"
    assert fact.planner_outcome == "evidence-gap"
    assert fact.install_method == ""
    assert fact.required_capabilities == _VENDOR_AM2_FIRST_INSTALL_CAPS
    assert fact.proof_scope == "exact_target_lab_only"


def test_vnish_am2_s19jpro_zynq_persistent_lab_route_registered():
    fact = _fact_by_route_id("vnish-am2-s19jpro-zynq-persistent-lab")
    assert fact is not None
    assert fact.source_firmware == "vnish"
    assert fact.board_family == "am2"
    assert fact.board_target == "am2-s19jpro-zynq"
    assert fact.planner_outcome == "evidence-gap"
    assert fact.install_method == ""
    assert fact.required_capabilities == _VENDOR_AM2_FIRST_INSTALL_CAPS
    assert fact.proof_scope == "exact_target_lab_only"


def test_vnish_am2_s19pro_zynq_persistent_lab_route_registered():
    fact = _fact_by_route_id("vnish-am2-s19pro-zynq-persistent-lab")
    assert fact is not None
    assert fact.source_firmware == "vnish"
    assert fact.board_family == "am2"
    assert fact.board_target == "am2-s19pro"
    assert fact.planner_outcome == "evidence-gap"
    assert fact.install_method == ""
    assert fact.required_capabilities == _VENDOR_AM2_FIRST_INSTALL_CAPS
    assert fact.proof_scope == "exact_target_lab_only"


def test_phase4_luxos_vnish_am2_routes_share_vendor_capsule_boundary():
    """All vendor first-install candidates share one non-executable contract."""
    braiinsos = _fact_by_route_id("braiinsos-am2-s19jpro-zynq-persistent-lab")
    assert braiinsos is not None
    for route_id in (
        "luxos-am2-s19jpro-zynq-persistent-lab",
        "luxos-am2-s19pro-zynq-persistent-lab",
        "vnish-am2-s19jpro-zynq-persistent-lab",
        "vnish-am2-s19pro-zynq-persistent-lab",
    ):
        fact = _fact_by_route_id(route_id)
        assert fact is not None, route_id
        # Same typed missing closure and no inferred writer binding.
        assert fact.install_method == braiinsos.install_method, route_id
        assert fact.required_capabilities == braiinsos.required_capabilities, route_id
        assert fact.transports == braiinsos.transports, route_id
        assert fact.local_inputs == braiinsos.local_inputs, route_id
        assert fact.proof_scope == braiinsos.proof_scope, route_id
        assert fact.planner_outcome == "evidence-gap", route_id
        assert braiinsos.planner_outcome == "evidence-gap"


def test_no_stock_am2_persistent_install_route_registered():
    """Stock-am2 stays architecturally BLOCKED — NO stock-source am2 Zynq
    persistent/install route may be registered (a stock XIL S19j Pro is
    single-slot 3-partition and must revert to BraiinsOS first).
    """
    facts = installer.iter_install_support_facts()
    stock_am2_install_routes = [
        f
        for f in facts
        if f.source_firmware == "stock"
        and f.board_family == "am2"
        and f.install_method  # an actual install method (not "" evidence-gap)
    ]
    assert [f.route_id for f in stock_am2_install_routes] == [
        "stock-am2-s19pro-zynq-stock8_first_install"
    ]


def _evidence_gap_plan_for(firmware_type: str):
    """Run create_install_plan against a clean am2 S19j Pro Zynq unit on the
    given source firmware (no --firmware, no --runtime-binary)."""

    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _FakeSSHSession(
            _make_gather_output(
                firmware_type=firmware_type,
                model="Antminer S19j Pro",
                hwid="am2",
                uio_count=19,
            )
        )

    import dcent_toolbox.core.installer as _inst

    plan = None

    def _run(monkeypatch):
        monkeypatch.setattr(_inst, "_check_ssh_port", _ssh_open)
        monkeypatch.setattr(_inst, "_try_ssh_connect", _session)
        return asyncio.run(
            create_install_plan(Miner(ip="192.168.1.99"), package=None)
        )

    return _run


def test_create_install_plan_luxos_am2_s19jpro_zynq_is_evidence_gap_no_flash(
    monkeypatch,
):
    """FAIL-CLOSED: a live LuxOS am2 S19j Pro Zynq install plan resolves to
    the new evidence-gap route with NO flash method committed — the planner
    never auto-runs it; live install stays operator-gated."""
    plan = _evidence_gap_plan_for("luxos")(monkeypatch)

    assert plan.board_family == "am2"
    assert plan.board_target == "am2-s19jpro-zynq"
    assert plan.source_firmware == "luxos"
    assert plan.route_id == "luxos-am2-s19jpro-zynq-persistent-lab"
    assert plan.planner_outcome == "evidence-gap"
    # The whole point: NO install method is committed for an evidence-gap
    # route. Nothing live can run off it.
    assert plan.method is None


def test_create_install_plan_vnish_am2_s19jpro_zynq_is_evidence_gap_no_flash(
    monkeypatch,
):
    """FAIL-CLOSED: a live VNish am2 S19j Pro Zynq install plan resolves to
    the new evidence-gap route with NO flash method committed (distinct from
    the VNish-on-Amlogic SD recovery route — this is the Zynq dual-slot
    path)."""
    plan = _evidence_gap_plan_for("vnish")(monkeypatch)

    assert plan.board_family == "am2"
    assert plan.board_target == "am2-s19jpro-zynq"
    assert plan.source_firmware == "vnish"
    assert plan.route_id == "vnish-am2-s19jpro-zynq-persistent-lab"
    assert plan.planner_outcome == "evidence-gap"
    assert plan.method is None


# ---------------------------------------------------------------------------
# C1 F1 (2026-09-15) — executor-side carve-out for the two DESIGNED
# am2-s19pro non-first-install routes.
#
# execute_install / resume_install re-run first_install_write_block, which
# previously had only the S19k Track1 carve-out — so both designed routes
# planned green (runtime-only / TARGET_SYSUPGRADE) and then died at
# execution on the stock-first-install SKU heuristic. These tests pin the
# executor carve-out: the designed shapes get PAST the SKU refusal (and are
# immediately re-caught by strictly stronger executor gates), while every
# shape that drops one designed-route condition keeps the refusal.
# ---------------------------------------------------------------------------

_SKU_REFUSAL = "refuses stock first-install"


def _s19pro_sku_first_install() -> dict:
    # The planner-stamped shape that makes first_install_write_block refuse
    # for SKU_S19_PRO (sku_class in _STOCK_FIRST_INSTALL_BLOCK_SKUS).
    return {"status": "refused", "sku_class": "s19-pro"}


def _runtime_lane_plan(tmp_path) -> InstallPlan:
    binary = tmp_path / "dcentrald"
    binary.write_bytes(b"\x7fELF" + b"\x00" * 32)
    return InstallPlan(
        miner=Miner(ip="203.0.113.129", model="Antminer S19 Pro"),
        method=None,
        source_firmware="braiinsos",
        board_family="am2",
        board_target="am2-s19pro",
        execution_mode="runtime_only",
        planner_outcome="runtime-only",
        route_id="braiinsos-am2-s19pro-runtime",
        first_install=_s19pro_sku_first_install(),
        runtime_binary_path=str(binary),
        available_capabilities=["auth-ssh", "runtime-install"],
    )


def _persistent_lab_plan(*, source: str = "dcentos") -> InstallPlan:
    miner = Miner(ip="203.0.113.129", model="Antminer S19 Pro")
    miner.firmware = FirmwareType.DCENTOS
    miner.platform.board_family = "am2"
    miner.platform.board_target = "am2-s19pro"
    return InstallPlan(
        miner=miner,
        method=InstallMethod.TARGET_SYSUPGRADE,
        source_firmware=source,
        board_family="am2",
        board_target="am2-s19pro",
        planner_outcome="supported",
        route_id="dcentos-am2-s19pro-zynq-persistent-lab",
        artifact_state="restore_verified",
        active_slot="1",
        ubi_mtd_num="7",
        package_archive_sha256="ab" * 32,
        am2_persistent_beta_accepted=True,
        am2_recovery_staged=True,
        first_install=_s19pro_sku_first_install(),
        available_capabilities=[
            "auth-ssh",
            "root-ssh",
            "backup",
            "restore-verified",
            "recovery-staged",
            "persistent-install",
        ],
    )


def test_execute_install_am2_s19pro_runtime_lane_passes_sku_write_block(
    monkeypatch, tmp_path
):
    """Designed route (i): the runtime-only lane no longer dies on the SKU
    heuristic — it enters the runtime-only executor (proved by the SSH
    staging failure, not the first_install refusal)."""

    async def _no_session(ip: str, password: str = ""):
        return None

    monkeypatch.setattr(installer, "_try_ssh_connect", _no_session)
    plan = _runtime_lane_plan(tmp_path)

    result = asyncio.run(execute_install(plan.miner, plan, package=None, password=""))

    assert result.success is False
    assert _SKU_REFUSAL not in (result.error or "")
    assert "SSH connection failed" in (result.error or "")


def test_execute_install_am2_s19pro_runtime_lane_without_registered_fact_keeps_refusal(
    monkeypatch, tmp_path
):
    """F2 counter-proof: the same runtime request on a NON-braiinsos source
    (stock) resolves no registered runtime fact, so the SKU refusal stays."""

    async def _no_session(ip: str, password: str = ""):
        return None

    monkeypatch.setattr(installer, "_try_ssh_connect", _no_session)
    plan = _runtime_lane_plan(tmp_path)
    plan.source_firmware = "stock"

    result = asyncio.run(execute_install(plan.miner, plan, package=None, password=""))

    assert result.success is False
    assert _SKU_REFUSAL in (result.error or "")


def test_execute_install_am2_s19pro_persistent_lab_passes_sku_write_block():
    """Designed route (ii): the COMMITTED DCENT_OS→DCENT_OS persistent-lab
    refresh gets past the SKU heuristic and is immediately re-caught by the
    strictly stronger package-identity executor gate (no target session)."""

    plan = _persistent_lab_plan()

    result = asyncio.run(execute_install(plan.miner, plan, package=None, password=""))

    assert result.success is False
    assert _SKU_REFUSAL not in (result.error or "")
    assert "Install package identity changed after planning" in (result.error or "")


def test_execute_install_am2_s19pro_persistent_lab_without_root_ssh_keeps_refusal():
    """Drop one designed-route condition (root SSH ⇒ the registered
    supported fact no longer resolves) and the SKU refusal returns."""

    plan = _persistent_lab_plan()
    plan.available_capabilities = [
        cap for cap in plan.available_capabilities if cap != "root-ssh"
    ]

    result = asyncio.run(execute_install(plan.miner, plan, package=None, password=""))

    assert result.success is False
    assert _SKU_REFUSAL in (result.error or "")


def test_execute_install_am2_s19pro_persistent_lab_inconsistent_slot_keeps_refusal():
    """Drop the slot-consistency leg (active slot 1 mounted on mtd8) and the
    SKU refusal returns — the carve-out never widens beyond the planner's
    own determinable-consistent-slot gate."""

    plan = _persistent_lab_plan()
    plan.ubi_mtd_num = "8"

    result = asyncio.run(execute_install(plan.miner, plan, package=None, password=""))

    assert result.success is False
    assert _SKU_REFUSAL in (result.error or "")


def test_execute_install_am2_s19pro_vendor_source_sysupgrade_keeps_refusal():
    """A vendor-source (braiinsos) TARGET_SYSUPGRADE shape is NOT a designed
    route — the executor source guard and the SKU refusal both stand."""

    plan = _persistent_lab_plan(source="braiinsos")

    result = asyncio.run(execute_install(plan.miner, plan, package=None, password=""))

    assert result.success is False
    assert "Target sysupgrade is executable only as a DCENT_OS self-update" in (result.error or "")
    from dcent_toolbox.core.stock_s19_first_install import first_install_write_block

    write_block = first_install_write_block(
        plan.first_install,
        capability=plan.capability,
        miner=plan.miner,
        board_target=plan.board_target,
    )
    assert _SKU_REFUSAL in (write_block or "")


def test_resume_install_am2_s19pro_runtime_lane_passes_sku_write_block(tmp_path):
    """resume_install inherits the same carve-out: the runtime-only plan
    proceeds to the (fail-closed) resume probe instead of the SKU refusal."""

    plan = _runtime_lane_plan(tmp_path)

    result = asyncio.run(resume_install(plan.miner, plan, package=None, password=""))

    assert result.success is False
    assert _SKU_REFUSAL not in (result.error or "")
    assert "phase=ambiguous" in " ".join(plan.warnings)
    assert "safe_to_resume=False" in " ".join(plan.warnings)


def test_resume_install_am2_s19pro_persistent_lab_passes_sku_write_block(monkeypatch):
    """resume_install for the persistent-lab refresh gets past the SKU
    heuristic; with the probe transport down it fails closed on the resume
    decision, never the first_install refusal."""

    async def _no_session(ip: str, password: str = ""):
        return None

    monkeypatch.setattr(installer, "_try_ssh_connect", _no_session)
    plan = _persistent_lab_plan()

    result = asyncio.run(resume_install(plan.miner, plan, package=None, password=""))

    assert result.success is False
    assert _SKU_REFUSAL not in (result.error or "")
    assert "Resume refused (fail-closed)" in (result.error or "")


def test_resume_install_am2_s19pro_persistent_lab_without_accept_flag_keeps_refusal():
    """Drop the operator accept gate and the SKU refusal returns on resume
    too (fail-closed default for every non-designed shape)."""

    plan = _persistent_lab_plan()
    plan.am2_persistent_beta_accepted = False

    result = asyncio.run(resume_install(plan.miner, plan, package=None, password=""))

    assert result.success is False
    assert _SKU_REFUSAL in (result.error or "")
