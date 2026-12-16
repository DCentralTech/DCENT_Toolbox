"""W5 OTA — resume / idempotent install tests (2026-06-02).

These tests pin the clean RESUME entrypoint added to `core/installer.py`:

  * `detect_install_resume_state(...)` — read-only on-target state
    detection per install method (TARGET_SYSUPGRADE A/B, generic
    SYSUPGRADE/UBI, stock two-reboot).
  * `resume_install(...)` — idempotent re-drive that skips destructive
    steps already committed, resumes from the last good checkpoint, and
    fails closed when the on-target state is ambiguous.

NO live miner is contacted: every SSH session is a `FakeSession` injected
through the `session_factory` seam, and the executor is injected through
the `execute_install_fn` seam (a `RecordingExecutor`) so we can assert
WHETHER and HOW the executor was re-driven without flashing anything.

The contract proven here:

  1. State detection per phase — committed env flip vs. not, V1-V14 proof
     present vs. not, stock 10-partition layout vs. stock 3-partition.
  2. Idempotent skip of completed steps — a fully-verified target reports
     success WITHOUT re-driving the executor (NAND untouched); a
     committed-but-unverified target re-drives only verification.
  3. Resume-from-phase-2 — a phase-1-complete (stock) / slot-not-committed
     target re-drives the executor from the correct checkpoint.
  4. Fail-closed when ambiguous — an unreadable / Bad-CRC env / partial
     repartition / transport failure REFUSES to resume and never re-drives
     a destructive executor.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from dcent_toolbox.core import installer
from dcent_toolbox.core.installer import (
    RESUME_ALREADY_COMPLETE,
    RESUME_AMBIGUOUS_BLOCKED,
    RESUME_FROM_PHASE2,
    RESUME_NOT_NEEDED,
    RESUME_SKIP_COMPLETED,
    InstallPlan,
    InstallResult,
    ResumePhase,
    detect_install_resume_state,
    resume_install,
)
from dcent_toolbox.core.miner import FirmwareType, Miner, PlatformProfile
from dcent_toolbox.core.stage1_builder import InstallMethod
from dcent_toolbox.unlocks import firmware_backup as fb


# ---------------------------------------------------------------------------
# Synthetic /proc/mtd fixtures (exact live-capture format: single spaces,
# 8-hex-digit size/erasesize — see stock_installer.parse_proc_mtd)
# ---------------------------------------------------------------------------

# Stock S9 3-partition pre-install map (live capture:
# research/s9/S9_STOCK_LIVE_PROBE.md).
_STOCK_S9_3ROW_MTD = (
    'dev:    size   erasesize  name\n'
    'mtd0: 02000000 00020000 "BOOT.bin-env-dts-kernel"\n'
    'mtd1: 09000000 00020000 "angstram-rootfs"\n'
    'mtd2: 05000000 00020000 "upgrade-rootfs"\n'
)

# The exact S9 BraiinsOS 10-partition map the two-reboot flow creates
# (names/sizes from uboot_env.BRAIINS_MTDPARTS; erasesize 0x20000 live).
_S9_BRAIINS_10ROW_MTD = (
    'dev:    size   erasesize  name\n'
    'mtd0: 00080000 00020000 "boot"\n'
    'mtd1: 00280000 00020000 "uboot"\n'
    'mtd2: 00200000 00020000 "fpga1"\n'
    'mtd3: 00200000 00020000 "fpga2"\n'
    'mtd4: 00080000 00020000 "uboot_env"\n'
    'mtd5: 00080000 00020000 "miner_cfg"\n'
    'mtd6: 01600000 00020000 "recovery"\n'
    'mtd7: 05f00000 00020000 "firmware1"\n'
    'mtd8: 05f00000 00020000 "firmware2"\n'
    'mtd9: 02400000 00020000 "factory"\n'
)

# Braiins OS 26.10 twelve-partition Zynq map (declared geometry from
# internal development notes §2 —
# mtd7=stock1 / mtd8=antminer_configs are the recover-to-stock regions).
_BRAIINS_26_10_12ROW_MTD = (
    'dev:    size   erasesize  name\n'
    'mtd0: 00800000 00020000 "boot"\n'
    'mtd1: 00c00000 00020000 "boot-failover"\n'
    'mtd2: 00200000 00020000 "fpga1"\n'
    'mtd3: 00200000 00020000 "fpga2"\n'
    'mtd4: 00080000 00020000 "uboot_env"\n'
    'mtd5: 00080000 00020000 "miner_cfg"\n'
    'mtd6: 00f00000 00020000 "uboot"\n'
    'mtd7: 02000000 00020000 "stock1"\n'
    'mtd8: 00800000 00020000 "antminer_configs"\n'
    'mtd9: 02000000 00020000 "stock2"\n'
    'mtd10: 05400000 00020000 "system"\n'
    'mtd11: 03c00000 00020000 "overlay"\n'
)


def _authenticated_stock_carrier():
    from dcent_toolbox.core.uboot_env import build_stock_transition_env, parse_uboot_env
    values, _ = parse_uboot_env(build_stock_transition_env("02:00:00:00:00:01"))
    return "".join(f"{key}={value}\n" for key,value in sorted(values.items()))


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


class FakeSession:
    """Duck-typed SSH session for the resume probes.

    `responses` maps a substring of the command to ``(rc, stdout)``. The
    first matching key (by insertion order) wins, so more-specific keys
    must be inserted first. `raise_on` is a substring that, when present
    in a command, raises (models a transport failure mid-probe).
    """

    is_connected = True

    def __init__(self, responses: dict[str, tuple[int, str]], *, raise_on: str | None = None):
        self.responses = responses
        self.raise_on = raise_on
        self.commands: list[str] = []
        self.closed = False

    async def exec_command(self, cmd: str, timeout: float = 30.0):
        self.commands.append(cmd)
        if self.raise_on is not None and self.raise_on in cmd:
            raise RuntimeError("fake transport failure")
        for key, val in self.responses.items():
            if key in cmd:
                return val
        return 0, ""

    def close(self):
        self.closed = True


class RecordingExecutor:
    """Injectable `execute_install_fn` that records its call and returns a
    configurable `InstallResult` — never touches a real miner."""

    def __init__(self, *, success: bool = True, post_verify: str = "executor-verified"):
        self.calls: list[dict] = []
        self.success = success
        self.post_verify = post_verify

    async def __call__(self, miner, plan, package, *, password="", on_progress=None, braiins_package_path=None):
        self.calls.append(
            {
                "ip": miner.ip,
                "method": plan.method,
                "package": package,
                "password": password,
            }
        )
        return InstallResult(
            success=self.success,
            plan=plan,
            post_verify=self.post_verify,
        )


def _factory(session: FakeSession):
    async def _make(ip: str, password: str = ""):
        return session

    return _make


def _plan(method: InstallMethod, *, active_slot: str = "", outcome: str = "supported") -> InstallPlan:
    miner = Miner(ip="203.0.113.109")
    board_family = ""
    board_target = ""
    if method == InstallMethod.TARGET_SYSUPGRADE:
        # The production resume entrypoint applies the same live-route guard as
        # fresh execution before opening any session. Model the admitted AM2
        # DCENT_OS self-update identity explicitly; an UNKNOWN synthetic miner
        # is correctly refused before the FakeSession seam is reached.
        miner = Miner(
            ip="203.0.113.109",
            model="Antminer S19j Pro",
            firmware=FirmwareType.DCENTOS,
            platform=PlatformProfile(
                firmware_family="dcentos",
                board_family="am2",
                board_target="am2-s19jpro-zynq",
            ),
        )
        board_family = "am2"
        board_target = "am2-s19jpro-zynq"
    plan = InstallPlan(
        miner=miner,
        method=method,
        source_firmware="dcentos",
        board_family=board_family,
        board_target=board_target,
    )
    plan.planner_outcome = outcome
    plan.active_slot = active_slot
    return plan


# ===========================================================================
# 1. State detection per phase
# ===========================================================================


# --- TARGET_SYSUPGRADE (am2 A/B) -------------------------------------------


def _ts_responses(*, fw: str, stage: str = "0", log: str = "", verify: str | None = None, tarball: bool = False):
    fwp = f"firmware={fw}\nupgrade_stage={stage}\n"
    responses: dict[str, tuple[int, str]] = {}
    responses["fw_printenv firmware upgrade_stage"] = (0, fwp)
    responses[fb.TARGET_SYSUPGRADE_LOG_REMOTE] = (0 if log else 1, log)
    responses[fb.TARGET_SYSUPGRADE_VERIFY_REMOTE] = (
        (0, verify) if verify is not None else (1, "")
    )
    responses[fb.TARGET_SYSUPGRADE_REMOTE] = (0, "STAGED") if tarball else (1, "")
    return responses


def _completed_log(slot: str) -> str:
    return (
        "[1/5] ...\n"
        f"  U-Boot env updated: firmware={slot}\n"
        f"{fb.TARGET_SYSUPGRADE_COMPLETE_MARKER}!\n"
        f"{fb.TARGET_SYSUPGRADE_SENTINEL}\n"
    )


def test_detect_target_sysupgrade_verified_when_env_flipped_and_v1v14_present():
    """Env flip committed to the slot the log records + V1-V14 all_passed
    → VERIFIED / already-complete."""
    verify = json.dumps({"version": 2, "all_passed": True})
    session = FakeSession(_ts_responses(fw="2", log=_completed_log("2"), verify=verify))
    plan = _plan(InstallMethod.TARGET_SYSUPGRADE)

    state = asyncio.run(
        detect_install_resume_state(plan.miner, plan, session_factory=_factory(session))
    )

    assert state.phase == ResumePhase.VERIFIED
    assert state.resume_decision == RESUME_ALREADY_COMPLETE
    assert state.safe_to_resume is True
    assert state.committed_slot == "2"


def test_detect_target_sysupgrade_committed_when_env_flipped_but_no_proof():
    """Env flip committed (durable + log-corroborated) but no V1-V14 JSON
    yet → COMMITTED / skip-completed (verify only)."""
    session = FakeSession(_ts_responses(fw="2", log=_completed_log("2"), verify=None))
    plan = _plan(InstallMethod.TARGET_SYSUPGRADE)

    state = asyncio.run(
        detect_install_resume_state(plan.miner, plan, session_factory=_factory(session))
    )

    assert state.phase == ResumePhase.COMMITTED
    assert state.resume_decision == RESUME_SKIP_COMPLETED
    assert state.safe_to_resume is True


def test_detect_target_sysupgrade_not_started_when_tarball_staged_no_flip():
    """Tarball staged, no committed env flip, env CRC-valid → NOT_STARTED
    (a clean re-drive is safe)."""
    session = FakeSession(_ts_responses(fw="1", log="", verify=None, tarball=True))
    plan = _plan(InstallMethod.TARGET_SYSUPGRADE)

    state = asyncio.run(
        detect_install_resume_state(plan.miner, plan, session_factory=_factory(session))
    )

    assert state.phase == ResumePhase.NOT_STARTED
    assert state.resume_decision == RESUME_NOT_NEEDED
    assert state.safe_to_resume is True
    assert any("staged" in e for e in state.evidence)


def test_detect_target_sysupgrade_ambiguous_when_log_says_flip_but_env_disagrees():
    """Internally inconsistent evidence (log flipped to slot 2, live env
    still at slot 1) → AMBIGUOUS / fail-closed."""
    session = FakeSession(_ts_responses(fw="1", log=_completed_log("2"), verify=None))
    plan = _plan(InstallMethod.TARGET_SYSUPGRADE)

    state = asyncio.run(
        detect_install_resume_state(plan.miner, plan, session_factory=_factory(session))
    )

    assert state.phase == ResumePhase.AMBIGUOUS
    assert state.resume_decision == RESUME_AMBIGUOUS_BLOCKED
    assert state.safe_to_resume is False


def test_detect_target_sysupgrade_ambiguous_when_env_bad_crc():
    """A Bad-CRC durable env (and no completed flip in the log) → cannot
    determine commit state → AMBIGUOUS / fail-closed."""
    responses = _ts_responses(fw="1", log="", verify=None)
    responses["fw_printenv firmware upgrade_stage"] = (0, "## Warning: Bad CRC, using default environment\n")
    session = FakeSession(responses)
    plan = _plan(InstallMethod.TARGET_SYSUPGRADE)

    state = asyncio.run(
        detect_install_resume_state(plan.miner, plan, session_factory=_factory(session))
    )

    assert state.phase == ResumePhase.AMBIGUOUS
    assert state.safe_to_resume is False


# --- Generic SYSUPGRADE / UBI ----------------------------------------------


def test_detect_sysupgrade_committed_when_env_points_at_target_slot():
    """active_slot=1 → target_slot=2; live env firmware=2 means the atomic
    commit happened → COMMITTED / skip-completed."""
    session = FakeSession({"fw_printenv firmware": (0, "firmware=2\n")})
    plan = _plan(InstallMethod.SYSUPGRADE, active_slot="1")

    state = asyncio.run(
        detect_install_resume_state(plan.miner, plan, session_factory=_factory(session))
    )

    assert state.phase == ResumePhase.COMMITTED
    assert state.resume_decision == RESUME_SKIP_COMPLETED
    assert state.committed_slot == "2"


def test_detect_sysupgrade_slot_written_when_env_still_at_old_slot():
    """active_slot=1 → target_slot=2; live env still firmware=1 means the
    atomic commit did NOT happen → SLOT_WRITTEN / resume-from-phase2."""
    session = FakeSession({"fw_printenv firmware": (0, "firmware=1\n")})
    plan = _plan(InstallMethod.SYSUPGRADE, active_slot="1")

    state = asyncio.run(
        detect_install_resume_state(plan.miner, plan, session_factory=_factory(session))
    )

    assert state.phase == ResumePhase.SLOT_WRITTEN
    assert state.resume_decision == RESUME_FROM_PHASE2
    assert state.safe_to_resume is True


def test_detect_sysupgrade_ambiguous_on_bad_env():
    """Bad-CRC env on the generic path → AMBIGUOUS / fail-closed."""
    session = FakeSession({"fw_printenv firmware": (0, "## Warning: Bad CRC\n")})
    plan = _plan(InstallMethod.SYSUPGRADE, active_slot="1")

    state = asyncio.run(
        detect_install_resume_state(plan.miner, plan, session_factory=_factory(session))
    )

    assert state.phase == ResumePhase.AMBIGUOUS
    assert state.safe_to_resume is False


# --- Stock two-reboot ------------------------------------------------------


def test_detect_stock_not_started_on_3_partition_layout():
    session = FakeSession({"cat /proc/mtd": (0, _STOCK_S9_3ROW_MTD)})
    plan = _plan(InstallMethod.STOCK_PHASE1)

    state = asyncio.run(
        detect_install_resume_state(plan.miner, plan, session_factory=_factory(session))
    )

    assert state.phase == ResumePhase.NOT_STARTED
    assert state.resume_decision == RESUME_NOT_NEEDED


def test_detect_stock_phase1_complete_on_10_partition_layout():
    """Exact S9 BraiinsOS 10-partition map → phase 1 (boot chain) committed →
    resume from phase 2; the detected method is STOCK_PHASE2 (do not re-run
    phase 1)."""
    session = FakeSession({"cat /proc/mtd": (0, _S9_BRAIINS_10ROW_MTD),
                           "fw_printenv -c /proc/self/fd/3": (0, _authenticated_stock_carrier())})
    plan = _plan(InstallMethod.STOCK_PHASE1)

    state = asyncio.run(
        detect_install_resume_state(plan.miner, plan, session_factory=_factory(session))
    )

    assert state.phase == ResumePhase.PHASE1_COMPLETE
    assert state.resume_decision == RESUME_FROM_PHASE2
    assert state.method == InstallMethod.STOCK_PHASE2
    assert state.safe_to_resume is True


def test_detect_stock_ambiguous_on_partial_repartition():
    """6 rows (an interrupted repartition, off-by-one from the expected 10)
    → AMBIGUOUS / fail-closed."""
    session = FakeSession({"cat /proc/mtd": (0, "\n".join(
        _S9_BRAIINS_10ROW_MTD.splitlines()[:7]) + "\n")})
    plan = _plan(InstallMethod.STOCK_PHASE1)

    state = asyncio.run(
        detect_install_resume_state(plan.miner, plan, session_factory=_factory(session))
    )

    assert state.phase == ResumePhase.AMBIGUOUS
    assert state.safe_to_resume is False


def test_detect_stock_braiins_26_10_12row_map_is_blocked_and_names_stock_regions():
    """The Braiins 26.10 twelve-partition geometry must NEVER be classified
    as a resumable phase-2 state: its mtd7 is 'stock1' and mtd8 is
    'antminer_configs' (the recover-to-stock regions) and resuming phase 2
    would `ubiformat /dev/mtd7` over them. Fail-closed + named."""
    session = FakeSession({"cat /proc/mtd": (0, _BRAIINS_26_10_12ROW_MTD)})
    plan = _plan(InstallMethod.STOCK_PHASE1)

    state = asyncio.run(
        detect_install_resume_state(plan.miner, plan, session_factory=_factory(session))
    )

    assert state.phase == ResumePhase.AMBIGUOUS
    assert state.resume_decision == RESUME_AMBIGUOUS_BLOCKED
    assert state.safe_to_resume is False
    assert "stock1" in state.detail
    assert "antminer_configs" in state.detail
    assert "mtd7" in state.detail


@pytest.mark.parametrize(
    "mtd_text",
    [
        pytest.param("\n".join(_S9_BRAIINS_10ROW_MTD.splitlines()[:10]) + "\n",
                     id="9-rows-missing-factory"),
        pytest.param(_S9_BRAIINS_10ROW_MTD.rstrip("\n")
                     + '\nmtd10: 00800000 00020000 "extra"\n',
                     id="11-rows-one-extra"),
    ],
)
def test_detect_stock_off_by_one_row_counts_are_blocked(mtd_text):
    """9-row and 11-row maps (off-by-one from the exact 10-row pin) are NOT
    the committed phase-1 layout → AMBIGUOUS / fail-closed."""
    session = FakeSession({"cat /proc/mtd": (0, mtd_text)})
    plan = _plan(InstallMethod.STOCK_PHASE1)

    state = asyncio.run(
        detect_install_resume_state(plan.miner, plan, session_factory=_factory(session))
    )

    assert state.phase == ResumePhase.AMBIGUOUS
    assert state.resume_decision == RESUME_AMBIGUOUS_BLOCKED
    assert state.safe_to_resume is False


def test_detect_stock_am2_dual_ubi_10row_map_is_not_a_resumable_s9_phase2():
    """The AM2 dual-UBI 10-row map shares the row count but is a different
    platform family's geometry — never resumable through the S9 stock
    phase-2 executor (its mtd7 'firmware1' is 57 MiB, not the S9 95 MiB)."""
    am2_map = (
        'dev:    size   erasesize  name\n'
        'mtd0: 00800000 00020000 "boot"\n'
        'mtd1: 00c00000 00020000 "boot-failover"\n'
        'mtd2: 00200000 00020000 "fpga1"\n'
        'mtd3: 00200000 00020000 "fpga2"\n'
        'mtd4: 00080000 00020000 "uboot_env"\n'
        'mtd5: 00080000 00020000 "miner_cfg"\n'
        'mtd6: 05700000 00020000 "recovery"\n'
        'mtd7: 03900000 00020000 "firmware1"\n'
        'mtd8: 03900000 00020000 "firmware2"\n'
        'mtd9: 01e00000 00020000 "factory"\n'
    )
    session = FakeSession({"cat /proc/mtd": (0, am2_map)})
    plan = _plan(InstallMethod.STOCK_PHASE1)

    state = asyncio.run(
        detect_install_resume_state(plan.miner, plan, session_factory=_factory(session))
    )

    assert state.phase == ResumePhase.AMBIGUOUS
    assert state.resume_decision == RESUME_AMBIGUOUS_BLOCKED
    assert state.safe_to_resume is False


# --- Detection-level fail-closed seams --------------------------------------


def test_detect_unsupported_method_is_ambiguous():
    """AMLOGIC_ROOTFS_WINDOW is not a resumable A/B method → fail-closed
    (never attempts a probe / contact)."""
    plan = _plan(InstallMethod.AMLOGIC_ROOTFS_WINDOW)

    called = {"hit": False}

    async def _factory_should_not_run(ip, password=""):
        called["hit"] = True
        return FakeSession({})

    state = asyncio.run(
        detect_install_resume_state(plan.miner, plan, session_factory=_factory_should_not_run)
    )

    assert state.phase == ResumePhase.AMBIGUOUS
    assert state.resume_decision == RESUME_AMBIGUOUS_BLOCKED
    assert called["hit"] is False  # short-circuits BEFORE any contact


def test_detect_ssh_connect_returns_none_is_ambiguous():
    async def _none(ip, password=""):
        return None

    plan = _plan(InstallMethod.TARGET_SYSUPGRADE)
    state = asyncio.run(
        detect_install_resume_state(plan.miner, plan, session_factory=_none)
    )

    assert state.phase == ResumePhase.AMBIGUOUS
    assert state.safe_to_resume is False


def test_detect_probe_transport_failure_is_ambiguous():
    """A transport failure mid-probe (exec raises) → AMBIGUOUS / fail-closed,
    and the session is still closed."""
    session = FakeSession(_ts_responses(fw="1"), raise_on="fw_printenv")
    plan = _plan(InstallMethod.TARGET_SYSUPGRADE)

    state = asyncio.run(
        detect_install_resume_state(plan.miner, plan, session_factory=_factory(session))
    )

    assert state.phase == ResumePhase.AMBIGUOUS
    assert state.safe_to_resume is False
    assert session.closed is True


# ===========================================================================
# 2. Idempotent skip of completed steps
# ===========================================================================


def test_resume_verified_reports_success_without_re_driving_executor():
    """A fully verified target reports success and NEVER calls the executor
    (NAND is not re-touched)."""
    verify = json.dumps({"all_passed": True})
    session = FakeSession(_ts_responses(fw="2", log=_completed_log("2"), verify=verify))
    plan = _plan(InstallMethod.TARGET_SYSUPGRADE)
    executor = RecordingExecutor()

    result = asyncio.run(
        resume_install(
            plan.miner,
            plan,
            package=None,
            session_factory=_factory(session),
            execute_install_fn=executor,
        )
    )

    assert result.success is True
    assert executor.calls == []  # idempotent skip — executor NOT re-driven
    assert result.post_verify == RESUME_ALREADY_COMPLETE


def test_resume_committed_re_drives_executor_for_verification_only():
    """A committed-but-unverified target re-drives the executor (whose
    verify path runs) and tags the result with the resume decision."""
    session = FakeSession(_ts_responses(fw="2", log=_completed_log("2"), verify=None))
    plan = _plan(InstallMethod.TARGET_SYSUPGRADE)
    executor = RecordingExecutor(success=True, post_verify="V1-V14 verified")

    result = asyncio.run(
        resume_install(
            plan.miner,
            plan,
            package=None,
            session_factory=_factory(session),
            execute_install_fn=executor,
        )
    )

    assert result.success is True
    assert len(executor.calls) == 1
    assert executor.calls[0]["method"] == InstallMethod.TARGET_SYSUPGRADE
    assert result.post_verify.startswith(RESUME_SKIP_COMPLETED)
    assert "V1-V14 verified" in result.post_verify


# ===========================================================================
# 3. Resume from phase 2
# ===========================================================================


def test_resume_from_phase2_stock_re_drives_executor():
    """A stock target with the exact S9 BraiinsOS 10-partition map (phase 1
    done) re-drives the executor from the phase-2 checkpoint."""
    session = FakeSession({"cat /proc/mtd": (0, _S9_BRAIINS_10ROW_MTD),
                           "fw_printenv -c /proc/self/fd/3": (0, _authenticated_stock_carrier())})
    plan = _plan(InstallMethod.STOCK_PHASE1)
    executor = RecordingExecutor(success=True)

    result = asyncio.run(
        resume_install(
            plan.miner,
            plan,
            package=None,
            session_factory=_factory(session),
            execute_install_fn=executor,
        )
    )

    assert result.success is True
    assert len(executor.calls) == 1
    assert executor.calls[0]["method"] == InstallMethod.STOCK_PHASE2
    assert result.post_verify.startswith(RESUME_FROM_PHASE2)
    # The resume decision is surfaced through the plan warnings (proof-ladder).
    assert any("resume_decision=" + RESUME_FROM_PHASE2 in w for w in plan.warnings)


def test_resume_from_phase2_sysupgrade_re_drives_executor():
    """A generic SYSUPGRADE target whose env still points at the old slot
    re-drives the executor (slot write + env flip) idempotently."""
    session = FakeSession({"fw_printenv firmware": (0, "firmware=1\n")})
    plan = _plan(InstallMethod.SYSUPGRADE, active_slot="1")
    executor = RecordingExecutor(success=True)

    result = asyncio.run(
        resume_install(
            plan.miner,
            plan,
            package=None,
            session_factory=_factory(session),
            execute_install_fn=executor,
        )
    )

    assert result.success is True
    assert len(executor.calls) == 1
    assert result.post_verify.startswith(RESUME_FROM_PHASE2)


def test_resume_not_started_re_drives_executor_as_fresh_install():
    session = FakeSession({"cat /proc/mtd": (0, _STOCK_S9_3ROW_MTD)})
    plan = _plan(InstallMethod.STOCK_PHASE1)
    executor = RecordingExecutor(success=True)

    result = asyncio.run(
        resume_install(
            plan.miner,
            plan,
            package=None,
            session_factory=_factory(session),
            execute_install_fn=executor,
        )
    )

    assert result.success is True
    assert len(executor.calls) == 1
    assert result.post_verify.startswith(RESUME_NOT_NEEDED)


# ===========================================================================
# 4. Fail-closed when state is ambiguous
# ===========================================================================


def test_resume_ambiguous_refuses_and_never_re_drives_executor():
    """An ambiguous on-target state REFUSES to resume (success=False) and
    NEVER calls the destructive executor."""
    session = FakeSession(_ts_responses(fw="1", log=_completed_log("2")))  # inconsistent
    plan = _plan(InstallMethod.TARGET_SYSUPGRADE)
    executor = RecordingExecutor(success=True)

    result = asyncio.run(
        resume_install(
            plan.miner,
            plan,
            package=None,
            session_factory=_factory(session),
            execute_install_fn=executor,
        )
    )

    assert result.success is False
    assert executor.calls == []  # fail-closed — destructive executor NOT run
    assert result.post_verify == RESUME_AMBIGUOUS_BLOCKED
    assert "ambiguous" in result.error.lower()


def test_resume_blocked_plan_never_probes_or_re_drives():
    """A blocked plan inherits execute_install's up-front gate: resume
    fails immediately, never probing the target or running the executor."""
    plan = _plan(InstallMethod.TARGET_SYSUPGRADE)
    plan.blockers.append("dsPIC fw=0x86 refused")
    executor = RecordingExecutor(success=True)

    called = {"hit": False}

    async def _factory_should_not_run(ip, password=""):
        called["hit"] = True
        return FakeSession({})

    result = asyncio.run(
        resume_install(
            plan.miner,
            plan,
            package=None,
            session_factory=_factory_should_not_run,
            execute_install_fn=executor,
        )
    )

    assert result.success is False
    assert "Blocked" in result.error
    assert called["hit"] is False
    assert executor.calls == []


def test_resume_non_executable_outcome_fails_closed():
    plan = _plan(InstallMethod.TARGET_SYSUPGRADE, outcome="evidence-gap")
    executor = RecordingExecutor(success=True)

    result = asyncio.run(
        resume_install(
            plan.miner,
            plan,
            package=None,
            session_factory=_factory(FakeSession({})),
            execute_install_fn=executor,
        )
    )

    assert result.success is False
    assert "not executable" in result.error
    assert executor.calls == []


def test_resume_vendor_target_sysupgrade_refuses_before_target_probe():
    """Resume cannot turn a synthetic vendor plan into a verified success."""
    plan = _plan(InstallMethod.TARGET_SYSUPGRADE)
    plan.source_firmware = "braiinsos"
    executor = RecordingExecutor(success=True)
    called = {"session": False}

    async def _factory_should_not_run(ip, password=""):
        called["session"] = True
        return FakeSession(_ts_responses(fw="2", log=_completed_log("2")))

    result = asyncio.run(
        resume_install(
            plan.miner,
            plan,
            package=None,
            session_factory=_factory_should_not_run,
            execute_install_fn=executor,
        )
    )

    assert result.success is False
    assert "only as a DCENT_OS self-update" in result.error
    assert "No target session" in result.error
    assert called["session"] is False
    assert executor.calls == []


def test_resume_state_to_dict_round_trip():
    """ResumeState.to_dict carries the proof-ladder vocabulary + meaning
    so JSON/CSV consumers can render the decision."""
    session = FakeSession({"cat /proc/mtd": (0, _S9_BRAIINS_10ROW_MTD),
                           "fw_printenv -c /proc/self/fd/3": (0, _authenticated_stock_carrier())})
    plan = _plan(InstallMethod.STOCK_PHASE1)
    state = asyncio.run(
        detect_install_resume_state(plan.miner, plan, session_factory=_factory(session))
    )
    d = state.to_dict()

    assert d["phase"] == "phase1_complete"
    assert d["resume_decision"] == RESUME_FROM_PHASE2
    assert d["resume_decision_meaning"]  # non-empty operator guidance
    assert d["safe_to_resume"] is True
    assert d["method"] == InstallMethod.STOCK_PHASE2.value


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-v"]))


def test_stock_exact_map_without_carrier_authority_is_not_resumable():
    session = FakeSession({"cat /proc/mtd": (0, _S9_BRAIINS_10ROW_MTD)})
    plan = _plan(InstallMethod.STOCK_PHASE1)
    state = asyncio.run(detect_install_resume_state(plan.miner, plan, session_factory=_factory(session)))
    assert not state.safe_to_resume and state.phase == ResumePhase.AMBIGUOUS
    assert "lacks authenticated RAM carrier source" in state.detail


def test_stock_active_ubi_root_cannot_be_resumed_as_destructive_carrier():
    session = FakeSession({"cat /proc/mtd": (0, _S9_BRAIINS_10ROW_MTD),
                           "fw_printenv -c /proc/self/fd/3": (1, "not the qualified RAM carrier mount topology")})
    plan = _plan(InstallMethod.STOCK_PHASE1)
    executor = RecordingExecutor(success=True)
    result = asyncio.run(resume_install(plan.miner, plan, package=None,
                         session_factory=_factory(session), execute_install_fn=executor))
    assert not result.success and executor.calls == []
