"""Phase 1F (2026-05-15) — BCB100 toolbox detection tests.

BCB100 (STM32MP157, Braiins replacement control board for S19-family
Antminers) is a NEW board family. Today there is no live BCB100 unit
on the D-Central bench, but the install surface needs to be ready for
when one arrives:

  1. `board_fingerprint.SOC_PATTERNS` recognises STM32MP15 / BCB100.
  2. `preflight.detect_board_family` returns "bcb100" on STM32MP.
  3. `preflight.detect_board_target` returns "bcb100-s19jpro" for
     the S19j Pro carrier.
  4. `iter_install_support_facts()` publishes NO install lane for
     `bcb100-s19jpro` (see below).
  5. CLI flag `--accept-bcb100-passthrough-lab` plumbs through.

UPDATED 2026-08-02 — item 4 inverted, deliberately.  DCENT_OS now carries a
registered all-`Denied` `bcb100-s19jpro` `BoardDesc` row
(`install_authorization=denied`, `artifact_kind=none`), so
`_install_fact_allowed_by_enablement` correctly filters the
`bcb100-s19jpro-passthrough-lab` fact out of the install-fact namespace.
The two tests that asserted the route was registered now assert it is
**correctly absent**, and that the absence comes from the typed policy rather
than from the fact having been deleted.  Detection (items 1-3) and CLI
plumbing (item 5) are unchanged: identifying a BCB100 was never the same
thing as being authorized to install onto one.
"""

from __future__ import annotations

import asyncio
import json
from unittest import mock

import pytest

from dcent_toolbox.core import installer
from dcent_toolbox.core.dcentos_install_matrix import policy_for
from dcent_toolbox.core.installer import create_install_plan
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.preflight import (
    MinerState,
    detect_board_family,
    detect_board_target,
)
from dcent_toolbox.unlocks.board_fingerprint import SOC_PATTERNS, BoardType


# ---------------------------------------------------------------------------
# Fingerprint — STM32MP15 / BCB100 sysfs evidence is recognised.
# ---------------------------------------------------------------------------


def test_board_type_bcb100_enum_value():
    assert BoardType.BCB100 == "bcb100"


def test_soc_patterns_includes_stm32mp_aliases():
    for token in ("stm32mp", "stm32mp15", "bcb100", "braiins,bcb100"):
        assert SOC_PATTERNS[token] is BoardType.BCB100


def test_detect_board_family_returns_bcb100_for_stm32mp():
    state = MinerState(
        arch="armv7l",
        soc="stm32mp157",
        model="Antminer S19j Pro",
        hwid="bcb100",
    )
    assert detect_board_family(state) == "bcb100"


def test_detect_board_family_bcb100_hwid_token():
    state = MinerState(
        arch="armv7l",
        soc="",
        model="",
        hwid="bcb100-s19jpro",
    )
    assert detect_board_family(state) == "bcb100"


def test_detect_board_target_bcb100_s19jpro():
    state = MinerState(
        arch="armv7l",
        soc="stm32mp157",
        model="Antminer S19j Pro",
        hwid="bcb100",
    )
    assert detect_board_family(state) == "bcb100"
    assert detect_board_target(state) == "bcb100-s19jpro"


def test_detect_board_target_bcb100_generic_s19():
    state = MinerState(
        arch="armv7l",
        soc="stm32mp157",
        model="Antminer S19",
        hwid="bcb100",
    )
    assert detect_board_target(state) == "bcb100-s19"


# ---------------------------------------------------------------------------
# InstallSupportFact registration.
# ---------------------------------------------------------------------------


def test_phase1f_bcb100_install_lane_is_denied_by_typed_policy():
    """BCB100 publishes NO install lane, because DCENT_OS denies the target.

    Was ``test_phase1f_bcb100_install_support_fact_registered``, which asserted
    the opposite. The route used to survive only because
    ``_install_fact_allowed_by_enablement`` had no ``bcb100-s19jpro`` policy to
    consult and defaulted to *allow*. DCENT_OS registered the row as
    all-``Denied``, so the typed policy now answers and the answer is no.
    """
    route_ids = [f.route_id for f in installer.iter_install_support_facts()]
    assert "bcb100-s19jpro-passthrough-lab" not in route_ids

    policy = policy_for("bcb100-s19jpro")
    assert policy is not None, (
        "the absence must come from a registered denial, not from a missing row "
        "— an absent row is exactly the fail-open state this replaced"
    )
    assert policy.install_authorization == "denied"
    assert policy.installable_artifact is False
    assert policy.install_authorized is False


def test_phase1f_bcb100_fact_definition_is_retained_and_still_evidence_gap():
    """The fact is FILTERED, not deleted — deleting it would lose the record.

    ``iter_install_support_facts`` applies the enablement filter last, so the
    underlying declaration is still there (still ``evidence-gap``, still
    ``passthrough_only``, still double-gated) and would return the moment the
    ``BoardDesc`` row is promoted off ``Denied``. This pins that we suppressed
    an authorization, not erased the engineering.
    """
    with mock.patch.object(
        installer, "_install_fact_allowed_by_enablement", return_value=True
    ):
        facts = installer.iter_install_support_facts()
    fact = next(f for f in facts if f.route_id == "bcb100-s19jpro-passthrough-lab")
    assert fact.board_family == "bcb100"
    assert fact.board_target == "bcb100-s19jpro"
    assert fact.install_method == "runtime"
    assert fact.planner_outcome == "evidence-gap"
    assert fact.proof_scope == "passthrough_only"
    assert "auth-ssh" in fact.required_capabilities
    assert "bcb100-accept-unverified" in fact.required_capabilities


# ---------------------------------------------------------------------------
# Plumbing — accept_bcb100_passthrough_lab kwarg flows into the plan.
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


def _bcb100_gather_output() -> str:
    lines = [
        "KERNEL_VER=5.10.61-stm32mp",
        "HOSTNAME=miner",
        "ARCH=armv7l",
        "MAC=aa:bb:cc:dd:ee:ff",
        "FW_TYPE=stock",
        "FW_VER=stock",
        "SOC=stm32mp157",
        "UIO_COUNT=0",
        "MTD_COUNT=0",
        "HAS_UBI=no",
        "HAS_FLASH_ERASE=no",
        "HAS_NANDWRITE=no",
        "HAS_UBIUPDATEVOL=no",
        "HAS_UBIFORMAT=no",
        "HAS_NANDDUMP=no",
        "HAS_SHA256SUM=yes",
        "TMP_FREE_KB=180000",
        "RAM_MB=512",
        "NAND_BLOCK0=ok",
        "HWID=bcb100-s19jpro",
        "MODEL=Antminer S19j Pro",
        "GATHER_DONE",
    ]
    return "\n".join(lines) + "\n"


def test_create_install_plan_accept_bcb100_kwarg_flows(monkeypatch):
    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _FakeSSHSession(_bcb100_gather_output())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)

    plan = asyncio.run(
        create_install_plan(
            Miner(ip="203.0.113.250"),
            package=None,
            accept_bcb100_passthrough_lab=True,
        )
    )
    assert plan.bcb100_passthrough_lab_accepted is True
    assert plan.board_family == "bcb100"


def test_create_install_plan_bcb100_dry_run_evidence_gap(monkeypatch):
    """Without bench evidence, BCB100 stays out of `supported` planner_outcome."""
    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _FakeSSHSession(_bcb100_gather_output())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)

    plan = asyncio.run(
        create_install_plan(Miner(ip="203.0.113.250"), package=None)
    )
    assert plan.board_family == "bcb100"
    assert plan.bcb100_passthrough_lab_accepted is False
    assert plan.planner_outcome != "supported"
