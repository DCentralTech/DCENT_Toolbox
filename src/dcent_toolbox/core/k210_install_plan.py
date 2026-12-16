# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""K210 install-plan builder — structured, receipt-gated, never executable.

This is the locked planner precursor (workflow lane w1-installplan) for the
Canaan Avalon K210 install surface.  It renders a *structured* plan whose
every executable-class step requires an admitted gauntlet receipt, and with
zero admitted receipts — today's state — it emits the canonical refusal plan
enumerating exactly which gates/receipts are missing.

Admission boundary (fail-closed by construction):

* The planner does NOT verify signatures or bundles.  The dcentos-avalon
  gauntlet (dcentos-avalon/scripts/k210_gauntlet.py check --model
  <model> --<kind>-bundle <bundle>``) owns admission; this module models an
  "admitted receipt" purely as an input interface.
* Today every gauntlet signing contract in
  dcentos-avalon/gauntlet/k210_models.json has a null trust
  anchor, so NO bundle can be admitted by the gauntlet at all.  This module
  mirrors that truth: only explicitly ``synthetic=True`` receipt objects
  (test constructs) are ever counted toward a gate.  A non-synthetic receipt
  is noted and ignored — fabricated "real" inputs cannot reach anything but
  the refusal plan.
* The eleven-preinstall-admitted outcome is ``plan_ready_locked``: a fully-
  formed but NON-executable plan.  Those inputs are the canonical cumulative
  chain from discovery through exact-scope release preauthorization.  The
  twelfth bundle is deliberately a post-install witnessed capstone, so it can
  never be a precondition for the install it records; legacy AES0-only
  replacement/rollback receipts cannot satisfy either phase.  Every step carries
  ``executable: False`` plus an ``unlock_authority`` note.  There is no code
  path in this module that flips ``executable`` to True — the separate future
  w3-executor lane owns that, gated on real gauntlet admissions with pinned
  trust anchors.
* ``plan_authorized`` is unreachable today by construction: the plan
  constructor asserts why (a private authorization basis that only the future
  executor lane will possess) and this module never passes it.

This module performs no I/O against miners, no network/USB/serial contact,
no signature verification, and no artifact materialization.  Its output
grants no contact, flash, OTA, install, or release authority.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Iterable, Optional

from dcent_toolbox.core.k210_gauntlet import (
    K210GauntletSnapshot,
    load_k210_gauntlet_snapshot,
    render_k210_gate_blockers,
)

__all__ = [
    "K210ReceiptKind",
    "K210ReceiptContract",
    "K210_RECEIPT_CONTRACTS",
    "K210AdmittedReceipt",
    "K210PlanStep",
    "K210InstallPlan",
    "SUPPORTED_K210_INSTALL_MODELS",
    "OUTCOME_REFUSED",
    "OUTCOME_LOCKED",
    "OUTCOME_AUTHORIZED",
    "K210_PLAN_OUTCOMES",
    "normalize_k210_model",
    "build_k210_install_plan",
    "summarize_plan",
]


#: Refusal: at least one required gauntlet receipt is not admitted.
OUTCOME_REFUSED = "refused_missing_receipts"
#: All eleven preinstall receipts admitted: a formed but LOCKED plan.
OUTCOME_LOCKED = "plan_ready_locked"
#: UNREACHABLE today by construction — see :class:`K210InstallPlan`.
OUTCOME_AUTHORIZED = "plan_authorized"

K210_PLAN_OUTCOMES = (OUTCOME_REFUSED, OUTCOME_LOCKED, OUTCOME_AUTHORIZED)

#: The only strings that can ever satisfy the step/plan unlock latches.
#: Deliberately NOT exported: the future w3-executor lane (real gauntlet
#: admissions with pinned trust anchors) owns them; no code in this module
#: references them outside the two latch checks below.
_EXECUTOR_UNLOCK_AUTHORITY = "w3-executor-lane:real-gauntlet-admissions"
_AUTHORIZED_BASIS = "w3-executor-lane:real-gauntlet-admissions"

#: Unlock note attached to every LOCKED (non-executable) plan step.  Wording
#: intentionally does NOT contain the private latch literal above.
_STEP_UNLOCK_NOTE = (
    "locked non-executable precursor: only the future w3-executor lane, gated "
    "on gauntlet-admitted bundles with pinned trust anchors, may ever mark a "
    "K210 plan step executable; this planner has no such code path"
)

#: The exact models the K210 install surface maps today (mirrors the
#: ``avalon-k210-a1246``/``avalon-k210-a1246n`` board targets in
#: :mod:`dcent_toolbox.core.installer`).  An unidentified model gets a
#: refusal with NO gate enumeration — never a wrong-model claim.
SUPPORTED_K210_INSTALL_MODELS: dict = {
    "a1246": {
        "board_target": "avalon-k210-a1246",
        "route_id": "stock-avalon-k210-a1246-evidence-gap",
        "display": (
            "AvalonMiner A1246 (Canaan K210 controller, A3200/A3201 ASIC line, "
            "gauntlet target a1246)"
        ),
    },
    "a1246n": {
        "board_target": "avalon-k210-a1246n",
        "route_id": "stock-avalon-k210-a1246n-evidence-gap",
        "display": (
            "AvalonMiner A1246N (Canaan K210 controller, A3200-Plus ASIC, "
            "gauntlet target a1246n — the only A12 target with held-firmware "
            "controller evidence)"
        ),
    },
}


class K210ReceiptKind(str, Enum):
    """The twelve canonical gauntlet bundles an install plan is gated on."""

    DISCOVERY = "discovery"
    FIXTURE = "fixture"
    CAPTURE = "capture"
    RECOVERY = "recovery"
    BOOT_POLICY = "boot_policy"
    ROUTE_REPLACEMENT = "route_replacement"
    ROUTE_ROLLBACK = "route_rollback"
    FIRST_LIGHT = "first_light"
    BENCH = "bench"
    ENDURANCE = "endurance"
    RELEASE_PREAUTHORIZATION = "release_preauthorization"
    RELEASE = "release"


@dataclass(frozen=True)
class K210ReceiptContract:
    """One gauntlet receipt contract, pinned from the manifest's own shape."""

    #: Planner-facing kind (enum member value).
    kind: K210ReceiptKind
    #: Canonical manifest receipt/preauthorization kind string.
    receipt_kind: str
    #: Manifest contract key owning the trust-anchor state.
    manifest_contract: str
    #: Repo-relative verifier script (the runbook for producing a bundle).
    verifier: str
    #: Gauntlet ``check`` admission flag for this bundle kind.
    check_flag: str
    #: Gauntlet production gates this bundle advances. An empty tuple means
    #: a required exact-chain prerequisite with no direct gate promotion.
    gate_ids: tuple[str, ...]
    #: Stage discriminator when one manifest receipt kind serves several
    #: separately signed cumulative qualifications.
    qualification_class: str = ""


#: Canonical cumulative descriptor order used by the workflow terminal.
K210_RECEIPT_CONTRACTS: tuple[K210ReceiptContract, ...] = (
    K210ReceiptContract(
        kind=K210ReceiptKind.DISCOVERY,
        receipt_kind="dcent_k210_read_only_discovery_receipt",
        manifest_contract="discovery_contract",
        verifier="projects/dcentos-avalon/scripts/k210_discovery_receipt.py",
        check_flag="--discovery-bundle",
        gate_ids=("exact_model_identity",),
    ),
    K210ReceiptContract(
        kind=K210ReceiptKind.FIXTURE,
        receipt_kind="dcent_k210_fixture_qualification_receipt",
        manifest_contract="fixture_contract",
        verifier="projects/dcentos-avalon/scripts/k210_fixture_receipt.py",
        check_flag="--fixture-bundle",
        gate_ids=(),
    ),
    K210ReceiptContract(
        kind=K210ReceiptKind.CAPTURE,
        receipt_kind="dcent_k210_passive_capture_receipt",
        manifest_contract="capture_contract",
        verifier="projects/dcentos-avalon/scripts/k210_capture_receipt.py",
        check_flag="--capture-bundle",
        gate_ids=(),
    ),
    K210ReceiptContract(
        kind=K210ReceiptKind.RECOVERY,
        receipt_kind="dcent_k210_stock_recovery_receipt",
        manifest_contract="recovery_contract",
        verifier="projects/dcentos-avalon/scripts/k210_recovery_receipt.py",
        check_flag="--recovery-bundle",
        gate_ids=("stock_restore",),
    ),
    K210ReceiptContract(
        kind=K210ReceiptKind.BOOT_POLICY,
        receipt_kind="dcent_k210_boot_policy_receipt",
        manifest_contract="boot_policy_contract",
        verifier="projects/dcentos-avalon/scripts/k210_boot_policy_receipt.py",
        check_flag="--boot-policy-bundle",
        gate_ids=("boot_policy",),
    ),
    K210ReceiptContract(
        kind=K210ReceiptKind.ROUTE_REPLACEMENT,
        receipt_kind="dcent_k210_route_replacement_firmware_receipt",
        manifest_contract="replacement_firmware_contract",
        verifier="projects/dcentos-avalon/scripts/k210_route_replacement_receipt.py",
        check_flag="--replacement-bundle",
        gate_ids=("replacement_firmware",),
    ),
    K210ReceiptContract(
        kind=K210ReceiptKind.ROUTE_ROLLBACK,
        receipt_kind="dcent_k210_route_rollback_receipt",
        manifest_contract="rollback_contract",
        verifier="projects/dcentos-avalon/scripts/k210_route_rollback_receipt.py",
        check_flag="--rollback-bundle",
        gate_ids=("rollback_recovery",),
    ),
    K210ReceiptContract(
        kind=K210ReceiptKind.FIRST_LIGHT,
        receipt_kind="dcent_k210_bench_endurance_receipt",
        manifest_contract="bench_endurance_contract",
        verifier="projects/dcentos-avalon/scripts/k210_bench_endurance_receipt.py",
        check_flag="--first-light-bundle",
        gate_ids=("asic_control", "thermal_power_safety"),
        qualification_class="first_light",
    ),
    K210ReceiptContract(
        kind=K210ReceiptKind.BENCH,
        receipt_kind="dcent_k210_bench_endurance_receipt",
        manifest_contract="bench_endurance_contract",
        verifier="projects/dcentos-avalon/scripts/k210_bench_endurance_receipt.py",
        check_flag="--bench-bundle",
        gate_ids=("bench_mining",),
        qualification_class="bounded_bench_mining",
    ),
    K210ReceiptContract(
        kind=K210ReceiptKind.ENDURANCE,
        receipt_kind="dcent_k210_bench_endurance_receipt",
        manifest_contract="bench_endurance_contract",
        verifier="projects/dcentos-avalon/scripts/k210_bench_endurance_receipt.py",
        check_flag="--endurance-bundle",
        gate_ids=("endurance_faults",),
        qualification_class="fault_endurance",
    ),
    K210ReceiptContract(
        kind=K210ReceiptKind.RELEASE_PREAUTHORIZATION,
        receipt_kind="dcent_k210_release_preauthorization",
        manifest_contract="release_contract",
        verifier="projects/dcentos-avalon/scripts/k210_release_receipt.py",
        check_flag="--release-preauthorization-bundle",
        gate_ids=(),
    ),
    K210ReceiptContract(
        kind=K210ReceiptKind.RELEASE,
        receipt_kind="dcent_k210_release_capstone_receipt",
        manifest_contract="release_contract",
        verifier="projects/dcentos-avalon/scripts/k210_release_receipt.py",
        check_flag="--release-bundle",
        gate_ids=("release_authority",),
    ),
)

_PREINSTALL_CONTRACTS = tuple(
    contract
    for contract in K210_RECEIPT_CONTRACTS
    if contract.kind is not K210ReceiptKind.RELEASE
)
_TOTAL_PREINSTALL_RECEIPTS = len(_PREINSTALL_CONTRACTS)
_TOTAL_CHAIN_RECEIPTS = len(K210_RECEIPT_CONTRACTS)


@dataclass(frozen=True)
class K210AdmittedReceipt:
    """Input interface for one gauntlet-admitted receipt.

    The planner never verifies this object; the gauntlet owns admission.
    Today no contract trust anchor is pinned, so no genuinely admitted
    receipt can exist — only ``synthetic=True`` test constructs are counted,
    and everything else is noted and ignored.
    """

    kind: K210ReceiptKind
    #: Gauntlet target id the receipt is bound to (e.g. ``"a1246"``).
    model: str
    #: SHA-256 of the admitted bundle (provenance pinning only).
    bundle_sha256: str = ""
    #: For route-replacement receipts: the installed member SHA-256.
    artifact_sha256: str = ""
    #: Who/what admitted it (e.g. a gauntlet ``check`` transcript reference).
    provenance: str = ""
    #: Test-only construct marker.  The ONLY receipts this planner counts.
    synthetic: bool = False


@dataclass(frozen=True)
class K210PlanStep:
    """One structured planner step — a missing-receipt enumeration row or a
    locked, non-executable precursor step of the formed plan."""

    kind: str
    description: str
    requires_receipt: Optional[K210ReceiptKind] = None
    artifact_sha256: Optional[str] = None
    #: Gauntlet production gates this receipt advances (receipt rows).
    gate_ids: tuple[str, ...] = ()
    #: Current gate states from the snapshot (receipt rows).
    gate_state: str = ""
    #: Runbook/reference path (receipt rows).
    reference: str = ""
    #: LOCKED False by construction; no code path in this module sets True.
    executable: bool = False
    #: Who may ever flip ``executable`` (locked-plan steps).
    unlock_authority: str = ""

    def __post_init__(self) -> None:
        if self.executable and _EXECUTOR_UNLOCK_AUTHORITY not in self.unlock_authority:
            raise ValueError(
                "K210PlanStep.executable=True requires the w3-executor unlock "
                "authority; this planner never grants it"
            )


@dataclass(frozen=True)
class K210InstallPlan:
    """The planner output: a refusal enumeration, or a LOCKED non-executable
    plan.  ``plan_authorized`` exists in the vocabulary for the future
    w3-executor lane only."""

    model: str
    outcome: str
    steps: tuple[K210PlanStep, ...] = ()
    admitted_receipt_kinds: tuple[K210ReceiptKind, ...] = ()
    missing_receipt_kinds: tuple[K210ReceiptKind, ...] = ()
    pending_post_install_receipt_kinds: tuple[K210ReceiptKind, ...] = ()
    gauntlet_source: str = ""
    gauntlet_source_path: str = ""
    gauntlet_scope: str = ""
    gate_chain: str = ""
    refused_reason: str = ""
    notes: tuple[str, ...] = ()
    #: Only ever valid for ``plan_authorized``; this module never sets it.
    authorization_basis: str = ""

    def __post_init__(self) -> None:
        if self.outcome not in K210_PLAN_OUTCOMES:
            raise ValueError(f"unknown K210 plan outcome {self.outcome!r}")
        if (
            self.outcome == OUTCOME_AUTHORIZED
            and self.authorization_basis != _AUTHORIZED_BASIS
        ):
            # The constructor ASSERTS WHY: reaching this outcome requires the
            # private w3-executor authorization basis (real gauntlet
            # admissions with pinned trust anchors).  Nothing in this module
            # — and nothing reachable from any real invocation today —
            # possesses it, so the outcome is unreachable by construction.
            raise ValueError(
                "outcome 'plan_authorized' requires the w3-executor "
                "authorization basis; the K210 install planner never "
                "constructs it (no gauntlet trust anchor is pinned today)"
            )

    @property
    def is_refused(self) -> bool:
        return self.outcome == OUTCOME_REFUSED

    @property
    def all_steps_locked(self) -> bool:
        return all(not step.executable for step in self.steps)


def normalize_k210_model(model: str) -> str:
    """Normalize gauntlet target id / toolbox board_target spellings.

    Accepts ``a1246``/``A1246N`` and the planner-facing
    ``avalon-k210-a1246[-n]`` board-target spellings; everything else passes
    through unchanged and fails the supported-model check.
    """

    text = str(model or "").strip().lower()
    prefix = "avalon-k210-"
    if text.startswith(prefix):
        text = text[len(prefix) :]
    return text


def _gate_state(snapshot: K210GauntletSnapshot, gate_id: str) -> str:
    if gate_id not in {snapshot_gate for snapshot_gate, _ in snapshot.gates}:
        return "NOT QUALIFIED (gate absent from snapshot)"
    return "qualified" if gate_id in set(snapshot.qualified_gates) else "NOT QUALIFIED"


def _gate_description(snapshot: K210GauntletSnapshot, gate_id: str) -> str:
    for snapshot_gate, description in snapshot.gates:
        if snapshot_gate == gate_id:
            return description
    return ""


def _count_admitted_receipts(
    model_id: str, admitted_receipts: Iterable[K210AdmittedReceipt]
) -> tuple[dict, tuple[str, ...]]:
    """Return (counted receipts by kind, skip notes).  Fail-closed: only
    synthetic receipts bound to this exact model are counted."""

    counted: dict = {}
    notes: list = []
    for receipt in admitted_receipts:
        if not isinstance(receipt, K210AdmittedReceipt):
            raise TypeError(
                "admitted_receipts entries must be K210AdmittedReceipt objects"
            )
        try:
            kind = (
                receipt.kind
                if isinstance(receipt.kind, K210ReceiptKind)
                else K210ReceiptKind(receipt.kind)
            )
        except ValueError:
            notes.append(
                f"receipt with unknown kind {receipt.kind!r} not counted for "
                f"{model_id!r}"
            )
            continue
        if normalize_k210_model(receipt.model) != model_id:
            notes.append(
                f"{kind.value} receipt bound to model {receipt.model!r} not "
                f"counted for {model_id!r} (exact-model discipline)"
            )
            continue
        if not receipt.synthetic:
            notes.append(
                f"{kind.value} receipt presented without the synthetic test "
                "marker: NOT counted — the gauntlet owns admission, no "
                "signing-contract trust anchor is pinned today, so no "
                "non-synthetic admitted receipt can exist"
            )
            continue
        bundle_sha256 = str(receipt.bundle_sha256).lower()
        if len(bundle_sha256) != 64 or any(
            char not in "0123456789abcdef" for char in bundle_sha256
        ):
            notes.append(
                f"{kind.value} receipt has no canonical bundle SHA-256: NOT counted"
            )
            continue
        if kind is K210ReceiptKind.ROUTE_REPLACEMENT:
            artifact_sha256 = str(receipt.artifact_sha256).lower()
            if len(artifact_sha256) != 64 or any(
                char not in "0123456789abcdef" for char in artifact_sha256
            ):
                notes.append(
                    "route_replacement receipt has no canonical installed-artifact "
                    "SHA-256: NOT counted"
                )
                continue
        if kind in counted:
            raise ValueError(
                f"duplicate admitted receipt kind {kind.value!r} is ambiguous"
            )
        counted[kind] = receipt
    return counted, tuple(notes)


def _missing_receipt_step(
    model_id: str, contract: K210ReceiptContract, snapshot: K210GauntletSnapshot
) -> K210PlanStep:
    """One refusal-enumeration row: missing receipt + gate state + runbook."""

    bundle_label = contract.receipt_kind
    if contract.qualification_class:
        bundle_label += f":{contract.qualification_class}"
    if contract.gate_ids:
        states = tuple(
            (gate_id, _gate_state(snapshot, gate_id))
            for gate_id in contract.gate_ids
        )
        state = "; ".join(f"{gate_id}={value}" for gate_id, value in states)
        descriptions = tuple(
            description
            for gate_id in contract.gate_ids
            if (description := _gate_description(snapshot, gate_id))
        )
        text = f"{bundle_label} is missing: {state}"
        if descriptions:
            text += " — " + " ".join(descriptions)
    else:
        state = "required exact-chain prerequisite (no direct gate promotion)"
        text = f"{bundle_label} is missing: {state}"
    return K210PlanStep(
        kind="missing-receipt",
        description=text,
        requires_receipt=contract.kind,
        gate_ids=contract.gate_ids,
        gate_state=state,
        reference=(
            f"runbook: {contract.verifier}; admission: "
            f"py -3 projects/dcentos-avalon/scripts/k210_gauntlet.py check "
            f"--model {model_id} {contract.check_flag} <bundle.json>"
        ),
    )


def _locked_plan(
    model_id: str,
    snapshot: K210GauntletSnapshot,
    counted: dict,
    receipt_notes: tuple[str, ...],
) -> K210InstallPlan:
    """The eleven-preinstall-admitted LOCKED plan: fully formed, entirely
    non-executable, every step carrying its unlock authority note."""

    replacement = counted.get(K210ReceiptKind.ROUTE_REPLACEMENT)
    artifact_sha256 = (
        replacement.artifact_sha256
        if replacement is not None and replacement.artifact_sha256
        else None
    )

    def step(
        kind: str,
        description: str,
        receipt: K210ReceiptKind,
        sha: Optional[str] = None,
    ) -> K210PlanStep:
        return K210PlanStep(
            kind=kind,
            description=description,
            requires_receipt=receipt,
            artifact_sha256=sha,
            executable=False,
            unlock_authority=_STEP_UNLOCK_NOTE,
        )

    steps = (
        step(
            "preflight-identity-join",
            "Exact-join the target unit identity (model, controller revision, "
            "ASIC family, cooling class, PSU, hashboard topology) to the "
            "admitted discovery receipt; any mismatch aborts before any other "
            "step.",
            K210ReceiptKind.DISCOVERY,
        ),
        step(
            "fixture-custody-join",
            "Require the admitted exact-unit electrical fixture, independent "
            "cutoff, cooling custody, instrument calibration, and no-back-power "
            "dispositions before any recovery, probing, or deployment action.",
            K210ReceiptKind.FIXTURE,
        ),
        step(
            "capture-contract-join",
            "Bind the source-reproducible admitted P1 capture and physical "
            "channel map used to derive the revision-scoped ASIC transport; "
            "public AV/CN/K230 layouts cannot substitute.",
            K210ReceiptKind.CAPTURE,
        ),
        step(
            "stock-backup-and-recovery-ordering",
            "Verify the exact-unit stock backup against the admitted recovery "
            "receipt: two matching full-device reads and two "
            "existing-flash-independent restore mechanisms including an "
            "external programmer, with full readback and stock cold-boot/"
            "identity proof. Recovery custody must precede every mutation.",
            K210ReceiptKind.RECOVERY,
        ),
        step(
            "boot-route-compatibility-check",
            "Confirm the exact selected native AES0, ROM-ISP SRAM, JTAG SRAM, "
            "or clean replacement-controller route against the admitted boot "
            "policy; a different or merely higher-priority route is refused.",
            K210ReceiptKind.BOOT_POLICY,
        ),
        step(
            "route-artifact-binding",
            "Bind the route-specific installed member byte-exactly to the "
            "canonical schema-2 replacement receipt. The aggregate artifact-"
            "set digest is never treated as the deployable member digest.",
            K210ReceiptKind.ROUTE_REPLACEMENT,
            artifact_sha256,
        ),
        step(
            "exact-route-rollback-preflight",
            "Require the independently witnessed schema-2 rollback result for "
            "the same selected route, artifact, unit, no-clobber boundary, and "
            "stock restoration chain before forming an install plan.",
            K210ReceiptKind.ROUTE_ROLLBACK,
        ),
        step(
            "first-light-qualification-join",
            "Require the triple-reviewed first-light receipt that exact-joins "
            "the route and proves both ASIC control and independent thermal/"
            "power safety; a raw capture alone is insufficient.",
            K210ReceiptKind.FIRST_LIGHT,
        ),
        step(
            "bounded-bench-qualification-join",
            "Require the witnessed bounded-mining receipt exact-joined to "
            "first light, including pool/share accounting and bounded runtime "
            "telemetry.",
            K210ReceiptKind.BENCH,
        ),
        step(
            "fault-endurance-qualification-join",
            "Require the witnessed fault/endurance receipt exact-joined to "
            "bench, including the complete fault campaign and soak evidence.",
            K210ReceiptKind.ENDURANCE,
        ),
        step(
            "exact-scope-install-preauthorization",
            "Require the signed exact-scope preauthorization for this unit, "
            "route, artifact, recovery chain, limits, time window, and "
            "emergency-stop owner. It authorizes no generic future action.",
            K210ReceiptKind.RELEASE_PREAUTHORIZATION,
        ),
        step(
            "witnessed-release-capstone",
            "Bind full post-install readback and acceptance to the witnessed "
            "release capstone. Any mismatch must divert to the already-proven "
            "exact-route stock restore path.",
            K210ReceiptKind.RELEASE,
            artifact_sha256,
        ),
    )
    notes = [
        render_k210_gate_blockers(snapshot),
        (
            "plan_ready_locked is the ceiling of this planner lane: a "
            "fully-formed, receipt-bound, NON-executable precursor. The "
            "separate future w3-executor lane owns any execution authority, "
            "gated on real gauntlet admissions with pinned trust anchors; "
            "no step here runs, contacts a miner, or writes anything."
        ),
        (
            "Admitted receipts counted for this plan were explicitly "
            "synthetic test constructs; no gauntlet signing contract has a "
            "pinned trust anchor today, so no real admitted receipt exists."
        ),
        (
            "The witnessed release capstone is a mandatory post-install "
            "receipt, not a precondition for its own install. Terminal "
            f"qualification still requires all {_TOTAL_CHAIN_RECEIPTS} bundles."
        ),
        *receipt_notes,
    ]
    return K210InstallPlan(
        model=model_id,
        outcome=OUTCOME_LOCKED,
        steps=steps,
        admitted_receipt_kinds=tuple(
            contract.kind
            for contract in K210_RECEIPT_CONTRACTS
            if contract.kind in counted
        ),
        missing_receipt_kinds=(),
        pending_post_install_receipt_kinds=(K210ReceiptKind.RELEASE,)
        if K210ReceiptKind.RELEASE not in counted
        else (),
        gauntlet_source=snapshot.source,
        gauntlet_source_path=snapshot.source_path,
        gauntlet_scope=snapshot.scope,
        gate_chain=snapshot.gate_chain,
        notes=tuple(notes),
    )


def _refused_plan(
    model_id: str,
    snapshot: K210GauntletSnapshot,
    counted: dict,
    receipt_notes: tuple[str, ...],
) -> K210InstallPlan:
    missing = tuple(
        contract
        for contract in _PREINSTALL_CONTRACTS
        if contract.kind not in counted
    )
    steps = tuple(
        _missing_receipt_step(model_id, contract, snapshot) for contract in missing
    )
    reason = (
        f"{len(missing)} of {_TOTAL_PREINSTALL_RECEIPTS} required preinstall "
        f"gauntlet receipts missing for {model_id!r}; the K210 install planner "
        "refuses to form any plan while a required receipt is absent."
    )
    notes = [
        render_k210_gate_blockers(snapshot),
        (
            "This planner is the locked w1-installplan precursor: it emits "
            "structured refusal/locked plans only and never an executable "
            "write plan."
        ),
        *receipt_notes,
    ]
    return K210InstallPlan(
        model=model_id,
        outcome=OUTCOME_REFUSED,
        steps=steps,
        admitted_receipt_kinds=tuple(
            contract.kind
            for contract in K210_RECEIPT_CONTRACTS
            if contract.kind in counted
        ),
        missing_receipt_kinds=tuple(contract.kind for contract in missing),
        pending_post_install_receipt_kinds=(K210ReceiptKind.RELEASE,),
        gauntlet_source=snapshot.source,
        gauntlet_source_path=snapshot.source_path,
        gauntlet_scope=snapshot.scope,
        gate_chain=snapshot.gate_chain,
        refused_reason=reason,
        notes=tuple(notes),
    )


def build_k210_install_plan(
    model: str,
    gauntlet_state: Optional[K210GauntletSnapshot] = None,
    admitted_receipts: Iterable[K210AdmittedReceipt] = (),
) -> K210InstallPlan:
    """Build the K210 install plan for one gauntlet target.

    * zero admitted receipts (today) -> the canonical refusal plan whose
      steps enumerate, in gauntlet gate order, each missing receipt, its
      current gate state, and the runbook/reference path;
    * partial receipts -> refusal listing exactly the remaining ones;
    * all eleven preinstall bundles admitted (only possible with explicit
      synthetic test receipts today) -> ``plan_ready_locked``: a fully-formed
      plan in which every step is non-executable and carries an unlock-
      authority note. The final release capstone remains a post-install
      requirement and is never made a precondition for its own install.

    ``gauntlet_state`` is a :class:`K210GauntletSnapshot`; when omitted the
    manifest loader runs with its pinned-fallback degradation.  Unknown
    models are refused without any gate enumeration (never a wrong-model
    claim).  This function has no code path to ``plan_authorized`` or to an
    executable step.
    """

    if gauntlet_state is None:
        snapshot = load_k210_gauntlet_snapshot()
    elif isinstance(gauntlet_state, K210GauntletSnapshot):
        snapshot = gauntlet_state
    else:
        raise TypeError("gauntlet_state must be a K210GauntletSnapshot")

    model_id = normalize_k210_model(model)
    if model_id not in SUPPORTED_K210_INSTALL_MODELS:
        return K210InstallPlan(
            model=model_id or "<empty>",
            outcome=OUTCOME_REFUSED,
            steps=(),
            admitted_receipt_kinds=(),
            missing_receipt_kinds=(),
            gauntlet_source=snapshot.source,
            gauntlet_source_path=snapshot.source_path,
            gauntlet_scope=snapshot.scope,
            gate_chain=snapshot.gate_chain,
            refused_reason=(
                f"unknown or unsupported K210 model {model_id!r}: the install-"
                "plan surface maps exactly a1246/a1246n; the exact model must "
                "be identified (that is the discovery receipt's job) before "
                "any gate state or receipt plan is enumerated for it"
            ),
            notes=(
                render_k210_gate_blockers(snapshot),
                "Never a wrong-model claim: no receipt enumeration is emitted "
                "for an unidentified model.",
            ),
        )

    counted, receipt_notes = _count_admitted_receipts(model_id, admitted_receipts)
    if any(contract.kind not in counted for contract in _PREINSTALL_CONTRACTS):
        return _refused_plan(model_id, snapshot, counted, receipt_notes)
    return _locked_plan(model_id, snapshot, counted, receipt_notes)


def summarize_plan(plan: K210InstallPlan) -> str:
    """Operator-facing text for a built plan (refusal or locked)."""

    lines: list = []
    if plan.outcome == OUTCOME_REFUSED:
        if plan.missing_receipt_kinds:
            lines.append(
                f"K210 install plan for {plan.model}: REFUSED — "
                f"{len(plan.missing_receipt_kinds)} of "
                f"{_TOTAL_PREINSTALL_RECEIPTS} preinstall gauntlet receipts missing."
            )
        else:
            lines.append(f"K210 install plan for {plan.model}: REFUSED.")
        if plan.refused_reason:
            lines.append(f"Reason: {plan.refused_reason}")
        if plan.steps:
            lines.append("Missing bundles, in cumulative preinstall order:")
        for index, step in enumerate(plan.steps, start=1):
            receipt = step.requires_receipt.value if step.requires_receipt else "?"
            gates = "+".join(step.gate_ids) if step.gate_ids else "prerequisite"
            lines.append(
                f"{index}. {receipt} receipt missing — gate {gates}: "
                f"{step.gate_state}"
            )
            if step.description:
                lines.append(f"   {step.description}")
            if step.reference:
                lines.append(f"   {step.reference}")
    elif plan.outcome == OUTCOME_LOCKED:
        lines.append(
            f"K210 install plan for {plan.model}: READY but LOCKED — every "
            "step non-executable."
        )
        admitted = ", ".join(kind.value for kind in plan.admitted_receipt_kinds)
        lines.append(f"Admitted receipts (synthetic test constructs): {admitted}")
        if plan.pending_post_install_receipt_kinds:
            pending = ", ".join(
                kind.value for kind in plan.pending_post_install_receipt_kinds
            )
            lines.append(f"Pending mandatory post-install receipts: {pending}")
        for index, step in enumerate(plan.steps, start=1):
            lines.append(
                f"{index}. [{step.kind}] (executable: False) {step.description}"
            )
            if step.artifact_sha256:
                lines.append(f"   artifact sha256: {step.artifact_sha256}")
            if step.unlock_authority:
                lines.append(f"   unlock authority: {step.unlock_authority}")
    else:
        lines.append(
            f"K210 install plan for {plan.model}: outcome {plan.outcome} "
            "(owned by the future w3-executor lane)."
        )
    if plan.gate_chain:
        lines.append(f"Gauntlet gate chain ({plan.gauntlet_source}): {plan.gate_chain}")
    lines.extend(plan.notes)
    return "\n".join(lines)
