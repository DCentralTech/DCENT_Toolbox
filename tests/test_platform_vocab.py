# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fail-closed drift gate for the canonical platform vocabulary.

Every capability / planner-outcome / proof-scope / install-method string the
codebase actually emits must be a member of the corresponding enum in
``core.platform_vocab``. If someone adds a backend capability ``"pool-rw"``
(typo) or a fact with ``proof_scope="exact-target"`` (wrong separator), one of
these tests fails and names the offending token. That is the whole point: the
vocabulary stops being free-form the moment this gate is green.

These tests also pin the byte-identity property (enum member == legacy string)
so existing ``== "pools-rw"`` comparisons keep working.
"""

from __future__ import annotations

from dcent_toolbox.core import generated_capability as gc
from dcent_toolbox.core import platform_vocab as pv
from dcent_toolbox.core import support_matrix as sm


def _fact_field(attr):
    from dcent_toolbox.core.installer import iter_install_support_facts

    values = set()
    for fact in iter_install_support_facts():
        v = getattr(fact, attr)
        if isinstance(v, (tuple, list)):
            values.update(v)
        else:
            values.add(v)
    return values


# ── Byte-identity: members ARE the legacy strings ─────────────────────────
def test_capability_members_are_byte_identical_strings():
    assert pv.Capability.POOLS_RW == "pools-rw"
    assert pv.Capability.POWER_CONTROL == "power-control"
    assert pv.InstallCapability.RESTORE_VERIFIED == "restore-verified"
    assert pv.PlannerOutcome.EVIDENCE_GAP == "evidence-gap"
    assert pv.ProofScope.EXACT_TARGET_LAB_ONLY == "exact_target_lab_only"
    # str subclass — usable anywhere a raw string is
    assert isinstance(pv.Capability.BACKUP, str)
    assert f"{pv.ProofScope.EXACT_TARGET}" == "exact_target"


def test_enums_have_no_duplicate_values():
    for enum_cls in (pv.Capability, pv.InstallCapability, pv.PlannerOutcome, pv.ProofScope):
        values = [m.value for m in enum_cls]
        assert len(values) == len(set(values)), f"{enum_cls.__name__} has duplicate values"


def test_platform_vocab_matches_generated_capability_schema_mirror():
    assert pv.CAPABILITY_SCHEMA_VERSION == gc.CAPABILITY_SCHEMA_VERSION == 2
    assert tuple(m.value for m in pv.Capability) == gc.RUNTIME_CAPABILITY_VALUES
    assert tuple(m.value for m in pv.InstallCapability) == gc.INSTALL_CAPABILITY_VALUES
    assert tuple(m.value for m in pv.PlannerOutcome) == gc.PLANNER_OUTCOME_VALUES
    assert tuple(m.value for m in pv.ProofScope) == gc.PROOF_SCOPE_VALUES
    assert tuple(m.value for m in gc.SupportTier) == sm.CANONICAL_SUPPORT_TIERS
    assert sm.CANONICAL_SUPPORT_TIERS == (
        "stable",
        "beta",
        "experimental",
        "unsupported",
        "unknown",
    )


# ── Backend runtime capabilities ⊆ Capability ─────────────────────────────
def test_all_backend_capabilities_are_known():
    from dcent_toolbox.backends import iter_backend_metadata

    referenced = set()
    for _firmware, metadata in iter_backend_metadata():
        referenced.update(metadata.capabilities)
    unknown = pv.unknown_capabilities(referenced)
    assert not unknown, (
        f"Backend(s) declare capabilities not in platform_vocab.Capability: "
        f"{unknown}. Add the member (byte-identical value) or fix the typo."
    )


# ── Install-route preconditions ⊆ InstallCapability ───────────────────────
def test_all_install_required_capabilities_are_known():
    referenced = _fact_field("required_capabilities")
    unknown = pv.unknown_install_capabilities(referenced)
    assert not unknown, (
        f"Install fact(s) require capabilities not in "
        f"platform_vocab.InstallCapability: {unknown}."
    )


def test_capability_and_install_capability_are_distinct_axes():
    # They are deliberately different vocabularies; overlap only on 'backup'.
    caps = pv.enum_values(pv.Capability)
    install_caps = pv.enum_values(pv.InstallCapability)
    assert caps & install_caps == {"backup"}


# ── planner_outcome / proof_scope / install_method ────────────────────────
def test_all_planner_outcomes_are_known():
    for value in _fact_field("planner_outcome"):
        assert pv.is_planner_outcome(value), f"unknown planner_outcome {value!r}"


def test_all_proof_scopes_are_known():
    for value in _fact_field("proof_scope"):
        assert pv.is_proof_scope(value), f"unknown proof_scope {value!r}"


def test_all_install_methods_are_known():
    for value in _fact_field("install_method"):
        assert pv.is_install_method(value), (
            f"unknown install_method {value!r}; add it to platform_vocab "
            f"stage1 enum or INSTALL_METHOD_FACT_EXTRAS"
        )


def test_install_method_union_covers_stage1_enum():
    # The documented superset must actually contain the executor enum.
    assert pv.INSTALL_METHOD_ENUM_VALUES <= pv.KNOWN_INSTALL_METHODS
    assert pv.INSTALL_METHOD_ENUM_VALUES, "stage1 InstallMethod enum should be non-empty"
