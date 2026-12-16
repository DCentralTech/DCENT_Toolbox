# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Canonical platform vocabulary — the single typed source for the strings
that describe *what the toolbox can do to a device* and *how sure it is*.

Historically these lived as free-form ``str`` tuples in three-plus disjoint,
unvalidated places:

* backend runtime capabilities (``BackendMetadata.capabilities`` in
  ``backends/__init__.py``) — what a live backend can *do*;
* install-route preconditions (``InstallSupportFact.required_capabilities`` in
  ``core/installer.py``) — what must be *true/available* to run a route;
* the ``planner_outcome`` / ``proof_scope`` fields on every install fact.

A typo in any of them registered silently. This module gives each of those
vocabularies a real :class:`enum.Enum` (a ``str`` subclass, so every member is
**byte-identical** to the legacy string — ``Capability.POOLS_RW == "pools-rw"``
is ``True`` and existing string comparisons keep working unchanged). It is a
pure, additive vocabulary: importing it changes no behaviour. The value comes
from the drift gate (``tests/test_platform_vocab.py`` +
``tests/test_board_catalog_consistency.py``) which asserts every live token is a
member — so a future typo becomes a *test failure*, and (for backend
capabilities) an *import error* once ``register_backend`` validates against
:class:`Capability`.

Design rules:

* ``str, Enum`` (not 3.11's ``StrEnum``) — the package supports Python 3.9.
* Values are byte-identical to what the codebase already emits. Never rename a
  value; only add members.
* Two capability axes stay **separate** because they mean different things and
  are validated against different producers. They overlap only on ``backup``.
"""

from __future__ import annotations

from enum import Enum
from typing import Iterable

from dcent_toolbox.core import generated_capability as _generated_capability


class _VocabEnum(str, Enum):
    """A ``str``-valued Enum that is byte-identical in EVERY string context.

    Plain ``(str, Enum)`` compares equal to its value (``member == "x"``) but
    its ``str()``/``format()``/f-string still render ``"ClassName.MEMBER"`` on
    Python 3.12+ (only 3.11's ``enum.StrEnum`` changed that, which we can't use
    on 3.9). Delegating ``__str__``/``__format__`` to ``str`` makes these enums
    render as their value everywhere — so ``f"--cap {Capability.POOLS_RW}"``
    yields ``"--cap pools-rw"``, not a leaked member repr. Prevents a real
    footgun when a capability is interpolated into a command or log line.
    """

    def __str__(self) -> str:  # noqa: D105
        return str.__str__(self)

    def __format__(self, spec: str) -> str:  # noqa: D105
        return str.__format__(self, spec)


__all__ = [
    "Capability",
    "InstallCapability",
    "PlannerOutcome",
    "ProofScope",
    "CAPABILITY_SCHEMA_VERSION",
    "INSTALL_METHOD_ENUM_VALUES",
    "INSTALL_METHOD_FACT_EXTRAS",
    "KNOWN_INSTALL_METHODS",
    "enum_values",
    "is_capability",
    "is_install_capability",
    "is_planner_outcome",
    "is_proof_scope",
    "is_install_method",
]

CAPABILITY_SCHEMA_VERSION = _generated_capability.CAPABILITY_SCHEMA_VERSION


class Capability(_VocabEnum):
    """Runtime operations a live *backend* declares it can perform.

    Producer: ``@register_backend(capabilities=...)`` in each vendor backend.
    Consumer: ``BackendMetadata.capabilities`` / ``dcent support`` and (soon)
    ``backend_supports(miner, cap)`` feature negotiation. This is the "what can
    I do to a running miner" axis — NOT install preconditions.
    """

    DETECT = "detect"
    INVENTORY = "inventory"
    MONITORING = "monitoring"
    POOLS_READ = "pools-read"
    POOLS_RW = "pools-rw"
    CONFIG_READ = "config-read"
    CONFIG_RW = "config-rw"
    REBOOT = "reboot"
    LOGS_READ = "logs-read"
    BACKUP = "backup"
    RESTORE = "restore"
    FLASH_OTA = "flash-ota"
    FLASH_OTAWWW = "flash-otawww"
    NVS_GEN = "nvs-gen"
    SETTINGS_PATCH = "settings-patch"
    ASIC_OPTIONS = "asic-options"
    STATISTICS = "statistics"
    IDENTIFY = "identify"
    WIFI_SCAN = "wifi-scan"
    POWER_CONTROL = "power-control"


class InstallCapability(_VocabEnum):
    """Preconditions an *install route* requires before it can execute.

    Producer: ``InstallSupportFact.required_capabilities`` in
    ``core/installer.py``. Consumer: the planner's
    available/missing-capability gating. This is the "what must be true to
    install" axis — a route with ``restore-verified`` needs a restore-verified
    artifact, one with ``root-ssh`` needs a root shell, etc. It is deliberately
    a different type from :class:`Capability`; the two overlap only on
    ``backup`` and must not be conflated.
    """

    AUTH_SSH = "auth-ssh"
    ROOT_SSH = "root-ssh"
    PERSISTENT_INSTALL = "persistent-install"
    RUNTIME_INSTALL = "runtime-install"
    RESTORE_VERIFIED = "restore-verified"
    RECOVERY_STAGED = "recovery-staged"
    BACKUP = "backup"
    PHYSICAL_SD_CARD = "physical-sd-card"
    LUXOS_UNINSTALL = "luxos-uninstall"
    VNISH_CGMINER_DETECTED = "vnish-cgminer-detected"
    TARGET_SYSUPGRADE_FIRST_INSTALL_CAPSULE = "target-sysupgrade-first-install-capsule"
    BCB100_ACCEPT_UNVERIFIED = "bcb100-accept-unverified"
    HTTP_OTA_OR_USB_SERIAL = "http-ota-or-usb-serial"
    MANIFEST_BOARD_MATCH = "manifest-board-match"
    STOCK_BMU_ROOT_FLASHER = "stock-bmu-root-flasher"
    # Typed evidence-gap preconditions (amlogic-t21 / am3-bb NAND first-install
    # facts in core/installer.py). Each names a contract that must be proven
    # before the corresponding writer may exist.
    T21_CONTROLLER_SPECIFIC_STORAGE_MAP = "t21-controller-specific-storage-map"
    T21_RECOVERY_FLAG_OFFSET = "t21-recovery-flag-offset"
    T21_WRITE_READBACK_PROOF = "t21-write-readback-proof"
    T21_ROLLBACK_WITNESS = "t21-rollback-witness"
    BB_NAND_FIRST_INSTALL_CAPSULE = "bb-nand-first-install-capsule"
    STOCK95_SIGNED_CAPSULE = "stock95-signed-capsule"


class PlannerOutcome(_VocabEnum):
    """The planner's verdict for an install route.

    Producer/consumer: ``InstallSupportFact.planner_outcome`` +
    ``route_registry._route_class``. Ordered loosely by confidence.
    """

    SUPPORTED = "supported"
    OTA_SUPPORTED = "ota-supported"
    RUNTIME_ONLY = "runtime-only"
    EVIDENCE_GAP = "evidence-gap"


class ProofScope(_VocabEnum):
    """How much an install *route* proves — ``InstallSupportFact.proof_scope``.

    Scope is deliberately narrow: this enum models ONLY the static
    ``proof_scope`` field on install support facts. ``exact_target`` is the
    strongest; ``exact_target_lab_only`` is lab-gated; the rest are
    weaker/pending scopes. It does NOT model the separate, larger runtime
    proof-ladder vocabulary emitted by the OTA/recover/render paths
    (``upload_accepted_only``, ``management_reachable_only``,
    ``expected_version_board_model_only``, …); unifying that is a follow-up
    (proof-ladder consolidation), not part of this vocabulary.
    """

    EXACT_TARGET = "exact_target"
    EXACT_TARGET_LAB_ONLY = "exact_target_lab_only"
    LOCAL_ARTIFACT_ONLY = "local_artifact_only"
    PASSTHROUGH_ONLY = "passthrough_only"
    # Weakest scope: the route carries offline/desk evidence only and asserts
    # nothing about any device (amlogic-t21 evidence-gap fact).
    DESK_EVIDENCE_ONLY = "desk_evidence_only"
    PHYSICAL_MEDIA_REQUIRED = "physical_media_required"
    UPLOAD_ONLY_BOOT_PENDING = "upload_only_boot_pending"
    SIGNED_STOCK95_CAPSULE_DEVICE_ATTESTATION_REQUIRED = "signed_stock95_capsule_device_attestation_required"


# ``install_method`` is only partially enum-backed. ``stage1_builder.InstallMethod``
# is the *executor-side* enum; ``InstallSupportFact.install_method`` is a
# documented SUPERSET — facts additionally use ``esp32_ota_usb`` and ``runtime``
# (route-level methods with no stage1 executor) and the empty string (no method
# committed, e.g. evidence-gap rows). We keep the union here so the drift gate
# can validate the field without forcing the two producers to converge (that
# convergence is tracked separately as a follow-up, not a spine change).
def _stage1_install_method_values() -> frozenset:
    try:
        from dcent_toolbox.core.stage1_builder import InstallMethod

        return frozenset(m.value for m in InstallMethod)
    except Exception:  # noqa: BLE001 — vocabulary must import even if stage1 shifts
        return frozenset()


INSTALL_METHOD_ENUM_VALUES: frozenset = _stage1_install_method_values()

#: Fact-level install_method tokens that are intentionally NOT stage1 executor
#: methods: route-level OTA/runtime methods and the "no method committed" empty.
INSTALL_METHOD_FACT_EXTRAS: frozenset = frozenset({"esp32_ota_usb", "runtime", ""})

#: Every install_method string the codebase may legitimately emit.
KNOWN_INSTALL_METHODS: frozenset = INSTALL_METHOD_ENUM_VALUES | INSTALL_METHOD_FACT_EXTRAS


def enum_values(enum_cls: type) -> frozenset:
    """Return the frozenset of ``value`` strings for an Enum class."""
    return frozenset(member.value for member in enum_cls)


def _value_of(token) -> str:
    """Coerce an Enum member or raw string to its underlying string value."""
    return token.value if isinstance(token, Enum) else token


def is_capability(token) -> bool:
    """True if ``token`` is a known backend runtime :class:`Capability`."""
    return _value_of(token) in enum_values(Capability)


def is_install_capability(token) -> bool:
    """True if ``token`` is a known :class:`InstallCapability` precondition."""
    return _value_of(token) in enum_values(InstallCapability)


def is_planner_outcome(token) -> bool:
    """True if ``token`` is a known :class:`PlannerOutcome`."""
    return _value_of(token) in enum_values(PlannerOutcome)


def is_proof_scope(token) -> bool:
    """True if ``token`` is a known :class:`ProofScope`."""
    return _value_of(token) in enum_values(ProofScope)


def is_install_method(token) -> bool:
    """True if ``token`` is a known install_method (stage1 enum ∪ fact extras)."""
    return _value_of(token) in KNOWN_INSTALL_METHODS


def unknown_capabilities(tokens: Iterable) -> tuple:
    """Return the sorted tuple of ``tokens`` that are NOT :class:`Capability`."""
    return tuple(sorted({_value_of(t) for t in tokens if not is_capability(t)}))


def unknown_install_capabilities(tokens: Iterable) -> tuple:
    """Return the sorted tuple of ``tokens`` not in :class:`InstallCapability`."""
    return tuple(sorted({_value_of(t) for t in tokens if not is_install_capability(t)}))
