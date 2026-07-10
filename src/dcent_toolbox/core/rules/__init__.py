# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""`dcent rules` automation engine — YAML-defined local rule/action scheduler for fleet automation.

* YAML-defined Rules (Triggers + Actions)
* SQLite-backed append-only audit log (~/.dcent/rules-audit.db)
* Local scheduler tick loop (default 5 min)
* Per-rule cooldown to prevent flap
* Zero cloud tether — 100% local execution

Module layout::

    engine.py     # Rule / Trigger / Action models, validation, dispatchers
    storage.py    # ~/.dcent/rules.yaml persistence (atomic write + backup)
    audit_log.py  # ~/.dcent/rules-audit.db append-only log
    scheduler.py  # async scheduler loop (5-min tick, cooldown, fire actions)

Public entry points
-------------------
:class:`Rule`, :class:`Trigger`, :class:`Action`, :class:`Engine`,
:class:`AuditLog`, :class:`RuleStorage`, :class:`Scheduler`.

Safety contract
---------------
Rule actions that touch live miners MUST honor every existing safety
gate in :mod:`dcent_toolbox.exploits` / :mod:`dcent_toolbox.core`. The
engine never sets ``--accept-degraded-hardware``-style overrides on
behalf of an operator. If a rule's action requires an override, it
must be declared explicitly in the YAML (and audited).
"""

from __future__ import annotations

from dcent_toolbox.core.rules.engine import (
    Action,
    ActionResult,
    AlertDispatchable,
    DefaultActionDispatcher,
    Engine,
    EvaluationContext,
    Rule,
    RuleValidationError,
    SCHEMA_VERSION,
    SUPPORTED_ACTION_TYPES,
    SUPPORTED_TRIGGER_TYPES,
    SmtpSender,
    TargetFilter,
    Trigger,
    TriggerEvaluation,
    load_rule_from_mapping,
    load_rules_yaml,
    redact_secrets,
    send_test_notification,
    serialize_rule,
)
from dcent_toolbox.core.rules.audit_log import AuditLog, AuditRecord
from dcent_toolbox.core.rules.storage import RuleStorage
from dcent_toolbox.core.rules.scheduler import Scheduler

__all__ = [
    "Action",
    "ActionResult",
    "AlertDispatchable",
    "AuditLog",
    "AuditRecord",
    "DefaultActionDispatcher",
    "Engine",
    "EvaluationContext",
    "Rule",
    "RuleStorage",
    "RuleValidationError",
    "SCHEMA_VERSION",
    "SUPPORTED_ACTION_TYPES",
    "SUPPORTED_TRIGGER_TYPES",
    "Scheduler",
    "SmtpSender",
    "TargetFilter",
    "Trigger",
    "TriggerEvaluation",
    "load_rule_from_mapping",
    "load_rules_yaml",
    "redact_secrets",
    "send_test_notification",
    "serialize_rule",
]
