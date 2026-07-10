# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""dcent forensics — checked expert system over the reverse-engineering corpus.

The reverse-engineering corpus encodes hundreds of byte-exact
hardware/firmware facts, blocker classes, security findings and known
silent-failure modes. This package turns that corpus into a **checked
expert system**: a YAML rule catalogue + a small engine that evaluates
each rule against a gathered miner state and emits severity-ranked
findings + remediation.

Wired as a post-:mod:`dcent_toolbox.core.doctor` analysis pass — the
engine consumes the same :class:`MinerState`-shaped data the doctor
already gathered (or a :class:`~core.doctor.DoctorReport` dict),
runs every rule, and emits an :class:`AnomalyReport`.

Hard guarantees
---------------
* **READ-only** — never mutates the target. The engine evaluates rules
  in pure Python against an already-gathered state.
* **Schema-versioned** — ``rules.yaml`` carries ``schema_version: 1``.
  Adding new rules is additive; breaking schema changes bump the
  version and the engine refuses unknown versions.
* **Never crashes** — every rule eval is wrapped in try/except so a
  malformed rule emits an INFO row instead of taking the whole pass
  down.

Public API
----------

* :class:`ForensicsRule` — one rule loaded from YAML.
* :class:`AnomalyFinding` — one fired rule.
* :class:`AnomalyReport` — full envelope.
* :func:`evaluate` — run rules over a state dict, return a report.
* :func:`load_rules` — load the bundled rule catalogue.
"""

from __future__ import annotations

from .engine import (
    AnomalyFinding,
    AnomalyReport,
    ForensicsRule,
    SCHEMA_VERSION,
    Severity,
    evaluate,
    load_rules,
    rules_yaml_path,
)

__all__ = [
    "AnomalyFinding",
    "AnomalyReport",
    "ForensicsRule",
    "SCHEMA_VERSION",
    "Severity",
    "evaluate",
    "load_rules",
    "rules_yaml_path",
]
