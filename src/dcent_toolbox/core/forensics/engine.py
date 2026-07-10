# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Forensics expert system engine — loads ``rules.yaml`` and evaluates
each rule against a gathered miner state (the same shape doctor's
:class:`DoctorReport` already produces).

The engine is intentionally small and pure-Python — no httpx / paramiko
/ no I/O. All I/O happens upstream in :mod:`dcent_toolbox.core.doctor`.

Design notes
------------
* **Schema-versioned** — ``rules.yaml`` must declare
  ``schema_version: 1``. Older / newer versions are refused at load
  time. Adding new rules within v1 is purely additive.
* **PyYAML optional** — we reuse the same loader/fallback pattern as
  :mod:`dcent_toolbox.core.rules.engine` so the toolbox stays runnable
  without PyYAML.
* **READ-only** — the engine evaluates against a state dict; the input
  comes either from :class:`DoctorReport` or from a raw state shape an
  operator passes in. Never spawns a process / opens a socket / mutates
  state.
* **Never crashes** — every rule eval is wrapped in try/except. A
  malformed rule emits an INFO row tagged ``engine_error`` and the
  pass continues.
"""

from __future__ import annotations

import dataclasses
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence


SCHEMA_VERSION = 1
"""Current rule-catalog schema version. Bump on breaking schema
changes; additive rule changes stay at v1."""


# ---------------------------------------------------------------------------
# Severity
# ---------------------------------------------------------------------------


class Severity(str, Enum):
    """Five-band severity ladder. Ranking left-to-right (critical worst)."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @classmethod
    def normalize(cls, raw: Any) -> "Severity":
        if isinstance(raw, cls):
            return raw
        s = str(raw or "").lower().strip()
        for member in cls:
            if member.value == s:
                return member
        return cls.INFO

    @property
    def rank(self) -> int:
        order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }
        return order[self]


SEVERITY_STYLES = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass
class ForensicsRule:
    """One rule loaded from ``rules.yaml``.

    The ``conditions`` field is the raw nested dict from YAML — the
    engine evaluates it via :func:`_eval_condition_node`.
    """

    id: str
    title: str
    wave: str
    severity: Severity
    conditions: Mapping[str, Any]
    finding: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "wave": self.wave,
            "severity": self.severity.value,
            "finding": self.finding,
            "remediation": self.remediation,
            "references": list(self.references),
            "conditions": self.conditions,
        }


@dataclass
class AnomalyFinding:
    """One fired rule + the path/values that triggered it."""

    rule_id: str
    title: str
    wave: str
    severity: Severity
    finding: str
    remediation: str
    references: list[str] = field(default_factory=list)
    matched_paths: list[str] = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "wave": self.wave,
            "severity": self.severity.value,
            "finding": self.finding,
            "remediation": self.remediation,
            "references": list(self.references),
            "matched_paths": list(self.matched_paths),
            "error": self.error,
        }


@dataclass
class AnomalyReport:
    """Full envelope returned by :func:`evaluate`.

    The findings list is severity-ranked (critical first). The
    ``rule_evaluations`` count is the number of rules attempted (some
    may have errored — see ``engine_errors``).
    """

    target: str = ""
    schema_version: int = SCHEMA_VERSION
    timestamp: str = ""
    rule_count: int = 0
    findings: list[AnomalyFinding] = field(default_factory=list)
    engine_errors: list[str] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in Severity}
        for f in self.findings:
            out[f.severity.value] = out.get(f.severity.value, 0) + 1
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "schema_version": self.schema_version,
            "timestamp": self.timestamp,
            "rule_count": self.rule_count,
            "severity_counts": self.severity_counts,
            "findings": [f.to_dict() for f in self.findings],
            "engine_errors": list(self.engine_errors),
        }


# ---------------------------------------------------------------------------
# YAML loading (reuses the rules-engine fallback pattern)
# ---------------------------------------------------------------------------


def rules_yaml_path() -> Path:
    """Return the absolute path to the bundled ``rules.yaml``."""
    return Path(__file__).parent / "rules.yaml"


def _load_yaml_text(text: str) -> Any:
    """Prefer PyYAML; fall back to the rules-engine minimal parser."""
    try:
        import yaml  # type: ignore[import-not-found]
        return yaml.safe_load(text)
    except ImportError:  # pragma: no cover — exercised in env without PyYAML
        try:
            from dcent_toolbox.core.rules.engine import _minimal_yaml_parse
        except Exception as exc:  # pragma: no cover
            raise RuntimeError(
                "PyYAML missing and stdlib fallback unavailable"
            ) from exc
        return _minimal_yaml_parse(text)


def load_rules(path: Optional[Path] = None) -> list[ForensicsRule]:
    """Load the rule catalogue from disk.

    Parameters
    ----------
    path
        Path to a ``rules.yaml`` document. Defaults to the bundled
        catalogue. Useful in tests for injecting a synthetic catalogue.

    Raises
    ------
    ValueError
        If the YAML cannot be parsed, the schema version is missing/
        unsupported, or a rule is missing required fields.
    """
    p = path or rules_yaml_path()
    text = p.read_text(encoding="utf-8")
    raw = _load_yaml_text(text)
    if not isinstance(raw, dict):
        raise ValueError(
            f"rules.yaml ({p}) did not parse to a mapping; got {type(raw).__name__}"
        )

    schema = raw.get("schema_version")
    if schema is None:
        raise ValueError(f"rules.yaml ({p}) is missing schema_version")
    try:
        schema_int = int(schema)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"rules.yaml schema_version is not int: {schema!r}") from exc
    if schema_int != SCHEMA_VERSION:
        raise ValueError(
            f"rules.yaml schema_version={schema_int} unsupported "
            f"(engine wants {SCHEMA_VERSION})"
        )

    rules_raw = raw.get("rules") or []
    if not isinstance(rules_raw, list):
        raise ValueError(
            f"rules.yaml ({p}) `rules:` must be a list, got {type(rules_raw).__name__}"
        )

    out: list[ForensicsRule] = []
    for idx, item in enumerate(rules_raw):
        if not isinstance(item, dict):
            raise ValueError(f"rule[{idx}] is not a mapping: {item!r}")
        try:
            rule_id = str(item["id"]).strip()
            title = str(item.get("title", "")).strip()
            wave = str(item.get("wave", "")).strip()
            severity = Severity.normalize(item.get("severity", "info"))
            conditions = item.get("conditions") or {}
            if not isinstance(conditions, dict):
                raise ValueError(
                    f"rule[{idx}] {rule_id!r}: conditions must be a mapping"
                )
            references = item.get("references") or []
            if isinstance(references, str):
                references = [references]
            elif not isinstance(references, list):
                references = []
            rule = ForensicsRule(
                id=rule_id,
                title=title,
                wave=wave,
                severity=severity,
                conditions=conditions,
                finding=str(item.get("finding", "")).strip(),
                remediation=str(item.get("remediation", "")).strip(),
                references=[str(r) for r in references],
            )
            if not rule.id:
                raise ValueError(f"rule[{idx}] has empty id")
            out.append(rule)
        except KeyError as exc:
            raise ValueError(
                f"rule[{idx}] missing required field: {exc.args[0]!r}"
            ) from exc
    return out


# ---------------------------------------------------------------------------
# State access (dotted path lookup)
# ---------------------------------------------------------------------------


_SENTINEL = object()


def _lookup_path(state: Any, path: str) -> Any:
    """Walk a dotted path into ``state``. Returns _SENTINEL if any
    segment is missing — distinguishes "value is None" from "key
    absent"."""
    if not path:
        return state
    cur: Any = state
    for seg in path.split("."):
        if cur is None:
            return _SENTINEL
        # Integer index into a list
        if isinstance(cur, (list, tuple)):
            try:
                cur = cur[int(seg)]
            except (ValueError, IndexError):
                return _SENTINEL
            continue
        if isinstance(cur, Mapping):
            if seg in cur:
                cur = cur[seg]
            else:
                return _SENTINEL
            continue
        # Object attribute (DoctorReport / dataclass / etc.)
        if hasattr(cur, seg):
            cur = getattr(cur, seg)
            continue
        return _SENTINEL
    return cur


# ---------------------------------------------------------------------------
# Condition operators
# ---------------------------------------------------------------------------


def _as_text(v: Any) -> str:
    """Lossy stringify for substring-style comparisons. Lists/dicts
    are JSON-flattened so a `contains` check over a list of strings
    naturally hits any substring."""
    if v is None:
        return ""
    if isinstance(v, (str, int, float, bool)):
        return str(v)
    if isinstance(v, Mapping):
        parts = []
        for k, val in v.items():
            parts.append(f"{k}={_as_text(val)}")
        return " ".join(parts)
    if isinstance(v, (list, tuple)):
        return " ".join(_as_text(x) for x in v)
    try:
        return repr(v)
    except Exception:
        return ""


def _truthy(v: Any) -> bool:
    if v is _SENTINEL or v is None:
        return False
    if isinstance(v, str):
        s = v.strip().lower()
        if s in ("", "0", "false", "no", "off", "null", "none"):
            return False
        return True
    if isinstance(v, (int, float)):
        return bool(v)
    if isinstance(v, (list, tuple, dict, set)):
        return bool(v)
    return bool(v)


def _to_number(v: Any) -> Optional[float]:
    if v is _SENTINEL:
        return None
    if isinstance(v, bool):  # bool is int — exclude
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        try:
            return float(v)
        except ValueError:
            return None
    return None


def _eval_op(op: str, actual: Any, expected: Any) -> bool:
    op = (op or "").strip().lower()
    if op in ("exists", "present"):
        return actual is not _SENTINEL
    if op in ("missing", "absent"):
        return actual is _SENTINEL
    if op == "truthy":
        return _truthy(actual)
    if op == "falsy":
        return not _truthy(actual)

    if actual is _SENTINEL:
        # Most operators need a concrete value to compare; "missing"
        # already returned. Treat as no-match.
        return False

    if op == "==":
        if isinstance(expected, bool) or isinstance(actual, bool):
            return bool(actual) == bool(expected)
        # Number coercion to tolerate "10" == 10
        an = _to_number(actual)
        en = _to_number(expected)
        if an is not None and en is not None:
            return an == en
        return _as_text(actual) == _as_text(expected)
    if op == "!=":
        return not _eval_op("==", actual, expected)

    if op in ("<", "<=", ">", ">="):
        an = _to_number(actual)
        en = _to_number(expected)
        if an is None or en is None:
            # String-style fallback for version-y comparisons.
            try:
                return {
                    "<": _as_text(actual) < _as_text(expected),
                    "<=": _as_text(actual) <= _as_text(expected),
                    ">": _as_text(actual) > _as_text(expected),
                    ">=": _as_text(actual) >= _as_text(expected),
                }[op]
            except Exception:
                return False
        return {
            "<": an < en,
            "<=": an <= en,
            ">": an > en,
            ">=": an >= en,
        }[op]

    if op == "contains":
        return _as_text(expected).lower() in _as_text(actual).lower()
    if op == "not_contains":
        return _as_text(expected).lower() not in _as_text(actual).lower()

    if op == "regex":
        pattern = expected if isinstance(expected, str) else _as_text(expected)
        try:
            return re.search(pattern, _as_text(actual)) is not None
        except re.error:
            return False

    if op == "in":
        if not isinstance(expected, (list, tuple, set)):
            return False
        an = _to_number(actual)
        for ex in expected:
            en = _to_number(ex)
            if an is not None and en is not None and an == en:
                return True
            if _as_text(actual) == _as_text(ex):
                return True
        return False
    if op == "not_in":
        return not _eval_op("in", actual, expected)

    # Unknown operator — record but don't crash. Caller will surface
    # this as an engine_error.
    raise ValueError(f"unknown operator: {op!r}")


# ---------------------------------------------------------------------------
# Condition tree evaluation
# ---------------------------------------------------------------------------


def _eval_clause(clause: Mapping[str, Any], state: Any) -> tuple[bool, Optional[str]]:
    """Evaluate one leaf clause {path, op, value} or a nested any_of/
    all_of node. Returns (matched, path_or_None_for_audit_trail)."""
    if not isinstance(clause, Mapping):
        return False, None

    if "any_of" in clause:
        children = clause.get("any_of") or []
        matched_paths: list[str] = []
        if not isinstance(children, list):
            return False, None
        any_matched = False
        for child in children:
            ok, p = _eval_condition_node(child, state)
            if ok:
                any_matched = True
                if p:
                    matched_paths.append(p)
        return any_matched, ", ".join(matched_paths) if matched_paths else None

    if "all_of" in clause:
        children = clause.get("all_of") or []
        if not isinstance(children, list):
            return False, None
        matched_paths = []
        for child in children:
            ok, p = _eval_condition_node(child, state)
            if not ok:
                return False, None
            if p:
                matched_paths.append(p)
        return True, ", ".join(matched_paths) if matched_paths else None

    # Leaf: must carry `path` + `op` + (optionally) `value`.
    path = clause.get("path")
    op = clause.get("op", "==")
    value = clause.get("value")
    if not path:
        return False, None
    actual = _lookup_path(state, str(path))
    try:
        matched = _eval_op(str(op), actual, value)
    except Exception:
        # Unknown operator — bubble via path so caller sees the offender.
        raise
    return matched, str(path) if matched else None


def _eval_condition_node(node: Any, state: Any) -> tuple[bool, Optional[str]]:
    """Internal recursion entry point. Accepts either a clause-dict or
    a list (treated as implicit ``all_of``)."""
    if isinstance(node, list):
        return _eval_clause({"all_of": node}, state)
    if isinstance(node, Mapping):
        return _eval_clause(node, state)
    return False, None


def _eval_conditions(conditions: Mapping[str, Any], state: Any) -> tuple[bool, list[str]]:
    """Top-level — a rule's ``conditions:`` is an implicit AND over its
    keys unless it carries an explicit ``any_of`` / ``all_of``."""
    if not conditions:
        return False, []
    # If the whole block is just an any_of / all_of, dispatch.
    if set(conditions.keys()) <= {"any_of", "all_of"}:
        ok, p = _eval_condition_node(conditions, state)
        return ok, [p] if p else []

    # Otherwise treat the keys as a leaf clause if they look like one
    # (path/op/value), or as an implicit AND otherwise.
    if "path" in conditions:
        ok, p = _eval_clause(conditions, state)
        return ok, [p] if p else []

    # Implicit AND over the keys.
    matched_paths: list[str] = []
    for key, val in conditions.items():
        sub: Mapping[str, Any]
        if key in ("any_of", "all_of"):
            sub = {key: val}
        elif isinstance(val, Mapping):
            sub = val
        else:
            # Bare path: value style {fingerprint.board_family: am3-bb}
            sub = {"path": key, "op": "==", "value": val}
        ok, p = _eval_condition_node(sub, state)
        if not ok:
            return False, []
        if p:
            matched_paths.append(p)
    return True, matched_paths


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def _normalize_state(state: Any) -> dict[str, Any]:
    """Accept a raw state dict, a :class:`DoctorReport`, or any object
    with ``to_dict()`` / ``__dict__``. Doctor's report shape is
    flattened so each check's ``evidence`` is reachable at
    ``<check_name>.<key>``.

    Also injects ``env.<NAME>`` for every os.environ entry — rules can
    test env-gates without the engine touching the environment
    (operator can pre-populate state['env'] in tests)."""
    if state is None:
        return {"env": {}}
    if hasattr(state, "to_dict") and callable(state.to_dict):
        try:
            d = state.to_dict()
        except Exception:
            d = None
        if isinstance(d, Mapping):
            state = d

    if dataclasses.is_dataclass(state):
        state = dataclasses.asdict(state)

    if not isinstance(state, Mapping):
        # Best-effort attribute mirror.
        try:
            state = dict(state.__dict__)  # type: ignore[union-attr]
        except Exception:
            return {"env": {}}

    flat: dict[str, Any] = dict(state)

    # If this looks like a DoctorReport.to_dict() shape, fan out each
    # check by name so rules can address `preflight.<key>` directly.
    checks = flat.get("checks")
    if isinstance(checks, list):
        for c in checks:
            if isinstance(c, Mapping):
                name = c.get("name")
                if name and name not in flat:
                    # Per-check shape: {status, summary, evidence}
                    flat[name] = c
                    ev = c.get("evidence")
                    if isinstance(ev, Mapping):
                        # Re-root the evidence at the top so dotted
                        # lookups like preflight.findings work.
                        flat[name] = dict(c)
                        for k, v in ev.items():
                            flat[name].setdefault(k, v)

    # Default `env` shim — tests can pass an explicit env mapping.
    if "env" not in flat or not isinstance(flat.get("env"), Mapping):
        # Don't pull os.environ implicitly — keeps the engine
        # deterministic and READ-only by design. Operator wires it
        # explicitly via the CLI.
        flat["env"] = {}

    return flat


def evaluate(
    state: Any,
    rules: Optional[Sequence[ForensicsRule]] = None,
    *,
    target: str = "",
    min_severity: Optional[Severity] = None,
) -> AnomalyReport:
    """Run every rule against ``state`` and return an
    :class:`AnomalyReport`.

    Parameters
    ----------
    state
        Either a raw dict, a :class:`DoctorReport`, or any
        to-dict-able object. The function flattens doctor's
        ``checks: [...]`` list into ``<name>.<evidence_key>`` lookups so
        rules can address them directly.
    rules
        Pre-loaded rules. Defaults to the bundled :func:`load_rules`
        catalogue.
    target
        Target IP for the report header.
    min_severity
        Optional severity floor; findings below are dropped.

    Returns
    -------
    AnomalyReport
        Severity-ranked findings + engine_errors. Never raises on a
        bad rule — instead pushes the error onto ``engine_errors``.
    """
    if rules is None:
        rules = load_rules()
    normalized = _normalize_state(state)

    findings: list[AnomalyFinding] = []
    errors: list[str] = []
    for rule in rules:
        try:
            matched, paths = _eval_conditions(rule.conditions, normalized)
        except Exception as exc:
            errors.append(f"{rule.id}: {type(exc).__name__}: {exc}")
            continue
        if not matched:
            continue
        if min_severity is not None and rule.severity.rank > min_severity.rank:
            continue
        findings.append(
            AnomalyFinding(
                rule_id=rule.id,
                title=rule.title,
                wave=rule.wave,
                severity=rule.severity,
                finding=rule.finding,
                remediation=rule.remediation,
                references=list(rule.references),
                matched_paths=list(paths),
            )
        )

    # Severity-rank then title.
    findings.sort(key=lambda f: (f.severity.rank, f.title))

    return AnomalyReport(
        target=target,
        schema_version=SCHEMA_VERSION,
        timestamp=datetime.now(timezone.utc).isoformat(),
        rule_count=len(rules),
        findings=findings,
        engine_errors=errors,
    )


# ---------------------------------------------------------------------------
# Convenience: run forensics over an already-built DoctorReport.
# ---------------------------------------------------------------------------


def evaluate_doctor_report(report: Any, *, target: str = "") -> AnomalyReport:
    """Run forensics over a :class:`DoctorReport` (or its ``.to_dict()``
    output). Thin wrapper around :func:`evaluate`."""
    eff_target = target
    if not eff_target:
        try:
            eff_target = getattr(report, "target_ip", "") or ""
        except Exception:
            eff_target = ""
        if not eff_target and isinstance(report, Mapping):
            eff_target = str(report.get("target_ip", "") or "")
    return evaluate(report, target=eff_target)
