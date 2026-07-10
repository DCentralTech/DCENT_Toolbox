# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Rule engine — models, validation, trigger evaluator, action dispatcher.

Schema (YAML, ``schema_version: 1``)::

    schema_version: 1
    id: cool-room-heat
    name: Reboot if room temp > 30
    enabled: true
    cooldown_s: 600        # optional; default 300
    trigger:
      type: temperature_threshold
      condition: greater_than
      threshold: 30
      duration_s: 60
    action:
      type: reboot
      target_filter:
        firmware: [vnish, braiinsos]
        family: [am2, am3-aml]

Trigger types
-------------

* ``temperature_threshold`` — sample-level threshold over miner temps.
* ``share_rate_drop`` — shares/min below threshold over a sustained window.
* ``pool_disconnect`` — pool transport unreachable for ``duration_s``.
* ``chain_dead`` — one or more chains reporting zero hashrate.
* ``accepted_share`` — fires when a new accepted share is observed (event-style).
* ``schedule_cron`` — fires when the local clock matches a 5-field cron.

Action types
------------

* ``set_pool``         — call ``backends[firmware].set_pools(...)``
* ``set_freq``         — call freq tuner with profile or explicit MHz
* ``set_voltage``      — call voltage controller (gated; never bypasses)
* ``set_fan``          — call fan controller
* ``reboot``           — call backend reboot
* ``flash_firmware``   — invoke installer flow (planner-aware; refuses without artifact_state)
* ``notify_webhook``   — POST to a webhook URL (JSON body)
* ``notify_discord``   — POST to a Discord webhook URL
* ``notify_telegram``  — POST to Telegram Bot API (``sendMessage``)
* ``notify_email``     — send via SMTP (STARTTLS / SSL / plain)
* ``pause_mining``     — set autotuner pause / backend stop flag
* ``resume_mining``    — clear the pause flag

Notification actions are the only ones the default dispatcher actually
performs (they don't touch a miner — only local HTTP/SMTP). Secrets in
notification params (Telegram ``bot_token``, SMTP ``password``) are
**never** written to the audit log or the result ``detail`` — they are
redacted before either is produced (see :func:`_redact_secrets`).

Every action goes through :class:`Engine.dispatch_action`, which logs
the attempt + outcome + any error to the audit log. Engine is pure-
async; the scheduler decides cadence.

The engine intentionally accepts pluggable backends via an
:class:`EvaluationContext`, so unit tests can inject mocks without
hitting the network.
"""

from __future__ import annotations

import dataclasses
import re
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Iterable, Mapping, Optional, Protocol

SCHEMA_VERSION = 1

# ---------------------------------------------------------------------------
# Public catalogues — keep these tuples; CLI/help/tests import them.
# ---------------------------------------------------------------------------

SUPPORTED_TRIGGER_TYPES: tuple[str, ...] = (
    "temperature_threshold",
    "share_rate_drop",
    "pool_disconnect",
    "chain_dead",
    "accepted_share",
    "schedule_cron",
)

SUPPORTED_ACTION_TYPES: tuple[str, ...] = (
    "set_pool",
    "set_freq",
    "set_voltage",
    "set_fan",
    "reboot",
    "flash_firmware",
    "notify_webhook",
    "notify_discord",
    "notify_telegram",
    "notify_email",
    "pause_mining",
    "resume_mining",
)

_TRIGGER_CONDITIONS: tuple[str, ...] = (
    "greater_than",
    "less_than",
    "equal_to",
)

_DEFAULT_COOLDOWN_S = 300
_MIN_COOLDOWN_S = 0
_MAX_COOLDOWN_S = 86_400


class RuleValidationError(ValueError):
    """Raised when a rule YAML / mapping fails schema validation."""


# ---------------------------------------------------------------------------
# Secret hygiene
# ---------------------------------------------------------------------------

# Telegram bot token embedded in an API URL: .../bot<digits>:<token>/...
_TELEGRAM_TOKEN_RE = re.compile(r"/bot\d+:[A-Za-z0-9_\-]+")


def redact_secrets(text: Optional[str], extra: Iterable[str] = ()) -> Optional[str]:
    """Scrub credentials out of any string bound for a log / audit row.

    Handles the Telegram-token-in-URL case (the token is part of the
    `sendMessage` URL) plus any explicit secret literals the caller knows
    about (SMTP password, etc.). Returns ``None`` unchanged so callers
    can pass through optional fields.

    This is load-bearing: the SQLite audit log persists the result
    ``detail``/``error`` string, and operators run ``dcent rules
    audit-log``. A bot token or SMTP password must never reach either.
    """

    if text is None:
        return None
    out = _TELEGRAM_TOKEN_RE.sub("/bot<redacted>", text)
    for secret in extra:
        if secret:
            out = out.replace(str(secret), "<redacted>")
    return out


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------


@dataclass
class TargetFilter:
    """Optional filter on which miners an action applies to.

    All criteria are ANDed; empty lists mean "match anything".
    """

    firmware: list[str] = field(default_factory=list)
    family: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)

    def matches(self, target: Mapping[str, Any]) -> bool:
        fw = str(target.get("firmware", "")).lower()
        fam = str(target.get("family", "")).lower()
        ip = str(target.get("ip", ""))
        tags = {str(t).lower() for t in target.get("tags", []) or []}

        if self.firmware and fw not in {x.lower() for x in self.firmware}:
            return False
        if self.family and fam not in {x.lower() for x in self.family}:
            return False
        if self.ips and ip not in self.ips:
            return False
        if self.tags and not (tags & {x.lower() for x in self.tags}):
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.firmware:
            out["firmware"] = list(self.firmware)
        if self.family:
            out["family"] = list(self.family)
        if self.ips:
            out["ips"] = list(self.ips)
        if self.tags:
            out["tags"] = list(self.tags)
        return out


@dataclass
class Trigger:
    """A rule trigger. Type-specific knobs live in ``params``."""

    type: str
    params: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"type": self.type}
        out.update(self.params)
        return out


@dataclass
class Action:
    """A rule action. Type-specific knobs live in ``params``."""

    type: str
    params: dict[str, Any] = field(default_factory=dict)
    target_filter: TargetFilter = field(default_factory=TargetFilter)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"type": self.type}
        out.update(self.params)
        tf = self.target_filter.to_dict()
        if tf:
            out["target_filter"] = tf
        return out


@dataclass
class Rule:
    """A single automation rule."""

    id: str
    name: str
    trigger: Trigger
    action: Action
    enabled: bool = True
    cooldown_s: int = _DEFAULT_COOLDOWN_S
    description: str = ""
    schema_version: int = SCHEMA_VERSION
    last_fired_at: Optional[float] = None  # epoch seconds

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema_version": self.schema_version,
            "id": self.id,
            "name": self.name,
            "enabled": self.enabled,
            "cooldown_s": self.cooldown_s,
            "trigger": self.trigger.to_dict(),
            "action": self.action.to_dict(),
        }
        if self.description:
            out["description"] = self.description
        if self.last_fired_at is not None:
            out["last_fired_at"] = self.last_fired_at
        return out

    def in_cooldown(self, now: Optional[float] = None) -> bool:
        if self.last_fired_at is None or self.cooldown_s <= 0:
            return False
        now = now if now is not None else time.time()
        return (now - self.last_fired_at) < self.cooldown_s


# ---------------------------------------------------------------------------
# YAML loader (PyYAML if available, otherwise a tiny pure-stdlib parser)
# ---------------------------------------------------------------------------


def _load_yaml_text(text: str) -> Any:
    """Parse YAML. Prefer PyYAML; fall back to a minimal stdlib parser.

    The fallback is sufficient for the rule schema (block mappings, lists
    via ``- item``, scalars: int/float/bool/null/string, nested dicts via
    indentation, inline-list ``[a, b, c]``). It is intentionally narrow.
    """

    try:
        import yaml  # type: ignore[import-not-found]

        return yaml.safe_load(text)
    except ImportError:  # pragma: no cover — exercised in env without PyYAML
        return _minimal_yaml_parse(text)


# YAML double-quoted single-character escapes (the standard control set
# plus the ones that show up in DCENT rule catalogues), mirroring PyYAML so
# the stdlib fallback parser produces byte-identical scalars to the PyYAML
# path. The critical case is ``\\`` -> ``\`` inside a regex value: without
# this, a backslash-bearing regex (e.g. ``"^\\[?\\s*..."``) survives as a
# literal double backslash and compiles to a broken pattern that silently
# never matches — a real correctness bug for any install that lacks PyYAML.
_YAML_DQ_ESCAPES = {
    "0": chr(0x00), "a": chr(0x07), "b": chr(0x08), "t": chr(0x09), chr(0x09): chr(0x09),
    "n": chr(0x0A), "v": chr(0x0B), "f": chr(0x0C), "r": chr(0x0D), "e": chr(0x1B),
    " ": chr(0x20), '"': chr(0x22), "/": chr(0x2F), chr(0x5C): chr(0x5C),
    "N": chr(0x85), "_": chr(0xA0), "L": chr(0x2028), "P": chr(0x2029),
}


def _unescape_yaml_double_quoted(body: str) -> str:
    """Process YAML double-quoted escape sequences (``\\\\`` -> ``\\``,
    ``\\"`` -> ``"``, ``\\xHH`` / ``\\uHHHH`` / ``\\UHHHHHHHH`` -> the code
    point) the same way PyYAML does.

    Lenient on unknown/malformed escapes: keeps the backslash verbatim
    rather than raising, so one odd rule file degrades gracefully instead
    of crashing the whole load (the engine's never-hard-fail posture)."""
    out: list[str] = []
    i = 0
    n = len(body)
    while i < n:
        ch = body[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        nxt = body[i + 1]
        if nxt in ("x", "u", "U"):
            width = {"x": 2, "u": 4, "U": 8}[nxt]
            hexs = body[i + 2 : i + 2 + width]
            if len(hexs) == width and all(c in "0123456789abcdefABCDEF" for c in hexs):
                out.append(chr(int(hexs, 16)))
                i += 2 + width
                continue
            out.append(ch)  # malformed hex escape — keep literally
            i += 1
            continue
        if nxt in _YAML_DQ_ESCAPES:
            out.append(_YAML_DQ_ESCAPES[nxt])
            i += 2
            continue
        out.append(ch)  # unknown escape — keep the backslash verbatim
        i += 1
    return "".join(out)


def _coerce_scalar(raw: str) -> Any:
    s = raw.strip()
    if s == "":
        return ""
    # Quoted strings. Double-quoted scalars process YAML escape sequences
    # (notably ``\\`` -> ``\``) exactly like PyYAML so a backslash-bearing
    # regex parses identically with or without PyYAML installed.
    # Single-quoted scalars only fold the doubled-quote ``''`` -> ``'``.
    if len(s) >= 2 and s.startswith('"') and s.endswith('"'):
        return _unescape_yaml_double_quoted(s[1:-1])
    if len(s) >= 2 and s.startswith("'") and s.endswith("'"):
        return s[1:-1].replace("''", "'")
    # Inline list
    if s.startswith("[") and s.endswith("]"):
        body = s[1:-1].strip()
        if not body:
            return []
        return [_coerce_scalar(part) for part in _split_csv_respecting_quotes(body)]
    low = s.lower()
    if low in ("null", "~", "none"):
        return None
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    # int
    try:
        return int(s)
    except ValueError:
        pass
    # float
    try:
        return float(s)
    except ValueError:
        pass
    return s


def _split_csv_respecting_quotes(s: str) -> list[str]:
    out: list[str] = []
    cur: list[str] = []
    quote: Optional[str] = None
    for ch in s:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ('"', "'"):
            quote = ch
            cur.append(ch)
            continue
        if ch == "," :
            out.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    if cur:
        out.append("".join(cur))
    return out


def _minimal_yaml_parse(text: str) -> Any:
    """Pure-stdlib YAML subset parser. Sufficient for the rule schema."""

    # Strip comments + blank lines while preserving indentation.
    raw_lines: list[tuple[int, str]] = []
    for line in text.splitlines():
        # Comments: only `#` outside quoted strings (rare in rule files).
        stripped_for_comment = line
        if "#" in stripped_for_comment:
            # Walk char-by-char to detect mid-line comments outside quotes.
            in_quote: Optional[str] = None
            cut = None
            for i, ch in enumerate(line):
                if in_quote:
                    if ch == in_quote:
                        in_quote = None
                    continue
                if ch in ('"', "'"):
                    in_quote = ch
                    continue
                if ch == "#":
                    cut = i
                    break
            if cut is not None:
                line = line[:cut]
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        raw_lines.append((indent, line.rstrip()))

    if not raw_lines:
        return None

    pos = 0

    def parse_block(min_indent: int) -> Any:
        nonlocal pos
        if pos >= len(raw_lines):
            return None
        indent, line = raw_lines[pos]
        if indent < min_indent:
            return None
        stripped = line.strip()
        # List
        if stripped.startswith("- "):
            return parse_list(indent)
        # Mapping
        return parse_mapping(indent)

    def parse_mapping(my_indent: int) -> dict[str, Any]:
        nonlocal pos
        out: dict[str, Any] = {}
        while pos < len(raw_lines):
            indent, line = raw_lines[pos]
            if indent < my_indent:
                break
            if indent > my_indent:
                # Should have been consumed by a child parser
                pos += 1
                continue
            stripped = line.strip()
            if stripped.startswith("- "):
                # We expected a mapping at this indent
                break
            if ":" not in stripped:
                raise RuleValidationError(f"YAML parse error: expected key:value at line: {line!r}")
            key, _, rest = stripped.partition(":")
            key = key.strip()
            rest = rest.strip()
            pos += 1
            if rest:
                out[key] = _coerce_scalar(rest)
            else:
                # Look ahead for child block at greater indent
                if pos < len(raw_lines) and raw_lines[pos][0] > my_indent:
                    child = parse_block(raw_lines[pos][0])
                    out[key] = child if child is not None else None
                else:
                    out[key] = None
        return out

    def parse_list(my_indent: int) -> list[Any]:
        nonlocal pos
        out: list[Any] = []
        while pos < len(raw_lines):
            indent, line = raw_lines[pos]
            if indent < my_indent:
                break
            if indent > my_indent:
                pos += 1
                continue
            stripped = line.strip()
            if not stripped.startswith("- "):
                break
            item_body = stripped[2:].strip()
            pos += 1
            if not item_body:
                # Nested block at deeper indent
                if pos < len(raw_lines) and raw_lines[pos][0] > my_indent:
                    out.append(parse_block(raw_lines[pos][0]))
                else:
                    out.append(None)
            elif ":" in item_body:
                # Inline mapping start "- key: value"
                key, _, rest = item_body.partition(":")
                key = key.strip()
                rest = rest.strip()
                item: dict[str, Any] = {}
                if rest:
                    item[key] = _coerce_scalar(rest)
                else:
                    if pos < len(raw_lines) and raw_lines[pos][0] > my_indent:
                        child = parse_block(raw_lines[pos][0])
                        item[key] = child
                    else:
                        item[key] = None
                # Continue collecting sibling keys for this list item
                while pos < len(raw_lines):
                    nxt_indent, nxt_line = raw_lines[pos]
                    if nxt_indent <= my_indent:
                        break
                    nxt_stripped = nxt_line.strip()
                    if nxt_stripped.startswith("- "):
                        break
                    if ":" not in nxt_stripped:
                        break
                    k2, _, r2 = nxt_stripped.partition(":")
                    k2 = k2.strip()
                    r2 = r2.strip()
                    pos += 1
                    if r2:
                        item[k2] = _coerce_scalar(r2)
                    else:
                        if pos < len(raw_lines) and raw_lines[pos][0] > nxt_indent:
                            item[k2] = parse_block(raw_lines[pos][0])
                        else:
                            item[k2] = None
                out.append(item)
            else:
                out.append(_coerce_scalar(item_body))
        return out

    return parse_block(raw_lines[0][0])


# ---------------------------------------------------------------------------
# Loaders
# ---------------------------------------------------------------------------


def _validate_id(rule_id: Any) -> str:
    if not isinstance(rule_id, str) or not rule_id.strip():
        raise RuleValidationError("rule.id must be a non-empty string")
    cleaned = rule_id.strip()
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*$", cleaned):
        raise RuleValidationError(
            f"rule.id {cleaned!r}: must match [A-Za-z0-9][A-Za-z0-9._-]*"
        )
    return cleaned


def _validate_trigger(raw: Mapping[str, Any]) -> Trigger:
    if not isinstance(raw, Mapping):
        raise RuleValidationError("rule.trigger must be a mapping")
    ttype = raw.get("type")
    if ttype not in SUPPORTED_TRIGGER_TYPES:
        raise RuleValidationError(
            f"rule.trigger.type {ttype!r} not supported "
            f"(allowed: {', '.join(SUPPORTED_TRIGGER_TYPES)})"
        )
    params = {k: v for k, v in raw.items() if k != "type"}

    # Type-specific validation
    if ttype == "temperature_threshold":
        cond = params.get("condition", "greater_than")
        if cond not in _TRIGGER_CONDITIONS:
            raise RuleValidationError(
                f"temperature_threshold.condition {cond!r} not in {_TRIGGER_CONDITIONS}"
            )
        if "threshold" not in params:
            raise RuleValidationError("temperature_threshold requires 'threshold'")
        try:
            params["threshold"] = float(params["threshold"])
        except (TypeError, ValueError) as exc:
            raise RuleValidationError(
                f"temperature_threshold.threshold must be numeric: {exc}"
            ) from exc
        params.setdefault("duration_s", 0)
        params["condition"] = cond

    elif ttype == "share_rate_drop":
        if "min_shares_per_min" not in params:
            raise RuleValidationError("share_rate_drop requires 'min_shares_per_min'")
        try:
            params["min_shares_per_min"] = float(params["min_shares_per_min"])
        except (TypeError, ValueError) as exc:
            raise RuleValidationError(f"share_rate_drop.min_shares_per_min: {exc}") from exc
        params.setdefault("window_s", 300)

    elif ttype == "pool_disconnect":
        params.setdefault("duration_s", 60)

    elif ttype == "chain_dead":
        params.setdefault("dead_chain_threshold", 1)

    elif ttype == "accepted_share":
        pass

    elif ttype == "schedule_cron":
        expr = params.get("cron")
        if not isinstance(expr, str) or not expr.strip():
            raise RuleValidationError("schedule_cron requires non-empty 'cron' string")
        if len(expr.strip().split()) != 5:
            raise RuleValidationError(
                f"schedule_cron.cron must be 5-field (m h dom mon dow), got {expr!r}"
            )

    return Trigger(type=ttype, params=params)


def _validate_target_filter(raw: Any) -> TargetFilter:
    if raw is None:
        return TargetFilter()
    if not isinstance(raw, Mapping):
        raise RuleValidationError("target_filter must be a mapping")
    kwargs: dict[str, list[str]] = {}
    for key in ("firmware", "family", "ips", "tags"):
        if key in raw:
            value = raw[key]
            if isinstance(value, str):
                value = [value]
            if not isinstance(value, list):
                raise RuleValidationError(f"target_filter.{key} must be a list")
            kwargs[key] = [str(x) for x in value]
    return TargetFilter(**kwargs)


def _validate_action(raw: Mapping[str, Any]) -> Action:
    if not isinstance(raw, Mapping):
        raise RuleValidationError("rule.action must be a mapping")
    atype = raw.get("type")
    if atype not in SUPPORTED_ACTION_TYPES:
        raise RuleValidationError(
            f"rule.action.type {atype!r} not supported "
            f"(allowed: {', '.join(SUPPORTED_ACTION_TYPES)})"
        )
    tf_raw = raw.get("target_filter")
    target_filter = _validate_target_filter(tf_raw)
    params = {k: v for k, v in raw.items() if k not in ("type", "target_filter")}

    # Minimal per-action validation
    if atype == "set_pool":
        if not params.get("url"):
            raise RuleValidationError("set_pool requires 'url'")
        params.setdefault("worker", "")
        params.setdefault("password", "x")
    elif atype == "set_freq":
        if "profile" not in params and "mhz" not in params:
            raise RuleValidationError("set_freq requires 'profile' or 'mhz'")
    elif atype == "set_voltage":
        if "voltage_mv" not in params:
            raise RuleValidationError("set_voltage requires 'voltage_mv'")
        try:
            params["voltage_mv"] = int(params["voltage_mv"])
        except (TypeError, ValueError) as exc:
            raise RuleValidationError(f"set_voltage.voltage_mv: {exc}") from exc
    elif atype == "set_fan":
        if "percent" not in params and "rpm" not in params and "mode" not in params:
            raise RuleValidationError("set_fan requires 'percent', 'rpm', or 'mode'")
    elif atype == "flash_firmware":
        if not params.get("artifact"):
            raise RuleValidationError("flash_firmware requires 'artifact' (local path)")
    elif atype in ("notify_webhook", "notify_discord"):
        if not params.get("url"):
            raise RuleValidationError(f"{atype} requires 'url'")
        params.setdefault("message", "")
    elif atype == "notify_telegram":
        if not params.get("bot_token") or not params.get("chat_id"):
            raise RuleValidationError("notify_telegram requires 'bot_token' and 'chat_id'")
        params.setdefault("message", "")
    elif atype == "notify_email":
        for req in ("smtp_host", "to_addr"):
            if not params.get(req):
                raise RuleValidationError(f"notify_email requires {req!r}")
        try:
            params["smtp_port"] = int(params.get("smtp_port", 587))
        except (TypeError, ValueError) as exc:
            raise RuleValidationError(f"notify_email.smtp_port: {exc}") from exc
        if not (1 <= params["smtp_port"] <= 65535):
            raise RuleValidationError("notify_email.smtp_port must be in [1, 65535]")
        sec = str(params.get("security", "starttls")).lower()
        if sec not in ("starttls", "ssl", "none"):
            raise RuleValidationError(
                "notify_email.security must be one of starttls|ssl|none"
            )
        params["security"] = sec
        params.setdefault("from_addr", params.get("username") or "dcent@localhost")
        params.setdefault("subject", "")
        params.setdefault("message", "")
        params.setdefault("username", "")
        params.setdefault("password", "")

    return Action(type=atype, params=params, target_filter=target_filter)


def load_rule_from_mapping(raw: Mapping[str, Any]) -> Rule:
    """Build and validate a :class:`Rule` from a parsed YAML mapping."""

    if not isinstance(raw, Mapping):
        raise RuleValidationError(f"rule must be a mapping, got {type(raw).__name__}")

    schema_version = raw.get("schema_version")
    if schema_version is None:
        raise RuleValidationError("rule.schema_version is required (must be 1)")
    if int(schema_version) != SCHEMA_VERSION:
        raise RuleValidationError(
            f"rule.schema_version {schema_version!r} not supported (expected {SCHEMA_VERSION})"
        )

    rule_id = _validate_id(raw.get("id"))
    name = raw.get("name") or rule_id
    if not isinstance(name, str):
        raise RuleValidationError("rule.name must be a string")

    enabled_raw = raw.get("enabled", True)
    enabled = bool(enabled_raw) if not isinstance(enabled_raw, str) else enabled_raw.lower() in (
        "true", "yes", "on", "1",
    )

    cooldown_s = raw.get("cooldown_s", _DEFAULT_COOLDOWN_S)
    try:
        cooldown_s = int(cooldown_s)
    except (TypeError, ValueError) as exc:
        raise RuleValidationError(f"rule.cooldown_s: {exc}") from exc
    if not (_MIN_COOLDOWN_S <= cooldown_s <= _MAX_COOLDOWN_S):
        raise RuleValidationError(
            f"rule.cooldown_s must be in [{_MIN_COOLDOWN_S}, {_MAX_COOLDOWN_S}]"
        )

    trigger_raw = raw.get("trigger")
    if trigger_raw is None:
        raise RuleValidationError("rule.trigger is required")
    action_raw = raw.get("action")
    if action_raw is None:
        raise RuleValidationError("rule.action is required")

    trigger = _validate_trigger(trigger_raw)
    action = _validate_action(action_raw)

    description = raw.get("description") or ""
    if not isinstance(description, str):
        raise RuleValidationError("rule.description must be a string")

    last_fired_at = raw.get("last_fired_at")
    if last_fired_at is not None:
        try:
            last_fired_at = float(last_fired_at)
        except (TypeError, ValueError) as exc:
            raise RuleValidationError(f"rule.last_fired_at: {exc}") from exc

    return Rule(
        id=rule_id,
        name=name,
        trigger=trigger,
        action=action,
        enabled=enabled,
        cooldown_s=cooldown_s,
        description=description,
        schema_version=SCHEMA_VERSION,
        last_fired_at=last_fired_at,
    )


def load_rules_yaml(text: str) -> list[Rule]:
    """Parse a YAML document containing one rule (mapping) or a list of rules.

    Also accepts the on-disk registry shape ``{rules: [...]}``.
    """

    doc = _load_yaml_text(text)
    if doc is None:
        return []
    if isinstance(doc, Mapping):
        if "rules" in doc and isinstance(doc["rules"], list):
            return [load_rule_from_mapping(r) for r in doc["rules"]]
        return [load_rule_from_mapping(doc)]
    if isinstance(doc, list):
        return [load_rule_from_mapping(r) for r in doc]
    raise RuleValidationError(
        f"YAML root must be mapping or list, got {type(doc).__name__}"
    )


def serialize_rule(rule: Rule) -> dict[str, Any]:
    return rule.to_dict()


# ---------------------------------------------------------------------------
# Evaluation context (pluggable backends)
# ---------------------------------------------------------------------------


class TelemetryProvider(Protocol):
    """Source of live miner telemetry (temps, share rate, pool state, chains)."""

    def get_temperatures(self, ip: str) -> list[float]: ...
    def get_share_rate(self, ip: str, window_s: int) -> float: ...
    def get_pool_state(self, ip: str) -> str: ...  # "connected" / "disconnected"
    def get_dead_chain_count(self, ip: str) -> int: ...
    def get_recent_share_count(self, ip: str, since_epoch: float) -> int: ...


@dataclass
class EvaluationContext:
    """All the IO seams needed by triggers + actions, injectable for tests."""

    targets: list[dict[str, Any]] = field(default_factory=list)
    telemetry: Optional[TelemetryProvider] = None
    action_dispatcher: Optional["ActionDispatcher"] = None
    now_provider: Callable[[], float] = field(default=time.time)
    # Per-rule first-breach timestamps (for duration_s windows).
    _breach_starts: dict[str, float] = field(default_factory=dict)

    def now(self) -> float:
        return self.now_provider()


# ---------------------------------------------------------------------------
# Trigger evaluator
# ---------------------------------------------------------------------------


@dataclass
class TriggerEvaluation:
    """Result of evaluating a trigger against current telemetry."""

    matched: bool
    matched_targets: list[dict[str, Any]] = field(default_factory=list)
    reason: str = ""


_CRON_FIELD_RANGES = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 6))


def _cron_match(expr: str, when_struct: time.struct_time) -> bool:
    """Match a 5-field cron expression against a ``time.struct_time``.

    Supports ``*``, ``a,b,c`` lists, ``a-b`` ranges, ``*/n`` step. No
    nicknames, no day-of-week aliases (use 0..6 with Sun=0 to match crontab).
    """

    fields = expr.strip().split()
    if len(fields) != 5:
        return False
    # Python wday: Mon=0..Sun=6. Cron wday: Sun=0..Sat=6. (% 7 maps Sun→0 cleanly)
    cron_wday = (when_struct.tm_wday + 1) % 7
    values = (when_struct.tm_min, when_struct.tm_hour, when_struct.tm_mday,
              when_struct.tm_mon, cron_wday)
    for field_expr, value, (lo, hi) in zip(fields, values, _CRON_FIELD_RANGES):
        if not _cron_field_match(field_expr, value, lo, hi):
            return False
    return True


def _cron_field_match(expr: str, value: int, lo: int, hi: int) -> bool:
    for part in expr.split(","):
        part = part.strip()
        step = 1
        if "/" in part:
            base, _, step_str = part.partition("/")
            try:
                step = int(step_str)
            except ValueError:
                return False
            if step <= 0:
                return False
            part = base
        if part == "*" or part == "":
            start, end = lo, hi
        elif "-" in part:
            a, _, b = part.partition("-")
            try:
                start, end = int(a), int(b)
            except ValueError:
                return False
        else:
            try:
                n = int(part)
            except ValueError:
                return False
            start = end = n
        if start > end:
            return False
        if not (lo <= start <= hi and lo <= end <= hi):
            return False
        if start <= value <= end and ((value - start) % step) == 0:
            return True
    return False


def evaluate_trigger(rule: Rule, ctx: EvaluationContext) -> TriggerEvaluation:
    """Evaluate ``rule.trigger`` against ``ctx`` and return the verdict."""

    ttype = rule.trigger.type
    params = rule.trigger.params
    targets = [t for t in ctx.targets if rule.action.target_filter.matches(t)]

    if ttype == "temperature_threshold":
        return _eval_temperature_threshold(rule, params, targets, ctx)
    if ttype == "share_rate_drop":
        return _eval_share_rate_drop(rule, params, targets, ctx)
    if ttype == "pool_disconnect":
        return _eval_pool_disconnect(rule, params, targets, ctx)
    if ttype == "chain_dead":
        return _eval_chain_dead(rule, params, targets, ctx)
    if ttype == "accepted_share":
        return _eval_accepted_share(rule, params, targets, ctx)
    if ttype == "schedule_cron":
        return _eval_schedule_cron(rule, params, targets, ctx)
    return TriggerEvaluation(matched=False, reason=f"unsupported trigger {ttype!r}")


def _compare(condition: str, value: float, threshold: float) -> bool:
    if condition == "greater_than":
        return value > threshold
    if condition == "less_than":
        return value < threshold
    if condition == "equal_to":
        return value == threshold
    return False


def _eval_temperature_threshold(
    rule: Rule,
    params: Mapping[str, Any],
    targets: list[dict[str, Any]],
    ctx: EvaluationContext,
) -> TriggerEvaluation:
    threshold = float(params["threshold"])
    condition = params.get("condition", "greater_than")
    duration_s = int(params.get("duration_s", 0))
    matched: list[dict[str, Any]] = []
    reasons: list[str] = []
    now = ctx.now()
    for tgt in targets:
        # Allow synthetic temps in ctx.targets (tests) OR pull via telemetry
        temps = tgt.get("temps")
        if temps is None and ctx.telemetry is not None:
            try:
                temps = ctx.telemetry.get_temperatures(tgt.get("ip", ""))
            except Exception:  # pragma: no cover — defensive
                temps = []
        if not temps:
            continue
        peak = max(float(t) for t in temps)
        breached = _compare(condition, peak, threshold)
        key = f"{rule.id}:{tgt.get('ip','')}:temp"
        if breached:
            first_seen = ctx._breach_starts.get(key, now)
            ctx._breach_starts[key] = first_seen
            held = now - first_seen
            if held >= duration_s:
                matched.append(tgt)
                reasons.append(f"{tgt.get('ip','?')} peak={peak:.1f} {condition} {threshold} for {held:.0f}s")
        else:
            ctx._breach_starts.pop(key, None)
    return TriggerEvaluation(
        matched=bool(matched),
        matched_targets=matched,
        reason="; ".join(reasons) or "no temperature breach",
    )


def _eval_share_rate_drop(
    rule: Rule,
    params: Mapping[str, Any],
    targets: list[dict[str, Any]],
    ctx: EvaluationContext,
) -> TriggerEvaluation:
    min_shares = float(params["min_shares_per_min"])
    window_s = int(params.get("window_s", 300))
    matched: list[dict[str, Any]] = []
    reasons: list[str] = []
    for tgt in targets:
        rate = tgt.get("shares_per_min")
        if rate is None and ctx.telemetry is not None:
            try:
                rate = ctx.telemetry.get_share_rate(tgt.get("ip", ""), window_s)
            except Exception:
                rate = None
        if rate is None:
            continue
        if float(rate) < min_shares:
            matched.append(tgt)
            reasons.append(f"{tgt.get('ip','?')} rate={float(rate):.2f}/min < {min_shares}")
    return TriggerEvaluation(
        matched=bool(matched),
        matched_targets=matched,
        reason="; ".join(reasons) or "share rate within bounds",
    )


def _eval_pool_disconnect(
    rule: Rule,
    params: Mapping[str, Any],
    targets: list[dict[str, Any]],
    ctx: EvaluationContext,
) -> TriggerEvaluation:
    duration_s = int(params.get("duration_s", 60))
    matched: list[dict[str, Any]] = []
    reasons: list[str] = []
    now = ctx.now()
    for tgt in targets:
        state = tgt.get("pool_state")
        if state is None and ctx.telemetry is not None:
            try:
                state = ctx.telemetry.get_pool_state(tgt.get("ip", ""))
            except Exception:
                state = "unknown"
        key = f"{rule.id}:{tgt.get('ip','')}:pool"
        if state == "disconnected":
            first = ctx._breach_starts.get(key, now)
            ctx._breach_starts[key] = first
            held = now - first
            if held >= duration_s:
                matched.append(tgt)
                reasons.append(f"{tgt.get('ip','?')} disconnected for {held:.0f}s")
        else:
            ctx._breach_starts.pop(key, None)
    return TriggerEvaluation(
        matched=bool(matched),
        matched_targets=matched,
        reason="; ".join(reasons) or "pools nominal",
    )


def _eval_chain_dead(
    rule: Rule,
    params: Mapping[str, Any],
    targets: list[dict[str, Any]],
    ctx: EvaluationContext,
) -> TriggerEvaluation:
    floor = int(params.get("dead_chain_threshold", 1))
    matched: list[dict[str, Any]] = []
    reasons: list[str] = []
    for tgt in targets:
        dead = tgt.get("dead_chains")
        if dead is None and ctx.telemetry is not None:
            try:
                dead = ctx.telemetry.get_dead_chain_count(tgt.get("ip", ""))
            except Exception:
                dead = 0
        if dead is None:
            continue
        if int(dead) >= floor:
            matched.append(tgt)
            reasons.append(f"{tgt.get('ip','?')} dead_chains={int(dead)} >= {floor}")
    return TriggerEvaluation(
        matched=bool(matched),
        matched_targets=matched,
        reason="; ".join(reasons) or "all chains live",
    )


def _eval_accepted_share(
    rule: Rule,
    params: Mapping[str, Any],
    targets: list[dict[str, Any]],
    ctx: EvaluationContext,
) -> TriggerEvaluation:
    """Fires when at least one accepted share was observed since the last fire."""

    since = rule.last_fired_at or 0.0
    matched: list[dict[str, Any]] = []
    reasons: list[str] = []
    for tgt in targets:
        count = tgt.get("recent_accepted")
        if count is None and ctx.telemetry is not None:
            try:
                count = ctx.telemetry.get_recent_share_count(tgt.get("ip", ""), since)
            except Exception:
                count = 0
        if count is None:
            continue
        if int(count) > 0:
            matched.append(tgt)
            reasons.append(f"{tgt.get('ip','?')} accepted+={int(count)} since {since:.0f}")
    return TriggerEvaluation(
        matched=bool(matched),
        matched_targets=matched,
        reason="; ".join(reasons) or "no new accepted shares",
    )


def _eval_schedule_cron(
    rule: Rule,
    params: Mapping[str, Any],
    targets: list[dict[str, Any]],
    ctx: EvaluationContext,
) -> TriggerEvaluation:
    expr = str(params["cron"])
    now = ctx.now()
    when = time.localtime(now)
    if _cron_match(expr, when):
        return TriggerEvaluation(
            matched=True,
            matched_targets=list(targets) if targets else [{"ip": "<local>"}],
            reason=f"cron {expr!r} matched at {time.strftime('%Y-%m-%d %H:%M', when)}",
        )
    return TriggerEvaluation(matched=False, reason=f"cron {expr!r} did not match")


# ---------------------------------------------------------------------------
# Action dispatcher
# ---------------------------------------------------------------------------


@dataclass
class ActionResult:
    """Per-target action outcome."""

    target_ip: str
    action_type: str
    success: bool
    detail: str = ""
    error: Optional[str] = None
    safety_blocked: bool = False

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


ActionDispatcher = Callable[[Rule, dict[str, Any]], Awaitable[ActionResult]]


class AlertDispatchable(Protocol):
    """Duck-typed seam for a notification sink fan-out.

    :mod:`dcent_toolbox.core.alerting`'s ``AlertDispatcher`` satisfies this.
    Kept as a Protocol (not an import) so the engine never imports a
    notification transport — the alerting module imports the engine for
    ``redact_secrets``, and a hard back-import would create a cycle.
    """

    async def dispatch_rule_fire(
        self,
        rule: "Rule",
        evaluation: Any = None,
        results: Optional[list["ActionResult"]] = None,
    ) -> Any: ...


# Injectable SMTP send seam for tests. Signature:
#   (host, port, security, username, password, from_addr, to_addr,
#    subject, body) -> None  (raises on failure)
SmtpSender = Callable[..., None]


def _default_smtp_send(
    *,
    host: str,
    port: int,
    security: str,
    username: str,
    password: str,
    from_addr: str,
    to_addr: str,
    subject: str,
    body: str,
    timeout: float = 15.0,
) -> None:
    """Real SMTP delivery using the stdlib (no third-party dep).

    ``security`` is one of ``starttls`` / ``ssl`` / ``none``. Raises on
    any failure (caller turns the exception into a redacted
    ``ActionResult``). The password is NEVER returned or logged here.
    """

    import smtplib
    from email.message import EmailMessage

    msg = EmailMessage()
    msg["From"] = from_addr
    msg["To"] = to_addr
    msg["Subject"] = subject or "DCENT_OS rule notification"
    msg.set_content(body)

    if security == "ssl":
        smtp: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=timeout)
    else:
        smtp = smtplib.SMTP(host, port, timeout=timeout)
    try:
        smtp.ehlo()
        if security == "starttls":
            smtp.starttls()
            smtp.ehlo()
        if username:
            smtp.login(username, password)
        smtp.send_message(msg)
    finally:
        try:
            smtp.quit()
        except Exception:  # pragma: no cover — best-effort socket close
            pass


class DefaultActionDispatcher:
    """A safe default dispatcher.

    The default never actually mutates a miner — it returns a structured
    ``ActionResult`` with ``success=False`` and
    ``error="no_runtime_bound"``. Real dispatch happens when the CLI /
    scheduler injects a concrete dispatcher (e.g. wired into
    :mod:`dcent_toolbox.backends`).

    Notification action types (webhook / discord / telegram / email) ARE
    implemented here because they don't touch miners, only local
    HTTP/SMTP. They still go through audit logging — but every secret
    (Telegram bot token, SMTP password) is redacted from the
    ``detail``/``error`` string *before* it leaves this dispatcher, so it
    never reaches the SQLite audit log.

    Test seams:

    * ``http_post`` — async ``(url, body, headers) -> int`` for
      webhook/discord/telegram (mock HTTP without a network).
    * ``smtp_send`` — sync keyword-only sender (see :data:`SmtpSender`)
      for ``notify_email`` (mock SMTP without a server).
    """

    def __init__(
        self,
        http_post: Optional[Callable[[str, dict, dict], Awaitable[int]]] = None,
        smtp_send: Optional[SmtpSender] = None,
    ):
        self._http_post = http_post
        self._smtp_send = smtp_send or _default_smtp_send

    async def __call__(self, rule: Rule, target: dict[str, Any]) -> ActionResult:
        atype = rule.action.type
        ip = str(target.get("ip", ""))
        params = rule.action.params

        # Safety guard — never bypass `--accept-degraded-hardware` style overrides
        if target.get("dspic_fw") == 0x86 and not params.get("accept_degraded_hardware"):
            return ActionResult(
                target_ip=ip,
                action_type=atype,
                success=False,
                error="dspic_fw=0x86 — refuse without accept_degraded_hardware",
                safety_blocked=True,
            )

        if atype in ("notify_webhook", "notify_discord"):
            return await self._notify_http(rule, target, params)
        if atype == "notify_telegram":
            return await self._notify_telegram(rule, target, params)
        if atype == "notify_email":
            return await self._notify_email(rule, target, params)

        # All miner-touching actions: stub. Caller must inject a real dispatcher.
        return ActionResult(
            target_ip=ip,
            action_type=atype,
            success=False,
            error="no_runtime_bound",
            detail=(
                f"DefaultActionDispatcher does not implement {atype!r}; "
                "wire a custom dispatcher to ActionDispatchable"
            ),
        )

    async def _notify_http(self, rule: Rule, target: dict[str, Any], params: Mapping[str, Any]) -> ActionResult:
        url = str(params["url"])
        message = params.get("message", "") or f"rule {rule.id} fired"
        atype = rule.action.type
        ip = str(target.get("ip", ""))
        body: dict[str, Any]
        if atype == "notify_discord":
            body = {"content": f"[{rule.id}] {message} (ip={ip})"}
        else:
            body = {
                "rule_id": rule.id,
                "rule_name": rule.name,
                "target_ip": ip,
                "message": message,
            }
        return await self._do_post(rule, target, url, body)

    async def _notify_telegram(self, rule: Rule, target: dict[str, Any], params: Mapping[str, Any]) -> ActionResult:
        token = params["bot_token"]
        chat = params["chat_id"]
        message = params.get("message", "") or f"rule {rule.id} fired"
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        body = {"chat_id": chat, "text": f"[{rule.id}] {message}"}
        # _do_post redacts the in-URL token before it lands in detail.
        return await self._do_post(rule, target, url, body, secrets=[str(token)])

    async def _notify_email(
        self, rule: Rule, target: dict[str, Any], params: Mapping[str, Any]
    ) -> ActionResult:
        ip = str(target.get("ip", ""))
        message = params.get("message", "") or f"rule {rule.id} fired"
        subject = params.get("subject", "") or f"[DCENT_OS] rule {rule.id} fired"
        body = (
            f"Rule:   {rule.id} ({rule.name})\n"
            f"Trigger:{rule.trigger.type}\n"
            f"Target: {ip or '(local)'}\n\n"
            f"{message}\n"
        )
        host = str(params["smtp_host"])
        port = int(params.get("smtp_port", 587))
        security = str(params.get("security", "starttls")).lower()
        username = str(params.get("username", "") or "")
        password = str(params.get("password", "") or "")
        from_addr = str(params.get("from_addr") or username or "dcent@localhost")
        to_addr = str(params["to_addr"])

        # smtplib is blocking — run it off the event loop so a slow MX
        # doesn't stall the scheduler tick.
        import asyncio as _asyncio
        import functools

        send = functools.partial(
            self._smtp_send,
            host=host,
            port=port,
            security=security,
            username=username,
            password=password,
            from_addr=from_addr,
            to_addr=to_addr,
            subject=subject,
            body=body,
        )
        try:
            # Wave-9 perf: get_event_loop() is deprecated in 3.12+. This
            # coroutine is awaited from a running loop, so use
            # get_running_loop() instead.
            await _asyncio.get_running_loop().run_in_executor(None, send)
            return ActionResult(
                target_ip=ip,
                action_type="notify_email",
                success=True,
                detail=f"SMTP {host}:{port} ({security}) -> {to_addr}",
            )
        except Exception as exc:
            return ActionResult(
                target_ip=ip,
                action_type="notify_email",
                success=False,
                # Password never appears in the exception we build, but
                # redact defensively in case smtplib echoes credentials.
                error=redact_secrets(str(exc), extra=[password]) or "smtp error",
            )

    async def _do_post(
        self,
        rule: Rule,
        target: dict[str, Any],
        url: str,
        body: dict[str, Any],
        secrets: Iterable[str] = (),
    ) -> ActionResult:
        ip = str(target.get("ip", ""))
        atype = rule.action.type
        secret_list = list(secrets)
        if self._http_post is not None:
            try:
                status = await self._http_post(url, body, {})
                return ActionResult(
                    target_ip=ip,
                    action_type=atype,
                    success=200 <= int(status) < 300,
                    detail=redact_secrets(f"POST {url} -> {status}", secret_list) or "",
                )
            except Exception as exc:  # pragma: no cover — network shape
                return ActionResult(
                    target_ip=ip,
                    action_type=atype,
                    success=False,
                    error=redact_secrets(str(exc), secret_list),
                )
        # Fall back to httpx if installed.
        try:
            import httpx

            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(url, json=body)
                return ActionResult(
                    target_ip=ip,
                    action_type=atype,
                    success=200 <= resp.status_code < 300,
                    detail=redact_secrets(
                        f"POST {url} -> {resp.status_code}", secret_list
                    )
                    or "",
                )
        except Exception as exc:
            return ActionResult(
                target_ip=ip,
                action_type=atype,
                success=False,
                error=redact_secrets(str(exc), secret_list),
            )


# ---------------------------------------------------------------------------
# Top-level Engine
# ---------------------------------------------------------------------------


class Engine:
    """Glue object: evaluates triggers, fires actions, records audit rows.

    The Engine is intentionally stateless w.r.t. the rule registry — the
    scheduler / CLI owns the list of rules + the cooldown state, and
    passes them in. The engine just answers "should this rule fire now,
    and what happened when it did?".
    """

    def __init__(
        self,
        audit_log: Optional["Any"] = None,
        action_dispatcher: Optional[ActionDispatcher] = None,
        alert_dispatcher: Optional["AlertDispatchable"] = None,
    ) -> None:
        self.audit_log = audit_log
        self.action_dispatcher: ActionDispatcher = (
            action_dispatcher or DefaultActionDispatcher()
        )
        # Optional notification sink fan-out (Telegram / email / webhook).
        # When set, ``fire`` calls it AFTER the per-target action loop so a
        # fired rule notifies the operator's configured channels regardless
        # of the rule's own action. The hook is duck-typed
        # (``await dispatcher.dispatch_rule_fire(rule, evaluation, results)``)
        # so :mod:`dcent_toolbox.core.alerting` need not be imported here —
        # this keeps the engine free of any notification-transport import.
        self.alert_dispatcher = alert_dispatcher

    async def fire(
        self,
        rule: Rule,
        ctx: EvaluationContext,
        evaluation: Optional[TriggerEvaluation] = None,
    ) -> list[ActionResult]:
        """Fire a rule's action against every matched target. Audit each row."""

        ev = evaluation or evaluate_trigger(rule, ctx)
        if not ev.matched:
            return []

        results: list[ActionResult] = []
        for tgt in ev.matched_targets:
            try:
                result = await self.action_dispatcher(rule, tgt)
            except Exception as exc:  # pragma: no cover — defensive
                result = ActionResult(
                    target_ip=str(tgt.get("ip", "")),
                    action_type=rule.action.type,
                    success=False,
                    error=f"dispatcher exception: {exc!r}",
                )
            results.append(result)
            if self.audit_log is not None:
                try:
                    self.audit_log.record(
                        rule_id=rule.id,
                        target_ip=result.target_ip,
                        action_type=result.action_type,
                        success=result.success,
                        detail=result.detail,
                        error=result.error,
                    )
                except Exception:  # pragma: no cover — audit must never crash dispatch
                    pass

        # Notification sink fan-out (optional). This is the sink hook seam:
        # after the action loop, hand the fire off to the configured
        # transports (Telegram / email / webhook). It is fail-soft — a
        # broken or misbehaving dispatcher must never crash a rule fire, so
        # any exception here is swallowed (the dispatcher itself is also
        # internally fail-soft per channel).
        if self.alert_dispatcher is not None:
            try:
                await self.alert_dispatcher.dispatch_rule_fire(
                    rule, ev, results
                )
            except Exception:  # pragma: no cover — defensive; alerting never crashes dispatch
                pass

        rule.last_fired_at = ctx.now()
        return results

    async def evaluate_and_fire(
        self,
        rule: Rule,
        ctx: EvaluationContext,
        *,
        ignore_cooldown: bool = False,
    ) -> tuple[TriggerEvaluation, list[ActionResult]]:
        """Convenience: skip if disabled / in cooldown; otherwise evaluate + fire."""

        if not rule.enabled:
            return (TriggerEvaluation(matched=False, reason="rule disabled"), [])
        if not ignore_cooldown and rule.in_cooldown(ctx.now()):
            return (
                TriggerEvaluation(matched=False, reason="in cooldown"),
                [],
            )
        ev = evaluate_trigger(rule, ctx)
        results = await self.fire(rule, ctx, ev) if ev.matched else []
        return ev, results


# ---------------------------------------------------------------------------
# Notification config "test endpoint" (local — the toolbox has no HTTP
# server; the test surface is this callable, used by the CLI/wizard the
# same way the firmware dashboard exposes /api/config/<chan>/test).
# ---------------------------------------------------------------------------


async def send_test_notification(
    channel: str,
    params: Mapping[str, Any],
    *,
    message: str = "DCENT_OS test notification — if you can read this, the channel works.",
    dispatcher: Optional[ActionDispatcher] = None,
) -> ActionResult:
    """Send a one-off test notification on ``channel``.

    ``channel`` is one of ``webhook`` / ``discord`` / ``telegram`` /
    ``email`` (or the full ``notify_*`` action type). ``params`` are the
    same keys the matching action accepts. Builds a synthetic
    cron-triggered rule, validates it (so a misconfigured channel fails
    loudly *before* any network/SMTP attempt), and fires it once through
    :class:`DefaultActionDispatcher` (or an injected ``dispatcher``).

    The returned :class:`ActionResult` already has secrets redacted from
    ``detail``/``error``. NOT audited — a manual test is not a rule fire.
    """

    atype = channel if channel.startswith("notify_") else f"notify_{channel}"
    if atype not in SUPPORTED_ACTION_TYPES or not atype.startswith("notify_"):
        raise RuleValidationError(
            f"unknown notification channel {channel!r} "
            f"(expected webhook|discord|telegram|email)"
        )
    action_params = dict(params)
    action_params.setdefault("message", message)
    rule = load_rule_from_mapping(
        {
            "schema_version": SCHEMA_VERSION,
            "id": "notify-test",
            "name": "Notification channel test",
            "trigger": {"type": "schedule_cron", "cron": "* * * * *"},
            "action": {"type": atype, **action_params},
        }
    )
    disp = dispatcher or DefaultActionDispatcher()
    return await disp(rule, {"ip": ""})


__all__ = [
    "Action",
    "ActionDispatcher",
    "ActionResult",
    "AlertDispatchable",
    "DefaultActionDispatcher",
    "Engine",
    "EvaluationContext",
    "Rule",
    "RuleValidationError",
    "SCHEMA_VERSION",
    "SUPPORTED_ACTION_TYPES",
    "SUPPORTED_TRIGGER_TYPES",
    "SmtpSender",
    "TargetFilter",
    "TelemetryProvider",
    "Trigger",
    "TriggerEvaluation",
    "evaluate_trigger",
    "load_rule_from_mapping",
    "load_rules_yaml",
    "redact_secrets",
    "send_test_notification",
    "serialize_rule",
]
