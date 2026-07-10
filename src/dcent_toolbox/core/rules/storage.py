# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Rule registry persistence — single-file YAML at ``~/.dcent/rules.yaml``.

Disk shape::

    schema_version: 1
    rules:
      - id: cool-room-heat
        name: Reboot if room temp > 30
        enabled: true
        trigger:  {...}
        action:   {...}
      - id: ...

Writes are atomic (write-to-temp + os.replace) with a one-step rotating
``.bak`` backup so a corrupt write can't lose the operator's rule set.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import threading
from pathlib import Path
from typing import Iterable, Optional

from dcent_toolbox.core.rules.engine import (
    SCHEMA_VERSION,
    Rule,
    RuleValidationError,
    load_rule_from_mapping,
    _load_yaml_text,
)

DEFAULT_RULES_FILENAME = "rules.yaml"


def default_rules_path() -> Path:
    home = os.environ.get("DCENT_HOME") or os.path.expanduser("~")
    return Path(home) / ".dcent" / DEFAULT_RULES_FILENAME


class RuleStorage:
    """Thread-safe single-file rule registry."""

    def __init__(self, path: Optional[os.PathLike] = None) -> None:
        self._path = Path(path) if path else default_rules_path()
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    @property
    def path(self) -> Path:
        return self._path

    # ---------------- read ----------------

    def load(self) -> list[Rule]:
        with self._lock:
            return self._load_locked()

    def _load_locked(self) -> list[Rule]:
        if not self._path.exists():
            return []
        text = self._path.read_text(encoding="utf-8")
        if not text.strip():
            return []
        doc = _load_yaml_text(text)
        if doc is None:
            return []
        if isinstance(doc, dict) and "rules" in doc:
            raw_rules = doc.get("rules") or []
        elif isinstance(doc, list):
            raw_rules = doc
        elif isinstance(doc, dict):
            # Single rule file
            raw_rules = [doc]
        else:
            raise RuleValidationError(
                f"rules.yaml root must be mapping or list, got {type(doc).__name__}"
            )
        return [load_rule_from_mapping(r) for r in raw_rules]

    # ---------------- write ----------------

    def save(self, rules: Iterable[Rule]) -> None:
        rules_list = list(rules)
        with self._lock:
            self._save_locked(rules_list)

    def _save_locked(self, rules: list[Rule]) -> None:
        payload = {
            "schema_version": SCHEMA_VERSION,
            "rules": [r.to_dict() for r in rules],
        }
        text = _serialize_yaml(payload)
        # Atomic write + rotating .bak
        tmp_path = self._path.with_suffix(self._path.suffix + ".tmp")
        bak_path = self._path.with_suffix(self._path.suffix + ".bak")
        tmp_path.write_text(text, encoding="utf-8")
        try:
            if self._path.exists():
                # Rotate previous file to .bak (single-level history)
                shutil.copy2(self._path, bak_path)
            os.replace(tmp_path, self._path)
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    # ---------------- helpers ----------------

    def add(self, rule: Rule) -> Rule:
        rules = self.load()
        existing_ids = {r.id for r in rules}
        if rule.id in existing_ids:
            raise RuleValidationError(f"rule id {rule.id!r} already exists")
        rules.append(rule)
        self.save(rules)
        return rule

    def remove(self, rule_id: str) -> bool:
        rules = self.load()
        before = len(rules)
        rules = [r for r in rules if r.id != rule_id]
        if len(rules) == before:
            return False
        self.save(rules)
        return True

    def update(self, rule: Rule) -> bool:
        rules = self.load()
        found = False
        for i, existing in enumerate(rules):
            if existing.id == rule.id:
                rules[i] = rule
                found = True
                break
        if not found:
            return False
        self.save(rules)
        return True

    def set_enabled(self, rule_id: str, enabled: bool) -> Optional[Rule]:
        rules = self.load()
        for r in rules:
            if r.id == rule_id:
                r.enabled = enabled
                self.save(rules)
                return r
        return None

    def get(self, rule_id: str) -> Optional[Rule]:
        for r in self.load():
            if r.id == rule_id:
                return r
        return None


# ---------------------------------------------------------------------------
# YAML serializer (PyYAML when available; tiny block-style emitter otherwise)
# ---------------------------------------------------------------------------


def _serialize_yaml(obj: object) -> str:
    try:
        import yaml  # type: ignore[import-not-found]

        return yaml.safe_dump(obj, sort_keys=False, default_flow_style=False)
    except ImportError:  # pragma: no cover — fallback path
        buf = io.StringIO()
        _emit(buf, obj, indent=0)
        return buf.getvalue()


def _emit(buf: io.StringIO, obj: object, indent: int) -> None:
    pad = "  " * indent
    if isinstance(obj, dict):
        if not obj:
            buf.write(pad + "{}\n")
            return
        for key, value in obj.items():
            if isinstance(value, (dict, list)) and value:
                buf.write(f"{pad}{key}:\n")
                _emit(buf, value, indent + 1)
            elif isinstance(value, (dict, list)):
                buf.write(f"{pad}{key}: " + ("{}" if isinstance(value, dict) else "[]") + "\n")
            else:
                buf.write(f"{pad}{key}: {_scalar(value)}\n")
    elif isinstance(obj, list):
        if not obj:
            buf.write(pad + "[]\n")
            return
        for item in obj:
            if isinstance(item, dict):
                # Inline first key on the `-`
                keys = list(item.keys())
                if not keys:
                    buf.write(f"{pad}- {{}}\n")
                    continue
                first = keys[0]
                rest = keys[1:]
                first_val = item[first]
                if isinstance(first_val, (dict, list)) and first_val:
                    buf.write(f"{pad}- {first}:\n")
                    _emit(buf, first_val, indent + 2)
                else:
                    buf.write(f"{pad}- {first}: {_scalar(first_val)}\n")
                for k in rest:
                    v = item[k]
                    sub_pad = "  " * (indent + 1)
                    if isinstance(v, (dict, list)) and v:
                        buf.write(f"{sub_pad}{k}:\n")
                        _emit(buf, v, indent + 2)
                    else:
                        buf.write(f"{sub_pad}{k}: {_scalar(v)}\n")
            elif isinstance(item, list):
                buf.write(f"{pad}-\n")
                _emit(buf, item, indent + 1)
            else:
                buf.write(f"{pad}- {_scalar(item)}\n")
    else:
        buf.write(pad + _scalar(obj) + "\n")


def _scalar(value: object) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    s = str(value)
    if s == "":
        return '""'
    # Quote if contains YAML-significant chars
    if any(ch in s for ch in (":", "#", "\n", "{", "}", "[", "]", "&", "*", "!", "|", ">", "'", '"', "%", "@", "`")):
        # Use JSON encoding for safe double-quoting
        return json.dumps(s, ensure_ascii=False)
    # Don't accidentally yield a boolean/numeric look-alike
    if s.lower() in ("true", "false", "yes", "no", "null", "~", "on", "off"):
        return json.dumps(s, ensure_ascii=False)
    try:
        float(s)
        return json.dumps(s, ensure_ascii=False)
    except ValueError:
        pass
    return s


__all__ = ["RuleStorage", "default_rules_path"]
