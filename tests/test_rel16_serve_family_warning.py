# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""REL-16: `dcent serve` warns when a rule sets an unsupportable family filter.

``MinerSnapshot`` has no ``board_family`` field, so the serve rules
context omits ``family`` and any rule with ``target_filter.family`` set
silently never fires. The daemon now emits a one-time warning at
scheduler build so the silent no-op is at least visible.
"""

from __future__ import annotations

import os
import tempfile

from dcent_toolbox.core.rules.engine import load_rule_from_mapping
from dcent_toolbox.core.rules.storage import RuleStorage
from dcent_toolbox.core.serve.daemon import ServeConfig, ServeDaemon


def _storage_with(rules_mappings) -> RuleStorage:
    tmpdir = tempfile.mkdtemp()
    storage = RuleStorage(path=os.path.join(tmpdir, "rules.yaml"))
    for mapping in rules_mappings:
        storage.add(load_rule_from_mapping(mapping))
    return storage


_FAMILY_RULE = {
    "schema_version": 1,
    "id": "am2-only-heat",
    "name": "AM2 heat alert",
    "cooldown_s": 0,
    "trigger": {
        "type": "temperature_threshold",
        "condition": "greater_than",
        "threshold": 90,
        "duration_s": 0,
    },
    "action": {
        "type": "notify_webhook",
        "url": "http://localhost/hook",
        "target_filter": {"family": ["am2"]},
    },
}

_PLAIN_RULE = {
    "schema_version": 1,
    "id": "any-heat",
    "name": "Any heat alert",
    "cooldown_s": 0,
    "trigger": {
        "type": "temperature_threshold",
        "condition": "greater_than",
        "threshold": 90,
        "duration_s": 0,
    },
    "action": {"type": "notify_webhook", "url": "http://localhost/hook"},
}


def _daemon(storage, *, enable_rules=True):
    daemon = ServeDaemon(ServeConfig(enable_rules=enable_rules))
    daemon._rules_storage = storage
    return daemon


def test_family_filter_rule_emits_warning():
    logs: list[str] = []
    daemon = _daemon(_storage_with([_FAMILY_RULE]))
    daemon.set_logger(logs.append)

    daemon._ensure_scheduler()

    warnings = [m for m in logs if "target_filter.family" in m]
    assert warnings, f"expected a family-filter warning, got: {logs}"
    assert "am2-only-heat" in warnings[0]
    assert "never fire" in warnings[0]


def test_family_filter_warning_via_helper_directly():
    logs: list[str] = []
    daemon = _daemon(_storage_with([_FAMILY_RULE]))
    daemon.set_logger(logs.append)

    daemon._warn_unsupported_family_filters(daemon._rules_storage)

    assert any("am2-only-heat" in m for m in logs)


def test_plain_rule_emits_no_family_warning():
    logs: list[str] = []
    daemon = _daemon(_storage_with([_PLAIN_RULE]))
    daemon.set_logger(logs.append)

    daemon._warn_unsupported_family_filters(daemon._rules_storage)

    assert not any("target_filter.family" in m for m in logs)


def test_helper_never_crashes_on_bad_storage():
    class _BoomStorage:
        def load(self):
            raise RuntimeError("corrupt rules.yaml")

    logs: list[str] = []
    daemon = _daemon(_BoomStorage())
    daemon.set_logger(logs.append)

    # Must not raise — a bad rule store never crashes serve.
    daemon._warn_unsupported_family_filters(_BoomStorage())
    assert any("warning" in m.lower() for m in logs)
