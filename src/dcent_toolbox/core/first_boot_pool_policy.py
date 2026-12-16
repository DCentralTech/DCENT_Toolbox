# SPDX-License-Identifier: GPL-3.0-only
"""Lossless pool admission for first-boot media. The diagnostic importer stays permissive."""
from __future__ import annotations

import json

from . import config_migration as migration
from .native_sd_image import _unique


def _json_lists(node):
    # Inspect every declared list, including ones outside the diagnostic importer's
    # projection depth. A valid sibling must not hide malformed active entries.
    pending = [node]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            for name, value in item.items():
                if name.lower() == "pools":
                    if not isinstance(value, list):
                        raise ValueError("Malformed JSON pool list")
                    yield value
                elif isinstance(value, (list, dict)):
                    pending.append(value)
        elif isinstance(item, list):
            pending.extend(item)


def _json_pool_count(config):
    """Count active source entries, refusing fields the legacy projection would drop or coerce."""
    count = 0
    for entries in _json_lists(config):
        for row in entries:
            if not isinstance(row, dict):
                raise ValueError("Malformed active JSON pool")
            if row.get("enabled", True) is not True:
                raise ValueError("Unsupported JSON pool activation setting")
            for aliases in (migration._URL_KEYS, migration._USER_KEYS, migration._PASS_KEYS):
                values = [row[key] for key in aliases if key in row]
                if len(values) > 1 or any(not isinstance(value, str) for value in values):
                    raise ValueError("Ambiguous or non-string JSON pool field")
                if aliases == migration._URL_KEYS and (not values or not values[0].strip()):
                    raise ValueError("Malformed active JSON pool")
                if aliases != migration._PASS_KEYS and values and values[0] != values[0].strip():
                    raise ValueError("JSON pool identity would change during import")
            count += 1
    return count


def _group_pool_count(config):
    groups = config.get("group", [])
    if isinstance(groups, dict):
        groups = [groups]
    if not isinstance(groups, list):
        raise ValueError("Malformed pool group")
    count = 0
    for group in groups:
        if not isinstance(group, dict) or not isinstance(group.get("pool", []), list):
            raise ValueError("Malformed pool table")
        for row in group.get("pool", []):
            if not isinstance(row, dict) or type(row.get("enabled", True)) is not bool:
                raise ValueError("Malformed pool activation setting")
            if row.get("enabled", True):
                count += 1
    return count


def migrate_first_boot_pools(raw: bytes, firmware: str):
    """Keep every requested active entry in order or fail before destination creation."""
    if firmware not in migration.POOL_SOURCE_FIRMWARES:
        raise ValueError("Choose a supported explicit source pool dialect")
    try:
        text = raw.decode("utf-8", "strict")
        if firmware in ("stock", "vnish"):
            expected_count = _json_pool_count(json.loads(text, object_pairs_hook=_unique))
        else:
            config = migration.tomllib.loads(text)
            if firmware == "epic":
                entries = config.get("stratum_configs")
                expected_count = len(entries) if isinstance(entries, list) else 0
            else:
                expected_count = _group_pool_count(config)
        migrated = migration.migrate_config(text, firmware)
    except (UnicodeError, RecursionError, json.JSONDecodeError, migration.tomllib.TOMLDecodeError) as error:
        raise ValueError("Invalid source pool configuration") from error
    if not 1 <= expected_count <= 3 or len(migrated.pools) != expected_count:
        if firmware == "epic" and not migrated.pools and migrated.warnings:
            raise ValueError(migrated.warnings[0])
        raise ValueError("First-boot pool import needs one to three complete active pool entries")
    if migrated.redacted_password_slots:
        slots = ", ".join(map(str, migrated.redacted_password_slots))
        raise ValueError(
            f"Pool password is redacted in slot(s) {slots}. "
            "Supply the original password before preparing media."
        )
    return migrated
