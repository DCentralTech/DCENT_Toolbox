# SPDX-License-Identifier: GPL-3.0-only
"""Bind the Nano 3S wizard's maturity acknowledgement to its reviewed plan."""
import hashlib
import json
import re

ISSUE_URL = "https://github.com/DCentralTech/DCENT_OS/issues"
SUPPORT_PLAN = "dcent support bundle --dry-run DEVICE"


def result_support_lines(state):
    plan = state.get("plan_result")
    for row in getattr(plan, "rows", ()) or ():
        warning = row.get("risk_warning") or {}
        if warning.get("acknowledged") and warning_identity(row):
            return [ISSUE_URL, f"Preview a redacted support bundle with {SUPPORT_PLAN}."]
    return []


def backup_digest(value):
    if not re.fullmatch(r"[a-fA-F0-9]{64}", value):
        raise ValueError("expected a SHA-256 digest of a backup file")
    return value.lower()


def warning_identity(row):
    warning = row.get("risk_warning") or {}
    if warning.get("board_target") != "avalon-nano3s" or not warning.get("acknowledgement_required"):
        return None
    archive = (row.get("package") or {}).get("archive_sha256") or ""
    if not re.fullmatch(r"[0-9a-f]{64}", archive) or not row.get("ip") or not warning.get("route_id"):
        return None
    fields = ("board_target", "route_id", "tier", "surface", "summary", "unproven", "risks", "recovery")
    subject = [row["ip"], archive, {f: warning.get(f) for f in fields}]
    return hashlib.sha256(json.dumps(subject, sort_keys=True).encode()).hexdigest()


def disclosure_lines(row):
    """Return plain text for the TUI to escape at render time."""
    warning = row.get("risk_warning") or {}
    if warning.get("board_target") != "avalon-nano3s":
        return []
    lines = [warning["summary"], f"Route {warning['route_id']}",
             f"Archive SHA-256 {(row.get('package') or {}).get('archive_sha256') or 'unknown'}"]
    for key in ("unproven", "risks", "recovery"):
        lines.extend(str(item) for item in warning.get(key, ()))
    if warning.get("acknowledged"):
        lines.extend(["Maturity warning acknowledged.", ISSUE_URL,
                      f"Preview the redacted support bundle with {SUPPORT_PLAN}."])
    elif warning_identity(row):
        lines.append("Press Y to acknowledge these risks and review the updated plan.")
    else:
        lines.append("The route and archive digest are required to acknowledge this warning.")
    return lines


def verify_config_backup(files):
    """Validate a configuration backup manifest carrying per-file SHA-256 digests."""
    if not isinstance(files, dict) or not files:
        raise ValueError("configuration backup requires at least one digested file")
    normalized = {}
    for name, digest in files.items():
        if not isinstance(name, str) or not name.strip() or ".." in PathParts(name):
            raise ValueError(f"invalid backup file path: {name!r}")
        normalized[name] = backup_digest(str(digest))
    return normalized


def PathParts(name):
    return [part for part in name.replace("\\", "/").split("/") if part]


def verify_full_backup_receipt(receipt):
    """Validate a restore-verified full NAND backup receipt for non-A/B writes."""
    if not isinstance(receipt, dict):
        raise ValueError("full backup receipt must be a mapping")
    source_sha = backup_digest(str(receipt.get("backup_sha256") or ""))
    restored_sha = backup_digest(str(receipt.get("restored_sha256") or ""))
    if receipt.get("restore_verified") is not True:
        raise ValueError("non-A/B write requires a restore-verified full backup")
    if source_sha != restored_sha:
        raise ValueError("full backup restore verification digest mismatch")
    return {
        "backup_sha256": source_sha,
        "restored_sha256": restored_sha,
        "restore_verified": True,
    }


def skip_backup_warning_identity(row):
    """Return the distinct severe-warning identity required for --skip-backup.

    Generic maturity risk acknowledgement can NEVER satisfy this identity.
    """
    base = warning_identity(row)
    if not base:
        return None
    subject = ["skip-backup-severe-warning", base]
    return hashlib.sha256(json.dumps(subject).encode()).hexdigest()


def require_backup_or_explicit_skip(
    row,
    *,
    config_backup=None,
    full_backup=None,
    skip_backup=False,
    skip_backup_ack=None,
    non_ab_write=False,
):
    """Enforce the A5 backup journey for persistent Nano 3S writes.

    * Normal persistent writes require a configuration backup with per-file SHA-256 digests.
    * Non-A/B persistent writes additionally require a restore-verified full backup receipt.
    * Generic risk acknowledgement NEVER skips backup; skipping requires ``skip_backup=True``
      plus the distinct ``skip_backup_warning_identity(row)`` severe-warning grant.
    """
    if skip_backup:
        expected = skip_backup_warning_identity(row)
        if not expected or skip_backup_ack != expected:
            raise ValueError(
                "--skip-backup requires the distinct severe-warning acknowledgement "
                "(generic risk acknowledgement cannot skip backup)"
            )
        return {
            "backup_mode": "explicit_skip_acknowledged",
            "skip_backup_ack": expected,
            "severe_warning": True,
        }

    verified_cfg = verify_config_backup(config_backup)
    result = {
        "backup_mode": "verified",
        "config_backup_digests": verified_cfg,
    }
    if non_ab_write:
        result["full_backup"] = verify_full_backup_receipt(full_backup)
    return result
