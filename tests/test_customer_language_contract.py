from __future__ import annotations

import ast
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

CUSTOMER_FACING_SOURCES = [
    "src/dcent_toolbox/cli/commands/amlogic_unlock.py",
    "src/dcent_toolbox/cli/commands/backup.py",
    "src/dcent_toolbox/cli/commands/clean.py",
    "src/dcent_toolbox/cli/commands/execute.py",
    "src/dcent_toolbox/cli/commands/factory_reset.py",
    "src/dcent_toolbox/cli/commands/flash.py",
    "src/dcent_toolbox/cli/commands/fleet.py",
    "src/dcent_toolbox/cli/commands/harden.py",
    "src/dcent_toolbox/cli/commands/install.py",
    "src/dcent_toolbox/cli/commands/locate.py",
    "src/dcent_toolbox/cli/commands/pools.py",
    "src/dcent_toolbox/cli/commands/reboot.py",
    "src/dcent_toolbox/cli/commands/support.py",
    "src/dcent_toolbox/cli/commands/unlock.py",
    "src/dcent_toolbox/cli/help_content.py",
    "src/dcent_toolbox/core/firmware_validator.py",
    "src/dcent_toolbox/core/installer.py",
    "src/dcent_toolbox/core/preflight.py",
    "src/dcent_toolbox/core/verifier.py",
    "src/dcent_toolbox/exploits/board_fingerprint.py",
    "src/dcent_toolbox/locked_install/amlogic_otg_unlock.py",
    "src/dcent_toolbox/transport/ota.py",
    "src/dcent_toolbox/tui/tools/wrappers/diagnostics.py",
    "src/dcent_toolbox/tui/tools/wrappers/axe.py",
    "src/dcent_toolbox/tui/tools/wrappers/bitaxe.py",
    "src/dcent_toolbox/tui/tools/wrappers/fleet.py",
    "src/dcent_toolbox/tui/widgets/axe_wizard.py",
    "src/dcent_toolbox/tui/widgets/nand_backup_wizard.py",
]

CUSTOMER_FACING_TEXT_SOURCES = [
    "src/dcent_toolbox/_tools/sftp_put.js",
    "src/dcent_toolbox/core/forensics/rules.yaml",
]

PUBLIC_CUSTOMER_FACING_TEXT_SOURCES = [
    "README.md",
    "CAPABILITIES.md",
    "dcent.nfo",
    "llms.txt",
    "docs/AUTOMATION_EXAMPLES.md",
    "docs/COMPARISON.md",
    "docs/CONFIGURATION.md",
    "docs/FAQ.md",
    "docs/GETTING_STARTED.md",
    "docs/PLATFORMS.md",
]

COMPATIBILITY_LITERALS = {
    "--accept-unvalidated-recovery-revert",
}

FORBIDDEN_VISIBLE_PHRASES = [
    "Unproven on execute",
    "Unproven before execution",
    "Unproven:",
    "unproven until live",
    "are unproven",
    "is unproven",
    "remain unproven",
    "partial/unproven",
    "Mechanism UNPROVEN",
    "not validated",
    "not yet validated",
    "not live-validated",
    "no live proof",
    "scaffold only",
    "stub flagged",
    "backup/readback is incomplete",
    "Manifest OTA signature metadata is incomplete",
    "Manifest OTA/bundle signature metadata is incomplete",
    "failure or incomplete execution",
    "RALPH",
    "proof unverified",
]

FORBIDDEN_PUBLIC_TEXT_PATTERNS = {
    "untested": re.compile(r"\buntested\b", re.IGNORECASE),
    "unvalidated": re.compile(r"\bunvalidated\b", re.IGNORECASE),
    "unproven": re.compile(r"\bunproven\b", re.IGNORECASE),
    "needs live validation": re.compile(r"needs live validation", re.IGNORECASE),
    "not yet validated": re.compile(r"not yet validated", re.IGNORECASE),
    "not live-validated": re.compile(r"not live-validated", re.IGNORECASE),
    "live-validation-pending": re.compile(r"live-validation-pending", re.IGNORECASE),
    "no live proof": re.compile(r"no live proof", re.IGNORECASE),
    "scaffold": re.compile(r"\bscaffold(?:ed|ing)?\b", re.IGNORECASE),
    "stub": re.compile(r"\bstubs?\b", re.IGNORECASE),
    "broken": re.compile(r"\bbroken\b", re.IGNORECASE),
    "incomplete": re.compile(r"\bincomplete\b", re.IGNORECASE),
    "not implemented": re.compile(r"not implemented", re.IGNORECASE),
    "not wired": re.compile(r"not wired", re.IGNORECASE),
    "not available yet": re.compile(r"not available yet", re.IGNORECASE),
    "not exposed by": re.compile(r"not exposed by", re.IGNORECASE),
    "no API": re.compile(r"\bno API\b", re.IGNORECASE),
}


def _string_literals(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    return [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]


def test_customer_facing_strings_use_product_grade_proof_language() -> None:
    offenders: list[str] = []
    for relative in CUSTOMER_FACING_SOURCES:
        path = ROOT / relative
        for value in _string_literals(path):
            if value in COMPATIBILITY_LITERALS:
                continue
            for phrase in FORBIDDEN_VISIBLE_PHRASES:
                if phrase.lower() in value.lower():
                    offenders.append(f"{relative}: {phrase!r}")
    for relative in CUSTOMER_FACING_TEXT_SOURCES:
        text = (ROOT / relative).read_text(encoding="utf-8")
        for phrase in FORBIDDEN_VISIBLE_PHRASES:
            if phrase.lower() in text.lower():
                offenders.append(f"{relative}: {phrase!r}")

    assert offenders == []


def test_public_docs_use_product_grade_proof_language() -> None:
    offenders: list[str] = []
    for relative in PUBLIC_CUSTOMER_FACING_TEXT_SOURCES:
        path = ROOT / relative
        text = path.read_text(encoding="utf-8")
        for label, pattern in FORBIDDEN_PUBLIC_TEXT_PATTERNS.items():
            for match in pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                offenders.append(f"{relative}:{line}: {label}: {match.group(0)!r}")

    assert offenders == []
