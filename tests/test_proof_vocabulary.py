"""Low-noise proof-vocabulary lint for active operator-facing surfaces.

This intentionally scans active CLI/UI/script paths instead of historical RALPH
reports. The goal is to catch wording that promotes weak evidence into flash,
mining, timeout, or preflight proof.
"""

from __future__ import annotations

import re
from pathlib import Path


TOOLBOX_ROOT = Path(__file__).resolve().parents[1]
WORKSPACE_ROOT = TOOLBOX_ROOT.parents[1]

ACTIVE_OPERATOR_FACING_PATHS = [
    TOOLBOX_ROOT / "src" / "dcent_toolbox" / "cli",
    TOOLBOX_ROOT / "src" / "dcent_toolbox" / "transport",
    TOOLBOX_ROOT / "src" / "dcent_toolbox" / "exploits",
    TOOLBOX_ROOT / "src" / "dcent_toolbox" / "locked_install",
    TOOLBOX_ROOT / "src" / "dcent_toolbox" / "bitmain_bb",
    # Wave-4 audit TEST-1: tui/ is now operator-facing too (wave-3/4
    # wrappers + modals + bindings + screens). Drift protection
    # extends here.
    TOOLBOX_ROOT / "src" / "dcent_toolbox" / "tui",
    # Phase 3 Q1 audit (2026-05-22): core/, backends/, preflight/, and
    # diagnostics/ also emit operator-facing strings (envelopes, result
    # rows, error messages, status text). The scanner now covers them —
    # any banned proof-vocabulary phrase introduced there will be caught
    # at the same gate as cli/ / transport/ / exploits/ / tui/. This is
    # the confirmation that the previously-noted extension landed.
    TOOLBOX_ROOT / "src" / "dcent_toolbox" / "core",
    TOOLBOX_ROOT / "src" / "dcent_toolbox" / "backends",
    TOOLBOX_ROOT / "src" / "dcent_toolbox" / "preflight",
    TOOLBOX_ROOT / "src" / "dcent_toolbox" / "diagnostics",
    TOOLBOX_ROOT / "dcent_toolbox_v1.py",
    TOOLBOX_ROOT / "docs" / "AUTOMATION_EXAMPLES.md",
    WORKSPACE_ROOT / "projects" / "dcentos" / "scripts",
    WORKSPACE_ROOT / "projects" / "dcentos" / "dcentrald" / "dcentrald" / "src" / "work_dispatcher.rs",
    WORKSPACE_ROOT / "projects" / "dcentos" / "dcentrald" / "dcentrald-asic" / "src" / "pic.rs",
    WORKSPACE_ROOT / "projects" / "dcentos" / "dcentrald" / "pic-recovery" / "src",
    WORKSPACE_ROOT / "projects" / "dcentos" / "dashboard" / "src",
    WORKSPACE_ROOT / "projects" / "dcentos-esp" / "dcentaxe" / "src" / "api.rs",
    WORKSPACE_ROOT / "projects" / "dcentos-esp" / "dcentaxe" / "src" / "api_system_info.rs",
    WORKSPACE_ROOT / "projects" / "dcentos-esp" / "dcentaxe" / "src" / "dashboard.rs",
    WORKSPACE_ROOT / "projects" / "dcentos-esp" / "dcentaxe" / "src" / "dashboard",
]

TEXT_SUFFIXES = {".css", ".html", ".js", ".json", ".md", ".ps1", ".py", ".rs", ".sh", ".ts", ".tsx"}
EXCLUDED_PARTS = {"build", "dist", "node_modules", "target", "__pycache__"}

# Directories identified by a MULTI-segment relative-path tail, so a
# generically-named dir (e.g. "lib") is skipped only under its specific
# parent — never as a blanket exclusion of every dir with that name.
#
# hw-acceptance/lib/ is the hardware-acceptance grep-MATCHER library
# (`accept_parse.sh` classifies live operator output into stages by
# grepping for phrases such as the literal `mining resumed` regex). Those
# phrases are DETECTION patterns, not operator output — scanning them is a
# false positive that would only be silenceable by weakening the real
# matcher. The operator-facing scripts around it (`dcent-accept.sh`, the
# `test_*.sh` harnesses) stay fully in scope; only the matcher lib is
# skipped. In the public git-archive export this sibling dir is absent, so
# this exclusion is a no-op there.
EXCLUDED_PATH_SEGMENTS = {("hw-acceptance", "lib")}


def _has_excluded_segment(parts: tuple[str, ...]) -> bool:
    """True if `parts` contains any EXCLUDED_PATH_SEGMENTS tail in order.

    Matches a consecutive run of path parts so `("hw-acceptance", "lib")`
    only excludes a `lib` dir that is a direct child of `hw-acceptance`,
    not an unrelated `lib` elsewhere in the tree.
    """
    for seg in EXCLUDED_PATH_SEGMENTS:
        n = len(seg)
        for i in range(len(parts) - n + 1):
            if tuple(parts[i:i + n]) == seg:
                return True
    return False

DANGEROUS_PROOF_PATTERNS = {
    "flash_completed proof state": re.compile(r"\bflash_completed\b", re.IGNORECASE),
    "flash complete": re.compile(r"\bflash(?:ed)?\s+complete(?:d)?\b", re.IGNORECASE),
    "flashed successfully": re.compile(
        r"\b(?:firmware\s+)?(?:flashed\s+successfully|successfully\s+flashed)\b",
        re.IGNORECASE,
    ),
    "mining resumed": re.compile(r"\bmining\s+resumed\b", re.IGNORECASE),
    "healthy preflight": re.compile(r"\bhealthy\s+preflight(?:\s+state)?\b", re.IGNORECASE),
    "timeout-as-success": re.compile(
        r"\btimeout\s+(?:can|may|might|could|does|will)?\s*"
        r"(?:mean|indicate|prove|imply)\s+success(?:ful|fully)?\b"
        r"|\btimeout[-\s]+as[-\s]+success\b"
        r"|\btreat(?:ed|ing)?\s+timeout\s+as\s+success\b",
        re.IGNORECASE,
    ),
}


def _iter_operator_files():
    for root in ACTIVE_OPERATOR_FACING_PATHS:
        if not root.exists():
            continue
        if root.is_file():
            if root.suffix.lower() in TEXT_SUFFIXES:
                yield root
            continue
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            if path.suffix.lower() not in TEXT_SUFFIXES:
                continue
            if EXCLUDED_PARTS.intersection(path.parts):
                continue
            if _has_excluded_segment(path.parts):
                continue
            yield path


def test_locked_install_packages_are_scanned_for_proof_vocabulary():
    roots = {path.resolve() for path in ACTIVE_OPERATOR_FACING_PATHS}
    assert (TOOLBOX_ROOT / "src" / "dcent_toolbox" / "locked_install").resolve() in roots
    assert (TOOLBOX_ROOT / "src" / "dcent_toolbox" / "bitmain_bb").resolve() in roots


def test_active_operator_paths_do_not_use_banned_proof_phrases():
    hits = []
    inspected = 0

    for path in _iter_operator_files():
        inspected += 1
        text = path.read_text(encoding="utf-8", errors="ignore")
        rel_path = path.relative_to(WORKSPACE_ROOT)
        for label, pattern in DANGEROUS_PROOF_PATTERNS.items():
            for match in pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                hits.append(f"{rel_path}:{line}: {label}: {match.group(0)!r}")

    assert inspected > 0
    assert not hits, "Banned proof-vocabulary phrases found:\n" + "\n".join(hits)
