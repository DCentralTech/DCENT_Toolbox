"""Positive-coverage rule for proof-ladder vocabulary.

The negative scanner (`test_proof_vocabulary.py`) catches forbidden
phrases ("flashed successfully", "mining resumed", "healthy preflight",
"timeout-as-success") in active operator-facing surfaces. This positive
test is the reciprocal: any CLI command module (or TUI tool wrapper) that
emits a row/envelope with ``success=True`` must ALSO carry a
``proof_ladder_state`` and a ``proof_scope`` reference nearby — so that
operator-facing automation cannot promote bare procedural success to
"mining proven" without the explicit RALPH 9F/9H ladder vocabulary.

Heuristic (intentionally static and tolerant):

  1. Walk every Python module under
     ``src/dcent_toolbox/cli/commands/`` and (optionally)
     ``src/dcent_toolbox/tui/tools/wrappers/``.
  2. For every line containing ``success=True`` or ``"success": True``
     (regex), assert the SAME module contains a ``proof_ladder_state``
     AND a ``proof_scope`` reference within ±15 source lines of that
     occurrence.
  3. False positives are expected for help-printers, local-only listers,
     or any module where ``success=True`` is a sentinel rather than an
     operator-facing envelope value. Opt out with a module-top sentinel
     comment::

         # proof-ladder-positive-test: skip — <reason>

     (anywhere in the first 80 lines of the file).

The point of this gate is to keep the "every new command file MUST wire
proof_ladder_state next to success=True" contract enforceable without
hand-auditing 60+ command modules every release.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest


TOOLBOX_ROOT = Path(__file__).resolve().parents[1]
COMMANDS_DIR = TOOLBOX_ROOT / "src" / "dcent_toolbox" / "cli" / "commands"
WRAPPERS_DIR = TOOLBOX_ROOT / "src" / "dcent_toolbox" / "tui" / "tools" / "wrappers"

# Match either ``success=True`` (kwarg / assignment) or
# ``"success": True`` (dict literal). Tolerant of whitespace variations.
SUCCESS_TRUE_PATTERN = re.compile(
    r"""(?xi)
    (?:
        \bsuccess\s*=\s*True\b           # success=True kwarg/assignment
      | ["']success["']\s*:\s*True\b     # "success": True dict literal
    )
    """
)

PROOF_LADDER_PATTERN = re.compile(r"\bproof_ladder_state\b")
PROOF_SCOPE_PATTERN = re.compile(r"\bproof_scope\b")

SKIP_SENTINEL_PATTERN = re.compile(
    r"#\s*proof-ladder-positive-test\s*:\s*skip\b",
    re.IGNORECASE,
)

# Look-around window (lines, not bytes). ±15 source lines is enough to
# cover a typical envelope-row helper call with a few keyword args per
# line but small enough that ``success=True`` somewhere unrelated in the
# same large module cannot satisfy the rule by accident.
WINDOW_LINES = 15

# Modules we don't walk through __init__.py (no command surface to gate).
EXCLUDED_FILENAMES = {"__init__.py"}

# Ratchet baseline: command modules that predate this gate and carry a
# bare ``success=True`` without nearby ladder vocabulary. They are
# GRANDFATHERED so the gate can ship without retrofitting 30 legacy files
# in one wave — but the gate still fails for any NET-NEW module that
# regresses. This set should only ever SHRINK: when you wire ladder
# vocabulary into one of these (or add a skip sentinel), delete it here.
# Do NOT add new entries — a new file must comply instead.
BASELINE_NONCOMPLIANT_FILENAMES = frozenset({
    "audit.py", "autopilot.py", "backup.py", "clean.py", "config.py",
    "detect.py", "diagnose.py", "diff.py", "eeprom.py", "execute.py",
    "factory_reset.py", "fan.py", "fingerprint.py", "flash.py", "fleet.py",
    "harden.py", "info.py", "install.py", "locate.py", "nvs.py", "ota.py",
    "password.py", "pools.py", "probe.py", "reboot.py", "sdcard.py",
    "stats.py", "tune.py", "unlock.py", "unpack.py",
})

TARGETED_GRANDFATHERED_FUNCTIONS = {
    "install.py": (
        "_revert_to_stock_one",
        "_revert_vnish_api",
    ),
    "ota.py": (
        "_fleet_plan_row",
        "_fleet_result",
        "_run_loaded_fleet_ota",
        "_classify_fleet_result",
    ),
}

FUNCTION_SUCCESS_HELPERS = {
    "_run_loaded_fleet_ota": ("_fleet_plan_row",),
    "_classify_fleet_result": ("_fleet_result",),
}


def _iter_candidate_modules():
    for root in (COMMANDS_DIR, WRAPPERS_DIR):
        if not root.exists():
            continue
        for path in sorted(root.glob("*.py")):
            if path.name in EXCLUDED_FILENAMES:
                continue
            yield path


def _module_has_skip_sentinel(text: str) -> bool:
    """Look for the opt-out sentinel comment in the top of the file.

    Restricted to the first 80 lines so a sentinel buried mid-module
    can't silently suppress the entire check — it must be a deliberate,
    visible header annotation with a justifying reason.
    """
    head = "\n".join(text.splitlines()[:80])
    return bool(SKIP_SENTINEL_PATTERN.search(head))


def _line_window_text(lines: list[str], line_idx: int) -> str:
    """Return the ±WINDOW_LINES neighborhood around *line_idx* as text.

    *line_idx* is 0-based. The window is clamped at file boundaries.
    """
    lo = max(0, line_idx - WINDOW_LINES)
    hi = min(len(lines), line_idx + WINDOW_LINES + 1)
    return "\n".join(lines[lo:hi])


def _function_source(path: Path, name: str) -> str:
    text = path.read_text(encoding="utf-8", errors="ignore")
    tree = ast.parse(text)
    lines = text.splitlines()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if node.name != name:
            continue
        end = getattr(node, "end_lineno", node.lineno)
        return "\n".join(lines[node.lineno - 1:end])
    raise AssertionError(f"{path.name}: missing targeted function {name}")


def test_command_modules_pair_success_true_with_proof_ladder_state():
    """Every ``success=True`` in a CLI command / TUI wrapper must sit
    next to ``proof_ladder_state`` AND ``proof_scope`` (within ±15
    lines), unless the module has an explicit skip sentinel.
    """
    violations: list[str] = []
    inspected = 0

    for path in _iter_candidate_modules():
        inspected += 1
        # Grandfathered legacy modules (ratchet baseline) — skip, but the
        # gate still fires for any net-new module.
        if path.name in BASELINE_NONCOMPLIANT_FILENAMES:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        if _module_has_skip_sentinel(text):
            continue

        lines = text.splitlines()

        # Find every line containing a success=True / "success": True.
        success_lines = [
            idx for idx, line in enumerate(lines)
            if SUCCESS_TRUE_PATTERN.search(line)
        ]
        if not success_lines:
            continue

        rel = path.relative_to(TOOLBOX_ROOT)

        for line_idx in success_lines:
            window = _line_window_text(lines, line_idx)
            has_ladder = bool(PROOF_LADDER_PATTERN.search(window))
            has_scope = bool(PROOF_SCOPE_PATTERN.search(window))
            if has_ladder and has_scope:
                continue

            missing = []
            if not has_ladder:
                missing.append("proof_ladder_state")
            if not has_scope:
                missing.append("proof_scope")

            violations.append(
                f"{rel}:{line_idx + 1}: success=True without "
                f"{' + '.join(missing)} within ±{WINDOW_LINES} lines — "
                "either wire the RALPH 9F/9H ladder vocabulary into the "
                "envelope row, or add a "
                "`# proof-ladder-positive-test: skip — <reason>` "
                "sentinel comment at the top of this module if "
                "`success=True` here is a non-envelope sentinel."
            )

    # We expect *some* candidate modules; a zero-inspected run would
    # mean the layout moved and the test is silently passing.
    assert inspected > 0, (
        f"positive-test walk found no candidate modules under "
        f"{COMMANDS_DIR} or {WRAPPERS_DIR}; layout may have moved"
    )

    assert not violations, (
        "success=True without proof_ladder_state / proof_scope "
        "nearby:\n  " + "\n  ".join(violations)
    )


def test_grandfathered_destructive_rails_keep_function_proof_contract():
    """Net-new destructive rails in grandfathered files get a narrower ratchet.

    The legacy file-level allowlist is intentionally broad, but these W3/W5
    install and fleet OTA paths are active write surfaces. Keep their success
    rows tied to proof vocabulary even while the surrounding files remain
    grandfathered.
    """
    violations: list[str] = []

    for filename, function_names in TARGETED_GRANDFATHERED_FUNCTIONS.items():
        path = COMMANDS_DIR / filename
        for function_name in function_names:
            source = _function_source(path, function_name)

            if function_name in ("_fleet_plan_row", "_fleet_result"):
                if not PROOF_LADDER_PATTERN.search(source):
                    violations.append(f"{filename}:{function_name}: missing proof_ladder_state")
                if not PROOF_SCOPE_PATTERN.search(source):
                    violations.append(f"{filename}:{function_name}: missing proof_scope")
                continue

            lines = source.splitlines()
            success_lines = [
                idx for idx, line in enumerate(lines)
                if SUCCESS_TRUE_PATTERN.search(line)
            ]
            assert success_lines, (
                f"{filename}:{function_name}: targeted proof ratchet found no "
                "success=True rows; update or remove the target if the rail moved"
            )

            helpers = FUNCTION_SUCCESS_HELPERS.get(function_name, ())
            for line_idx in success_lines:
                window = _line_window_text(lines, line_idx)
                has_ladder = bool(PROOF_LADDER_PATTERN.search(window))
                has_scope = bool(PROOF_SCOPE_PATTERN.search(window))
                has_checked_helper = any(helper in window for helper in helpers)
                if (has_ladder and has_scope) or has_checked_helper:
                    continue
                violations.append(
                    f"{filename}:{function_name}: success=True without local "
                    "proof_ladder_state/proof_scope or checked helper"
                )

    assert not violations, (
        "grandfathered destructive rail proof-contract regressions:\n  "
        + "\n  ".join(violations)
    )


def test_skip_sentinel_is_recognized(tmp_path: Path) -> None:
    """The opt-out sentinel must work — otherwise modules can't escape
    a false-positive (e.g., a pure help-printer that happens to set
    ``success=True`` on a local-only envelope).
    """
    # Build a tiny module that uses success=True but has the sentinel.
    sample = tmp_path / "fake_cmd.py"
    sample.write_text(
        "# proof-ladder-positive-test: skip — local-only help printer\n"
        "\n"
        "def run(args):\n"
        "    return {'success': True, 'message': 'help'}\n",
        encoding="utf-8",
    )
    text = sample.read_text(encoding="utf-8")
    assert _module_has_skip_sentinel(text)


def test_skip_sentinel_must_be_near_top_of_file(tmp_path: Path) -> None:
    """A sentinel hidden mid-module (>80 lines deep) must NOT count —
    that would let a regression bury the opt-out where reviewers can't
    spot it.
    """
    sample = tmp_path / "fake_cmd_deep.py"
    body = ["# unrelated comment\n"] * 200
    body.append("# proof-ladder-positive-test: skip — buried, should not count\n")
    sample.write_text("".join(body), encoding="utf-8")
    text = sample.read_text(encoding="utf-8")
    assert not _module_has_skip_sentinel(text)
