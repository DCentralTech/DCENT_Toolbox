"""Release gate: the operator-facing docs that ship in the public archive must
not leak internal build/campaign context or private lab topology.

The public GitHub repo is produced by archiving this subtree; `.gitattributes`
`export-ignore` keeps the internal dev/review/campaign docs and the agent
the project docs out of the archive. This gate is the complementary check on the
docs that *do* ship: it fails if a genuinely-internal marker (RALPH/wave
campaign shorthand, private lab IPs/MACs, agent-runtime names) appears in a
shipping doc.

It deliberately does NOT flag the project's legitimate PUBLIC vocabulary —
"operator-gated", "proof-ladder", "lab-gated"/"lab route" status labels, and
"beta" are defined, user-facing terms (see docs/FAQ.md).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]

# Operator-facing docs that ship in the public archive. Keep in sync with the
# NON-export-ignored doc set in .gitattributes. Missing files are skipped so the
# gate is robust to a curated export.
SHIPPING_DOCS = [
    "README.md",
    "CAPABILITIES.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "GOVERNANCE.md",
    "DEVELOPMENT.md",
    "CODE_OF_CONDUCT.md",
    "THIRD_PARTY_NOTICES.md",
    "CHANGELOG.md",
    "llms.txt",
    "docs/GETTING_STARTED.md",
    "docs/PLATFORMS.md",
    "docs/FAQ.md",
    "docs/CONFIGURATION.md",
    "docs/COMPARISON.md",
    "docs/AUTOMATION_EXAMPLES.md",
    "docs/CHIPTUNE_DECISION.md",
]

# Each entry: (compiled pattern, human description). Patterns match genuinely
# internal content only — NOT the public "operator-gated"/"proof-ladder" terms.
_INTERNAL_MARKERS = [
    (re.compile(r"\bRALPH\b"), "RALPH internal-loop shorthand"),
    (re.compile(r"(?:Supremacy|Preparedness|Vibe)\s+(?:Sweep|Wave)"),
     "internal campaign name"),
    (re.compile(r"\bWave[- ]\d"), "internal wave-N reference"),
    (re.compile(r"\bNO[- ]?GO\b"), "internal go/no-go verdict"),
    (re.compile(r"\bhermes\b"), "agent-runtime name"),
    (re.compile(r"10\.0\.1\lab unit\b"), "private lab IP (lab unit unit)"),
    (re.compile(r"192\.168\.101\.\d"), "private lab subnet"),
    (re.compile(r"aa:bb:cc:dd:ee:ff"), "operator home-unit MAC"),
    (re.compile(r"operator's study"), "private location reference"),
]


@pytest.mark.parametrize("rel", SHIPPING_DOCS)
def test_shipping_doc_has_no_internal_leak(rel: str) -> None:
    path = _ROOT / rel
    if not path.exists():
        pytest.skip(f"{rel} not present in this checkout")
    text = path.read_text(encoding="utf-8", errors="replace")
    hits: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for pattern, desc in _INTERNAL_MARKERS:
            if pattern.search(line):
                hits.append(f"  {rel}:{lineno}: {desc} -> {line.strip()[:100]}")
    assert not hits, (
        f"internal-only marker(s) leaked into shipping doc {rel}:\n"
        + "\n".join(hits)
        + "\n(scrub the doc, or if this is legitimate public vocabulary, adjust "
        "the gate.)"
    )


def test_gate_covers_the_core_public_docs() -> None:
    """Guard the gate itself: the flagship public docs must be in the list."""
    for required in ("README.md", "CAPABILITIES.md", "docs/FAQ.md"):
        assert required in SHIPPING_DOCS
        assert (_ROOT / required).exists(), f"{required} missing from the repo"
