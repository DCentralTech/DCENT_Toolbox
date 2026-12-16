# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""OVERCLAIM SCANNER — the systematic honesty gate for the DCENT_OS public surface.

Wave-10 truth-scanner lane (2026-10-13). The repo already had one-off drift
gates (``test_antminer_coverage_doc.py`` for the generated coverage page,
``test_public_quickstart_docs.py`` for the C12 first-touch docs,
``test_install_preflight_ux.py`` pinning the toolbox tier derivation to the
generated matrix, and ``check_export_claims.py`` inside the exporter). This
suite generalizes that pattern into ONE scanner over the whole public-facing
surface — ``tools/public-release/dcent-os-mirror-extras/`` — so no stale
number, unbacked claim, missing fund-link or broken mirror link can ship
again.

The surface is the set of hand-written pages + the one generated page that
``export-dcent-os.sh`` §3-§3e copies into the public mirror (README, TESTING,
QUICKSTART, GLOSSARY, FAQ, ANTMINER-COVERAGE, INSTALL, RECOVERY, STORYBOARD,
models/*.md, install/*.md, the two firmware stub READMEs, .github/workflows/
ci.yml). The generated authorities the claims are checked against are:

* dcentos/docs/SUPPORT_MATRIX_GENERATED.md — the three-tier
  registry projection (itself drift-gated by cargo test), and
* ``tools/public-release/dcent-os-mirror-extras/ANTMINER-COVERAGE.md`` — the
  six-status public projection (itself drift-gated by
  ``test_antminer_coverage_doc.py``).

Five suites, all DERIVATIONAL (expected values are recomputed from those
generated files at test time — nothing is hard-pinned, so a registry change
that invalidates a public sentence fails THIS gate until the doc is fixed):

(a) numeric support claims — every "N boards / N rows"-style count in the
    hand-written pages is cross-checked against the generated counts via a
    registry of claim sites (file + pattern + derivation), and a generic net
    fails any *unregistered* number-near-boards/rows claim so new copy cannot
    dodge the scanner;
(b) fund link — https://d-central.tech/fund present on every shipped public
    page (workspace HARD RULE 2026-07-10);
(c) banned-claim vocabulary — marketing absolutes banned by repo law
    (``check_export_claims.py`` hard rules + the quickstart honesty test +
    the wave-10 additions "world's best", "pays for itself", unscoped
    "fastest"), with a documented allowlist-if-justified mechanism (explicit
    negation/policy context, bench-citation escape for "fastest", and the
    per-file ALLOWLIST_PHRASES table below);
(d) internal link integrity — every markdown link (and every backticked
    ``../``-relative path, the class the wave-9 install-docs lane had to find
    by hand) is resolved against a MODEL OF THE SHIPPED MIRROR LAYOUT that is
    itself parsed out of ``export-dcent-os.sh`` (§3-§3e placement, §4
    governance hoist list, §4b firmware/* → DCENT_OS_* renames) and the
    antminer exporter's docs allowlist (``DOCS_KEEP`` in
    internal development notes);
(e) status consistency — the INSTALL.md six-status table must equal the
    coverage legend (names AND counts), the README's model-guide list must
    equal the models/ directory, the INSTALL routing table must route to
    exactly the shipped install/ cards, and the coverage legend must be
    row-true (protects this scanner's own authorities).

MAINTENANCE CONTRACT — when a new public file ships
---------------------------------------------------
Add the page under ``tools/public-release/dcent-os-mirror-extras/`` and make
``export-dcent-os.sh`` ship it (a new §N copy step). The scanner then needs
three things, in order of likelihood: (1) nothing — suites (b)/(c)/(d) pick
the file up automatically from the directory walk, so a fund link, honest
vocabulary and mirror-resolvable links are enforced with zero registration;
(2) if the page states a numeric support claim ("N boards", "N rows", "all
six", ...), register a claim-site row in NUMERIC_CLAIM_SITES below (pattern +
derivation from the generated authorities) or, if the number is legitimately
NOT derivable from the registry (e.g. a release-manifest count), add an
ALLOWED_NUMERIC entry with a one-line justification and, where possible, a
runtime bound check — the generic net fails the build until you do one of the
two; (3) if the page introduces a new hand-maintained cross-enumeration
(like README's model-guide list), add a suite-(e) bijection test. Never fix a
failure by editing the generated authorities — docs align to truth, never the
reverse. When the registry grows, regenerate SUPPORT_MATRIX_GENERATED.md and
ANTMINER-COVERAGE.md first; this scanner then names every hand-written page
whose numbers went stale.

Monorepo-scoped: skips cleanly when the public-release extras are not
co-located (wheel/standalone export), mirroring the sibling drift gates.
"""

from __future__ import annotations

import posixpath
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import pytest

FUND_URL = "d-central.tech/fund"

# ── repo location (same pattern as the sibling drift gates) ──────────────────


def _find_repo_root() -> Path | None:
    for parent in Path(__file__).resolve().parents:
        extras = parent / "tools" / "public-release" / "dcent-os-mirror-extras"
        if (extras / "QUICKSTART.md").is_file() and (
            parent / "projects" / "dcentos" / "docs" / "SUPPORT_MATRIX_GENERATED.md"
        ).is_file():
            return parent
    return None


REPO_ROOT = _find_repo_root()

pytestmark = pytest.mark.skipif(
    REPO_ROOT is None,
    reason="public-release extras / generated matrix not co-located (wheel/standalone export)",
)

EXTRAS = REPO_ROOT / "tools" / "public-release" / "dcent-os-mirror-extras"
MATRIX_MD = REPO_ROOT / "projects" / "dcentos" / "docs" / "SUPPORT_MATRIX_GENERATED.md"
COVERAGE = EXTRAS / "ANTMINER-COVERAGE.md"
EXPORT_SH = REPO_ROOT / "tools" / "public-release" / "export-dcent-os.sh"
ANT_EXPORT_SH = (
    REPO_ROOT / "docs" / "dev" / "2026-06-25-public-release" / "build_public_export.sh"
)


def _surface_md_files() -> list[Path]:
    return sorted(p for p in EXTRAS.rglob("*.md") if p.is_file())


SURFACE = _surface_md_files()
GENERATED_SURFACE = {COVERAGE}  # authority-side; excluded from suite (a) claims
HAND_WRITTEN = [p for p in SURFACE if p not in GENERATED_SURFACE]


# ── the generated authorities (recomputed, never pinned) ─────────────────────


def _matrix_facts() -> dict:
    """Tier + release-channel counts from SUPPORT_MATRIX_GENERATED.md."""
    tiers: Counter[str] = Counter()
    channels: Counter[str] = Counter()
    installable: list[str] = []
    for line in MATRIX_MD.read_text(encoding="utf-8").splitlines():
        m = re.match(
            r"\| (INSTALLABLE|ENGINE-BETA|MANAGEMENT-ONLY|NO-PUBLISHED-ROUTE) \| ([a-z0-9-]+) \|"
            r"[^|]+\|[^|]+\| (beta|unsupported) \|",
            line,
        )
        if m:
            tiers[m.group(1)] += 1
            channels[m.group(3)] += 1
            if m.group(1) == "INSTALLABLE":
                installable.append(m.group(2))
    return {
        "tiers": dict(tiers),
        "channels": dict(channels),
        "total": sum(tiers.values()),
        "installable": installable,
    }


def _coverage_facts() -> dict:
    """Six-status legend counts + per-target statuses from ANTMINER-COVERAGE.md."""
    legend: dict[str, int] = {}
    rows: dict[str, str] = {}
    for line in COVERAGE.read_text(encoding="utf-8").splitlines():
        m = re.match(r"\| \*\*(.+?)\*\* \|.+\| (\d+) \|\s*$", line)
        if m:
            legend[m.group(1)] = int(m.group(2))
        m = re.match(
            r"\| [^|]+ \| `([a-z0-9-]+)` \|[^|]+\|[^|]+\| ([^|]+) \|", line
        )
        if m:
            rows[m.group(1)] = m.group(2).strip().strip("*")
    s17 = [bt for bt, st in rows.items() if bt.startswith(("am2-s17", "am2-t17"))]
    s19jpro = [bt for bt in rows if "s19jpro" in bt or bt == "am2-s19j"]
    return {
        "legend": legend,
        "rows": rows,
        "total": len(rows),
        "s17_family": s17,
        "s17_trialboot": sum(
            1 for bt in s17 if rows[bt] in ("installable today", "trial-boot (beta)")
        ),
        "s19jpro_family": len(s19jpro),
    }


MATRIX = _matrix_facts()
COV = _coverage_facts()


# ── suite (a): numeric support claims vs generated counts ────────────────────

WORD_NUM = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
    "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13,
    "fourteen": 14, "fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18,
    "nineteen": 19, "twenty": 20,
}
_NUM = r"((?<![A-Za-z0-9_/.-])(?:\d{1,3}|" + "|".join(WORD_NUM) + r"))"


def _as_int(token: str) -> int:
    return int(token) if token.isdigit() else WORD_NUM[token.lower()]


@dataclass(frozen=True)
class NumericSite:
    """One registered numeric claim + the generated authority it must match.

    ``expected`` maps regex group index (1-based) -> callable returning the
    expected value from the generated facts. ``mode`` selects the comparison:
    "equal" (default) for exact counts, "at_most" for "at least N"-style
    lower-bound claims where the doc's N must not exceed the generated truth.
    The failure message cites the authority and the derivation, so fixing the
    doc is mechanical.
    """

    rel: str
    pattern: re.Pattern[str]
    source: str
    expected: tuple
    mode: str = "equal"


def _site(rel: str, pattern: str, source: str, *expected, mode: str = "equal") -> NumericSite:
    return NumericSite(
        rel, re.compile(pattern, re.IGNORECASE), source, tuple(expected), mode
    )


# Registry of claim sites. Every hand-written numeric support claim on the
# surface lives here; the generic net below fails any that do not.
NUMERIC_CLAIM_SITES: tuple[NumericSite, ...] = (
    # -- INSTALL.md: the front door's "honest support matrix" block ----------
    _site(
        "INSTALL.md",
        r"list of all " + _NUM + r"\s+Antminer\s+control\s+boards",
        "SUPPORT_MATRIX_GENERATED.md row count == ANTMINER-COVERAGE.md row count",
        lambda: COV["total"],
    ),
    _site(
        "INSTALL.md",
        r"registry contains \*\*" + _NUM + r" board rows?\*\* in total",
        "SUPPORT_MATRIX_GENERATED.md row count",
        lambda: MATRIX["total"],
    ),
    _site(
        "INSTALL.md",
        r"Exactly \*\*" + _NUM + r" rows?\*\*",
        "SUPPORT_MATRIX_GENERATED.md INSTALLABLE row count"
        " (first_install_supported targets)",
        lambda: len(MATRIX["installable"]),
    ),
    _site(
        "INSTALL.md",
        _NUM + r"\s+rows?\s+publish\s+a\s+mining\s+engine\s+on\s+the\s+beta\s+channel",
        "SUPPORT_MATRIX_GENERATED.md Channel column == beta (INSTALLABLE rows are"
        " channel=beta too)",
        lambda: MATRIX["channels"]["beta"],
    ),
    _site(
        "INSTALL.md",
        _NUM + r"\s+rows?\s+are\s+on\s+the\s+unsupported\s+channel",
        "SUPPORT_MATRIX_GENERATED.md Channel column == unsupported",
        lambda: MATRIX["channels"]["unsupported"],
    ),
    _site(
        "INSTALL.md",
        r"false for " + _NUM + r" of " + _NUM + r" rows",
        "first_install_supported is true for exactly the INSTALLABLE rows"
        " (SUPPORT_MATRIX_GENERATED.md)",
        lambda: MATRIX["total"] - len(MATRIX["installable"]),
        lambda: MATRIX["total"],
    ),
    _site(
        "INSTALL.md",
        _NUM + r" \+ " + _NUM + r" \+ " + _NUM + r" \+ " + _NUM + r" \+ "
        + _NUM + r" \+ " + _NUM + r" = \*\*" + _NUM + r"\*\*",
        "ANTMINER-COVERAGE.md legend, six statuses in table order, then the sum",
        *[lambda i=i: list(COV["legend"].values())[i] for i in range(6)],
        lambda: COV["total"],
    ),
    _site(
        "INSTALL.md",
        _NUM + r" more boards can",
        "ANTMINER-COVERAGE.md 'trial-boot (beta)' count",
        lambda: COV["legend"]["trial-boot (beta)"],
    ),
    _site(
        "INSTALL.md",
        r"SD trial-boot \(beta\)\*\* on all " + _NUM + r" standard boards",
        "ANTMINER-COVERAGE.md S17-generation trial-boot rows (am2-s17*/am2-t17*)",
        lambda: COV["s17_trialboot"],
    ),
    # -- install/not-yet.md ---------------------------------------------------
    _site(
        "install/not-yet.md",
        r"\(" + _NUM + r"\s+rows?\s+today",
        "SUPPORT_MATRIX_GENERATED.md row count",
        lambda: MATRIX["total"],
    ),
    # -- QUICKSTART.md tier table ---------------------------------------------
    _site(
        "QUICKSTART.md",
        r"\| " + _NUM + r" boards?, S9-family through S21",
        "SUPPORT_MATRIX_GENERATED.md ENGINE-BETA count",
        lambda: MATRIX["tiers"]["ENGINE-BETA"],
    ),
    _site(
        "QUICKSTART.md",
        r"\| " + _NUM + r" boards? \(hydro",
        "SUPPORT_MATRIX_GENERATED.md MANAGEMENT-ONLY / NO-PUBLISHED-ROUTE count",
        lambda: MATRIX["tiers"].get("MANAGEMENT-ONLY", 0) + MATRIX["tiers"].get("NO-PUBLISHED-ROUTE", 0),
    ),
    # -- FAQ.md ---------------------------------------------------------------
    _site(
        "FAQ.md",
        r"; " + _NUM + r" more boards (?:run DCENT_OS engines|sit in engine-beta)",
        "SUPPORT_MATRIX_GENERATED.md ENGINE-BETA count",
        lambda: MATRIX["tiers"].get("ENGINE-BETA", 0),
    ),
    # -- README.md release-drop claim -----------------------------------------
    _site(
        "README.md",
        _NUM + r" signed Antminer images",
        "drop-1 manifest == one signed image per ENGINE-BETA target"
        " (SUPPORT_MATRIX_GENERATED.md); re-derive if a future drop changes"
        " the image set",
        lambda: MATRIX["tiers"]["ENGINE-BETA"],
    ),
    # -- STORYBOARD.md (on-screen text is a claim too) -------------------------
    _site(
        "STORYBOARD.md",
        r"the " + _NUM + r" S17-family boards",
        "ANTMINER-COVERAGE.md S17-generation trial-boot rows",
        lambda: COV["s17_trialboot"],
    ),
    _site(
        "STORYBOARD.md",
        r"the " + _NUM + r" names visible",
        "ANTMINER-COVERAGE.md S17-generation trial-boot rows (image names are"
        " board-target keyed)",
        lambda: COV["s17_trialboot"],
    ),
    # -- install/s17-family.md header ------------------------------------------
    _site(
        "install/s17-family.md",
        r"trial-boot \(beta\) on all " + _NUM,
        "ANTMINER-COVERAGE.md S17-generation trial-boot rows",
        lambda: COV["s17_trialboot"],
    ),
    # -- lower-bound board-diversity claims (S19j Pro control boards) ----------
    # "S19j Pro ships on at least N control boards": a lower bound, so the
    # claim is honest as long as N <= the generated family row count.
    _site(
        "models/am2-s19jpro.md",
        r"at least " + _NUM + r" different control-board builds",
        "lower bound vs ANTMINER-COVERAGE.md *s19jpro* family row count",
        lambda: COV["s19jpro_family"],
        mode="at_most",
    ),
    _site(
        "install/s19-family.md",
        r"at least " + _NUM + r" different control boards",
        "lower bound vs ANTMINER-COVERAGE.md *s19jpro* family row count",
        lambda: COV["s19jpro_family"],
        mode="at_most",
    ),
    _site(
        "STORYBOARD.md",
        r"at least " + _NUM + r"(?:\s+different)?\s+(?:control[- ]boards?|boards?)",
        "lower bound vs ANTMINER-COVERAGE.md *s19jpro* family row count",
        lambda: COV["s19jpro_family"],
        mode="at_most",
    ),
)


def _check_site(site: NumericSite) -> list[str]:
    """Return human-readable failures for one claim site (empty = green)."""
    path = EXTRAS / site.rel
    if not path.is_file():
        return [f"{site.rel}: registered claim site file is missing"]
    failures = []
    text = path.read_text(encoding="utf-8")
    for m in site.pattern.finditer(text):
        lineno = text.count("\n", 0, m.start()) + 1
        for group_index, expected_fn in enumerate(site.expected, start=1):
            token = m.group(group_index)
            if token is None:
                continue
            claimed = _as_int(token)
            expected = expected_fn()
            if site.mode == "at_most":
                ok = claimed <= expected
                detail = f"'at least {claimed}' vs generated truth of {expected} rows"
            else:
                ok = claimed == expected
                detail = f"expected {expected!r}"
            if not ok:
                line = text.splitlines()[lineno - 1]
                failures.append(
                    f"{site.rel}:{lineno}: claims {claimed!r} where"
                    f" {detail} — source: {site.source}\n"
                    f"    line: {line.strip()[:160]}"
                )
    return failures


@pytest.mark.parametrize(
    "site", NUMERIC_CLAIM_SITES, ids=lambda s: f"{s.rel}:{s.source[:40]}"
)
def test_numeric_claim_site(site: NumericSite) -> None:
    """Every registered numeric claim matches its generated authority."""
    failures = _check_site(site)
    assert not failures, "\n".join(failures)


# Numeric claims that are legitimately NOT derivable from the registry (or are
# prose a human immediately reads as non-support-count) get an explicit,
# justified allowlist entry. Adding one without a justification comment is how
# this scanner rots — don't.
ALLOWED_NUMERIC: dict[str, tuple[str, re.Pattern[str]]] = {
    # (file -> (justification, pattern that must ALSO match the line))
    "GLOSSARY.md": (
        "physical chassis fact (S9-class miners carry up to 3 hashboards),"
        " not a registry support claim",
        re.compile(r"up to three plus the control board", re.IGNORECASE),
    ),
    "install/s19-family.md": (
        "'maps your unit to one row' is table-navigation prose (a single row of"
        " the routing table), not a support-count claim",
        re.compile(r"maps your unit to one row", re.IGNORECASE),
    ),
    "firmware/avalon/README.md": (
        "'Nano 3' is a Canaan product name — 'Nano 3 board support' is not a"
        " count of boards",
        re.compile(r"Nano 3 board support", re.IGNORECASE),
    ),
    "STORYBOARD.md": (
        "shot description: three physical control boards staged on the bench"
        " (props), not a support-count claim",
        re.compile(r"three different control boards on the bench", re.IGNORECASE),
    ),
}


def _strip_fences_keep_lines(text: str) -> str:
    """Blank out fenced-code lines WITHOUT changing the line count.

    Line numbers must stay true for failure messages; the regex
    ``re.sub(r"```.*?```", "")`` removes whole blocks and shifts everything
    after them.
    """
    out = []
    fenced = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
            out.append("")
            continue
        out.append("" if fenced else line)
    return "\n".join(out)


def _site_spans(rel: str, text: str) -> list[tuple[int, int]]:
    """Character spans of every registered claim-site match in this file."""
    spans = []
    for site in NUMERIC_CLAIM_SITES:
        if site.rel == rel:
            spans.extend(m.span() for m in site.pattern.finditer(text))
    return spans


def test_no_unregistered_board_or_row_counts() -> None:
    """Generic net: any number-near-boards/rows phrase must be registered.

    This is what keeps the scanner systematic instead of a grep museum: a NEW
    sentence claiming "42 boards" fails here until it gets a derivational
    site or a justified allowlist entry.
    """
    net = re.compile(
        _NUM + r"\s+(?:more\s+|standard\s+|different\s+|Antminer\s+)*"
        r"(?:control[- ]boards?|boards?|rows?)\b",
        re.IGNORECASE,
    )
    failures = []
    for path in HAND_WRITTEN:
        rel = path.relative_to(EXTRAS).as_posix()
        text = _strip_fences_keep_lines(path.read_text(encoding="utf-8"))
        spans = _site_spans(rel, text)
        allow_entry = ALLOWED_NUMERIC.get(rel)
        for m in net.finditer(text):
            if any(s <= m.start() < e for s, e in spans):
                continue  # already validated by a registered site
            lineno = text.count("\n", 0, m.start()) + 1
            line = text.splitlines()[lineno - 1]
            if allow_entry and allow_entry[1].search(line):
                continue
            failures.append(
                f"{rel}:{lineno}: unregistered numeric claim ({m.group(0).strip()!r})"
                f" — register a NUMERIC_CLAIM_SITES entry (derivation from the"
                f" generated matrix/coverage) or an ALLOWED_NUMERIC"
                f" justification.\n    line: {line.strip()[:160]}"
            )
    assert not failures, "\n".join(failures)


# ── suite (b): fund link on every shipped public page ────────────────────────


@pytest.mark.parametrize("path", SURFACE, ids=lambda p: p.relative_to(EXTRAS).as_posix())
def test_every_shipped_page_carries_the_fund_link(path: Path) -> None:
    """Workspace HARD RULE (2026-07-10): every public page carries the fund URL."""
    text = path.read_text(encoding="utf-8")
    assert FUND_URL in text, (
        f"{path.relative_to(EXTRAS)} is shipped to the public mirror but has no"
        f" https://d-central.tech/fund affordance (HARD RULE — README section,"
        f" badge or footer line at minimum)"
    )


# ── suite (c): banned-claim vocabulary with allowlist mechanism ──────────────
#
# Derived from repo law: check_export_claims.py HARD_RULES, the quickstart
# honesty tests, plus the wave-10 mission additions. An allowlist mechanism
# keeps it honest in both directions:
#   * negation/policy context (the phrase is being REFUTED, e.g. "Zero-risk
#     is not a promise any software can make") — automatic;
#   * "fastest" with a bench citation on the same line — automatic;
#   * ALLOWLIST_PHRASES below — explicit, per-file, with a justification
#     comment. Currently empty; keep it that way if you can.

BANNED_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("one_click", re.compile(r"\bone[- ]click\b", re.I)),
    ("unbrickable", re.compile(r"\bunbrickable\b|\bnever bricks?\b|\bcan(?:not|'t) brick\b", re.I)),
    ("zero_risk", re.compile(r"\bzero[- ]risk\b", re.I)),
    ("bulletproof", re.compile(r"\bbulletproof\b", re.I)),
    ("world_first", re.compile(r"\bworld(?:'|\u2019)?s first\b|\bworld[- ]first\b", re.I)),
    ("worlds_best", re.compile(r"\bworld(?:'|\u2019)?s best\b", re.I)),
    ("industry_first", re.compile(r"\bindustry[- ]first\b", re.I)),
    ("only_firmware", re.compile(r"\bonly firmware (?:for|on|that|to|with)\b", re.I)),
    ("no_competitor", re.compile(r"\bno competitor does\b", re.I)),
    ("any_psu", re.compile(r"\bany PSU\b", re.I)),
    ("any_hashboard", re.compile(r"\bany hash ?board\b", re.I)),
    ("guaranteed", re.compile(r"\bguarantees?\b", re.I)),
    ("pays_for_itself", re.compile(r"\bpays? for itself\b", re.I)),
    ("any_miner", re.compile(r"\bany miner\b", re.I)),
    ("works_on_every_miner", re.compile(r"\bworks on every miner\b", re.I)),
    ("production_ready", re.compile(r"\bproduction[- ]ready\b", re.I)),
    ("reward_language", re.compile(r"\bdopamine\b", re.I)),
    # "fastest" is only banned UNSCOPED: same line must cite a benchmark.
    ("fastest_unscoped", re.compile(r"\bfastest\b", re.I)),
)
_BENCH_CITATION = re.compile(r"bench|j/th|measured|scorecard|evidence|citation", re.I)
_NEGATION_CONTEXT = re.compile(
    r"\b(?:not|never|no|avoid|ban(?:ned)?|false|overclaim|stripped|removed|"
    r"don't|do not|cannot|can't|isn't|won't)\b",
    re.I,
)
_ALLOW_WINDOW = 80

ALLOWLIST_PHRASES: dict[str, dict[str, str]] = {
    # {file: {rule_name: justification}} — none today; add only with a
    # justification that survives review.
}


def test_no_banned_claim_phrases() -> None:
    hits = []
    for path in SURFACE:
        rel = path.relative_to(EXTRAS).as_posix()
        text = _strip_fences_keep_lines(path.read_text(encoding="utf-8"))
        waived = ALLOWLIST_PHRASES.get(rel, {})
        for lineno, line in enumerate(text.splitlines(), start=1):
            for name, pattern in BANNED_RULES:
                m = pattern.search(line)
                if not m:
                    continue
                if name in waived:
                    continue
                window = line[
                    max(0, m.start() - _ALLOW_WINDOW): m.end() + _ALLOW_WINDOW
                ]
                if _NEGATION_CONTEXT.search(window):
                    continue  # phrase is being refuted/qualified — honest copy
                if name == "fastest_unscoped" and _BENCH_CITATION.search(line):
                    continue  # scoped by a same-line benchmark citation
                hits.append(
                    f"{rel}:{lineno}: [{name}] …{window.strip()[:150]}…"
                )
    assert not hits, (
        "banned marketing/absolute vocabulary on the public surface"
        f" ({len(hits)} hit(s)):\n" + "\n".join(hits)
    )


# ── suite (d): internal link integrity across the mirror layout ──────────────
#
# The extras tree is NOT the shipped layout: export-dcent-os.sh §3-§3e places
# the pages at the mirror root and §4b renames firmware/* → DCENT_OS_*. We
# model that placement (parsing the exporter itself, so a layout change here
# follows the script) and resolve every link against the virtual mirror tree.


def _exporter_facts() -> dict:
    sh = EXPORT_SH.read_text(encoding="utf-8")
    renames = dict(re.findall(r"s#(firmware/[a-z]+)#(DCENT_OS_[A-Za-z]+)#g", sh))
    governance: set[str] = set()
    for match in re.finditer(r"for (?:g|required_gov) in ([^;]+); do", sh):
        governance |= set(re.findall(r"LICENSE|[A-Z_]+\.md", match.group(1)))
    ant = ANT_EXPORT_SH.read_text(encoding="utf-8") if ANT_EXPORT_SH.is_file() else ""
    docs_keep_m = re.search(r"DOCS_KEEP=\((.*?)\)", ant, re.S)
    docs_keep = (
        set(re.findall(r"[A-Za-z0-9_./-]+\.(?:md|tsv|json)", docs_keep_m.group(1)))
        if docs_keep_m
        else set()
    )
    return {"renames": renames, "governance": governance, "docs_keep": docs_keep}


EXPORTER = _exporter_facts()

# monorepo subtree that each shipped mirror top-level maps back onto
_MIRROR_TO_MONOREPO = {
    "DCENT_OS_Antminer": "projects/dcentos",
    "DCENT_OS_ESP": "projects/dcentos-esp",
    "DCENT_OS_AvalonMiner/industrial": "projects/dcentos-avalon",
    "DCENT_OS_AvalonMiner/home": "projects/dcentaxe-avalon",
    "shared/dcent-schema": "projects/dcentos/dcent-schema",
    "shared/dcent-avalon-proto": "projects/dcent-avalon-proto",
}


def _mirror_rel_of(extras_path: Path) -> str:
    rel = extras_path.relative_to(EXTRAS).as_posix()
    for src, dst in EXPORTER["renames"].items():
        if rel == src or rel.startswith(src + "/"):
            return dst + rel[len(src):]
    return rel


_MIRROR_PLACEMENT = {_mirror_rel_of(p): p for p in SURFACE}
_MEDIA_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg"}


def _mirror_exists(mirror_rel: str) -> bool:
    """Does this mirror-root-relative path exist in the shipped tree?"""
    rel = mirror_rel.rstrip("/")
    if not rel or rel.startswith(".."):
        return False
    # pages placed by §3-§3e (identity, plus the two relocated stub READMEs);
    # a path that is the DIRECTORY of placed pages exists too (models/, install/)
    if rel in _MIRROR_PLACEMENT or any(
        key.startswith(rel + "/") for key in _MIRROR_PLACEMENT
    ):
        return True
    # root governance set hoisted by §4 (LICENSE, SECURITY.md, ...)
    if rel in EXPORTER["governance"]:
        return True
    if rel == "shared/dcent-schema":
        return (REPO_ROOT / "projects" / "dcentos" / "dcent-schema").is_dir()
    # monorepo-backed subtrees
    for prefix, monorepo in _MIRROR_TO_MONOREPO.items():
        if rel == prefix or rel.startswith(prefix + "/"):
            rest = rel[len(prefix):].lstrip("/")
            local = REPO_ROOT / monorepo / rest
            if prefix == "DCENT_OS_Antminer" and rest.startswith("docs/"):
                # docs/ ships under an ALLOWLIST (build_public_export.sh §1b);
                # its entries are docs/-relative, so compare the suffix.
                doc_rel = rest[len("docs/"):]
                if doc_rel in EXPORTER["docs_keep"]:
                    return local.is_file()
                if any(k.startswith(doc_rel + "/") for k in EXPORTER["docs_keep"]):
                    return True  # a directory with allowlisted members ships
                if (
                    doc_rel.startswith("media/")
                    and local.suffix.lower() in _MEDIA_SUFFIXES
                ):
                    return local.is_file()
                return False
            return local.exists()
    return False


def test_scorecard_is_not_a_shipped_target() -> None:
    for name in ("SCORECARD.md", "scorecard.json"):
        assert not _mirror_exists("docs/superiority/" + name)


def _resolve_link(doc_mirror_rel: str, target: str) -> str:
    """Apply the exporter's path rewrites, then resolve like the mirror does."""
    rewritten = target
    for src, dst in EXPORTER["renames"].items():
        rewritten = rewritten.replace(src, dst)
    base = posixpath.dirname(doc_mirror_rel)
    return posixpath.normpath(posixpath.join(base, rewritten))


def _md_links(text: str) -> list[tuple[str, str]]:
    stripped = re.sub(r"```.*?```", "", text, flags=re.S)
    return re.findall(r"\[([^\]]+)\]\(([^)\s]+)\)", stripped)


def test_internal_links_resolve_in_the_mirror_layout() -> None:
    failures = []
    checked = 0
    for path in SURFACE:
        rel = path.relative_to(EXTRAS).as_posix()
        doc_mirror = _mirror_rel_of(path)
        for label, target in _md_links(path.read_text(encoding="utf-8")):
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            path_part = target.split("#", 1)[0]
            if not path_part:
                continue
            resolved = _resolve_link(doc_mirror, path_part)
            checked += 1
            if resolved.startswith(".."):
                failures.append(
                    f"{rel}: link {label!r} -> {target} resolves to {resolved!r},"
                    f" which ESCAPES the mirror root — the page ships at"
                    f" {doc_mirror!r}, so the relative prefix is wrong"
                    f" (this is the wave-9 '../../' bug class)"
                )
            elif not _mirror_exists(resolved):
                failures.append(
                    f"{rel}: link {label!r} -> {target} does not exist in the"
                    f" shipped mirror at {resolved!r} (doc ships at"
                    f" {doc_mirror!r}; layout per export-dcent-os.sh §3-§4b)"
                )
    assert checked > 40, "link-integrity net collapsed — no links were checked"
    assert not failures, "\n".join(failures)


def test_backticked_relative_paths_resolve_in_the_mirror_layout() -> None:
    """Backticked ``../``-paths are claims about the shipped tree too.

    The wave-9 install-docs lane found a ``../../`` bug by hand in exactly
    this form: prose that references a path which only resolves in the
    monorepo, not in the published layout.
    """
    span = re.compile(r"`(\.\./[^`]+?)`")
    failures = []
    for path in SURFACE:
        rel = path.relative_to(EXTRAS).as_posix()
        doc_mirror = _mirror_rel_of(path)
        text = _strip_fences_keep_lines(path.read_text(encoding="utf-8"))
        for lineno, line in enumerate(text.splitlines(), start=1):
            for m in span.finditer(line):
                target = m.group(1).strip()
                if " " in target or "$" in target:
                    continue  # command snippets, not pure paths
                resolved = _resolve_link(doc_mirror, target)
                if resolved.startswith(".."):
                    failures.append(
                        f"{rel}:{lineno}: backticked path {target!r} resolves to"
                        f" {resolved!r} — escapes the mirror root"
                        f" (doc ships at {doc_mirror!r})"
                    )
                elif not _mirror_exists(resolved):
                    failures.append(
                        f"{rel}:{lineno}: backticked path {target!r} does not"
                        f" exist in the shipped mirror at {resolved!r}"
                    )
    assert not failures, "\n".join(failures)


# ── suite (e): status-badge / cross-enumeration consistency ──────────────────


def test_install_status_table_matches_coverage_legend() -> None:
    """INSTALL.md's six-status 'Boards today' table == the coverage legend."""
    text = (EXTRAS / "INSTALL.md").read_text(encoding="utf-8")
    table = {}
    for line in text.splitlines():
        m = re.match(r"\| \*\*(.+?)\*\* \|[^|]+\|\s*(?:\*\*)?(\d+)", line)
        if m:
            table[m.group(1)] = int(m.group(2))
    assert table, "INSTALL.md status table was not found — parser drifted?"
    legend = COV["legend"]
    assert set(table) == set(legend), (
        f"INSTALL.md statuses {sorted(table)} != coverage legend"
        f" {sorted(legend)} — a status was invented or dropped"
    )
    mismatches = {
        status: (table[status], legend[status])
        for status in legend
        if table[status] != legend[status]
    }
    assert not mismatches, (
        "INSTALL.md 'Boards today' counts drifted from the generated coverage"
        f" legend (INSTALL.md value, ANTMINER-COVERAGE.md truth): {mismatches}"
    )


def test_coverage_legend_is_row_true() -> None:
    """Suite (a)'s authority must itself be internally consistent."""
    counts = Counter(COV["rows"].values())
    unknown = set(counts) - set(COV["legend"])
    assert not unknown, f"unknown statuses in ANTMINER-COVERAGE.md rows: {sorted(unknown)}"
    normalized = {status: counts.get(status, 0) for status in COV["legend"]}
    assert normalized == COV["legend"], (
        "ANTMINER-COVERAGE.md legend counts disagree with its own table rows"
        f" — regenerate: python3 tools/public-release/gen-antminer-coverage.py"
        f" --write (legend={COV['legend']}, rows={normalized})"
    )


def test_readme_model_guide_list_matches_models_dir() -> None:
    """README's 'today:' model-guide enumeration == the shipped models/ set."""
    readme = (EXTRAS / "README.md").read_text(encoding="utf-8")
    listed = set(re.findall(r"\]\((models/[a-z0-9-]+\.md)\)", readme))
    shipped = {
        "models/" + p.name for p in (EXTRAS / "models").glob("*.md")
    }
    assert listed == shipped, (
        f"README model-guide list drifted from models/ directory:"
        f" missing={sorted(shipped - listed)} unshipped={sorted(listed - shipped)}"
    )


def test_install_routes_to_exactly_the_shipped_cards() -> None:
    """The INSTALL.md routing table links every shipped install/ card."""
    text = (EXTRAS / "INSTALL.md").read_text(encoding="utf-8")
    routed = set(re.findall(r"\]\((install/[a-z0-9-]+\.md)\)", text))
    shipped = {
        "install/" + p.name for p in (EXTRAS / "install").glob("*.md")
    }
    assert routed == shipped, (
        f"INSTALL.md routing table vs shipped cards drifted:"
        f" unrouted={sorted(shipped - routed)} dead-route={sorted(routed - shipped)}"
    )


def test_every_surface_page_is_shipped_by_the_exporter() -> None:
    """Every extras .md must be placed by export-dcent-os.sh §3-§3e.

    Parses the exporter's copy steps (explicit names + models/install globs +
    the two firmware stub READMEs). A new hand-written page that the script
    forgets to ship fails here instead of silently never publishing.
    """
    sh = EXPORT_SH.read_text(encoding="utf-8")
    explicit = set(re.findall(r"\$EXTRAS/([A-Za-z0-9_./-]+\.md)", sh))
    for var, names, body in re.findall(r"for (doc|v0110_doc) in ([^;]+); do\b(.*?)\bdone\b", sh, re.S):
        if f'cp "$EXTRAS/${var}" "$DEST/${var}"' in body:
            explicit |= set(re.findall(r"[A-Za-z0-9_.-]+\.md", names))
    explicit |= {
        "firmware/avalon/README.md",
        "firmware/whatsminer/README.md",
    }
    failures = []
    for path in SURFACE:
        rel = path.relative_to(EXTRAS).as_posix()
        shipped = (
            rel in explicit
            or rel.startswith("models/")
            or rel.startswith("install/")
            or rel == "README.md"
            or rel.startswith(".github/")
        )
        if not shipped:
            failures.append(
                f"{rel}: present in mirror-extras but export-dcent-os.sh has no"
                f" copy step for it — add one or remove the file"
            )
    assert not failures, "\n".join(failures)
