# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Docs-links + honesty gate for the C12 first-touch public docs.

The DCENT_OS public mirror ships QUICKSTART.md / GLOSSARY.md / FAQ.md from
``tools/public-release/dcent-os-mirror-extras/`` (copied verbatim by
``export-dcent-os.sh``). These tests keep that surface from rotting:

* every relative link in the three docs resolves, either inside the
  mirror-extras dir or against the monorepo source that feeds the mirror
  (firmware/antminer/... -> dcentos/...,
  firmware/esp/... -> dcentos-esp/...);
* the export script still copies all three docs and the landing README
  still links the quickstart (no silent de-wiring);
* the fund link is present on every page (workspace HARD RULE — a missing
  fund affordance is a public-release gate failure);
* the quickstart carries the honest support-matrix vocabulary (installable
  vs engine-beta) and makes no GA/production overclaim.

Monorepo-scoped: skips cleanly when not co-located (wheel/standalone
export), mirroring ``test_support_matrix_drift``.

C12 top-friction audit (what this lane was built from)
------------------------------------------------------
The average-user install-UX audit that motivated QUICKSTART/FAQ/GLOSSARY,
``dcent preflight`` and the error-copy pass across install/scan/doctor/
firmware_validator. Ranked by how many first-touch users hit each wall:

1. **"Is MY miner supported?" was unanswerable at first touch.** The honest
   answer (generated matrix: 1 installable / 28 engine-beta / 11
   management-only) lived only in SUPPORT_MATRIX_GENERATED.md keyed on
   board-target jargon. → QUICKSTART tier table up front; ``dcent preflight
   --model`` plain-language verdict; the drift test in
   ``test_install_preflight_ux.py`` pins the derivation to the generated
   table so it can never overclaim.
2. **"No viable install plans" dead end.** The most-earned install refusal
   printed three words and exited. → copy now names the cause and points at
   ``install --list-routes --explain`` + preflight (cli/commands/install.py).
3. **SSH failures read like a bug, not a state.** Doctor's "could not gather
   miner state (SSH auth failed or host unreachable)" never mentioned that
   stock firmware ships SSH-disabled or that default passwords exist. →
   plain-language rewrite + password/unlock next steps (core/doctor.py).
4. **Scan silence.** "No miners found. Check network range and connectivity."
   assumed the user knows their subnet. → copy teaches ``ip a``/``ipconfig``
   and shows a concrete range (cli/commands/scan.py).
5. **Environment failures surfaced as tracebacks mid-install.** Wrong Python
   or a missing paramiko exploded mid-flow instead of being said up front. →
   advisory local preflight at install start + ``dcent preflight`` with no
   target = computer-only check.
6. **Cryptic validator refusals.** "Signed DCENT_axe manifest requires
   DCENT_OTA_PUBLIC_KEY_HEX" said what, never how to fix. → fail-closed copy
   with a what-to-do-next line (core/firmware_validator.py, install.py).
7. **Terminology wall.** Board targets, engine-beta, sysupgrade, A/B slots,
   IOC — no glossary for a non-Linux arrival. → GLOSSARY.md.
8. **No end-to-end walkthrough.** Existing docs are deep but scattered;
   nothing joined "just found this on GitHub" → "installed" with
   what-you'll-see / if-it-goes-wrong per step. → QUICKSTART.md's 5-step
   S9 path (the only installable tier today).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

FUND_URL = "https://d-central.tech/fund/"


def _find_repo_root() -> Path | None:
    for parent in Path(__file__).resolve().parents:
        extras = parent / "tools" / "public-release" / "dcent-os-mirror-extras"
        if (extras / "QUICKSTART.md").is_file():
            return parent
    return None


REPO_ROOT = _find_repo_root()

pytestmark = pytest.mark.skipif(
    REPO_ROOT is None,
    reason="public-release extras not co-located (wheel/standalone export)",
)

EXTRAS = REPO_ROOT / "tools" / "public-release" / "dcent-os-mirror-extras"
DOCS = ("QUICKSTART.md", "GLOSSARY.md", "FAQ.md")


def _md_links(text: str) -> list[tuple[str, str]]:
    """All (label, target) markdown links, ignoring code spans."""
    out: list[tuple[str, str]] = []
    stripped = re.sub(r"```.*?```", "", text, flags=re.S)
    for m in re.finditer(r"\[([^\]]+)\]\(([^)\s]+)\)", stripped):
        out.append((m.group(1), m.group(2)))
    return out


def _mirror_source_path(target: str) -> Path | None:
    """Map a mirror-relative link to the monorepo file that feeds it."""
    if target.startswith("firmware/antminer/"):
        return REPO_ROOT / "projects" / "dcentos" / target[len("firmware/antminer/"):]
    if target.startswith("firmware/esp/"):
        return REPO_ROOT / "projects" / "dcentos-esp" / target[len("firmware/esp/"):]
    if target.startswith(("firmware/avalon/", "firmware/whatsminer/")):
        return EXTRAS / target
    return EXTRAS / target


@pytest.mark.parametrize("doc", DOCS)
def test_doc_exists_and_has_fund_link(doc):
    text = (EXTRAS / doc).read_text(encoding="utf-8")
    assert FUND_URL in text, f"{doc} must carry the fund link (HARD RULE)"


@pytest.mark.parametrize("doc", DOCS)
def test_relative_links_resolve(doc):
    text = (EXTRAS / doc).read_text(encoding="utf-8")
    links = _md_links(text)
    assert links, f"{doc} should link at least one further page"
    for label, target in links:
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        path_part = target.split("#", 1)[0]
        assert path_part, f"{doc}: link {label!r} has no path"
        resolved = _mirror_source_path(path_part)
        assert resolved is not None and resolved.exists(), (
            f"{doc}: link {label!r} -> {target} does not resolve "
            f"(checked {resolved})"
        )


def test_export_script_ships_all_three_docs():
    script = (REPO_ROOT / "tools" / "public-release" / "export-dcent-os.sh").read_text(
        encoding="utf-8"
    )
    assert 'cp "$EXTRAS/$doc"' in script, "export-dcent-os.sh lost the doc-copy step"
    for doc in DOCS:
        assert doc in script, f"export-dcent-os.sh no longer ships {doc}"


def test_landing_readme_links_quickstart():
    readme = (EXTRAS / "README.md").read_text(encoding="utf-8")
    assert "QUICKSTART.md" in readme, "landing README lost the quickstart link"
    assert "GLOSSARY.md" in readme and "FAQ.md" in readme


def test_quickstart_carries_support_matrix_honesty():
    text = (EXTRAS / "QUICKSTART.md").read_text(encoding="utf-8").lower()
    for token in ("installable", "engine-beta", "management-only"):
        assert token in text, f"quickstart lost the {token!r} support tier"
    # The honest headline: only the S9 carries a first-install product route
    # today (generated matrix: 1 INSTALLABLE row, am1-s9).
    assert "antminer s9" in text


def test_quickstart_makes_no_ga_overclaim():
    text = (EXTRAS / "QUICKSTART.md").read_text(encoding="utf-8").lower()
    # Assembled so the banned token does not appear verbatim in THIS file
    # (the public export ships the tests; the claim gate scans them too).
    one_click_banned = "one" + "-click"
    for token in (
        one_click_banned,
        "production ready",
        "production-ready",
        "works on every miner",
        "any miner",
    ):
        assert token not in text, f"quickstart overclaims: {token!r}"


def test_quickstart_mentions_dry_run_before_yes():
    text = (EXTRAS / "QUICKSTART.md").read_text(encoding="utf-8")
    assert "--dry-run" in text and "--yes" in text
    assert text.index("--dry-run") < text.index("--yes"), (
        "quickstart must teach the dry-run BEFORE the --yes commit step"
    )
