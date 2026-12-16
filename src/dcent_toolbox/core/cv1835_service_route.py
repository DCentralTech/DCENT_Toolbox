# SPDX-License-Identifier: GPL-3.0-only
"""Exact identity matching for the CV userspace trial. Matching performs no I/O.

Stock parent identity describes the original board profile. The starting service
origin must be observed independently. Neither field is an install permit.
"""
from dataclasses import dataclass
from . import cv1835_stock_boot_inputs as stock


# Explicit targets are safe to preserve as planner identities. They do not pick
# a writer. Keep legacy names intact and never infer the supervisor from a SKU.
_EXACT_TARGETS = frozenset(stock.SUPPORTED_TARGETS) | {
    "cv1835-s19i", "cv1835-t19", "cv1835-s21", "cv1835-s19kpro",
    "cv1835-u3s19xph", "cv1835-u3s19xpplush", "cv1835-u3s21exph",
    "cv1835-s19kpro-nopic-bhb56902-dash", "cv1835-s19jxp-bhb56804-dash",
    "cv1835-t21-bhb68701-dash", "cv1835-s19xpplus", "cv1835-s19-88",
    "cv1835-s19-126", "cv1835-s19j", "cv1835-s19j-plus",
}

# Reuse authenticated OEM source and topology pins. Only these selectors have
# both an exact topology and an initial trial defined in the B5 wire plan.
_CANDIDATES = {
    stock.S19J_PRO: stock.S19J_PRO_TOPOLOGY,
    **{profile: topology for profile, (_, topology) in stock.NOPIC_STOCK_INPUTS.items()},
    stock.S19_XP: stock.S19_XP_TOPOLOGY,
    stock.S19J_XP: stock.S19J_XP_TOPOLOGY,
}
# Take the primary stock XP topology only. BHB56802 has separate open geometry.
_TRIALS = {
    f"{profile.target}-{selector.lower()}": (profile, selector)
    for profile, topology in _CANDIDATES.items()
    for selector in topology.hashboards
}


def explicit_cv_target(text: str) -> str:
    """Return an explicit *planner key*. Unknown CV suffixes stay unresolved."""
    key = text.strip().lower()
    return key if key in _EXACT_TARGETS or key in _TRIALS else ""


@dataclass(frozen=True)
class TrialIdentity:
    board_target: str
    stock_parent_sha256: str
    stock_inner_sha256: str
    controller: str
    selector: str
    starting_firmware: str


def require_matching_identity(signed: TrialIdentity, observed: TrialIdentity) -> None:
    """Check separately authenticated inputs before handing off to the supervisor."""
    if signed != observed:
        raise ValueError("CV package and observed service identity differ")
    row = _TRIALS.get(signed.board_target)
    if row is None:
        raise ValueError("CV service package requires an exact product target")
    profile, selector = row
    if (signed.stock_parent_sha256, signed.stock_inner_sha256, signed.controller, signed.selector) != (
        profile.source_sha256, profile.merge.sha256, profile.subtype, selector
    ):
        raise ValueError("CV stock parent, controller or selector differs from product")
    if signed.starting_firmware not in {"vnish-anthillos-1.2.6", "awesome-1.2.6"}:
        raise ValueError("unrecognized CV trial service origin")


def product_identity(target: str, starting_firmware: str) -> TrialIdentity:
    """Producer's expected identity. Never use this as detector output."""
    if target not in _TRIALS:
        raise ValueError("unknown CV trial product")
    profile, selector = _TRIALS[target]
    identity = TrialIdentity(target, profile.source_sha256, profile.merge.sha256,
                             profile.subtype, selector, starting_firmware)
    require_matching_identity(identity, identity)
    return identity
