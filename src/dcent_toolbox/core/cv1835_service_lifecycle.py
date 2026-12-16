# SPDX-License-Identifier: GPL-3.0-only
"""CV1835 installed service lifecycle, D68 pool provenance, custody latching,
and fail-closed hardware/eFuse admission.

This module completes the software-side installed service architecture for
Track B stream B5 without requiring external crypto packages at import time
and without touching Wave 1 hot files or fabricating physical bench evidence.

Physical energization, eFuse/secure-boot field entry, and independent rail-off
readback remain strictly fail-closed until WP-50 hardware receipts are bound.
"""
from __future__ import annotations

import contextlib
from dataclasses import dataclass, field
from enum import Enum
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import tomllib
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from .cv1835_service_products import CHANNELS, PRODUCT_ORIGINS


SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
HOME_FAN_PWM_MAX = 30
DEFAULT_POOL_PROTOCOL = "sv1"
SUPPORTED_ORIGINS = frozenset({"vnish-anthillos-1.2.6", "awesome-1.2.6"})

# Exact authenticated OEM parent/inner/controller/selector bindings from
# cv1835_stock_boot_inputs.py and B5-01/B5-M2 receipts. Legacy generic names
# (such as "cv1835-s19jpro" or "cv1835-s19kpro") are deliberately excluded
# from service product bindings so no installer/runtime path can collapse an
# exact variant onto a generic writer or power profile.
J_PARENT_SHA256 = "47ae203e33fe04baa22ae5ba6218878d60e111afdec7d7213c4206cebd6d20f5"
J_INNER_SHA256 = "5a8312ec4c55639e6c3a05ad5828079e3b54ee08c55798b12e03b5783bdf34d7"
PLUS_PARENT_SHA256 = "269e131528c342f93dd44989ec9b2fe4ad3b4cf2af3935067179b867c9d8b5f8"
PLUS_INNER_SHA256 = "a3b0d40678955129c2cd42c954662641863e59173e9e21f38184858432366b8a"
K_PARENT_SHA256 = "46c6f682e7f0a88a65d5be239409583fdb6d6df59d2e2a92a81e50ce47d56c1c"
K_INNER_SHA256 = "5774e640df3547c7f59ab9604e61fd847f9621861c7362c1536f65629726cdbf"
XP_PARENT_SHA256 = "caf79ed9bfea49ac166b8752c18beb13bf11798838fccf8d3bb60c102279a0c2"
XP_INNER_SHA256 = "6c1e4b7e252a62949d287d5f5dda6b0b9df5d5372c3b91a9c19245adf9336e76"
JXP_PARENT_SHA256 = "5e27809fabb9a687d1da4c53132d0dd017f63e8b29e822c834f3b24b851a5427"
JXP_INNER_SHA256 = "43187761219ad46e268b8fbc1045dafdcb5092dae823665477d16a9c66dada96"
T21_PARENT_SHA256 = "d08a617223c8916c717f1aa1474e116782726d5c4f9667bfd2c28a170dca9edd"
T21_INNER_SHA256 = "0798c01c102f594c1d58060f80adf285f37c726a8bf1522bfcb1a4bf0a92bbc5"
H6_PARENT_SHA256 = "9a8e5c90639c48ffbfc723f9423d81ba4c24031ee9366de130214977b3fd0e1e"
H6_INNER_SHA256 = "de227bebfb81974d26dc6e111674b143b0e1eb0f114389a3282d458b4d47769e"


@dataclass(frozen=True)
class ExactSelectorSpec:
    board_target: str
    family: str
    controller: str
    selector: str
    asic: str
    supervisor_kind: str  # "pic" | "nopic" | "stock-component"
    chips_per_chain: int
    address_spacing: int
    stock_parent_sha256: str
    stock_inner_sha256: str | None = None
    medium: str = "Air"


EXACT_M1_SELECTORS: Mapping[str, ExactSelectorSpec] = {
    "cv1835-s19jpro-bhb42601": ExactSelectorSpec(
        "cv1835-s19jpro-bhb42601", "cv1835-s19jpro", "CVCtrl_BHB42XXX", "BHB42601",
        "BM1362", "pic", 126, 2, J_PARENT_SHA256, J_INNER_SHA256,
    ),
    "cv1835-s19jpro-bhb42621": ExactSelectorSpec(
        "cv1835-s19jpro-bhb42621", "cv1835-s19jpro", "CVCtrl_BHB42XXX", "BHB42621",
        "BM1362", "pic", 126, 2, J_PARENT_SHA256, J_INNER_SHA256,
    ),
    "cv1835-s19jpro-bhb42641": ExactSelectorSpec(
        "cv1835-s19jpro-bhb42641", "cv1835-s19jpro", "CVCtrl_BHB42XXX", "BHB42641",
        "BM1362", "pic", 126, 2, J_PARENT_SHA256, J_INNER_SHA256,
    ),
    "cv1835-s19jpro-nopic-bhb42603": ExactSelectorSpec(
        "cv1835-s19jpro-nopic-bhb42603", "cv1835-s19jpro-nopic", "CVCtrl_BHB42XXX", "BHB42603",
        "BM1362", "nopic", 126, 2, J_PARENT_SHA256, J_INNER_SHA256,
    ),
    "cv1835-s19jpro-nopic-bhb42631": ExactSelectorSpec(
        "cv1835-s19jpro-nopic-bhb42631", "cv1835-s19jpro-nopic", "CVCtrl_BHB42XXX", "BHB42631",
        "BM1362", "nopic", 126, 2, J_PARENT_SHA256, J_INNER_SHA256,
    ),
    "cv1835-s19jpro-nopic-bhb42651": ExactSelectorSpec(
        "cv1835-s19jpro-nopic-bhb42651", "cv1835-s19jpro-nopic", "CVCtrl_BHB42XXX", "BHB42651",
        "BM1362", "nopic", 126, 2, J_PARENT_SHA256, J_INNER_SHA256,
    ),
    "cv1835-s19jpro-plus-nopic-bhb42612": ExactSelectorSpec(
        "cv1835-s19jpro-plus-nopic-bhb42612", "cv1835-s19jpro-plus-nopic", "CVCtrl_BHB42XXX", "BHB42612",
        "BM1362", "nopic", 120, 2, PLUS_PARENT_SHA256, PLUS_INNER_SHA256,
    ),
    "cv1835-s19kpro-nopic-bhb56902": ExactSelectorSpec(
        "cv1835-s19kpro-nopic-bhb56902", "cv1835-s19kpro-nopic", "CVCtrl_BHB56XXX", "BHB56902",
        "BM1366", "nopic", 77, 2, K_PARENT_SHA256, K_INNER_SHA256,
    ),
    "cv1835-s19kpro-nopic-bhb56903": ExactSelectorSpec(
        "cv1835-s19kpro-nopic-bhb56903", "cv1835-s19kpro-nopic", "CVCtrl_BHB56XXX", "BHB56903",
        "BM1366", "nopic", 77, 2, K_PARENT_SHA256, K_INNER_SHA256,
    ),
    "cv1835-s19kpro-nopic-bhb56907": ExactSelectorSpec(
        "cv1835-s19kpro-nopic-bhb56907", "cv1835-s19kpro-nopic", "CVCtrl_BHB56XXX", "BHB56907",
        "BM1366", "nopic", 77, 2, K_PARENT_SHA256, K_INNER_SHA256,
    ),
    "cv1835-s19xp-bhb56801": ExactSelectorSpec(
        "cv1835-s19xp-bhb56801", "cv1835-s19xp", "CVCtrl_BHB56XXX", "BHB56801",
        "BM1366", "pic", 110, 2, XP_PARENT_SHA256, XP_INNER_SHA256,
    ),
    "cv1835-s19jxp-bhb56804": ExactSelectorSpec(
        "cv1835-s19jxp-bhb56804", "cv1835-s19jxp", "CVCtrl_BHB56XXX", "BHB56804",
        "BM1366", "pic", 110, 2, JXP_PARENT_SHA256, JXP_INNER_SHA256,
    ),
}

EXACT_M2_COMPONENT_SELECTORS: Mapping[str, ExactSelectorSpec] = {
    "cv1835-t21-bhb68701": ExactSelectorSpec(
        "cv1835-t21-bhb68701", "cv1835-t21", "CVCtrl_BHB6870X", "BHB68701",
        "BM1368", "stock-component", 108, 2, T21_PARENT_SHA256, T21_INNER_SHA256, "Air",
    ),
    "cv1835-t21-bhb68703": ExactSelectorSpec(
        "cv1835-t21-bhb68703", "cv1835-t21", "CVCtrl_BHB6870X", "BHB68703",
        "BM1368", "stock-component", 108, 2, T21_PARENT_SHA256, T21_INNER_SHA256, "Air",
    ),
    "cv1835-t21-bhb68705": ExactSelectorSpec(
        "cv1835-t21-bhb68705", "cv1835-t21", "CVCtrl_BHB6870X", "BHB68705",
        "BM1368", "stock-component", 108, 2, T21_PARENT_SHA256, T21_INNER_SHA256, "Air",
    ),
    "cv1835-s21plus-hydro-h6hb70701": ExactSelectorSpec(
        "cv1835-s21plus-hydro-h6hb70701", "cv1835-s21plus-hydro", "CVCtrl_H6HB70701", "H6HB70701",
        "BM1370", "stock-component", 95, 1, H6_PARENT_SHA256, H6_INNER_SHA256, "Water",
    ),
}

# Known factory/sample placeholder pools that MUST stay inactive even if a
# caller misclassifies them without explicit operator confirmation (D68).
_FACTORY_TEMPLATE_WORKERS = frozenset({
    "antminer_1", "antminer_2", "antminer_3",
    "worker", "worker1", "user.worker", "example.worker",
    "your_worker", "default", "test", "vnish", "awesome",
})
_FACTORY_TEMPLATE_HOST_SUFFIXES = (
    ".example", ".example.com", ".example.org", ".example.net",
)


class PoolProvenance(Enum):
    EMPTY = "empty"
    FACTORY = "factory"
    SAMPLE = "sample"
    AMBIGUOUS = "ambiguous"
    OWNER = "owner"


class PoolConfirmationRequired(ValueError):
    """D68: prior pool provenance is ambiguous and requires explicit confirmation."""


class CustodyLatchError(RuntimeError):
    """Failed shutdown confirmation keeps custody latched and dispatch fenced."""


class HardwareAdmissionError(PermissionError):
    """Fail-closed hardware admission error until physical/signing gates close."""


def _fsync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _require_private_dir(directory: Path) -> None:
    info = directory.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError(f"CV service requires an owner-only mode-0700 directory: {directory}")


def _atomic_write_bytes(target: Path, data: bytes, *, mode: int = 0o600) -> None:
    _require_private_dir(target.parent)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
    temp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, target)
        _fsync_dir(target.parent)
    finally:
        temp.unlink(missing_ok=True)


def _atomic_write_json(target: Path, document: Mapping[str, Any]) -> None:
    encoded = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    _atomic_write_bytes(target, encoded, mode=0o600)


def _read_bounded_json(path: Path, max_bytes: int = 8192) -> dict[str, Any] | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"oversized CV state file: {path.name}")
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError(f"invalid CV state object: {path.name}")
    return parsed


def validate_sv1_pool_endpoint(url: str, worker: str) -> tuple[str, str]:
    """Validate an explicit Stratum V1 pool URL and worker for CV service config."""
    if not isinstance(url, str) or not isinstance(worker, str):
        raise ValueError("pool url and worker must be strings")
    if not url.strip() or not worker.strip():
        raise ValueError("pool url and worker must be non-empty")
    if (
        len(url.encode("utf-8")) > 2048
        or len(worker.encode("utf-8")) > 256
        or any(ord(c) < 33 or ord(c) == 127 for c in url + worker)
    ):
        raise ValueError("pool url or worker contains disallowed control/whitespace characters")
    uri = urlsplit(url)
    try:
        port = uri.port
    except ValueError as err:
        raise ValueError("invalid pool port") from err
    if (
        uri.scheme != "stratum+tcp"
        or not uri.hostname
        or not port
        or uri.username is not None
        or uri.password is not None
        or uri.path not in ("", "/")
        or uri.query
        or uri.fragment
    ):
        raise ValueError("CV pool migration/save accepts only clean stratum+tcp://host:port endpoints")
    return url, worker


def is_factory_or_sample_pool(url: str, worker: str) -> bool:
    """Defense-in-depth check identifying blank or known factory/sample templates."""
    if not url.strip() or not worker.strip():
        return True
    worker_norm = worker.strip().lower()
    if worker_norm in _FACTORY_TEMPLATE_WORKERS:
        return True
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    if host in ("example.com", "example.org", "example.net", "localhost", "127.0.0.1"):
        return True
    return any(host.endswith(suffix) for suffix in _FACTORY_TEMPLATE_HOST_SUFFIXES)


def render_session_config(defaults: bytes, url: str = "", worker: str = "") -> bytes:
    """Render a validated CV session config from the packaged defaults template."""
    parsed = tomllib.loads(defaults.decode("utf-8"))
    if parsed.get("pool", {}).get("protocol") != DEFAULT_POOL_PROTOCOL:
        raise ValueError("packaged defaults must pin pool.protocol = sv1")
    if parsed.get("autotuner", {}).get("enabled") is not False:
        raise ValueError("packaged defaults must keep autotuner disabled (D19)")
    if parsed.get("thermal", {}).get("fan_max_pwm") != HOME_FAN_PWM_MAX:
        raise ValueError("packaged defaults must enforce Home fan_max_pwm = 30")
    if parsed.get("donation", {}).get("enabled") is not False:
        raise ValueError("packaged defaults must keep donation disabled (D19)")
    if defaults.count(b'[pool]\nurl = ""\n') != 1:
        raise ValueError("missing canonical initial CV pool section")
    if not url and not worker:
        return defaults
    valid_url, valid_worker = validate_sv1_pool_endpoint(url, worker)
    entry = (
        "url = " + json.dumps(valid_url, ensure_ascii=False)
        + "\nworker = " + json.dumps(valid_worker, ensure_ascii=False)
    ).encode("utf-8")
    rendered = defaults.replace(b'[pool]\nurl = ""\n', b"[pool]\n" + entry + b"\n", 1)
    # Re-parse to guarantee the output is syntactically valid TOML with intact safety caps.
    check = tomllib.loads(rendered.decode("utf-8"))
    if (
        check["pool"]["url"] != valid_url
        or check["pool"]["worker"] != valid_worker
        or check["pool"]["protocol"] != DEFAULT_POOL_PROTOCOL
        or check["thermal"]["fan_max_pwm"] != HOME_FAN_PWM_MAX
        or check["autotuner"]["enabled"] is not False
    ):
        raise ValueError("rendered CV session config failed post-render invariant check")
    return rendered


@dataclass(frozen=True)
class UpgradePoolCandidate:
    """D68 upgrade pool provenance record supplied by the upgrade/config detector."""
    provenance: PoolProvenance
    url: str = ""
    worker: str = ""


@dataclass(frozen=True)
class SessionConfigState:
    pool_url: str
    pool_worker: str
    protocol: str
    mining_enabled: bool
    autotuner_enabled: bool
    fan_max_pwm: int
    mining_dispatch_ready: bool
    confirmation_required: bool
    pending_ambiguous_url: str | None = None
    pending_ambiguous_worker: str | None = None


@dataclass(frozen=True)
class RailReadbackSample:
    """Independent rail-off measurement from an external observer/monitor."""
    slot: int
    mv: int | None  # None indicates timeout / missing sensor read
    fresh: bool
    source_boundary: str  # Must be "rail-monitor", never cached power-endpoint ACK
    sample_tick: int


@dataclass(frozen=True)
class HardwareAdmissionEvidence:
    """Independent per-selector hardware and release-signing evidence bundle.

    Every field defaults to None/False so the admission gate is strictly
    fail-closed until independently verified physical and signed receipts exist.
    """
    board_target: str
    channel: str
    starting_firmware: str
    stock_parent_sha256: str
    controller: str
    selector: str
    loader_disposition: str = "unverified-field-entry"
    field_action_authorized: bool = False
    rail_off_readback_verified: bool = False
    rail_off_source_receipt: str | None = None
    wp16_abort_cut_verified: bool = False
    wp16_abort_receipt: str | None = None
    wp23_accepted_shares: int = 0
    wp23_has_nonzero_version_roll: bool = False
    wp23_above_target_rejected_control: bool = False
    wp23_signed_candidate_sha256: str | None = None
    wp40_twin_boot_verified: bool = False
    wp40_api_200_and_rss_receipt: str | None = None
    a6_bm1362_0x2c_writes: int | None = None
    a6_bm1362_0x34_writes: int | None = None
    eeprom_0x50_0x57_write_deny_verified: bool = False
    pre_identity_i2c_probes: int | None = None


@dataclass(frozen=True)
class AdmissionDecision:
    board_target: str
    channel: str
    admitted: bool
    energize_allowed: bool
    field_action_authorized: bool
    blocking_reasons: tuple[str, ...]


def evaluate_hardware_admission(evidence: HardwareAdmissionEvidence) -> AdmissionDecision:
    """Fail-closed admission check for CV1835 service install / energization.

    Preserves exact parent/controller/selector binding (zero collapse to legacy
    cv1835-s19jpro) and keeps physical-bench-gated items honestly closed until
    real eFuse/loader, rail-off readback, WP-16 abort-cut, WP-23 share trace,
    and (for experimental) WP-40 twin-boot receipts are provided.
    """
    reasons: list[str] = []
    spec = EXACT_M1_SELECTORS.get(evidence.board_target)
    if spec is None:
        reasons.append(f"unregistered_or_legacy_collapsed_target:{evidence.board_target}")
    else:
        if evidence.controller != spec.controller:
            reasons.append("controller_mismatch")
        if evidence.selector != spec.selector:
            reasons.append("selector_mismatch")
        if evidence.stock_parent_sha256 != spec.stock_parent_sha256:
            reasons.append("stock_parent_sha256_mismatch")
        if spec.asic == "BM1362":
            if evidence.a6_bm1362_0x2c_writes != 0:
                reasons.append("a6_bm1362_0x2c_write_not_proven_zero")
            if evidence.a6_bm1362_0x34_writes != 0:
                reasons.append("a6_bm1362_0x34_write_not_proven_zero")
        if spec.supervisor_kind == "nopic" and not evidence.rail_off_readback_verified:
            reasons.append("nopic_independent_cut_missing")

    if evidence.channel not in CHANNELS:
        reasons.append(f"invalid_channel:{evidence.channel}")
    if PRODUCT_ORIGINS.get(evidence.board_target) != evidence.starting_firmware:
        reasons.append("unregistered_product_starting_firmware_pair")

    # Loader / eFuse / WP-50 field authority gate
    if evidence.loader_disposition in ("blocked-standard-stock-sd", "unverified-field-entry"):
        reasons.append(f"loader_disposition_blocked:{evidence.loader_disposition}")
    if not evidence.field_action_authorized:
        reasons.append("wp50_field_action_not_authorized")

    # Independent electrical rail-off readback gate (no assumed/echoed model ACK)
    if not evidence.rail_off_readback_verified or not evidence.rail_off_source_receipt:
        reasons.append("independent_rail_off_readback_missing")

    # WP-16 release panic=abort cut gate (CV has NO WP-16 crash-gap exception)
    if not evidence.wp16_abort_cut_verified or not evidence.wp16_abort_receipt:
        reasons.append("wp16_release_abort_cut_receipt_missing")

    # WP-23 / RG-16 signed-candidate three-share trace with negotiated version roll
    if (
        evidence.wp23_accepted_shares < 3
        or not evidence.wp23_has_nonzero_version_roll
        or not evidence.wp23_above_target_rejected_control
        or not (evidence.wp23_signed_candidate_sha256 and SHA256_RE.fullmatch(evidence.wp23_signed_candidate_sha256))
    ):
        reasons.append("wp23_rg16_three_share_signed_trace_missing")

    # Experimental channel additionally requires WP-40 exact signed-artifact RG-15 boot
    if evidence.channel == "experimental":
        if not evidence.wp40_twin_boot_verified or not evidence.wp40_api_200_and_rss_receipt:
            reasons.append("wp40_rg15_signed_experimental_boot_missing")

    # EEPROM 0x50-0x57 write-deny and WP-25/RG-40 zero pre-identity I2C probes
    if not evidence.eeprom_0x50_0x57_write_deny_verified:
        reasons.append("eeprom_0x50_0x57_write_deny_unverified")
    if evidence.pre_identity_i2c_probes != 0:
        reasons.append("wp25_rg40_zero_pre_identity_i2c_probes_unverified")

    admitted = len(reasons) == 0
    return AdmissionDecision(
        board_target=evidence.board_target,
        channel=evidence.channel,
        admitted=admitted,
        energize_allowed=admitted,
        field_action_authorized=admitted and evidence.field_action_authorized,
        blocking_reasons=tuple(reasons),
    )


class CustodyLatch:
    """Durable failed-cut quarantine latch surviving retries and supervisor restarts.

    Once a cut cannot be positively confirmed by independent rail-off readback,
    this latch persists to disk (`cv-custody-latch.json`) with fsync. Neither
    activation, work dispatch, restart, nor custody release back to the prior
    service may proceed until positive independent shutdown readback clears it.
    """

    def __init__(self, state_dir: Path):
        _require_private_dir(state_dir)
        self.state_dir = state_dir
        self.path = state_dir / "cv-custody-latch.json"

    def read(self) -> dict[str, Any] | None:
        doc = _read_bounded_json(self.path, max_bytes=4096)
        if doc is None:
            return None
        required = {"latched", "package_digest", "reason", "energized_slots", "failed_slots"}
        if set(doc) != required or not isinstance(doc["latched"], bool):
            raise ValueError("corrupted CV custody latch file")
        return doc

    def is_latched(self) -> bool:
        doc = self.read()
        return bool(doc and doc["latched"])

    def latch(
        self,
        *,
        package_digest: str,
        reason: str,
        energized_slots: Sequence[int],
        failed_slots: Sequence[int],
    ) -> None:
        if not SHA256_RE.fullmatch(package_digest):
            raise ValueError("invalid package digest for custody latch")
        _atomic_write_json(
            self.path,
            {
                "latched": True,
                "package_digest": package_digest,
                "reason": reason,
                "energized_slots": sorted(set(int(s) for s in energized_slots)),
                "failed_slots": sorted(set(int(s) for s in failed_slots)),
            },
        )

    def clear(self, *, package_digest: str) -> None:
        if not SHA256_RE.fullmatch(package_digest):
            raise ValueError("invalid package digest for latch clear")
        _atomic_write_json(
            self.path,
            {
                "latched": False,
                "package_digest": package_digest,
                "reason": "positive-shutdown-readback-confirmed",
                "energized_slots": [],
                "failed_slots": [],
            },
        )


def verify_positive_shutdown_readback(
    energized_slots: Sequence[int],
    samples: Sequence[RailReadbackSample],
    *,
    off_limit_mv: int = 100,
    min_tick: int = 0,
) -> tuple[bool, list[int], str]:
    """Require fresh, independent rail-monitor readback <= off_limit_mv on every slot."""
    if not isinstance(off_limit_mv, int) or off_limit_mv < 0:
        raise ValueError("off_limit_mv must be a non-negative integer")
    needed = sorted(set(int(s) for s in energized_slots))
    if not needed:
        return True, [], "no-energized-slots"
    by_slot: dict[int, RailReadbackSample] = {}
    for sample in samples:
        if sample.slot in by_slot:
            return False, needed, "duplicate-rail-sample"
        by_slot[sample.slot] = sample

    failed: list[int] = []
    reasons: list[str] = []
    for slot in needed:
        sample = by_slot.get(slot)
        if sample is None:
            failed.append(slot)
            reasons.append(f"slot-{slot}:missing-sample")
            continue
        if sample.source_boundary != "rail-monitor":
            failed.append(slot)
            reasons.append(f"slot-{slot}:non-independent-source:{sample.source_boundary}")
            continue
        if not sample.fresh or sample.sample_tick < min_tick:
            failed.append(slot)
            reasons.append(f"slot-{slot}:stale-readback")
            continue
        if sample.mv is None or not isinstance(sample.mv, int) or sample.mv < 0:
            failed.append(slot)
            reasons.append(f"slot-{slot}:sensor-timeout-or-invalid")
            continue
        if sample.mv > off_limit_mv:
            failed.append(slot)
            reasons.append(f"slot-{slot}:stuck-rail:{sample.mv}mV>{off_limit_mv}mV")
    if failed:
        return False, failed, ";".join(reasons)
    return True, [], "confirmed-off"


class LocalServiceSupervisor:
    """Concrete local/offline CV1835 service supervisor implementing custody,
    D68 saved-pool restart, cut-before-fan ordering, Home PWM-30 cap, and
    durable failed-cut custody latching.

    Hardware energization is NOT performed by this class unless explicitly
    supplied with an admitted `AdmissionDecision` (which remains fail-closed
    without physical bench evidence). Offline staging/management/restart/rollback
    rehearsals run cleanly against ordinary files in private 0700 directories.
    """

    def __init__(
        self,
        root: Path,
        *,
        off_limit_mv: int = 100,
        prior_service_bytes: bytes = b"vendor-prior-service",
        prior_config_bytes: bytes = b"vendor-prior-config",
    ):
        _require_private_dir(root)
        self.root = root
        self.state_dir = root / "state"
        self.versions_dir = root / "versions"
        self.session_data_dir = root / "session-data"
        self.runtime_dir = root / "runtime"
        for sub in (self.state_dir, self.versions_dir, self.session_data_dir, self.runtime_dir):
            if not sub.exists():
                sub.mkdir(mode=0o700)
            _require_private_dir(sub)

        self.off_limit_mv = off_limit_mv
        self.latch = CustodyLatch(self.state_dir)
        self.journal_path = self.state_dir / "cv-lifecycle.json"
        self.before_backup_dir = self.state_dir / "before-image"
        if not self.before_backup_dir.exists():
            self.before_backup_dir.mkdir(mode=0o700)

        self.selected_service_path = self.runtime_dir / "selected-service"
        self.active_config_path = self.runtime_dir / "active-config"
        if not self.selected_service_path.exists():
            _atomic_write_bytes(self.selected_service_path, prior_service_bytes, mode=0o600)
        if not self.active_config_path.exists():
            _atomic_write_bytes(self.active_config_path, prior_config_bytes, mode=0o600)

        self.events: list[str] = []
        self.dispatch_fenced: bool = False
        self.energized_slots: list[int] = []
        self.fan_pwm_percent: int = HOME_FAN_PWM_MAX
        self._next_readback_samples: list[RailReadbackSample] = []
        self._cut_tick: int = 1

    @contextlib.contextmanager
    def _locked(self):
        fd = os.open(self.state_dir / "supervisor.lock", os.O_NOFOLLOW | os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    @staticmethod
    def _pair_digest(service_bytes: bytes, config_bytes: bytes) -> str:
        return hashlib.sha256(
            hashlib.sha256(service_bytes).digest() + hashlib.sha256(config_bytes).digest()
        ).hexdigest()

    def set_rail_readback_samples(self, samples: Sequence[RailReadbackSample]) -> None:
        """Supply externally observed rail-monitor samples for the next cutoff check."""
        self._next_readback_samples = list(samples)

    def before_image(self) -> str:
        service_bytes = self.selected_service_path.read_bytes()
        config_bytes = self.active_config_path.read_bytes()
        digest = self._pair_digest(service_bytes, config_bytes)
        _atomic_write_bytes(self.before_backup_dir / f"{digest}.service", service_bytes, mode=0o600)
        _atomic_write_bytes(self.before_backup_dir / f"{digest}.config", config_bytes, mode=0o600)
        self.events.append("before-image-captured")
        return digest

    def stop_previous(self, before: str) -> None:
        if self.latch.is_latched():
            raise CustodyLatchError("custody latch active; cannot take new service custody")
        if self.restored_digest() != before:
            raise RuntimeError("prior deployment changed before exclusive stop")
        self.events.append("stop-previous")

    def stage(self, payload: Any, package_digest: str) -> None:
        if self.latch.is_latched():
            raise CustodyLatchError("custody latch active; staging refused")
        if not SHA256_RE.fullmatch(package_digest):
            raise ValueError("invalid package digest")
        if hasattr(payload, "stage"):
            payload.stage(self.versions_dir)
        _atomic_write_bytes(self.selected_service_path, package_digest.encode("ascii"), mode=0o600)
        self.events.append("stage")

    def seed_or_upgrade_pool(
        self,
        defaults: bytes,
        previous: UpgradePoolCandidate = UpgradePoolCandidate(PoolProvenance.EMPTY),
    ) -> tuple[str, SessionConfigState]:
        """D68 pool migration/seeding on first install or upgrade.

        - Preserves an already persisted session config (`session-config-exists`).
        - Honors valid attributed `OWNER` pool (`owner-pool-migrated`), unless it
          is blank or matches a known factory/sample placeholder (`configure-pool`).
        - Leaves `EMPTY`, `FACTORY`, and `SAMPLE` inactive (`configure-pool`).
        - Leaves `AMBIGUOUS` inactive and persists a confirmation prompt marker
          (`confirm-pool-in-setup`) until explicit operator confirmation.
        """
        config_path = self.session_data_dir / "dcentrald.toml"
        pending_path = self.session_data_dir / "pending-pool-confirmation.json"

        if os.path.lexists(config_path):
            info = config_path.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or (stat.S_IMODE(info.st_mode) & 0o077)
            ):
                raise ValueError("unexpected CV session configuration file permissions")
            return "session-config-exists", self.read_session_config()

        outcome = "configure-pool"
        rendered = render_session_config(defaults)

        if previous.provenance in (PoolProvenance.EMPTY, PoolProvenance.FACTORY, PoolProvenance.SAMPLE):
            outcome = "configure-pool"
            pending_path.unlink(missing_ok=True)
        elif previous.provenance == PoolProvenance.AMBIGUOUS:
            outcome = "confirm-pool-in-setup"
            _atomic_write_json(
                pending_path,
                {
                    "confirmation_required": True,
                    "url": previous.url,
                    "worker": previous.worker,
                },
            )
        elif previous.provenance == PoolProvenance.OWNER:
            if is_factory_or_sample_pool(previous.url, previous.worker):
                outcome = "configure-pool"
                pending_path.unlink(missing_ok=True)
            else:
                try:
                    rendered = render_session_config(defaults, previous.url, previous.worker)
                    outcome = "owner-pool-migrated"
                    pending_path.unlink(missing_ok=True)
                except ValueError:
                    outcome = "confirm-pool-in-setup"
                    _atomic_write_json(
                        pending_path,
                        {
                            "confirmation_required": True,
                            "url": previous.url,
                            "worker": previous.worker,
                        },
                    )
        else:
            raise ValueError(f"unrecognized pool provenance: {previous.provenance}")

        _atomic_write_bytes(config_path, rendered, mode=0o600)
        _atomic_write_bytes(self.active_config_path, rendered, mode=0o600)
        self.events.append(f"pool-seed:{outcome}")
        return outcome, self.read_session_config()

    def save_pool(self, defaults: bytes, url: str, worker: str) -> SessionConfigState:
        """Persist an operator-configured SV1 pool atomically across restarts."""
        if self.latch.is_latched():
            raise CustodyLatchError("custody latch active; cannot configure pool while fault is latched")
        rendered = render_session_config(defaults, url, worker)
        config_path = self.session_data_dir / "dcentrald.toml"
        pending_path = self.session_data_dir / "pending-pool-confirmation.json"
        _atomic_write_bytes(config_path, rendered, mode=0o600)
        _atomic_write_bytes(self.active_config_path, rendered, mode=0o600)
        pending_path.unlink(missing_ok=True)
        self.events.append("pool-saved")
        return self.read_session_config()

    def confirm_ambiguous_pool(self, defaults: bytes, *, approved: bool) -> SessionConfigState:
        """Resolve a D68 ambiguous-provenance pool prompt explicitly."""
        pending_path = self.session_data_dir / "pending-pool-confirmation.json"
        pending = _read_bounded_json(pending_path, max_bytes=4096)
        if not pending or not pending.get("confirmation_required"):
            raise ValueError("no ambiguous pool pending confirmation")
        if not approved:
            pending_path.unlink(missing_ok=True)
            self.events.append("ambiguous-pool-declined")
            return self.read_session_config()
        url = str(pending.get("url", ""))
        worker = str(pending.get("worker", ""))
        if is_factory_or_sample_pool(url, worker):
            raise ValueError("cannot activate blank or factory-template pool")
        state = self.save_pool(defaults, url, worker)
        self.events.append("ambiguous-pool-confirmed")
        return state

    def read_session_config(self) -> SessionConfigState:
        config_path = self.session_data_dir / "dcentrald.toml"
        parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
        pool = parsed.get("pool", {})
        url = str(pool.get("url", ""))
        worker = str(pool.get("worker", ""))
        protocol = str(pool.get("protocol", ""))
        mining_enabled = bool(parsed.get("mining", {}).get("enabled", False))
        autotuner_enabled = bool(parsed.get("autotuner", {}).get("enabled", False))
        fan_max_pwm = int(parsed.get("thermal", {}).get("fan_max_pwm", 0))

        pending = _read_bounded_json(self.session_data_dir / "pending-pool-confirmation.json", max_bytes=4096)
        confirmation_required = bool(pending and pending.get("confirmation_required"))
        pending_url = str(pending["url"]) if confirmation_required and "url" in pending else None
        pending_worker = str(pending["worker"]) if confirmation_required and "worker" in pending else None

        pool_valid = False
        if url and worker and not is_factory_or_sample_pool(url, worker):
            try:
                validate_sv1_pool_endpoint(url, worker)
                pool_valid = True
            except ValueError:
                pool_valid = False

        return SessionConfigState(
            pool_url=url,
            pool_worker=worker,
            protocol=protocol,
            mining_enabled=mining_enabled,
            autotuner_enabled=autotuner_enabled,
            fan_max_pwm=fan_max_pwm,
            mining_dispatch_ready=mining_enabled and pool_valid and not confirmation_required,
            confirmation_required=confirmation_required,
            pending_ambiguous_url=pending_url,
            pending_ambiguous_worker=pending_worker,
        )

    def activate(
        self,
        package_digest: str,
        *,
        energize_slots: Sequence[int] = (),
        admission: AdmissionDecision | None = None,
    ) -> None:
        if self.latch.is_latched():
            raise CustodyLatchError("custody latch active; activation refused until positive cutoff")
        if self.dispatch_fenced:
            raise CustodyLatchError("dispatch fenced; activation refused")
        if energize_slots:
            if admission is None or not admission.energize_allowed:
                raise HardwareAdmissionError(
                    "fail-closed: cannot energize CV1835 hashboards without admitted hardware evidence"
                )
            self.energized_slots = sorted(set(int(s) for s in energize_slots))
        self.events.append("activate")

    def restart_service(
        self,
        package_digest: str,
        *,
        admission: AdmissionDecision | None = None,
    ) -> SessionConfigState:
        """Restart the installed CV service while preserving saved pool config.

        Refuses restart if a failed-cut custody latch is active. Reloads the
        saved `dcentrald.toml` from `session-data/` without overwriting it.
        """
        with self._locked():
            if self.latch.is_latched():
                raise CustodyLatchError("custody latch active; supervisor restart refused")
            if self.running_digest() != package_digest:
                raise RuntimeError("running deployment digest mismatch on restart")
            state = self.read_session_config()
            if state.mining_dispatch_ready and admission is not None and not admission.energize_allowed:
                # Management service restarts cleanly; hardware energization remains
                # honestly gated behind AdmissionDecision.energize_allowed.
                self.events.append("restart-management-only-hw-gated")
            else:
                self.events.append("restart-preserved-session-config")
            return state

    def running_digest(self) -> str:
        return self.selected_service_path.read_text(encoding="ascii").strip()

    def set_home_fan_pwm(self, percent: int) -> None:
        """Enforce Home PWM-30 cap and cut-before-fan ordering during faults."""
        if not isinstance(percent, int) or not (0 <= percent <= HOME_FAN_PWM_MAX):
            raise ValueError(f"Home fan PWM must be within 0..={HOME_FAN_PWM_MAX}, got {percent!r}")
        if self.latch.is_latched() or self.energized_slots:
            if self.dispatch_fenced and self.energized_slots:
                raise CustodyLatchError("cut-before-fan violated: rails still unconfirmed off")
        self.fan_pwm_percent = percent
        self.events.append(f"fan-pwm:{percent}")

    def fence_and_confirm_off(self, package_digest: str) -> bool:
        """Fence work dispatch and require positive independent shutdown readback.

        If energized slots do not all report fresh independent rail-monitor
        readback <= off_limit_mv, latch durable quarantine and return False.
        """
        self.dispatch_fenced = True
        self.events.append("fence")
        if not self.energized_slots and not self.latch.is_latched():
            self.events.append("off-readback")
            return True

        target_slots = list(self.energized_slots)
        if not target_slots and self.latch.is_latched():
            latched_doc = self.latch.read() or {}
            target_slots = list(latched_doc.get("energized_slots", []))

        self.events.append("cut")
        confirmed, failed_slots, detail = verify_positive_shutdown_readback(
            target_slots,
            self._next_readback_samples,
            off_limit_mv=self.off_limit_mv,
            min_tick=self._cut_tick,
        )
        self._cut_tick += 1
        if not confirmed:
            self.latch.latch(
                package_digest=package_digest,
                reason=detail,
                energized_slots=target_slots,
                failed_slots=failed_slots,
            )
            self.events.append("custody-latched")
            return False

        self.energized_slots = []
        if self.latch.is_latched():
            self.latch.clear(package_digest=package_digest)
            self.events.append("custody-latch-cleared")
        self.events.append("off-readback")
        return True

    def restore(self, before: str) -> None:
        if self.latch.is_latched() or self.energized_slots:
            raise CustodyLatchError("cannot restore prior service without confirmed rail-off readback")
        if not self.dispatch_fenced:
            raise CustodyLatchError("dispatch must be fenced before restoring prior service")
        service_backup = self.before_backup_dir / f"{before}.service"
        config_backup = self.before_backup_dir / f"{before}.config"
        if not service_backup.is_file() or not config_backup.is_file():
            raise FileNotFoundError("missing saved before-image backup")
        _atomic_write_bytes(self.selected_service_path, service_backup.read_bytes(), mode=0o600)
        _atomic_write_bytes(self.active_config_path, config_backup.read_bytes(), mode=0o600)
        self.events.append("restore")

    def restored_digest(self) -> str:
        return self._pair_digest(
            self.selected_service_path.read_bytes(),
            self.active_config_path.read_bytes(),
        )

    def release(self, before: str) -> None:
        if self.latch.is_latched() or self.energized_slots:
            raise CustodyLatchError("custody latch active; cannot release custody back to prior service")
        if self.restored_digest() != before:
            raise RuntimeError("restored deployment digest mismatch; custody retained")
        self.events.append("release")
