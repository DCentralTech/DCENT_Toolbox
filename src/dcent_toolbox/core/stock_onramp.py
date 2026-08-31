# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent install --from-stock`` — stock-firmware on-ramp pipeline (S1-S6, S3).

Implements the first production tranche of the STOCK ONRAMP BLUEPRINT
(internal development notes):

* **S1 discover** — operator-invoked candidate discovery over the three stock
  surfaces (cgminer API :4028, stock web :80, SSH :22) behind an injected
  port prober so unit tests never open real sockets.
* **S2 fingerprint** — ``(os_type, board_family, stock FR label)`` against a
  strict cpuinfo-marker allowlist; unknown marker/label ⇒ the
  ``unknown_stock_refused`` blocker (never a heuristic promotion).
* **S3 authorize gate** — the pipeline ALWAYS renders a plan first; the C4
  persistent-write contact class requires a separate explicit authorization
  token that is absent from every default path.
* **S4 quiesce** — sleep-mode request builder + verified-stop state machine
  (N consecutive zero-hashrate polls; hashrate not verified stopped ⇒ no
  flash, reported ``not_confirmed``).
* **S6 credentials-first branch** — class A (operator credentials, no unlock
  needed at all) and class B (known-defaults, D-Central-owned units with an
  explicit ownership attestation only). Class C (recovery enabler) is OUT OF
  SCOPE BY DESIGN: a documented refusal stub that signs/posts nothing and
  points at the UART/SD physical lanes.

Everything is host-testable behind the :class:`StockTransport` abstraction;
the live adapter (:class:`LiveStockTransport`) is the only module that can
open a socket and is constructed exclusively by the operator-gated CLI
execute path. S5 inventory/backup-manifest custody lives in
:mod:`dcent_toolbox.core.stock_onramp_backup` (revert-custody design §2);
S7 upload/write handoff is deferred to the artifacts lane behind the C4
token (see :data:`NAND_WRITE_DEFERRED_STATE`); S8 post-install verification
is deferred to the live-proof lane.

Vocabulary: this module uses the toolbox proof ladder
(``dry_run_ready``/``confirmation_required``/``not_started``/``not_confirmed``)
and the preflight ``Severity`` vocabulary. Operator-facing strings use the
unlock/enabler vocabulary per the 2026-08-25 terminology rule.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol, runtime_checkable

from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.core.evidence_gap import EVIDENCE_GAP_TARGETS
from dcent_toolbox.core.miner import FirmwareType
from dcent_toolbox.core.preflight import PreflightCheck, Severity

# ---------------------------------------------------------------------------
# Contact classes + proof vocabulary (blueprint §1)
# ---------------------------------------------------------------------------

CONTACT_C0_LOCAL_ONLY = "C0_local_only"
CONTACT_C1_READ_PROBE = "C1_read_probe"
CONTACT_C2_CONFIG_WRITE = "C2_config_write"
CONTACT_C3_FILE_STAGING = "C3_file_staging"
CONTACT_C4_PERSISTENT_WRITE = "C4_persistent_storage_write"

#: Blueprint §1 S3 + campaign contact policy: a NAND write is NEVER covered
#: by the run's ``--yes``; it requires this separate explicit authorization
#: token in the plan object, unrepresented in any default path.
NAND_WRITE_REQUIRES_SEPARATE_AUTHORIZATION = True

STATE_DRY_RUN_READY = "dry_run_ready"
STATE_CONFIRMATION_REQUIRED = "confirmation_required"
STATE_NOT_STARTED = "not_started"
STATE_NOT_CONFIRMED = "not_confirmed"
STATE_BLOCKED = "blocked"
STATE_UNKNOWN_STOCK_REFUSED = "unknown_stock_refused"
STATE_NAND_WRITE_DEFERRED = "nand_write_deferred_to_artifacts_lane"
STATE_RECOVERY_ENABLER_REFUSED = "recovery_enabler_refused_uart_sd_lanes"
STATE_OWNERSHIP_ATTESTATION_REQUIRED = "ownership_attestation_required"
STATE_EVIDENCE_GAP_CONFIRMATION_REQUIRED = "confirmation_required"

#: Blueprint §5 #6 — S7/S9 write states stay honest; nothing here claims a
#: verified write (the writer itself is the artifacts lane's).
NAND_WRITE_DEFERRED_STATE = STATE_NAND_WRITE_DEFERRED

# Design constants — the three stock surfaces (blueprint S1; our own
# re-derivation, not a copied port set).
STOCK_CGMINER_API_PORT = 4028
STOCK_WEB_PORT = 80
STOCK_SSH_PORT = 22
STOCK_SURFACES: tuple[tuple[str, int], ...] = (
    ("cgminer_api", STOCK_CGMINER_API_PORT),
    ("stock_web", STOCK_WEB_PORT),
    ("ssh", STOCK_SSH_PORT),
)

UNKNOWN_STOCK_REFUSED = "unknown_stock_refused"

# ---------------------------------------------------------------------------
# S2 — board-marker allowlist (single source; mirrors the blueprint list)
# ---------------------------------------------------------------------------

#: Ordered (marker substring, board_family) pairs matched case-insensitively
#: against the SSH ``/proc/cpuinfo`` board marker. Longest/most-specific
#: markers first so ``Teckvia-Xilinx`` wins over bare ``Xilinx``. Anything
#: that matches none of these ⇒ ``unknown_stock_refused``.
CPUINFO_BOARD_MARKER_ALLOWLIST: tuple[tuple[str, str], ...] = (
    ("teckvia-xilinx", "tvxilinx"),
    ("amlogic", "amlogic"),
    ("cvitek", "cv1835"),
    ("beagleboard", "am3-bb"),
    ("xilinx", "am2"),
)

#: Board families that currently have NO admitted from-stock artifact route.
#: They fingerprint fine but get an evidence-gap signpost, never a generic
#: writer (blueprint S2 fail-closed; BM1370 cross-flash lesson).
FROM_STOCK_BOARD_FAMILIES_BLOCKED: frozenset[str] = frozenset(
    {"cv1835", "tvxilinx"}
)

#: Xilinx marker refinement: S9/T9-class models map to the ``am1`` family,
#: everything else stays ``am2`` (blueprint §6 leaves am1/am2 mapping partly
#: open — model-based refine is the conservative default).
_AM1_MODEL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bS9\b", re.IGNORECASE),
    re.compile(r"\bS9i\b", re.IGNORECASE),
    re.compile(r"\bS9j\b", re.IGNORECASE),
    re.compile(r"\bT9\b", re.IGNORECASE),
)

#: Stock web ``FR`` firmware label (blueprint S2 step 2). Labels look like
#: ``FR-3.1.0`` / ``fr302`` / ``FR 1.2``; an unparseable or absent label on
#: a reachable web surface is a refusal, never a guess.
_STOCK_LABEL_RE = re.compile(r"fr[\s-]*v?(\d+(?:\.\d+)*)", re.IGNORECASE)


def parse_stock_label(raw: str | None) -> str | None:
    """Extract the stock ``FR-x.y`` firmware label from a web reply field.

    Returns the normalized label (``FR<x.y>``) or ``None`` when unparseable.
    Fail-closed: garbage never becomes a plausible label.
    """
    if not isinstance(raw, str) or not raw.strip():
        return None
    match = _STOCK_LABEL_RE.search(raw)
    if match is None:
        return None
    return f"FR{match.group(1)}"


def classify_board_marker(cpuinfo_text: str | None) -> str | None:
    """Map a ``/proc/cpuinfo`` board marker onto a DCENT board family.

    Unknown marker ⇒ ``None`` (the caller must refuse with
    ``unknown_stock_refused``). Never promotes garbage.
    """
    if not isinstance(cpuinfo_text, str) or not cpuinfo_text.strip():
        return None
    lowered = cpuinfo_text.lower()
    for marker, family in CPUINFO_BOARD_MARKER_ALLOWLIST:
        if marker in lowered:
            return family
    return None


def _refine_xilinx_family(family: str, model: str | None) -> str:
    if family != "am2" or not model:
        return family
    if any(pattern.search(model) for pattern in _AM1_MODEL_PATTERNS):
        return "am1"
    return family


# ---------------------------------------------------------------------------
# Transport abstraction (S1/S2/S4/S5/S6 all speak to this; tests inject fakes)
# ---------------------------------------------------------------------------


@runtime_checkable
class StockTransport(Protocol):
    """Read/write surface of a stock Bitmain miner.

    Implementations: :class:`LiveStockTransport` (operator-gated, real
    sockets) and the test-suite fakes. Fakes additionally carry ``host`` /
    ``target`` attributes the pipeline reads via ``getattr`` so the
    protocol surface stays behavioural. Secrets never appear in
    ``__repr__`` or any receipt this module emits.
    """

    def probe_surfaces(self) -> set[str]:
        """Return the reachable stock surface names (subset of S1 ports)."""
        ...

    def cgminer_summary(self) -> dict[str, Any] | None:
        """``:4028/summary`` reply as a dict, or ``None`` when unreachable."""
        ...

    def web_system_info(self) -> dict[str, Any] | None:
        """HTTP-Digest ``get_system_info.cgi`` reply, or ``None``."""
        ...

    def ssh_command(self, command: str, timeout: float = 10.0) -> str | None:
        """Run one authenticated SSH command; stdout or ``None``."""
        ...

    def ssh_host_key_fingerprint(self) -> str | None:
        """Pinned host-key fingerprint (recorded on first authenticated use)."""
        ...

    def apply_sleep_mode(self, request: SleepModeRequest) -> bool:
        """C2 write: push the rendered sleep request; True when accepted."""
        ...

    def ssh_login(self, user: str, password: str) -> bool:
        """Credential-class probe: does this pair authenticate? (no echo)."""
        ...


@dataclass(frozen=True)
class TargetSpec:
    """Operator-supplied target description (credentials redacted everywhere)."""

    host: str
    ssh_user: str | None = None
    ssh_password: str | None = None
    web_user: str | None = None
    web_password: str | None = None

    def redacted(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "ssh_user": self.ssh_user,
            "ssh_creds_ref": "operator-supplied" if self.ssh_password else None,
            "web_user": self.web_user,
            "web_creds_ref": "operator-supplied" if self.web_password else None,
        }

    @property
    def is_evidence_gap_target(self) -> bool:
        """`lab unit`-class targets keep their per-action rule (single source)."""
        return self.host in EVIDENCE_GAP_TARGETS


TransportFactory = Callable[[TargetSpec], StockTransport]


class LiveStockTransport:
    """Production transport over the existing toolbox async transports.

    Constructed ONLY by the operator-gated CLI execute path (``--yes``);
    every unit test uses fakes. Bridges the async transports with one
    ``asyncio.run`` per call, matching the install.py sync-edge pattern.
    """

    def __init__(self, target: TargetSpec) -> None:
        import asyncio

        self.target = target
        self.host = target.host
        self._asyncio = asyncio
        self._host_key_fp: str | None = None

    def _run(self, coro):
        return self._asyncio.run(coro)

    def ssh_login(self, user: str, password: str) -> bool:
        from dcent_toolbox.transport.ssh import ssh_command

        output = self._run(
            ssh_command(self.host, user, password, "id", timeout=10.0)
        )
        return output is not None and "uid=" in output

    def apply_sleep_mode(self, request: SleepModeRequest) -> bool:
        """C2 quiesce write over the stock web surface (HTTP-Digest POST)."""
        return bool(self._run(self._apply_sleep_mode_async(request)))

    async def _apply_sleep_mode_async(self, request: SleepModeRequest) -> bool:
        import httpx

        user = self.target.web_user or "root"
        password = self.target.web_password or "root"
        url = f"http://{self.host}{request.endpoint}"
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                reply = await client.post(
                    url, data=request.fields, auth=(user, password)
                )
                return reply.status_code == 200
        except httpx.HTTPError:
            return False

    def probe_surfaces(self) -> set[str]:
        from dcent_toolbox.utils.network import check_port_sync

        surfaces: set[str] = set()
        for name, port in STOCK_SURFACES:
            if check_port_sync(self._target.host, port, timeout=1.0):
                surfaces.add(name)
        return surfaces

    def cgminer_summary(self) -> dict[str, Any] | None:
        from dcent_toolbox.transport.cgminer_api import get_summary

        return self._run(get_summary(self._target.host, timeout=5.0))

    def web_system_info(self) -> dict[str, Any] | None:
        # Stock Bitmain web is HTTP-Digest; the realm fact (`antMiner2`) is a
        # stock-interface detection cue, not a third-party dependency.
        return self._run(self._web_system_info_async())

    async def _web_system_info_async(self) -> dict[str, Any] | None:
        import httpx

        user = self._target.web_user or "root"
        password = self._target.web_password or "root"
        url = f"http://{self._target.host}/cgi-bin/get_system_info.cgi"
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                reply = await client.get(url, auth=(user, password))
                if reply.status_code != 200:
                    return None
                return reply.json()
        except (httpx.HTTPError, ValueError):
            return None

    def ssh_command(self, command: str, timeout: float = 10.0) -> str | None:
        from dcent_toolbox.transport.ssh import ssh_command

        user = self._target.ssh_user or "root"
        password = self._target.ssh_password or ""
        return self._run(
            ssh_command(self._target.host, user, password, command, timeout=timeout)
        )

    def ssh_host_key_fingerprint(self) -> str | None:
        if self._host_key_fp is None:
            output = self.ssh_command("true")
            if output is None:
                return None
            # The 3-layer transport pins known-hosts itself; the fingerprint
            # recorded here is the toolbox known-hosts line for this host.
            from dcent_toolbox.transport.ssh import toolbox_known_hosts_path

            known_hosts = toolbox_known_hosts_path()
            if known_hosts.exists():
                for line in known_hosts.read_text(encoding="utf-8").splitlines():
                    if line.startswith(self._target.host) and " ssh-" in line:
                        self._host_key_fp = hashlib.sha256(
                            line.encode("utf-8")
                        ).hexdigest()
                        break
        return self._host_key_fp


# ---------------------------------------------------------------------------
# S1 — Discover (operator-invoked only; never auto-chains)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DiscoveredHost:
    host: str
    surfaces: frozenset[str]

    @property
    def reachable_services(self) -> dict[str, int]:
        return {
            name: port
            for name, port in STOCK_SURFACES
            if name in self.surfaces
        }


PortProber = Callable[[str, int], bool]


def discover_stock_candidates(
    hosts: list[str],
    port_prober: PortProber,
    *,
    timeout_s: float = 1.0,
) -> list[DiscoveredHost]:
    """S1 — probe the three stock surfaces on each candidate host.

    ``port_prober(host, port) -> bool`` is injected so unit tests never open
    a socket (production passes :func:`dcent_toolbox.utils.network.check_port_sync`
    wrapped for timeout). Empty results are valid; discovery never implies
    installability and never chains into fingerprint or install.
    """
    results: list[DiscoveredHost] = []
    for host in hosts:
        surfaces = {
            name
            for name, port in STOCK_SURFACES
            if port_prober(host, port)
        }
        results.append(DiscoveredHost(host=host, surfaces=frozenset(surfaces)))
    return results


def make_live_port_prober(timeout_s: float = 1.0) -> PortProber:
    """Production port prober over the existing network utility."""
    from dcent_toolbox.utils.network import check_port_sync

    def _probe(host: str, port: int) -> bool:
        return check_port_sync(host, port, timeout=timeout_s)

    return _probe


# ---------------------------------------------------------------------------
# S2 — Fingerprint
# ---------------------------------------------------------------------------


@dataclass
class StockFingerprint:
    """S2 output (blueprint ``FingerprintRecord``)."""

    host: str = ""
    os_type: str = "unknown"
    board_family: str = "unknown"
    board_target: str = "unknown"
    stock_label: str = ""
    model: str = ""
    host_key_fp: str = ""
    surfaces: frozenset[str] = frozenset()
    installable: bool = False
    signpost: str = ""
    findings: list[PreflightCheck] = field(default_factory=list)

    @property
    def refused(self) -> bool:
        return any(
            check.severity is Severity.BLOCKER
            and check.label == UNKNOWN_STOCK_REFUSED
            for check in self.findings
        )

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "os_type": self.os_type,
            "board_family": self.board_family,
            "board_target": self.board_target,
            "stock_label": self.stock_label,
            "model": self.model,
            "host_key_fp": self.host_key_fp,
            "surfaces_seen": sorted(self.surfaces),
            "installable": self.installable,
            "signpost": self.signpost,
            "refused": self.refused,
            "findings": [
                {"severity": c.severity.value, "label": c.label, "detail": c.detail}
                for c in self.findings
            ],
        }


def _os_type_from_summary(summary: dict[str, Any] | None) -> str:
    if not isinstance(summary, dict):
        return "unknown"
    status = summary.get("STATUS") or summary.get("status")
    if isinstance(status, list) and status:
        status = status[0]
    if isinstance(status, dict) and str(
        status.get("Status", "")
    ).upper() in ("S", "ALIVE", "OK"):
        return "stock"
    if isinstance(summary, dict) and summary:
        return "stock"
    return "unknown"


def fingerprint_stock_host(
    host: str,
    transport: StockTransport,
) -> StockFingerprint:
    """S2 — read-only fingerprint of one candidate host.

    Order (blueprint S2): cgminer :4028 → stock web FR label → SSH cpuinfo
    marker → host-key pin. Unknown board marker OR unparseable/absent stock
    label on a reachable web surface ⇒ BLOCKER ``unknown_stock_refused``.
    """
    fp = StockFingerprint(host=host)
    surfaces = transport.probe_surfaces()
    fp.surfaces = frozenset(surfaces)

    summary = transport.cgminer_summary() if "cgminer_api" in surfaces else None
    fp.os_type = _os_type_from_summary(summary)

    label: str | None = None
    if "stock_web" in surfaces:
        info = transport.web_system_info()
        raw_label = None
        if isinstance(info, dict):
            raw_label = info.get("system_filesystem_version")
        label = parse_stock_label(raw_label)
        if label is None:
            fp.findings.append(
                PreflightCheck(
                    Severity.BLOCKER,
                    UNKNOWN_STOCK_REFUSED,
                    "stock web surface reachable but the FR firmware label is "
                    "unparseable; refusing to classify the unit",
                )
            )
    else:
        fp.findings.append(
            PreflightCheck(
                Severity.BLOCKER,
                UNKNOWN_STOCK_REFUSED,
                "stock web surface unreachable; the FR firmware label cannot "
                "be read; refusing to classify the unit",
            )
        )
    fp.stock_label = label or ""

    marker_family: str | None = None
    if "ssh" in surfaces:
        cpuinfo = transport.ssh_command("cat /proc/cpuinfo")
        model = transport.ssh_command(
            "cat /config/CONF_MINER_TYPE 2>/dev/null || true"
        )
        fp.model = (model or "").strip()
        marker_family = classify_board_marker(cpuinfo)
        if marker_family is None:
            fp.findings.append(
                PreflightCheck(
                    Severity.BLOCKER,
                    UNKNOWN_STOCK_REFUSED,
                    "SSH cpuinfo board marker is not on the from-stock "
                    "allowlist; refusing to classify the unit",
                )
            )
        fp.host_key_fp = transport.ssh_host_key_fingerprint() or ""
    else:
        fp.findings.append(
            PreflightCheck(
                Severity.BLOCKER,
                UNKNOWN_STOCK_REFUSED,
                "SSH surface unreachable; the board marker cannot be read; "
                "refusing to classify the unit",
            )
        )

    if fp.refused:
        fp.board_family = "unknown"
        fp.board_target = "unknown"
        fp.installable = False
        fp.signpost = "unknown stock — refused; no route is attempted"
        return fp

    assert marker_family is not None
    family = _refine_xilinx_family(marker_family, fp.model)
    fp.board_family = family
    fp.board_target = f"{family}-stock"
    if family in FROM_STOCK_BOARD_FAMILIES_BLOCKED:
        fp.installable = False
        fp.signpost = (
            f"board family {family} has no admitted from-stock artifact route "
            "yet (evidence-gap); a generic writer is never attempted"
        )
        fp.findings.append(
            PreflightCheck(
                Severity.WARNING,
                "family_route_evidence_gap",
                fp.signpost,
            )
        )
    else:
        fp.installable = True
        fp.signpost = f"from-stock route available for family {family}"
    return fp


# ---------------------------------------------------------------------------
# S4 — Quiesce (pure logic; verified stop before any flash)
# ---------------------------------------------------------------------------

#: Verified-stop design: N consecutive polls with hashrate observed at zero.
QUIESCE_ZERO_HASHRATE_POLLS_REQUIRED = 3

#: Bounded retries — the gate blocks C3/C4 instead of retrying forever.
QUIESCE_MAX_POLLS = 12

#: Stock-Bitmain sleep surface re-derived from the stock web configuration
#: CGI (`set_miner_conf`-class). Values are stock-interface facts.
SLEEP_MODE_ENDPOINT = "/cgi-bin/set_miner_conf.cgi"
SLEEP_MODE_FIELD = "bitmain-work-mode"
SLEEP_MODE_VALUE_SLEEP = "1"
SLEEP_MODE_VALUE_NORMAL = "0"


@dataclass(frozen=True)
class SleepModeRequest:
    """S4 sleep-mode request (rendered, not executed, until C2 is granted)."""

    endpoint: str = SLEEP_MODE_ENDPOINT
    fields: dict[str, str] = field(default_factory=dict)
    mode: str = "sleep"

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "fields": dict(self.fields),
            "mode": self.mode,
        }


def build_sleep_mode_request(pools_snapshot: dict[str, Any] | None) -> SleepModeRequest:
    """Build the sleep request; the pools snapshot MUST be taken first.

    Blueprint S4: pools are snapshotted read-only BEFORE any write (losing
    pools is the most expensive recoverable mistake). The builder refuses
    (raises) when handed ``None`` so the ordering is structural, not
    conventional.
    """
    if not isinstance(pools_snapshot, dict):
        raise ValueError(
            "pools snapshot must be captured read-only before quiesce; "
            "refusing to build a sleep request without it"
        )
    return SleepModeRequest(
        endpoint=SLEEP_MODE_ENDPOINT,
        fields={SLEEP_MODE_FIELD: SLEEP_MODE_VALUE_SLEEP},
        mode="sleep",
    )


@dataclass(frozen=True)
class QuiesceReceipt:
    pools_snapshot: dict[str, Any]
    sleep_confirmed: bool
    hashrate_zero_polls: int
    state: str  # sleep_confirmed | not_confirmed
    reboot_used: bool = False
    note: str = ""

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "pools_snapshot": self.pools_snapshot,
            "sleep_confirmed": self.sleep_confirmed,
            "hashrate_zero_polls": self.hashrate_zero_polls,
            "state": self.state,
            "reboot_used": self.reboot_used,
            "note": self.note,
        }


def hashrate_is_zero(summary: dict[str, Any] | None) -> bool | None:
    """True/False when the hashrate is observable, ``None`` when not.

    A missing/unreachable summary is an unknown, never "zero" — fail closed.
    """
    if not isinstance(summary, dict):
        return None
    summary_row = summary.get("SUMMARY")
    if isinstance(summary_row, list) and summary_row:
        row = summary_row[0]
    elif isinstance(summary_row, dict):
        row = summary_row
    else:
        row = summary
    for key in ("MHS av", "MHS 5s", "GHS av", "GHS 5s"):
        value = row.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value) == 0.0
    text = row.get("MHS av")
    if isinstance(text, str):
        try:
            return float(text) == 0.0
        except ValueError:
            return None
    return None


def evaluate_verified_stop(
    polls: list[dict[str, Any] | None],
    *,
    required: int = QUIESCE_ZERO_HASHRATE_POLLS_REQUIRED,
) -> tuple[bool, int]:
    """Pure verified-stop evaluation.

    Returns ``(sleep_confirmed, consecutive_zero_polls)``. Confirmation
    requires ``required`` consecutive OBSERVED zero-hashrate polls; any
    non-zero observation or any unreachable poll (``None``) breaks the
    streak without confirming.
    """
    streak = 0
    for poll in polls:
        observed = hashrate_is_zero(poll)
        if observed is True:
            streak += 1
        else:
            streak = 0
    return streak >= required, streak


def run_quiesce(
    transport: StockTransport,
    *,
    pools_snapshot: dict[str, Any],
    max_polls: int = QUIESCE_MAX_POLLS,
) -> QuiesceReceipt:
    """S4 execution against a transport: send sleep, verify hashrate stopped.

    The reboot fallback is NEVER automatic — the receipt only names it as an
    operator-authorized option (blueprint S4).
    """
    request = build_sleep_mode_request(pools_snapshot)
    applied = bool(transport.apply_sleep_mode(request))
    if not applied:
        return QuiesceReceipt(
            pools_snapshot=pools_snapshot,
            sleep_confirmed=False,
            hashrate_zero_polls=0,
            state=STATE_NOT_CONFIRMED,
            note="sleep-mode configuration write was not accepted",
        )
    polls: list[dict[str, Any] | None] = []
    for _ in range(max_polls):
        polls.append(transport.cgminer_summary())
        confirmed, streak = evaluate_verified_stop(polls)
        if confirmed:
            return QuiesceReceipt(
                pools_snapshot=pools_snapshot,
                sleep_confirmed=True,
                hashrate_zero_polls=streak,
                state="sleep_confirmed",
                note="hashrate verified stopped by consecutive zero polls",
            )
    _, streak = evaluate_verified_stop(polls)
    return QuiesceReceipt(
        pools_snapshot=pools_snapshot,
        sleep_confirmed=False,
        hashrate_zero_polls=streak,
        state=STATE_NOT_CONFIRMED,
        note=(
            "hashrate not verified stopped; flash is blocked. A reboot "
            "fallback exists but is operator-authorized only and is never "
            "run automatically."
        ),
    )


# ---------------------------------------------------------------------------
# S6 — Unlock-or-credentials branch (A first; B owned-units-only; C refused)
# ---------------------------------------------------------------------------

CREDENTIAL_CLASS_A_OPERATOR = "A_operator_credentials"
CREDENTIAL_CLASS_B_KNOWN_DEFAULTS = "B_known_defaults"
CREDENTIAL_CLASS_C_RECOVERY_ENABLER = "C_recovery_enabler"

#: Recorded interoperability intelligence (FINDINGS C-1): the byte-proven
#: stock-web default credential observed in the RigRunner binary. In this
#: toolbox it is exactly ONE candidate inside the restricted class B cycle
#: — never an invisible tool default (class A is the default path).
OBSERVED_STOCK_WEB_DEFAULT_CANDIDATE = ("root", "letmein")


@dataclass
class AuthContext:
    credential_class: str
    privileges: str
    host_key_fp: str = ""
    attempted_classes: list[str] = field(default_factory=list)
    enabler_receipt: str = ""

    def to_json_dict(self) -> dict[str, Any]:
        # Never echoes secrets: only class labels + privilege descriptions.
        return {
            "credential_class": self.credential_class,
            "privileges": self.privileges,
            "host_key_fp": self.host_key_fp,
            "attempted_classes": list(self.attempted_classes),
            "enabler_receipt": self.enabler_receipt,
        }


@dataclass(frozen=True)
class BranchDecision:
    auth: AuthContext | None
    state: str
    detail: str

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "auth": self.auth.to_json_dict() if self.auth else None,
            "state": self.state,
            "detail": self.detail,
        }


def resolve_class_a_operator_credentials(
    target: TargetSpec, transport: StockTransport
) -> BranchDecision:
    """Class A — operator credentials. No unlock of any kind is needed."""
    attempted = [CREDENTIAL_CLASS_A_OPERATOR]
    if target.ssh_user and target.ssh_password:
        output = transport.ssh_command("id")
        if output is not None and ("uid=" in output):
            return BranchDecision(
                AuthContext(
                    credential_class=CREDENTIAL_CLASS_A_OPERATOR,
                    privileges="authenticated SSH session (operator credentials)",
                    host_key_fp=transport.ssh_host_key_fingerprint() or "",
                    attempted_classes=attempted,
                ),
                "authenticated",
                "operator credentials accepted; no unlock needed",
            )
        return BranchDecision(
            None,
            STATE_BLOCKED,
            "operator credentials were rejected by the unit",
        )
    return BranchDecision(
        None,
        STATE_CONFIRMATION_REQUIRED,
        "class A requires operator credentials (SSH or web) supplied per unit",
    )


def known_default_candidates() -> list[tuple[str, str]]:
    """Class B cycle: the stock-Bitmain defaults + the observed web default.

    Uses the existing :func:`core.credentials.get_credentials` discipline
    (ordered, de-duplicated) with the RigRunner-observed ``letmein`` web
    default appended as ONE candidate (FINDINGS C-1) — never a silent
    tool-wide default.
    """
    cycle = list(get_credentials(FirmwareType.STOCK_BITMAIN))
    candidate = OBSERVED_STOCK_WEB_DEFAULT_CANDIDATE
    if candidate not in cycle:
        cycle.append(candidate)
    return cycle


def resolve_class_b_known_defaults(
    target: TargetSpec,
    transport: StockTransport,
    *,
    owned_unit_attestation: bool,
) -> BranchDecision:
    """Class B — known-defaults, D-Central-owned units + attestation only."""
    if not owned_unit_attestation:
        return BranchDecision(
            None,
            STATE_OWNERSHIP_ATTESTATION_REQUIRED,
            "known-default credential attempts require --owned-unit "
            "(unit is D-Central-owned/controlled and the operator authorizes "
            "default-credential use)",
        )
    attempted = [CREDENTIAL_CLASS_B_KNOWN_DEFAULTS]
    for user, password in known_default_candidates():
        # Credential cycling drives the injected transport's login probe so
        # fakes stay deterministic; the live adapter replays each candidate
        # against the real SSH surface. Lockout backoff is the transport's.
        if transport.ssh_login(user, password):
            return BranchDecision(
                AuthContext(
                    credential_class=CREDENTIAL_CLASS_B_KNOWN_DEFAULTS,
                    privileges="authenticated SSH session (known default)",
                    host_key_fp=transport.ssh_host_key_fingerprint() or "",
                    attempted_classes=attempted,
                ),
                "authenticated",
                "known-default credential accepted on an owned unit",
            )
    return BranchDecision(
        None,
        STATE_BLOCKED,
        "known-default credential cycle exhausted; class C is NOT attempted "
        "automatically (it requires its own authorization)",
    )


def refuse_class_c_recovery_enabler(stock_label: str) -> BranchDecision:
    """Class C — recovery enabler: documented refusal stub, BY DESIGN.

    Out of scope for this tranche: no unlock-class recovery enabler is
    implemented, none is invoked, and this stub signs or posts nothing to
    any lane. Lost-credential D-Central-owned units are signed to the
    UART/SD physical lanes, fail-closed on unmapped labels.
    """
    label_note = (
        f"stock label {stock_label!r}"
        if stock_label
        else "unmapped stock label"
    )
    return BranchDecision(
        None,
        STATE_RECOVERY_ENABLER_REFUSED,
        (
            "recovery-enabler class is not implemented by design; "
            f"{label_note}; use the UART/SD physical lanes for "
            "lost-credential owned units"
        ),
    )


def resolve_authentication(
    target: TargetSpec,
    transport: StockTransport,
    *,
    credential_class: str,
    owned_unit_attestation: bool,
) -> BranchDecision:
    """Ordered S6 branch — the first class that succeeds wins.

    Class C is refused unconditionally here (see
    :func:`refuse_class_c_recovery_enabler`).
    """
    if credential_class == CREDENTIAL_CLASS_A_OPERATOR:
        return resolve_class_a_operator_credentials(target, transport)
    if credential_class == CREDENTIAL_CLASS_B_KNOWN_DEFAULTS:
        return resolve_class_b_known_defaults(
            target, transport, owned_unit_attestation=owned_unit_attestation
        )
    if credential_class == CREDENTIAL_CLASS_C_RECOVERY_ENABLER:
        return refuse_class_c_recovery_enabler("")
    return BranchDecision(
        None,
        STATE_BLOCKED,
        f"unknown credential class {credential_class!r}",
    )


# ---------------------------------------------------------------------------
# S3 — Plan / authorize gate (C0 always; dry-run is the default path)
# ---------------------------------------------------------------------------


@dataclass
class FromStockPlan:
    """S3 authorized plan. Rendering this plan performs NO device contact."""

    route_id: str
    host: str
    board_family: str
    board_target: str
    stock_label: str
    artifact_digest: str
    credential_class: str
    contact_classes: list[str] = field(default_factory=list)
    c4_authorization: str | None = None
    owned_unit_attestation: bool = False
    evidence_gap_ack: str | None = None
    proof_ladder_state: str = STATE_DRY_RUN_READY
    execution_state: str = "not_started"
    notes: list[str] = field(default_factory=list)

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "route_id": self.route_id,
            "host": self.host,
            "board_family": self.board_family,
            "board_target": self.board_target,
            "stock_label": self.stock_label,
            "artifact_digest": self.artifact_digest,
            "credential_class": self.credential_class,
            "contact_classes": list(self.contact_classes),
            "c4_authorization_present": self.c4_authorization is not None,
            "owned_unit_attestation": self.owned_unit_attestation,
            "proof_ladder_state": self.proof_ladder_state,
            "execution_state": self.execution_state,
            "notes": list(self.notes),
        }


def issue_c4_authorization_token(plan: FromStockPlan) -> str:
    """Mint the SEPARATE C4 authorization token for this exact plan.

    The token is bound to the plan's route + host + artifact digest; the
    operator must pass it back explicitly (``--c4-authorization``). It is
    absent from every default path and is never auto-attached.
    """
    binder = "\n".join(
        [plan.route_id, plan.host, plan.board_target, plan.artifact_digest]
    )
    return "c4-" + hashlib.sha256(binder.encode("utf-8")).hexdigest()[:24]


def c4_authorization_matches(plan: FromStockPlan, token: str | None) -> bool:
    """Check a supplied C4 token against the plan it authorizes.

    The expected token is RECOMPUTED from the plan binder (route + host +
    board target + artifact digest); the plan object never carries the
    token by default, so a stale token from a different plan/host/artifact
    cannot authorize this run. Comparison is constant-time.
    """
    if not token:
        return False
    expected = plan.c4_authorization or issue_c4_authorization_token(plan)
    return secrets.compare_digest(token, expected)


def evidence_gap_ack_expected(host: str) -> str:
    return f"INSTALL EVIDENCE-GAP {host}"


def render_from_stock_plan(
    *,
    fingerprint: StockFingerprint,
    artifact_digest: str,
    credential_class: str = CREDENTIAL_CLASS_A_OPERATOR,
    owned_unit_attestation: bool = False,
    evidence_gap_ack: str | None = None,
) -> FromStockPlan:
    """S3 C0 plan renderer — never contacts the device.

    Fail-closed arms (each returns a plan whose ``proof_ladder_state`` is
    ``confirmation_required``/``blocked`` and whose ``execution_state`` is
    ``not_started``):
      * refused fingerprint (unknown stock) ⇒ blocked;
      * blocked family ⇒ blocked (evidence-gap signpost);
      * `lab unit`-class target without the verbatim per-action ack ⇒
        confirmation_required;
      * class B/C without ownership attestation ⇒ confirmation_required.
    """
    plan = FromStockPlan(
        route_id=f"from-stock:{fingerprint.board_family}",
        host=fingerprint.host,
        board_family=fingerprint.board_family,
        board_target=fingerprint.board_target,
        stock_label=fingerprint.stock_label,
        artifact_digest=artifact_digest,
        credential_class=credential_class,
        owned_unit_attestation=owned_unit_attestation,
    )
    plan.contact_classes = [CONTACT_C1_READ_PROBE]
    plan.contact_classes.append(CONTACT_C2_CONFIG_WRITE)  # S4 quiesce
    plan.contact_classes.append(CONTACT_C3_FILE_STAGING)  # S5 backups + staging

    if fingerprint.refused:
        plan.proof_ladder_state = STATE_BLOCKED
        plan.notes.append(
            "fingerprint refused (unknown stock); no contact class is granted"
        )
        plan.contact_classes = []
        return plan
    if not fingerprint.installable:
        plan.proof_ladder_state = STATE_BLOCKED
        plan.notes.append(fingerprint.signpost)
        plan.contact_classes = []
        return plan
    if fingerprint.host in EVIDENCE_GAP_TARGETS:
        expected = evidence_gap_ack_expected(fingerprint.host)
        if evidence_gap_ack != expected:
            plan.proof_ladder_state = STATE_EVIDENCE_GAP_CONFIRMATION_REQUIRED
            plan.notes.append(
                "evidence-gap target: per-action operator authorization "
                f"required verbatim ({expected!r}); no batching, no reuse"
            )
            return plan
        plan.evidence_gap_ack = evidence_gap_ack
    if credential_class in (
        CREDENTIAL_CLASS_B_KNOWN_DEFAULTS,
        CREDENTIAL_CLASS_C_RECOVERY_ENABLER,
    ) and not owned_unit_attestation:
        plan.proof_ladder_state = STATE_CONFIRMATION_REQUIRED
        plan.notes.append(
            "credential class B/C require the --owned-unit ownership "
            "attestation before any default/recovery credential use"
        )
        return plan
    if credential_class == CREDENTIAL_CLASS_C_RECOVERY_ENABLER:
        plan.proof_ladder_state = STATE_RECOVERY_ENABLER_REFUSED
        plan.notes.append(
            "recovery-enabler class is a documented refusal stub; UART/SD "
            "physical lanes are the route for lost-credential owned units"
        )
        return plan
    return plan


# ---------------------------------------------------------------------------
# S7 intake — signed-artifact verification gate (blueprint F-2, C0)
# ---------------------------------------------------------------------------

FROM_STOCK_ARTIFACT_UNSIGNED_WARNING = (
    "UNSIGNED ARTIFACT — LAB OVERRIDE ONLY: this from-stock run proceeds "
    "without Ed25519 signature proof because an explicit lab override was "
    "supplied. Production from-stock installs REQUIRE a signed manifest."
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class FromStockArtifactGate:
    ok: bool
    detail: str
    manifest_verified: bool
    lab_override_used: bool = False
    artifact_digest: str = ""
    board_target: str = ""
    version: str = ""

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "detail": self.detail,
            "manifest_verified": self.manifest_verified,
            "lab_override_used": self.lab_override_used,
            "artifact_digest": self.artifact_digest,
            "board_target": self.board_target,
            "version": self.version,
        }


def _verify_ed25519(public_key_hex: str, message: bytes, signature_hex: str) -> bool:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey,
        )
    except ImportError:  # pragma: no cover - cryptography is a core dep
        return False
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        key.verify(bytes.fromhex(signature_hex), message)
        return True
    except (ValueError, InvalidSignature):
        return False


def _decode_pubkey_hex(data: bytes) -> str | None:
    text = data.decode("utf-8", errors="strict").strip()
    text = "".join(text.split())
    if re.fullmatch(r"[0-9a-fA-F]{64}", text):
        return text.lower()
    return None


def validate_from_stock_artifact(
    artifact_dir: str | Path,
    *,
    expected_board_target: str | None = None,
    accept_unsigned_lab_only: bool = False,
    pinned_pubkey_hex: str | None = None,
) -> FromStockArtifactGate:
    """Signed-artifact verification gate for ``--from-stock`` (C0, local only).

    Content-triggered and fail-closed (2026-06-29 ESP gate pattern applied to
    the from-stock intake): the manifest is discovered by CONTENT (a
    ``MANIFEST.json`` whose payloads reference real local files), the
    Ed25519 ``MANIFEST.sig`` is verified against the packaged
    ``release_ed25519.pub`` BEFORE anything stages, every declared sha256
    must equal the local digest, and the manifest ``board_target`` must
    EXACTLY match the fingerprint's target. No download ever happens.
    """
    artifact_dir = Path(artifact_dir)
    if not artifact_dir.is_dir():
        return FromStockArtifactGate(
            False, f"artifact directory not found: {artifact_dir}", False
        )

    manifest_path = artifact_dir / "MANIFEST.json"
    if not manifest_path.is_file():
        if accept_unsigned_lab_only:
            return FromStockArtifactGate(
                True,
                FROM_STOCK_ARTIFACT_UNSIGNED_WARNING,
                manifest_verified=False,
                lab_override_used=True,
            )
        return FromStockArtifactGate(
            False,
            "from-stock artifact requires a signed MANIFEST.json + "
            "MANIFEST.sig + release_ed25519.pub; unsigned artifacts are "
            "lab-override only",
            False,
        )
    try:
        manifest_bytes = manifest_path.read_bytes()
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (OSError, ValueError) as exc:
        return FromStockArtifactGate(False, f"manifest unreadable: {exc}", False)
    if not isinstance(manifest, dict):
        return FromStockArtifactGate(False, "manifest must be a JSON object", False)

    board_target = str(manifest.get("board_target", "")).strip()
    version = str(manifest.get("version", "")).strip()
    if not board_target or not version:
        return FromStockArtifactGate(
            False, "manifest missing board_target/version", False
        )

    # Content-triggered payload integrity runs BEFORE authenticity so a
    # tampered payload never stages regardless of the signature arm below.
    payloads = manifest.get("payloads")
    if not isinstance(payloads, list) or not payloads:
        return FromStockArtifactGate(
            False, "manifest payloads list is missing or empty", False
        )
    for entry in payloads:
        if not isinstance(entry, dict):
            return FromStockArtifactGate(False, "payload entries must be objects", False)
        name = str(entry.get("name", "")).strip()
        declared = str(entry.get("sha256", "")).strip().lower()
        if not name or not _SHA256_RE.match(declared):
            return FromStockArtifactGate(
                False, f"payload {name or '<unnamed>'!r} has an invalid sha256", False
            )
        payload_path = artifact_dir / name
        if not payload_path.is_file():
            return FromStockArtifactGate(
                False, f"declared payload missing locally: {name}", False
            )
        digest = hashlib.sha256(payload_path.read_bytes()).hexdigest()
        if digest != declared:
            return FromStockArtifactGate(
                False, f"payload sha256 mismatch (content-triggered): {name}", False
            )

    if expected_board_target and board_target != expected_board_target:
        return FromStockArtifactGate(
            False,
            f"artifact board_target {board_target!r} does not exactly match "
            f"the fingerprint target {expected_board_target!r}",
            False,
            board_target=board_target,
            version=version,
        )

    sig_path = artifact_dir / "MANIFEST.sig"
    key_path = artifact_dir / "release_ed25519.pub"
    if not sig_path.is_file() or not key_path.is_file():
        # Unsigned artifact: hard-refused outside an explicit, loudly
        # marked lab override (blueprint F-2). A manifest whose signature
        # is PRESENT but fails, below, is never rescuable.
        if accept_unsigned_lab_only:
            return FromStockArtifactGate(
                True,
                FROM_STOCK_ARTIFACT_UNSIGNED_WARNING,
                manifest_verified=False,
                lab_override_used=True,
                artifact_digest=hashlib.sha256(manifest_bytes).hexdigest(),
                board_target=board_target,
                version=version,
            )
        return FromStockArtifactGate(
            False,
            "unsigned from-stock artifact: MANIFEST.sig + release_ed25519.pub "
            "are required (Ed25519 verification before anything stages); "
            "unsigned artifacts are lab-override only",
            False,
            board_target=board_target,
            version=version,
        )
    try:
        sig_hex = sig_path.read_text(encoding="utf-8").strip()
        pubkey_hex = _decode_pubkey_hex(key_path.read_bytes())
    except OSError:
        return FromStockArtifactGate(False, "signature/key files unreadable", False)
    if pubkey_hex is None:
        return FromStockArtifactGate(
            False, "release_ed25519.pub must contain 64 hex characters", False
        )
    if pinned_pubkey_hex:
        if pinned_pubkey_hex.strip().lower() != pubkey_hex:
            return FromStockArtifactGate(
                False,
                "packaged release key does not match the pinned trust key",
                False,
            )
    if not re.fullmatch(r"[0-9a-fA-F]{128}", sig_hex):
        return FromStockArtifactGate(
            False, "MANIFEST.sig must be 128 hex characters (Ed25519)", False
        )
    if not _verify_ed25519(pubkey_hex, manifest_bytes, sig_hex):
        # Present-but-invalid signature = tampering: NO override rescues it.
        return FromStockArtifactGate(
            False, "Ed25519 manifest signature verification failed", False
        )

    combined = hashlib.sha256(manifest_bytes).hexdigest()
    return FromStockArtifactGate(
        True,
        "signed artifact verified (Ed25519 manifest + payload digests + "
        "board-target exact match)",
        manifest_verified=True,
        artifact_digest=combined,
        board_target=board_target,
        version=version,
    )


# ---------------------------------------------------------------------------
# Pipeline — plan (C0) then gated execute
# ---------------------------------------------------------------------------


@dataclass
class FromStockRunResult:
    state: str
    proof_ladder_state: str
    plan: FromStockPlan | None = None
    fingerprint: StockFingerprint | None = None
    quiesce: QuiesceReceipt | None = None
    auth: AuthContext | None = None
    detail: str = ""
    contact_classes_performed: list[str] = field(default_factory=list)

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "proof_ladder_state": self.proof_ladder_state,
            "detail": self.detail,
            "contact_classes_performed": list(self.contact_classes_performed),
            "plan": self.plan.to_json_dict() if self.plan else None,
            "fingerprint": (
                self.fingerprint.to_json_dict() if self.fingerprint else None
            ),
            "quiesce": self.quiesce.to_json_dict() if self.quiesce else None,
            "auth": self.auth.to_json_dict() if self.auth else None,
        }


def plan_from_stock_run(
    *,
    transport: StockTransport,
    artifact_dir: str | Path,
    credential_class: str = CREDENTIAL_CLASS_A_OPERATOR,
    owned_unit_attestation: bool = False,
    evidence_gap_ack: str | None = None,
    accept_unsigned_lab_only: bool = False,
) -> FromStockRunResult:
    """Plan-first pipeline (S1→S3): fingerprint (C1) then a C0 plan render.

    This is the DEFAULT path — ``--from-stock`` without ``--yes`` renders
    exactly this and stops. Device contact is limited to the read-only S2
    fingerprint probes (C1) unless the fingerprint itself is refused, in
    which case nothing else runs.
    """
    fingerprint = fingerprint_stock_host(
        getattr(transport, "host", "") or "", transport
    )
    if fingerprint.refused:
        return FromStockRunResult(
            state=STATE_UNKNOWN_STOCK_REFUSED,
            proof_ladder_state=STATE_BLOCKED,
            fingerprint=fingerprint,
            detail="S2 fingerprint refused; no plan is rendered beyond the "
            "refusal envelope",
            contact_classes_performed=[CONTACT_C1_READ_PROBE],
        )
    gate = validate_from_stock_artifact(
        artifact_dir,
        expected_board_target=fingerprint.board_target,
        accept_unsigned_lab_only=accept_unsigned_lab_only,
    )
    if not gate.ok:
        return FromStockRunResult(
            state="artifact_refused",
            proof_ladder_state=STATE_BLOCKED,
            fingerprint=fingerprint,
            detail=gate.detail,
            contact_classes_performed=[CONTACT_C1_READ_PROBE],
        )
    plan = render_from_stock_plan(
        fingerprint=fingerprint,
        artifact_digest=gate.artifact_digest,
        credential_class=credential_class,
        owned_unit_attestation=owned_unit_attestation,
        evidence_gap_ack=evidence_gap_ack,
    )
    result = FromStockRunResult(
        state=plan.proof_ladder_state,
        proof_ladder_state=plan.proof_ladder_state,
        plan=plan,
        fingerprint=fingerprint,
        detail="plan rendered (dry-run); no configuration write, no staging, "
        "no persistent write performed",
        contact_classes_performed=[CONTACT_C1_READ_PROBE],
    )
    return result


def execute_from_stock_run(
    plan: FromStockPlan,
    *,
    transport: StockTransport,
    confirmed: bool,
    c4_authorization: str | None = None,
    manifest_signer: Any = None,
    manifest_pubkey_hex: str | None = None,
) -> FromStockRunResult:
    """Gated execute path — S4 quiesce, S5 custody, S6 auth, C4 refusal.

    Gates, in order, all fail-closed:
      1. ``confirmed`` (the run's ``--yes``) — else ``confirmation_required``,
         no contact.
      2. Plan must be ``dry_run_ready`` (an unrendered/unauthorized plan
         executes nothing).
      3. S6 authentication must succeed (class A/B only).
      4. S4 quiesce must VERIFY hashrate stopped — else ``not_confirmed``
         and no staging.
      5. S5 backup manifest must validate (revert custody §2.6) — no
         manifest, no C4. ``manifest_signer``/``manifest_pubkey_hex`` feed
         the §2.4 signing hook; without them the capture is unsigned and
         verification fails closed.
      6. C4 (persistent write) requires the SEPARATE token AND remains
         deferred to the artifacts lane in this tranche — the honest state
         is :data:`NAND_WRITE_DEFERRED_STATE`, never a success claim.
    """
    if not confirmed:
        return FromStockRunResult(
            state=STATE_CONFIRMATION_REQUIRED,
            proof_ladder_state=STATE_CONFIRMATION_REQUIRED,
            plan=plan,
            detail="--yes is required before any execute-path contact",
            contact_classes_performed=[],
        )
    if plan.proof_ladder_state != STATE_DRY_RUN_READY:
        return FromStockRunResult(
            state=STATE_NOT_STARTED,
            proof_ladder_state=plan.proof_ladder_state,
            plan=plan,
            detail="plan is not dry_run_ready; execute refuses to start",
            contact_classes_performed=[],
        )

    performed = [CONTACT_C1_READ_PROBE]

    # S6 — credentials first (class A/B; C is structurally refused upstream).
    target = getattr(transport, "target", None)
    auth_decision = resolve_authentication(
        target if isinstance(target, TargetSpec) else TargetSpec(host=plan.host),
        transport,
        credential_class=plan.credential_class,
        owned_unit_attestation=plan.owned_unit_attestation,
    )
    if auth_decision.auth is None:
        return FromStockRunResult(
            state=auth_decision.state,
            proof_ladder_state=STATE_BLOCKED,
            plan=plan,
            detail=auth_decision.detail,
            contact_classes_performed=performed,
        )

    # S4 — quiesce with verified stop.
    pools = transport.web_system_info() or {}
    pools_snapshot: dict[str, Any] = {"pools": pools.get("pools", [])}
    quiesce = run_quiesce(transport, pools_snapshot=pools_snapshot)
    performed.append(CONTACT_C2_CONFIG_WRITE)
    if not quiesce.sleep_confirmed:
        return FromStockRunResult(
            state=STATE_NOT_CONFIRMED,
            proof_ladder_state=STATE_BLOCKED,
            plan=plan,
            quiesce=quiesce,
            auth=auth_decision.auth,
            detail="quiesce not verified stopped; staging and writes blocked",
            contact_classes_performed=performed,
        )

    # S5 — backup manifest custody (revert-custody §2): no verified
    # manifest ⇒ no C4. Import is local to keep the S1-S3 plan path light.
    from dcent_toolbox.core.stock_onramp_backup import (
        capture_backup_manifest_over_transport,
        verify_backup_manifest,
    )

    performed.append(CONTACT_C3_FILE_STAGING)
    capture = capture_backup_manifest_over_transport(
        transport,
        board_family=plan.board_family,
        signer=manifest_signer,
    )
    if not capture.ok:
        return FromStockRunResult(
            state="backup_manifest_invalid",
            proof_ladder_state=STATE_BLOCKED,
            plan=plan,
            quiesce=quiesce,
            auth=auth_decision.auth,
            detail=capture.detail,
            contact_classes_performed=performed,
        )
    assert capture.manifest is not None
    verified, verify_detail = verify_backup_manifest(
        capture.manifest, pinned_pubkey_hex=manifest_pubkey_hex
    )
    if not verified:
        return FromStockRunResult(
            state="backup_manifest_invalid",
            proof_ladder_state=STATE_BLOCKED,
            plan=plan,
            quiesce=quiesce,
            auth=auth_decision.auth,
            detail=f"revert-executor verification failed: {verify_detail}",
            contact_classes_performed=performed,
        )

    # C4 — separate explicit authorization, and still deferred.
    if not c4_authorization_matches(plan, c4_authorization):
        return FromStockRunResult(
            state=STATE_CONFIRMATION_REQUIRED,
            proof_ladder_state=STATE_CONFIRMATION_REQUIRED,
            plan=plan,
            quiesce=quiesce,
            auth=auth_decision.auth,
            detail=(
                "C4 persistent-storage write requires the separate explicit "
                "authorization token issued with the plan "
                "(--c4-authorization); the run's --yes does not cover it"
            ),
            contact_classes_performed=performed,
        )
    return FromStockRunResult(
        state=NAND_WRITE_DEFERRED_STATE,
        proof_ladder_state=NAND_WRITE_DEFERRED_STATE,
        plan=plan,
        quiesce=quiesce,
        auth=auth_decision.auth,
        detail=(
            "C4 token accepted, but the family writer is owned by the "
            "per-platform artifacts lane and is not implemented in this "
            "tranche; no persistent write was performed and no success is "
            "claimed"
        ),
        contact_classes_performed=performed,
    )


__all__ = [
    "CONTACT_C0_LOCAL_ONLY",
    "CONTACT_C1_READ_PROBE",
    "CONTACT_C2_CONFIG_WRITE",
    "CONTACT_C3_FILE_STAGING",
    "CONTACT_C4_PERSISTENT_WRITE",
    "NAND_WRITE_DEFERRED_STATE",
    "NAND_WRITE_REQUIRES_SEPARATE_AUTHORIZATION",
    "STOCK_SURFACES",
    "UNKNOWN_STOCK_REFUSED",
    "AuthContext",
    "BranchDecision",
    "CPUINFO_BOARD_MARKER_ALLOWLIST",
    "CREDENTIAL_CLASS_A_OPERATOR",
    "CREDENTIAL_CLASS_B_KNOWN_DEFAULTS",
    "CREDENTIAL_CLASS_C_RECOVERY_ENABLER",
    "DiscoveredHost",
    "FromStockArtifactGate",
    "FromStockPlan",
    "FromStockRunResult",
    "LiveStockTransport",
    "OBSERVED_STOCK_WEB_DEFAULT_CANDIDATE",
    "QuiesceReceipt",
    "SleepModeRequest",
    "StockFingerprint",
    "StockTransport",
    "TargetSpec",
    "build_sleep_mode_request",
    "classify_board_marker",
    "c4_authorization_matches",
    "discover_stock_candidates",
    "evaluate_verified_stop",
    "evidence_gap_ack_expected",
    "fingerprint_stock_host",
    "FROM_STOCK_ARTIFACT_UNSIGNED_WARNING",
    "hashrate_is_zero",
    "issue_c4_authorization_token",
    "known_default_candidates",
    "make_live_port_prober",
    "parse_stock_label",
    "plan_from_stock_run",
    "refuse_class_c_recovery_enabler",
    "render_from_stock_plan",
    "resolve_authentication",
    "resolve_class_a_operator_credentials",
    "resolve_class_b_known_defaults",
    "run_quiesce",
    "validate_from_stock_artifact",
    "execute_from_stock_run",
    "FROM_STOCK_ARTIFACT_UNSIGNED_WARNING",
    "FROM_STOCK_BOARD_FAMILIES_BLOCKED",
    "QUIESCE_ZERO_HASHRATE_POLLS_REQUIRED",
    "QUIESCE_MAX_POLLS",
]
