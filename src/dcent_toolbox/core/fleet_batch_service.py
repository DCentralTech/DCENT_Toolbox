# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Host-side fleet-batch HTTP service — the F-1 follow-up of W13-H.

internal development notes
W13H_FLEET_GUI_BUILD.md`` named F-1 as the fleet-manager GUI's one
blocking hook: a thin host-side service that serves the documented
HTTP/WS batch contract so the GUI's ``HttpBatchTransport`` (and its
WebSocket live-progress socket) has a real backend.

THE CONTRACT (implemented verbatim from
``projects/fleet-manager/src/api/batchClient.ts`` — the service must
serve what the GUI client implements, not invent a rival shape):

* ``POST /api/fleet-batch/convert``
       ``{mode, targets, max_parallel, timeout_s, scan_records_text,
         artifact}`` -> ``202 {job_id}``
* ``POST /api/fleet-batch/rollback``
       ``{mode, targets, max_parallel, timeout_s, kind_pin}``
       -> ``202 {job_id}``
* ``GET  /api/fleet-batch/jobs/:id`` -> partial | final
       ``BatchReport`` / ``RollbackBatchReport`` (the GUI's poll loop
       feeds new ``results`` rows and watches ``finished_at``)
* ``POST /api/fleet-batch/jobs/:id/abort`` -> SIGINT semantics
* ``WS   /api/fleet-batch/jobs/:id/events`` -> ``BatchJobEvent`` frames
       (optional transport; the poll fallback drives the same frames)

Additive surfaces (tolerated by the GUI's envelope validator, useful to
operators): ``GET /api/fleet-batch/jobs`` (job list),
``GET /api/fleet-batch/inventory`` (controller proxy / plan-grammar
target parsing — the F-4 surface), ``GET /api/fleet-batch/healthz``.

HOW BATCHES EXECUTE — IN-PROCESS THROUGH THE CLI'S OWN CORE. The service
imports :func:`fleet_batch.run_batch_convert` /
:func:`fleet_rollback.run_batch_rollback` (the exact functions
``dcent fleet convert|rollback`` call) and injects its own runner seam
per device so per-target verdicts stream as they complete. The per-device
work stays exactly what the CLI does: a ``dcent-migrate`` /
``dcent-rollback`` subprocess with the tool's own gates (``--yes``,
sidecar sha256 verify, /tmp staging law, readback verify-or-refuse,
read-only probe, fresh plan at execute time, device-side executor
re-verification, fw_setenv-only mutation). The service is a pipe, never
a bypass; it adds NO device reach of its own beyond what the CLI itself
would do.

SERVICE-OWNED GATES (fail-closed, mirroring the GUI's state law in
``batchStore.ts`` and the CLI's own refusal order):

* DRY-RUN-FIRST (live convert): a live convert whose targets are not
  covered by a RETAINED dry-run plan REFUSES with the CLI's own wording
  (the GUI's ``confirmLive`` drift law). Retention is in-memory per
  service process — a restart forgets plans and live refuses until a
  fresh dry-run runs (fail-closed by design). Target drift since the
  dry-run is the same refusal.
* TYPED-YES ACK (live convert AND live rollback): live requests must
  carry ``"ack": "YES"`` (trimmed, case-insensitive — the GUI's
  ``confirmLive`` law). The documented POST body has no ack field (the
  GUI collects the typed YES client-side); the service FAILS CLOSED and
  requires it server-side — an honest divergence recorded in the W13-H
  lane note. The GUI surfaces the refusal as a transport error, never a
  silent demo.
* ARTIFACT (live convert): the CLI's exit-2 artifact gate, checked in
  the CLI's own order (artifact before the ack gate, mirroring the
  GUI's ``confirmLive`` order: dry-run coverage -> artifact -> ack).
* STATES (rollback dry-run): the CLI's exit-2 states gate — saved
  probe documents must cover every target (extension body field
  ``states``: ``{ip: <targets-document>}``).

Convert dry-run NEVER refuses for missing classification input at the
HTTP layer: the core's module-enforced zero-contact law records
uncovered targets as ``dry_run_refused`` rows (verdict/exit vocabulary
verbatim from the core) — exactly the shape the GUI's poll loop expects
(the CLI's terminal exit-2 pre-gate is a terminal UX; the information
content is identical).

In LIVE convert, targets with neither records coverage nor a pinned
class are NEVER launched (the GUI's own transport law — see
``DemoBatchTransport``): only covered targets reach the core; uncovered
targets surface as not-launched refusal rows in the CLI's vocabulary
(``usage_error``, the tool's own usage-refusal code 2, detail naming
the dry-run law). Live rollback mirrors the CLI: only ``--yes`` (the
rail re-probes every device itself at execute time).

ABORT: the abort endpoint sets the job's :class:`AbortEvent` — the
core's SIGINT semantics verbatim (stop LAUNCHING; in-flight devices
finish; unlaunched devices recorded ``aborted_not_started``; report
still written, batch exit 52).

BINDING: loopback only by default (``127.0.0.1``). Binding beyond
loopback is an explicit operator choice via ``--bind`` and is flagged
in the startup banner; there is no 0.0.0.0 default, ever.

CORS: the GUI is a browser app (Vite, ``http://localhost:5173``) and
the documented contract is cross-origin fetch + WebSocket from the
browser, so every response carries ``Access-Control-Allow-Origin: *``
(no credentials exist to leak — the service is unauthenticated and
loopback-bound by default, same posture as the controller's read-only
GET surface).

Dependency posture (the ``dcent serve`` law): stdlib only —
``http.server.ThreadingHTTPServer`` for HTTP, a hand-rolled RFC 6455
server->client text-frame writer for the events socket (the GUI never
sends frames; it treats socket errors as the documented fallback to
polling). No new required dependency.

SEPARATION OF CONCERNS (the toolbox test law): the gate logic, target
payload parsing, retention bookkeeping and partial-report building are
pure functions/classes below; the impure HTTP server + job threads live
at the bottom with injectable seams (``plan_subprocess``,
``convert_runner_fn``, ``rollback_runner_fn``, ``bin_resolver``,
``controller_fetch``, ``now``) so tests drive the real contract over
loopback HTTP without contacting any device.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import re
import subprocess
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import parse_qs, urlparse

from dcent_toolbox.core import fleet_batch as fb
from dcent_toolbox.core import fleet_rollback as fbr
from dcent_toolbox.core.fleet_config import (
    FleetConfigError,
    plan_bitaxe_device_export,
    plan_device_export,
    plan_fleet_bitaxe_config,
    plan_fleet_config,
)
from dcent_toolbox.core.fleet_control import FleetControlError, plan_fleet_control
from dcent_toolbox.core.fleet_filter import FleetFilterError, compile_filter, match_record

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DEFAULT_BIND = "127.0.0.1"
DEFAULT_PORT = 9834
LOOPBACK_BINDS = ("127.0.0.1", "localhost", "::1")

MAX_PARALLEL_LIMIT = 16          # the GUI's own clamp ceiling (batchStore)
CONTROLLER_TIMEOUT_S = 4.0       # controller.ts fetchControllerMiners default
WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"  # RFC 6455

SERVICE_NAME = "dcent fleet-serve"
FUND_URL = "https://d-central.tech/fund/"

_IPv4_RE = re.compile(r"\d{1,3}(\.\d{1,3}){3}")

# Refusal words carried in gate-refusal bodies (the status codes are the
# HTTP mapping of the CLI's own exits: 2 -> 409 here, 3 -> 403).
REFUSAL_USAGE = "usage_error"
REFUSAL_DRY_RUN_REQUIRED = "dry_run_required"
REFUSAL_ARTIFACT_REQUIRED = "artifact_required"
REFUSAL_ARTIFACT_NOT_FOUND = "artifact_not_found"
REFUSAL_CONFIRMATION_REQUIRED = "confirmation_required"
REFUSAL_STATES_REQUIRED = "states_required"
REFUSAL_MIGRATE_BIN_MISSING = "migrate_bin_missing"
REFUSAL_ROLLBACK_BIN_MISSING = "rollback_bin_missing"


class ServiceRefusal(Exception):
    """A gate refusal with its HTTP status, refusal word and CLI wording."""

    def __init__(self, status: int, refusal: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.refusal = refusal
        self.detail = detail

    def body(self) -> dict[str, Any]:
        return {"error": self.detail, "refusal": self.refusal}


# ---------------------------------------------------------------------------
# Pure core: request payload -> core BatchTarget list
# ---------------------------------------------------------------------------


def parse_target_payload(raw: Any) -> fb.BatchTarget:
    """One GUI ``BatchTarget`` JSON object -> core :class:`BatchTarget`.

    Validation mirrors the CLI grammar law (``_parse_target_row``): IPv4
    or the 127.x twin-farm tolerance, ports 1..65535, strings for the
    pinned fields. Unknown extra fields are tolerated (the GUI envelope
    is additive); a missing ``ip`` or a bad shape is a usage refusal.
    """
    if not isinstance(raw, dict):
        raise ServiceRefusal(400, REFUSAL_USAGE, "targets[] entries must be objects")
    ip = raw.get("ip")
    if not isinstance(ip, str) or not ip.strip():
        raise ServiceRefusal(400, REFUSAL_USAGE, "targets[] entry missing ip")
    ip = ip.strip()
    if not _IPv4_RE.fullmatch(ip) and not ip.startswith("127."):
        raise ServiceRefusal(400, REFUSAL_USAGE, f"target '{ip}' is not an IPv4 address")
    kwargs: dict[str, Any] = {}
    for port_name in ("ssh_port", "http_port"):
        value = raw.get(port_name)
        if value in (None, ""):
            continue
        if isinstance(value, bool) or not isinstance(value, int) or not (1 <= value <= 65535):
            raise ServiceRefusal(
                400, REFUSAL_USAGE, f"target '{ip}': {port_name} '{value}' not a port"
            )
        kwargs[port_name] = value
    for str_name in ("firmware_class", "board", "label", "artifact"):
        value = raw.get(str_name)
        if value is None:
            continue
        if not isinstance(value, str):
            raise ServiceRefusal(
                400, REFUSAL_USAGE, f"target '{ip}': {str_name} must be a string"
            )
        if value != "":
            kwargs[str_name] = value
    return fb.BatchTarget(ip=ip, **kwargs)


def parse_targets_payload(raw: Any) -> list[fb.BatchTarget]:
    """The POST ``targets`` array -> deduped core targets (first wins)."""
    if not isinstance(raw, list) or not raw:
        raise ServiceRefusal(
            400, REFUSAL_USAGE, "targets must be a non-empty array of BatchTarget objects"
        )
    targets = [parse_target_payload(item) for item in raw]
    deduped = fb.dedupe_targets(targets)
    if not deduped:
        raise ServiceRefusal(400, REFUSAL_USAGE, "no valid targets parsed")
    return deduped


def parse_mode(raw: Any) -> str:
    """``mode``: exactly the GUI's two words."""
    if raw not in ("dry-run", "live"):
        raise ServiceRefusal(
            400, REFUSAL_USAGE, f"mode must be 'dry-run' or 'live' (got {raw!r})"
        )
    return raw


def _parse_bitaxe_asic_options(raw: Any) -> dict[str, dict[str, Any]] | None:
    """The bitaxe-config ``asic_options`` body field -> ``{ip: asic doc}``.

    Each value is one target's ``GET /api/system/asic`` document (the
    bounding-law input — exactly what the device publishes). Shape is
    checked HERE (an object of objects keyed by ip) so a malformed
    injection refuses with a 400 usage error rather than reaching the
    planner as junk.
    """
    if raw in (None, ""):
        return None
    if not isinstance(raw, dict):
        raise ServiceRefusal(
            400, REFUSAL_USAGE,
            "asic_options must be {ip: <GET /api/system/asic document>}",
        )
    parsed: dict[str, dict[str, Any]] = {}
    for ip, doc in raw.items():
        if not isinstance(ip, str) or not isinstance(doc, dict):
            raise ServiceRefusal(
                400, REFUSAL_USAGE,
                "asic_options must be {ip: <GET /api/system/asic document>}",
            )
        parsed[ip] = doc
    return parsed


def parse_max_parallel(raw: Any) -> int:
    if raw in (None, ""):
        return fb.DEFAULT_MAX_PARALLEL
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 1:
        raise ServiceRefusal(400, REFUSAL_USAGE, "max_parallel must be an integer >= 1")
    if raw > MAX_PARALLEL_LIMIT:
        raise ServiceRefusal(
            400, REFUSAL_USAGE, f"max_parallel is capped at {MAX_PARALLEL_LIMIT} (the GUI clamp)"
        )
    return raw


def parse_timeout_s(raw: Any) -> int:
    if raw in (None, ""):
        return fb.DEFAULT_DEVICE_TIMEOUT_S
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 1:
        raise ServiceRefusal(400, REFUSAL_USAGE, "timeout_s must be an integer >= 1")
    return raw


def parse_str_field(body: dict[str, Any], name: str, default: str = "") -> str:
    value = body.get(name)
    if value is None:
        return default
    if not isinstance(value, str):
        raise ServiceRefusal(400, REFUSAL_USAGE, f"{name} must be a string")
    return value


# ---------------------------------------------------------------------------
# Pure core: the service-owned gates (GUI state law + CLI refusal order)
# ---------------------------------------------------------------------------


def records_coverage(scan_records_text: str) -> dict[str, dict[str, str]]:
    """Parse ``ip|field|payload`` records text (the GUI's scanRecordsText)."""
    records: dict[str, dict[str, str]] = {}
    for line in (scan_records_text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split("|")
        if len(parts) < 3:
            continue  # malformed lines skipped, CLI tolerance
        ip, fld = parts[0].strip(), parts[1].strip().lower()
        records.setdefault(ip, {})[fld] = "|".join(parts[2:])
    return records


def uncovered_targets(
    targets: list[fb.BatchTarget], scan_records_text: str
) -> list[fb.BatchTarget]:
    """Targets with neither records coverage nor a pinned firmware class."""
    records = records_coverage(scan_records_text)
    return [t for t in targets if t.ip not in records and not t.firmware_class]


def check_live_convert_gates(
    targets: list[fb.BatchTarget],
    artifact: str,
    ack: Optional[str],
    retained: Optional[dict[str, Any]],
) -> None:
    """Live convert gates in the GUI's ``confirmLive`` order.

    1. a retained dry-run plan must exist and cover EVERY live target ip
       (target drift is the same refusal — the operator's confirmation
       basis is stale);
    2. the CLI's exit-2 artifact gate (present + existing file);
    3. the typed-YES ack (the CLI's exit-3 ``--yes`` gate).
    """
    planned: set[str] = set((retained or {}).get("ips") or ())
    if not retained or not planned:
        raise ServiceRefusal(
            409,
            REFUSAL_DRY_RUN_REQUIRED,
            "Live conversion refuses without a retained dry-run plan for the "
            "current target set. Run mode='dry-run' first and read the plan "
            "matrix (the CLI's own 'Run --dry-run first' refusal).",
        )
    drifted = [t.ip for t in targets if t.ip not in planned]
    if drifted:
        raise ServiceRefusal(
            409,
            REFUSAL_DRY_RUN_REQUIRED,
            "Target set changed since the retained dry run ("
            f"{', '.join(drifted)} not in the plan). Re-run the dry-run.",
        )
    if not artifact.strip():
        raise ServiceRefusal(
            409,
            REFUSAL_ARTIFACT_REQUIRED,
            "Live conversion needs an artifact capsule path (the CLI --artifact "
            "gate): pass the install capsule (dcent-migrate shape: install.sh + "
            "READBACK.tsv + .sha256 sidecar).",
        )
    if not Path(artifact).is_file():
        raise ServiceRefusal(
            409, REFUSAL_ARTIFACT_NOT_FOUND, f"Artifact not found: {artifact}"
        )
    check_ack_gate(ack)


def check_ack_gate(ack: Optional[str]) -> None:
    """The typed-YES law (GUI ``confirmLive``; CLI ``--yes`` exit 3)."""
    if not isinstance(ack, str) or ack.strip().upper() != "YES":
        raise ServiceRefusal(
            403,
            REFUSAL_CONFIRMATION_REQUIRED,
            "Live batch conversion requires the typed acknowledgement "
            "\"ack\": \"YES\" (the CLI --yes gate): it stages and runs an "
            "installer on every target device (rollback flips the boot "
            "selection on every eligible target). Run the dry-run first and "
            "read the plan matrix + the batch report path.",
        )


def check_rollback_dry_run_states(
    targets: list[fb.BatchTarget], states: Any
) -> dict[str, Any]:
    """The CLI's exit-2 states gate: saved probe documents must cover all."""
    if not isinstance(states, dict) or not states:
        raise ServiceRefusal(
            409,
            REFUSAL_STATES_REQUIRED,
            "--dry-run never touches devices, so it needs saved probe "
            "documents: pass states (a {ip: document} mapping from "
            "'dcent-rollback --targets <ip>'). Missing for: "
            + ", ".join(t.ip for t in targets)
            + ".",
        )
    uncovered = [t.ip for t in targets if t.ip not in states]
    if uncovered:
        raise ServiceRefusal(
            409,
            REFUSAL_STATES_REQUIRED,
            "--dry-run never touches devices, so it needs saved probe "
            "documents: pass states (a {ip: document} mapping from "
            "'dcent-rollback --targets <ip>'). Missing for: "
            + ", ".join(uncovered)
            + ".",
        )
    return states


def parse_targets_text(spec: str) -> tuple[list[fb.BatchTarget], list[str]]:
    """Parse multi-line CSV TEXT (the GUI textarea form) into targets.

    ``fb.parse_targets`` accepts a FILE path or a comma list; the GUI
    grammar port (``targets.ts``) distinguishes single-line comma lists
    from multi-line CSV rows. This mirrors that: multi-line text parses
    per CSV row (tolerated ``ip``/``address`` header, ``#`` comments,
    blanks); invalid lines become issues instead of aborting the whole
    parse (the operator fixes them in the textarea). Never contacts
    anything.
    """
    text = (spec or "").strip()
    if not text:
        return [], []
    lines = text.splitlines()
    targets: list[fb.BatchTarget] = []
    issues: list[str] = []
    if len(lines) == 1 and "," not in lines[0]:
        try:
            return [parse_target_payload({"ip": lines[0].strip()})], []
        except ServiceRefusal as exc:
            return [], [exc.detail]
    if len(lines) == 1:
        for cell in lines[0].split(","):
            cell = cell.strip()
            if not cell:
                continue
            try:
                targets.append(parse_target_payload({"ip": cell}))
            except ServiceRefusal as exc:
                issues.append(exc.detail)
        return fb.dedupe_targets(targets), issues
    for lineno, row in enumerate(csv.reader(io.StringIO(text)), start=1):
        if not row or all(not c.strip() for c in row):
            continue
        first = row[0].strip()
        if first.startswith("#"):
            continue
        if first.lower() in ("ip", "address") and lineno == 1:
            continue
        try:
            targets.append(fb._parse_target_row(row, lineno))
        except ValueError as exc:
            issues.append(str(exc))
    return fb.dedupe_targets(targets), issues


# ---------------------------------------------------------------------------
# Job model (one accepted batch request)
# ---------------------------------------------------------------------------


@dataclass
class BatchJob:
    """One accepted job: request echo, live view, events, final report."""

    job_id: str
    kind: str                    # "convert" | "rollback"
    mode: str                    # "dry-run" | "live"
    targets: list[fb.BatchTarget]
    request: dict[str, Any]
    started_at: str
    now: Callable[[], str]

    abort_event: fb.AbortEvent = field(default_factory=fb.AbortEvent)
    abort_requested: bool = False
    live_results: list[Any] = field(default_factory=list)
    live_plan_rows: list[fb.PlanRow] = field(default_factory=list)
    finished_at: str = ""
    final: Optional[dict[str, Any]] = None
    error: Optional[str] = None
    batch_id: str = ""
    report_paths: dict[str, str] = field(default_factory=dict)

    # Event log + condition for WS subscribers (BatchJobEvent frames).
    events: list[dict[str, Any]] = field(default_factory=list)
    cond: threading.Condition = field(default_factory=threading.Condition)

    @property
    def done(self) -> bool:
        return bool(self.finished_at)

    def emit(self, event: dict[str, Any]) -> None:
        with self.cond:
            self.events.append(event)
            self.cond.notify_all()

    def append_result(self, result: Any) -> None:
        with self.cond:
            self.live_results.append(result)

    def append_plan_row(self, row: fb.PlanRow) -> None:
        with self.cond:
            self.live_plan_rows.append(row)

    def finish(
        self,
        *,
        final: Optional[dict[str, Any]],
        error: Optional[str] = None,
    ) -> None:
        with self.cond:
            self.finished_at = self.now()
            self.final = final
            self.error = error
            self.cond.notify_all()

    def partial_dict(self) -> dict[str, Any]:
        """The GUI poll shape: full envelope, results-so-far, honest nulls.

        While running, ``finished_at`` stays empty (the GUI's done-signal)
        and summary counts / exit_code are PROVISIONAL over the rows seen
        so far. Refusal rows for never-launched targets ride the same
        core vocabulary. Envelope validity is the GUI's
        ``assertBatchReport`` / ``assertRollbackBatchReport`` contract.
        """
        if self.final is not None:
            return dict(self.final)
        if self.kind == "convert":
            report = fb.BatchReport(
                batch_id=self.batch_id or self.job_id,
                started_at=self.started_at,
                finished_at=self.finished_at,
                dry_run=self.mode == "dry-run",
                max_parallel=int(self.request.get("max_parallel", fb.DEFAULT_MAX_PARALLEL)),
                artifact=str(self.request.get("artifact", "") or ""),
                migrate_bin=str(self.request.get("_migrate_bin", "") or ""),
                aborted=self.abort_requested,
                plan_rows=list(self.live_plan_rows),
                results=list(self.live_results),
            )
            return report.to_dict()
        report = fbr.RollbackBatchReport(
            batch_id=self.batch_id or self.job_id,
            started_at=self.started_at,
            finished_at=self.finished_at,
            dry_run=self.mode == "dry-run",
            max_parallel=int(self.request.get("max_parallel", fbr.DEFAULT_MAX_PARALLEL)),
            rollback_bin=str(self.request.get("_rollback_bin", "") or ""),
            kind_pin=str(self.request.get("kind_pin", "") or ""),
            states_path=str(self.request.get("states_path", "") or ""),
            aborted=self.abort_requested,
            plan_rows=[],
            results=list(self.live_results),
        )
        return report.to_dict()

    def summary_view(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "kind": self.kind,
            "mode": self.mode,
            "state": "done" if self.done else "running",
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "abort_requested": self.abort_requested,
            "total_targets": len(self.targets),
            "results_seen": len(self.live_results),
            "error": self.error,
            "report_paths": dict(self.report_paths),
        }


# ---------------------------------------------------------------------------
# The service (gates + job registry + execution)
# ---------------------------------------------------------------------------


def _default_plan_subprocess(cmd: list[str], timeout_s: int) -> str:
    """The CLI's own plan subprocess (records-first; never a bypass)."""
    proc = subprocess.run(  # noqa: S603 — our own tool, fixed argv
        cmd, capture_output=True, text=True, timeout=timeout_s, check=False
    )
    return (proc.stdout or "") + (proc.stderr or "")


def _default_bin_resolver() -> tuple[Optional[str], Optional[str]]:
    return fb.resolve_migrate_bin(), fbr.resolve_rollback_bin()


def _default_controller_fetch(base: str, timeout_s: float) -> dict[str, Any]:
    """GET {controller_base}/api/fleet/miners — the controller's REAL surface."""
    url = base.rstrip("/") + "/api/fleet/miners"
    with urllib.request.urlopen(url, timeout=timeout_s) as resp:  # noqa: S310
        return json.loads(resp.read().decode("utf-8"))


class FleetBatchService:
    """Serves the documented GUI batch contract over loopback HTTP+WS."""

    def __init__(
        self,
        config: Optional["FleetBatchServiceConfig"] = None,
        *,
        now: Optional[Callable[[], str]] = None,
        plan_subprocess: Optional[Callable[[list[str], int], str]] = None,
        convert_runner_fn: Optional[Callable[..., fb.DeviceResult]] = None,
        rollback_runner_fn: Optional[Callable[..., fbr.RollbackDeviceResult]] = None,
        bin_resolver: Optional[Callable[[], tuple[Optional[str], Optional[str]]]] = None,
        controller_fetch: Optional[Callable[[str, float], dict[str, Any]]] = None,
    ) -> None:
        self.config = config or FleetBatchServiceConfig()
        self._now = now or (lambda: datetime.now(timezone.utc).isoformat())
        self._plan_subprocess = plan_subprocess or _default_plan_subprocess
        self._convert_runner_fn = convert_runner_fn or fb._run_one_convert
        self._rollback_runner_fn = rollback_runner_fn or fbr._run_one_device
        self._bin_resolver = bin_resolver or _default_bin_resolver
        self._controller_fetch = controller_fetch or _default_controller_fetch

        self._jobs: dict[str, BatchJob] = {}
        self._job_seq = 0
        self._lock = threading.Lock()
        # Retained dry-run plans, per kind: {ips, job_id, batch_id, at}.
        self._retained: dict[str, dict[str, Any]] = {}

        self._httpd: Any = None
        self._thread: Optional[threading.Thread] = None

    # -- job registry ------------------------------------------------------

    def _new_job(
        self, kind: str, mode: str, targets: list[fb.BatchTarget], request: dict[str, Any]
    ) -> BatchJob:
        with self._lock:
            self._job_seq += 1
            job_id = f"{kind}-{self._job_seq}"
            job = BatchJob(
                job_id=job_id,
                kind=kind,
                mode=mode,
                targets=list(targets),
                request=dict(request),
                started_at=self._now(),
                now=self._now,
            )
            self._jobs[job_id] = job
        job.emit(
            {"type": "job_started", "job_id": job_id, "total": len(targets)}
        )
        return job

    def get_job(self, job_id: str) -> Optional[BatchJob]:
        with self._lock:
            return self._jobs.get(job_id)

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._lock:
            return [job.summary_view() for job in self._jobs.values()]

    # -- request handling (pure gate layer -> job submission) ---------------

    def handle_convert(self, body: dict[str, Any]) -> dict[str, Any]:
        """POST /api/fleet-batch/convert -> {job_id} (or raises ServiceRefusal)."""
        mode = parse_mode(body.get("mode"))
        targets = parse_targets_payload(body.get("targets"))
        max_parallel = parse_max_parallel(body.get("max_parallel"))
        timeout_s = parse_timeout_s(body.get("timeout_s"))
        scan_records_text = parse_str_field(body, "scan_records_text")
        artifact = parse_str_field(body, "artifact")
        ssh_user = parse_str_field(body, "ssh_user", "root") or "root"
        identity = parse_str_field(body, "identity") or None
        ack = body.get("ack")

        migrate_bin = self._bin_resolver()[0]
        if migrate_bin is None:
            raise ServiceRefusal(
                409,
                REFUSAL_MIGRATE_BIN_MISSING,
                "dcent-migrate not found (looked: $DCENT_MIGRATE_BIN, "
                "<repo>/projects/dcentos/tools/dcent-migrate, PATH). "
                "fleet convert drives that tool per device; install or point "
                "DCENT_MIGRATE_BIN at it.",
            )

        if mode == "live":
            check_live_convert_gates(
                targets, artifact, ack, self._retained.get("convert")
            )

        request = {
            "mode": mode,
            "max_parallel": max_parallel,
            "timeout_s": timeout_s,
            "scan_records_text": scan_records_text,
            "artifact": artifact,
            "ssh_user": ssh_user,
            "identity": identity,
            "_migrate_bin": migrate_bin,
            "_dry_run_coverage": sorted(t.ip for t in uncovered_targets(
                targets, scan_records_text
            )),
        }
        job = self._new_job("convert", mode, targets, request)
        self._spawn(self._execute_convert_job, job)
        return {"job_id": job.job_id}

    def handle_rollback(self, body: dict[str, Any]) -> dict[str, Any]:
        """POST /api/fleet-batch/rollback -> {job_id} (or raises ServiceRefusal)."""
        mode = parse_mode(body.get("mode"))
        targets = parse_targets_payload(body.get("targets"))
        max_parallel = parse_max_parallel(body.get("max_parallel"))
        timeout_s = parse_timeout_s(body.get("timeout_s"))
        kind_pin = parse_str_field(body, "kind_pin")
        ssh_user = parse_str_field(body, "ssh_user", "root") or "root"
        identity = parse_str_field(body, "identity") or None
        ack = body.get("ack")
        states = body.get("states")

        rollback_bin = self._bin_resolver()[1]
        if rollback_bin is None:
            raise ServiceRefusal(
                409,
                REFUSAL_ROLLBACK_BIN_MISSING,
                "dcent-rollback not found (looked: $DCENT_ROLLBACK_BIN, "
                "<repo>/projects/dcentos/tools/dcent-rollback, PATH). "
                "fleet rollback drives that tool per device; install or point "
                "DCENT_ROLLBACK_BIN at it.",
            )

        states_path = ""
        if mode == "dry-run":
            states = check_rollback_dry_run_states(targets, states)
            # Materialize the mapping as a states file (the core's grammar).
            out_dir = self._job_report_dir(f"rollback-states-{self._next_seq()}")
            states_file = out_dir / "states.json"
            states_file.parent.mkdir(parents=True, exist_ok=True)
            states_file.write_text(json.dumps(states, indent=2), encoding="utf-8")
            states_path = str(states_file)
        else:
            check_ack_gate(ack)

        request = {
            "mode": mode,
            "max_parallel": max_parallel,
            "timeout_s": timeout_s,
            "kind_pin": kind_pin,
            "ssh_user": ssh_user,
            "identity": identity,
            "states_path": states_path,
            "_rollback_bin": rollback_bin,
        }
        job = self._new_job("rollback", mode, targets, request)
        self._spawn(self._execute_rollback_job, job)
        return {"job_id": job.job_id}

    def handle_control(self, body: dict[str, Any]) -> dict[str, Any]:
        """POST /api/fleet-batch/control — the E5 remote-control PLAN.

        Body: ``{"operation": "pause"|"resume"|"scaling_reset",
        "targets": [BatchTarget...]}``. Returns the typed per-device plan
        (supported/unsupported with reasons — the backend-supports-it law);
        execution stays with the gated fleet-batch runner. Plan-only: no
        device is contacted.
        """
        operation = body.get("operation")
        if not isinstance(operation, str) or not operation.strip():
            raise ServiceRefusal(400, REFUSAL_USAGE, "operation is required (pause|resume|scaling_reset)")
        targets = parse_targets_payload(body.get("targets"))
        try:
            plan = plan_fleet_control(operation.strip().lower(), targets)
        except FleetControlError as exc:
            raise ServiceRefusal(400, "bad_control_operation", str(exc)) from exc
        return {
            "operation": plan.operation,
            "targets": len(plan.steps),
            "supported": plan.supported_count,
            "unsupported": plan.unsupported_count,
            "steps": [
                {
                    "ip": step.target_ip,
                    "label": step.label,
                    "supported": step.supported,
                    "action": step.action,
                    "reason": step.reason,
                }
                for step in plan.steps
            ],
            "authorizes_execution": False,
            "execution_note": plan.manifest["execution_note"],
            **({"pause_safety": plan.manifest["pause_safety"]} if plan.manifest["pause_safety"] else {}),
            "source": "plan-only",
            "source_label": "dcent fleet-serve (control plan; no device contact)",
        }

    def handle_config(self, body: dict[str, Any]) -> dict[str, Any]:
        """POST /api/fleet-batch/config — the E5 tuning/cooling apply PLAN.

        Body: ``{"kind": "tuning"|"cooling", "payload": {...},
        "targets": [BatchTarget...], "execute": bool, "ack": "YES"}``.
        Returns the typed per-device plan naming the exact daemon route +
        body each supported device would receive (PUT /api/autotuner/active
        for tuning, POST /api/fan for cooling — the grep-verified real
        surface). Dry-run is the default; ``execute=true`` requires the
        typed ``ack: "YES"``. The COOLING SAFETY law refuses any payload
        that would zero the fan floor or disable the fan controller, by
        named refusal. Plan-only: no device is contacted.
        """
        kind = body.get("kind")
        if not isinstance(kind, str) or not kind.strip():
            raise ServiceRefusal(400, REFUSAL_USAGE, "kind is required (tuning|cooling)")
        targets = parse_targets_payload(body.get("targets"))
        payload = body.get("payload")
        execute = body.get("execute")
        if execute in (None, ""):
            execute = False
        if not isinstance(execute, bool):
            raise ServiceRefusal(400, REFUSAL_USAGE, "execute must be a boolean")
        try:
            plan = plan_fleet_config(
                kind.strip().lower(), payload, targets,
                execute=execute, ack=body.get("ack"),
            )
        except FleetConfigError as exc:
            # The planner's own named refusal rides the body verbatim
            # (fan_floor_zero / fan_controller_disabled /
            # confirmation_required / bad_config_* — same shape as control).
            raise ServiceRefusal(400, exc.refusal, str(exc)) from exc
        return {
            "kind": plan.config_kind,
            "mode": plan.mode,
            "targets": len(plan.steps),
            "supported": plan.supported_count,
            "unsupported": plan.unsupported_count,
            "steps": [
                {
                    "ip": step.target_ip,
                    "label": step.label,
                    "supported": step.supported,
                    "action": step.action,
                    "payload": dict(step.payload),
                    "reason": step.reason,
                }
                for step in plan.steps
            ],
            "authorizes_execution": False,
            "execution_note": plan.manifest["execution_note"],
            **({"ack": plan.manifest["ack"]} if "ack" in plan.manifest else {}),
            **({"cooling_safety": plan.manifest["cooling_safety"]}
               if "cooling_safety" in plan.manifest else {}),
            "source": "plan-only",
            "source_label": "dcent fleet-serve (config plan; no device contact)",
        }

    def handle_export(self, body: dict[str, Any]) -> dict[str, Any]:
        """POST /api/fleet-batch/export — the E5 device-export PLAN.

        Body: ``{"targets": [BatchTarget...], "format": "json"|"csv"}``.
        Returns the typed per-device READ plan (the real GET routes —
        /api/status, /api/stats, /api/config/export); never a write verb.
        Plan-only: no device is contacted.
        """
        targets = parse_targets_payload(body.get("targets"))
        fmt = body.get("format", "json")
        if fmt in (None, ""):
            fmt = "json"
        try:
            plan = plan_device_export(targets, fmt)
        except FleetConfigError as exc:
            raise ServiceRefusal(400, exc.refusal, str(exc)) from exc
        return {
            "format": plan.fmt,
            "targets": len(plan.steps),
            "supported": plan.supported_count,
            "unsupported": plan.unsupported_count,
            "reads": list(plan.manifest["reads"]),
            "writes": [],
            "write_law": plan.manifest["write_law"],
            "steps": [
                {
                    "ip": step.target_ip,
                    "label": step.label,
                    "http_port": step.http_port,
                    "supported": step.supported,
                    "reads": list(step.reads),
                    "reason": step.reason,
                }
                for step in plan.steps
            ],
            "authorizes_execution": False,
            "execution_note": plan.manifest["execution_note"],
            "source": "plan-only",
            "source_label": "dcent fleet-serve (export plan; no device contact)",
        }

    # ------------------------------------------------------------------
    # The AxeOS plan dialect (Bitaxe fleet citizen — §5.1/§5.3): the
    # same plan-only law as config/export above, mapped onto the AxeOS
    # surface. Plan-only: no device is contacted; the option lists the
    # bounding law requires arrive WITH the request (the operator's
    # earlier GET /api/system/asic reads — the planner is device-free).
    # ------------------------------------------------------------------

    def handle_bitaxe_config(self, body: dict[str, Any]) -> dict[str, Any]:
        """POST /api/fleet-batch/bitaxe-config — the AxeOS tuning/cooling PLAN.

        Body: ``{"kind": "tuning"|"cooling", "payload": {...}, "targets":
        [BatchTarget...], "asic_options": {ip: <GET /api/system/asic doc>},
        "asic_models": {ip: "<ASICModel|registry profile>"}, "execute":
        bool, "ack": "YES", "restart": bool}``. Returns the typed
        per-device plan naming the exact AxeOS route + body each
        supported device would receive (``PATCH /api/system``). Dry-run
        is the default; ``execute=true`` requires the typed
        ``ack: "YES"``. THE OPTION-LIST BOUNDING LAW: a tuning plan
        requires a known per-target option list (asic_options preferred,
        asic_models registry fallback) and refuses out-of-list values
        pre-contact (the device-side PATCH validates only 1..65535);
        unknown list refuses the tuning kind. The COOLING SAFETY law
        refuses any payload that would zero the fan floor or switch to
        manual without naming a fanspeed. Plan-only: no device contact.
        """
        kind = body.get("kind")
        if not isinstance(kind, str) or not kind.strip():
            raise ServiceRefusal(400, REFUSAL_USAGE, "kind is required (tuning|cooling)")
        targets = parse_targets_payload(body.get("targets"))
        payload = body.get("payload")
        execute = body.get("execute")
        if execute in (None, ""):
            execute = False
        if not isinstance(execute, bool):
            raise ServiceRefusal(400, REFUSAL_USAGE, "execute must be a boolean")
        restart = body.get("restart", False)
        if restart in (None, ""):
            restart = False
        if not isinstance(restart, bool):
            raise ServiceRefusal(400, REFUSAL_USAGE, "restart must be a boolean")
        asic_options = _parse_bitaxe_asic_options(body.get("asic_options"))
        asic_models = body.get("asic_models")
        if asic_models not in (None, ""):
            if not isinstance(asic_models, dict) or not all(
                isinstance(k, str) and isinstance(v, str)
                for k, v in asic_models.items()
            ):
                raise ServiceRefusal(
                    400, REFUSAL_USAGE,
                    "asic_models must be {ip: ASICModel-or-profile-string}",
                )
        else:
            asic_models = None
        try:
            plan = plan_fleet_bitaxe_config(
                kind.strip().lower(), payload, targets,
                asic_options=asic_options, asic_models=asic_models,
                execute=execute, ack=body.get("ack"), restart=restart,
            )
        except FleetConfigError as exc:
            # The planner's own named refusal rides the body verbatim
            # (fan_floor_zero / fan_controller_disabled /
            # out_of_option_list / asic_options_unknown /
            # confirmation_required / bad_config_* — same shape as config).
            raise ServiceRefusal(400, exc.refusal, str(exc)) from exc
        return {
            "kind": plan.config_kind,
            "mode": plan.mode,
            "dialect": "bitaxe",
            "targets": plan.manifest["targets"],
            # DEVICE counts (restart=True adds a step per supported device;
            # the per-step truth is the steps array itself).
            "supported": plan.manifest["supported_devices"],
            "unsupported": plan.manifest["unsupported_devices"],
            "steps": [
                {
                    "ip": step.target_ip,
                    "label": step.label,
                    "kind": step.config_kind,
                    "supported": step.supported,
                    "action": step.action,
                    "payload": dict(step.payload),
                    "reason": step.reason,
                }
                for step in plan.steps
            ],
            "device_actions": plan.manifest["device_actions"],
            "restart": plan.manifest["restart"],
            "authorizes_execution": False,
            "execution_note": plan.manifest["execution_note"],
            **({"ack": plan.manifest["ack"]} if "ack" in plan.manifest else {}),
            **({"option_lists": plan.manifest["option_lists"],
                "bounding_law": plan.manifest["bounding_law"],
                "honest_gap": plan.manifest["honest_gap"]}
               if "bounding_law" in plan.manifest else {}),
            **({"cooling_safety": plan.manifest["cooling_safety"]}
               if "cooling_safety" in plan.manifest else {}),
            "source": "plan-only",
            "source_label": "dcent fleet-serve (bitaxe config plan; no device contact)",
        }

    def handle_bitaxe_export(self, body: dict[str, Any]) -> dict[str, Any]:
        """POST /api/fleet-batch/bitaxe-export — the AxeOS device-export PLAN.

        Body: ``{"targets": [BatchTarget...], "format": "json"|"csv"}``.
        Returns the typed per-device READ plan (the real AxeOS GET routes
        — /api/system/info + /api/system/statistics); never a write
        verb. Plan-only: no device is contacted.
        """
        targets = parse_targets_payload(body.get("targets"))
        fmt = body.get("format", "json")
        if fmt in (None, ""):
            fmt = "json"
        try:
            plan = plan_bitaxe_device_export(targets, fmt)
        except FleetConfigError as exc:
            raise ServiceRefusal(400, exc.refusal, str(exc)) from exc
        return {
            "dialect": "bitaxe",
            "format": plan.fmt,
            "targets": len(plan.steps),
            "supported": plan.supported_count,
            "unsupported": plan.unsupported_count,
            "reads": list(plan.manifest["reads"]),
            "writes": [],
            "write_law": plan.manifest["write_law"],
            "steps": [
                {
                    "ip": step.target_ip,
                    "label": step.label,
                    "http_port": step.http_port,
                    "supported": step.supported,
                    "reads": list(step.reads),
                    "reason": step.reason,
                }
                for step in plan.steps
            ],
            "authorizes_execution": False,
            "execution_note": plan.manifest["execution_note"],
            "source": "plan-only",
            "source_label": "dcent fleet-serve (bitaxe export plan; no device contact)",
        }

    def handle_abort(self, job_id: str) -> dict[str, Any]:
        """POST /jobs/:id/abort — SIGINT semantics (stop launching)."""
        job = self.get_job(job_id)
        if job is None:
            raise ServiceRefusal(404, "unknown_job", f"no such job: {job_id}")
        if job.done:
            return {"job_id": job_id, "aborted": False, "reason": "job already finished"}
        job.abort_requested = True
        job.abort_event.set()
        job.emit({"type": "batch_aborted"})
        return {"job_id": job_id, "aborted": True}

    def handle_inventory(self, targets_param: str, filter_params: list[str] | None = None) -> dict[str, Any]:
        """GET /api/fleet-batch/inventory — controller proxy | plan grammar.

        With ``controller_base`` configured and no explicit ``targets``
        query: proxies the controller's REAL read-only surface
        (``GET /api/fleet/miners``) verbatim (plus provenance). With a
        ``targets`` query (or no controller): parses the CLI's plan
        grammar from text — zero device contact, the F-4 surface.

        ``filter_params``: the ePIC-parity filter expression language
        (repeatable, AND-composed; ``field.op=value`` with
        eq/ne/in/lt/lte/gt/gte/contains/glob/exists/missing). Applies to
        the controller's miner records BEFORE provenance stamps; a
        malformed expression refuses 400 with the grammar in the message.
        """
        filter_terms = compile_filter(filter_params or [])
        generated_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
        if targets_param:
            targets, issues = parse_targets_text(targets_param)
            return {
                "generated_at_ms": generated_ms,
                "miners": [],
                "targets": [t.__dict__ for t in targets],
                "issues": issues,
                "source": "plan-grammar",
                "source_label": "dcent fleet-serve (CLI plan grammar; no device contact)",
                "demo": False,
            }
        base = self.config.controller_base
        if base:
            try:
                payload = self._controller_fetch(base, CONTROLLER_TIMEOUT_S)
            except (urllib.error.URLError, OSError, ValueError) as exc:
                raise ServiceRefusal(
                    502, "controller_unreachable",
                    f"controller {base} unreachable: {exc}",
                ) from exc
            if not isinstance(payload, dict):
                raise ServiceRefusal(
                    502, "controller_bad_payload",
                    f"controller {base} returned a non-object payload",
                )
            payload = dict(payload)
            if filter_terms:
                miners = payload.get("miners")
                if isinstance(miners, list):
                    before = len(miners)
                    miners = [m for m in miners if isinstance(m, dict) and match_record(filter_terms, m)]
                    payload["miners"] = miners
                    payload["filter_applied"] = len(filter_terms)
                    payload["filter_matched"] = len(miners)
                    payload["filter_scanned"] = before
            payload.setdefault("generated_at_ms", generated_ms)
            payload.setdefault("source", "controller")
            payload.setdefault("source_label", "dcent-fleet-controller")
            payload.setdefault("demo", False)
            payload["proxied_by"] = SERVICE_NAME
            return payload
        return {
            "generated_at_ms": generated_ms,
            "miners": [],
            "targets": [],
            "issues": [],
            "source": "none",
            "source_label": (
                "dcent fleet-serve (no controller configured; pass ?targets= "
                "for plan-grammar parsing)"
            ),
            "demo": False,
        }

    # -- job execution (in-process through the CLI's own core) -------------

    def _next_seq(self) -> int:
        with self._lock:
            self._job_seq += 1
            return self._job_seq

    def _spawn(self, fn: Callable[..., None], job: BatchJob) -> None:
        thread = threading.Thread(
            target=fn, args=(job,), name=f"dcent-fleet-serve-{job.job_id}", daemon=True
        )
        thread.start()

    def _job_report_dir(self, name: str) -> Path:
        return Path(self.config.reports_dir) / name

    def _make_plan_provider(self, job: BatchJob, migrate_bin: str, records_file: str):
        """Wrap the CLI plan subprocess; capture rows for the live view."""
        plan_subprocess = self._plan_subprocess

        def provider(target: fb.BatchTarget) -> str:
            cmd = fb.build_plan_command(target, migrate_bin, records_file or None)
            text = plan_subprocess(cmd, 60)
            try:
                job.append_plan_row(fb.parse_plan_text(target.ip, text))
            except Exception:  # noqa: BLE001 — live view only; core owns truth
                pass
            return text

        return provider

    def _make_convert_runner(self, job: BatchJob):
        """Per-device seam: emit device_started, run the CLI's own runner,
        stream the result + append it to the live view."""
        core_runner = self._convert_runner_fn

        def runner(
            target: fb.BatchTarget,
            cmd: list[str],
            timeout_s: int,
            plan_row: Optional[fb.PlanRow],
            now: Callable[[], str],
        ) -> fb.DeviceResult:
            job.emit(
                {"type": "device_started", "ip": target.ip, "label": target.with_label()}
            )
            result = core_runner(target, cmd, timeout_s, plan_row, now)
            job.append_result(result)
            job.emit({"type": "device_result", "result": result.to_dict()})
            return result

        return runner

    def _make_rollback_runner(self, job: BatchJob):
        core_runner = self._rollback_runner_fn

        def runner(
            target: fb.BatchTarget,
            rollback_bin: str,
            ssh_user: str,
            identity: Optional[str],
            timeout_s: int,
            kind_pin: str,
            now: Callable[[], str],
        ) -> fbr.RollbackDeviceResult:
            job.emit(
                {"type": "device_started", "ip": target.ip, "label": target.with_label()}
            )
            result = core_runner(
                target, rollback_bin, ssh_user, identity, timeout_s, kind_pin, now
            )
            job.append_result(result)
            job.emit({"type": "rollback_device_result", "result": result.to_dict()})
            return result

        return runner

    def _write_reports(self, job: BatchJob, report: Any, writer: Callable) -> None:
        try:
            out_dir = self._job_report_dir(report.batch_id)
            json_path, txt_path = writer(report, out_dir)
            job.report_paths = {
                "json": str(json_path),
                "txt": str(txt_path),
            }
        except Exception:  # noqa: BLE001 — report persistence is best-effort
            job.report_paths = {}

    def _execute_convert_job(self, job: BatchJob) -> None:
        """Run the batch IN-PROCESS via the CLI's own core function."""
        req = job.request
        migrate_bin = str(req["_migrate_bin"])
        dry_run = job.mode == "dry-run"
        artifact = str(req.get("artifact", "") or "")
        records_file = ""
        scan_text = str(req.get("scan_records_text", "") or "")
        if scan_text.strip():
            records_path = self._job_report_dir(f"{job.job_id}-records") / "scan-records.txt"
            records_path.parent.mkdir(parents=True, exist_ok=True)
            records_path.write_text(scan_text, encoding="utf-8")
            records_file = str(records_path)

        try:
            if dry_run:
                # Zero device contact (module-enforced in the core); the
                # plan provider runs the tool's own records-first --plan.
                report = fb.run_batch_convert(
                    job.targets,
                    migrate_bin=migrate_bin,
                    artifact="",
                    dry_run=True,
                    records_file=records_file or None,
                    max_parallel=int(req.get("max_parallel", fb.DEFAULT_MAX_PARALLEL)),
                    plan_provider=self._make_plan_provider(job, migrate_bin, records_file),
                    now=job.now,
                )
            else:
                # LIVE: never launch a target the dry-run law would refuse
                # (the GUI's own transport law) — only classified targets
                # reach the core; uncovered targets surface as the CLI's
                # usage-refusal rows, never a fabricated attempt.
                covered = [
                    t for t in job.targets
                    if t.ip not in set(req.get("_dry_run_coverage", []))
                ]
                uncovered = [t for t in job.targets if t not in covered]
                report = fb.run_batch_convert(
                    covered,
                    migrate_bin=migrate_bin,
                    artifact=str(Path(artifact).resolve()) if artifact else artifact,
                    identity=req.get("identity"),
                    ssh_user=str(req.get("ssh_user", "root")),
                    max_parallel=int(req.get("max_parallel", fb.DEFAULT_MAX_PARALLEL)),
                    timeout_s=int(req.get("timeout_s", fb.DEFAULT_DEVICE_TIMEOUT_S)),
                    records_file=records_file or None,
                    dry_run=False,
                    abort_event=job.abort_event,
                    plan_provider=self._make_plan_provider(job, migrate_bin, records_file),
                    convert_runner=self._make_convert_runner(job),
                    now=job.now,
                )
                for target in uncovered:
                    row = fb.DeviceResult(
                        ip=target.ip,
                        label=target.label,
                        firmware_class=target.firmware_class,
                        board=target.board,
                        artifact=target.artifact or artifact,
                        executed=False,
                        dry_run=False,
                        route="unknown",
                        exit_code=2,
                        verdict="usage_error",
                        readback=fb.READBACK_NOT_REACHED,
                        stage_reached=None,
                        detail=(
                            "no classification input — refused before contact "
                            "(dry-run law)"
                        ),
                        started_at=report.started_at,
                        finished_at=job.now(),
                    )
                    report.results.append(row)
                    report.plan_rows.append(fb.PlanRow(ip=target.ip, unreachable=True))
                    job.append_result(row)
                    job.emit({"type": "device_result", "result": row.to_dict()})
        except Exception as exc:  # noqa: BLE001 — isolation law; surface honestly
            job.finish(final=None, error=f"executor error: {exc!r}")
            return

        job.batch_id = report.batch_id
        final = report.to_dict()
        self._write_reports(job, report, fb.write_report)
        if job.mode == "dry-run":
            with self._lock:
                self._retained["convert"] = {
                    "job_id": job.job_id,
                    "batch_id": report.batch_id,
                    "ips": {r.ip for r in report.results},
                    "at": job.now(),
                }
        job.emit({"type": "batch_done", "report": final})
        job.finish(final=final)

    def _execute_rollback_job(self, job: BatchJob) -> None:
        """Run the rollback batch IN-PROCESS via the CLI's own core."""
        req = job.request
        try:
            report = fbr.run_batch_rollback(
                job.targets,
                rollback_bin=str(req["_rollback_bin"]),
                max_parallel=int(req.get("max_parallel", fbr.DEFAULT_MAX_PARALLEL)),
                timeout_s=int(req.get("timeout_s", fbr.DEFAULT_DEVICE_TIMEOUT_S)),
                ssh_user=str(req.get("ssh_user", "root")),
                identity=req.get("identity"),
                kind_pin=str(req.get("kind_pin", "") or ""),
                dry_run=job.mode == "dry-run",
                states_path=req.get("states_path") or None,
                abort_event=job.abort_event,
                device_runner=self._make_rollback_runner(job),
                now=job.now,
            )
        except Exception as exc:  # noqa: BLE001 — isolation law; surface honestly
            job.finish(final=None, error=f"executor error: {exc!r}")
            return

        job.batch_id = report.batch_id
        final = report.to_dict()
        self._write_reports(job, report, fbr.write_report)
        if job.mode == "dry-run":
            with self._lock:
                self._retained["rollback"] = {
                    "job_id": job.job_id,
                    "batch_id": report.batch_id,
                    "ips": {r.ip for r in report.results},
                    "at": job.now(),
                }
        job.emit({"type": "rollback_done", "report": final})
        job.finish(final=final)


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------


@dataclass
class FleetBatchServiceConfig:
    """Service configuration (bind is loopback-only by default — never 0.0.0.0)."""

    bind: str = DEFAULT_BIND
    port: int = DEFAULT_PORT
    controller_base: str = ""     # opt-in inventory proxy (no default reach)
    reports_dir: str = "fleet-serve-reports"


# ---------------------------------------------------------------------------
# WebSocket (RFC 6455): server->client text frames only — the GUI never
# sends frames; socket errors are its documented fallback to polling.
# ---------------------------------------------------------------------------


def ws_accept_key(sec_websocket_key: str) -> str:
    digest = hashlib.sha1(
        (sec_websocket_key.strip() + WS_MAGIC_GUID).encode("ascii")
    ).digest()
    return base64.b64encode(digest).decode("ascii")


def ws_send_text(wfile: Any, text: str) -> None:
    """Write one unmasked text frame (server->client)."""
    payload = text.encode("utf-8")
    header = bytearray((0x81,))  # FIN + opcode 1 (text)
    n = len(payload)
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126)
        header += n.to_bytes(2, "big")
    else:
        header.append(127)
        header += n.to_bytes(8, "big")
    wfile.write(bytes(header) + payload)
    wfile.flush()


# ---------------------------------------------------------------------------
# The HTTP server (stdlib ThreadingHTTPServer; serve.py pattern)
# ---------------------------------------------------------------------------


class FleetBatchHTTPServer:
    """Serves the documented contract; injects a :class:`FleetBatchService`."""

    def __init__(self, service: FleetBatchService) -> None:
        self._service = service
        self._httpd: Any = None
        self._thread: Optional[threading.Thread] = None

    @property
    def port(self) -> int:
        if self._httpd is not None:
            return int(self._httpd.server_address[1])
        return self._service.config.port

    def start(self) -> int:
        service = self._service

        class _Handler(BaseHTTPRequestHandler):
            # HTTP/1.1 keep-alive (browser fetch + WS handshake posture);
            # every non-WS response carries an explicit Content-Length.
            protocol_version = "HTTP/1.1"

            # The daemon owns logging; silence the stderr access log.
            def log_message(self, *args: Any) -> None:  # noqa: D401
                return

            # -- helpers ---------------------------------------------------

            def _cors(self) -> None:
                # The GUI is a browser app; the documented contract is
                # cross-origin fetch + WS from localhost dev servers. No
                # credentials exist (unauthenticated, loopback default).
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type")

            def _send_json(self, code: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload, indent=2).encode("utf-8")
                self.send_response(code)
                self._cors()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _send_text(self, code: int, text: str) -> None:
                body = text.encode("utf-8")
                self.send_response(code)
                self._cors()
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _read_json_body(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0") or 0)
                if length <= 0:
                    raise ServiceRefusal(400, REFUSAL_USAGE, "empty request body")
                raw = self.rfile.read(length)
                try:
                    body = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, ValueError) as exc:
                    raise ServiceRefusal(
                        400, REFUSAL_USAGE, f"request body is not JSON: {exc}"
                    ) from exc
                if not isinstance(body, dict):
                    raise ServiceRefusal(
                        400, REFUSAL_USAGE, "request body must be a JSON object"
                    )
                return body

            def _refusal(self, exc: ServiceRefusal) -> None:
                self._send_json(exc.status, exc.body())

            def _route(self) -> tuple[str, Optional[str]]:
                parsed = urlparse(self.path)
                parts = [p for p in parsed.path.split("/") if p]
                # /api/fleet-batch/... -> tail after the prefix
                if parts[:2] == ["api", "fleet-batch"]:
                    rest = parts[2:]
                    if not rest:
                        return "root", None
                    head = rest[0]
                    if head == "jobs" and len(rest) >= 2:
                        if len(rest) == 2:
                            return "job", rest[1]
                        if len(rest) == 3 and rest[2] == "abort":
                            return "abort", rest[1]
                        if len(rest) == 3 and rest[2] == "events":
                            return "events", rest[1]
                    if head == "convert" and len(rest) == 1:
                        return "convert", None
                    if head == "rollback" and len(rest) == 1:
                        return "rollback", None
                    if head == "control" and len(rest) == 1:
                        return "control", None
                    if head == "config" and len(rest) == 1:
                        return "config", None
                    if head == "export" and len(rest) == 1:
                        return "export", None
                    if head == "bitaxe-config" and len(rest) == 1:
                        return "bitaxe-config", None
                    if head == "bitaxe-export" and len(rest) == 1:
                        return "bitaxe-export", None
                    if head == "jobs" and len(rest) == 1:
                        return "jobs", None
                    if head == "inventory" and len(rest) == 1:
                        return "inventory", None
                    if head == "healthz" and len(rest) == 1:
                        return "healthz", None
                if parts == ["api", "fleet-batch"]:
                    return "root", None
                if not parts:
                    return "banner", None
                return "unknown", None

            # -- verbs ------------------------------------------------------

            def do_GET(self) -> None:  # noqa: N802 (stdlib API)
                route, arg = self._route()
                try:
                    if route == "healthz":
                        self._send_text(200, "ok\n")
                    elif route == "banner":
                        self._send_text(200, service_banner(service))
                    elif route == "root":
                        self._send_json(200, service_info(service))
                    elif route == "jobs":
                        self._send_json(200, {"jobs": service.list_jobs()})
                    elif route == "inventory":
                        qs = parse_qs(urlparse(self.path).query)
                        targets_param = (qs.get("targets") or [""])[0]
                        filter_params = qs.get("filter") or []
                        try:
                            self._send_json(200, service.handle_inventory(targets_param, filter_params))
                        except FleetFilterError as exc:
                            self._refusal(ServiceRefusal(400, "bad_filter", str(exc)))
                    elif route == "job":
                        job = service.get_job(arg or "")
                        if job is None:
                            self._refusal(ServiceRefusal(
                                404, "unknown_job", f"no such job: {arg}"
                            ))
                            return
                        if job.error is not None and job.final is None:
                            self._refusal(ServiceRefusal(
                                500, "executor_error", job.error
                            ))
                            return
                        # The report dict IS the body (the GUI validates it
                        # directly); additive keys ride alongside.
                        payload = job.partial_dict()
                        payload["job"] = job.summary_view()
                        self._send_json(200, payload)
                    elif route == "events":
                        self._handle_events(arg or "")
                    else:
                        self._refusal(ServiceRefusal(
                            404, "not_found", f"no such route: {self.path}"
                        ))
                except ServiceRefusal as exc:
                    self._refusal(exc)
                except Exception as exc:  # pragma: no cover — defensive
                    try:
                        self._refusal(ServiceRefusal(500, "internal_error", repr(exc)))
                    except Exception:
                        pass

            def do_HEAD(self) -> None:  # noqa: N802
                self.do_GET()

            def do_POST(self) -> None:  # noqa: N802
                route, arg = self._route()
                try:
                    if route == "convert":
                        self._send_json(202, service.handle_convert(self._read_json_body()))
                    elif route == "rollback":
                        self._send_json(202, service.handle_rollback(self._read_json_body()))
                    elif route == "control":
                        self._send_json(200, service.handle_control(self._read_json_body()))
                    elif route == "config":
                        self._send_json(200, service.handle_config(self._read_json_body()))
                    elif route == "export":
                        self._send_json(200, service.handle_export(self._read_json_body()))
                    elif route == "bitaxe-config":
                        self._send_json(200, service.handle_bitaxe_config(self._read_json_body()))
                    elif route == "bitaxe-export":
                        self._send_json(200, service.handle_bitaxe_export(self._read_json_body()))
                    elif route == "abort":
                        self._send_json(200, service.handle_abort(arg or ""))
                    else:
                        self._refusal(ServiceRefusal(
                            404, "not_found", f"no such route: {self.path}"
                        ))
                except ServiceRefusal as exc:
                    self._refusal(exc)
                except Exception as exc:  # pragma: no cover — defensive
                    try:
                        self._refusal(ServiceRefusal(500, "internal_error", repr(exc)))
                    except Exception:
                        pass

            def do_OPTIONS(self) -> None:  # noqa: N802 — CORS preflight
                self.send_response(204)
                self._cors()
                self.send_header("Content-Length", "0")
                self.end_headers()

            # -- the events socket (optional WS live progress) -------------

            def _handle_events(self, job_id: str) -> None:
                job = service.get_job(job_id)
                if job is None:
                    self._refusal(ServiceRefusal(
                        404, "unknown_job", f"no such job: {job_id}"
                    ))
                    return
                upgrade = (self.headers.get("Upgrade") or "").lower()
                key = self.headers.get("Sec-WebSocket-Key")
                if upgrade != "websocket" or not key:
                    self._refusal(ServiceRefusal(
                        400, "websocket_required",
                        "this route serves the WebSocket events stream "
                        "(send Upgrade: websocket); polling GET /jobs/:id "
                        "is the fallback contract",
                    ))
                    return
                self.send_response(101)
                self._cors()
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
                self.send_header("Sec-WebSocket-Accept", ws_accept_key(key))
                self.end_headers()
                # Stream the event log from index 0 (a late subscriber
                # replays the whole job), then follow until the job is done.
                sent = 0
                try:
                    with job.cond:
                        while True:
                            while sent < len(job.events):
                                event = job.events[sent]
                                sent += 1
                                ws_send_text(self.wfile, json.dumps(event))
                            if job.done:
                                break
                            job.cond.wait(timeout=1.0)
                except (BrokenPipeError, ConnectionError, OSError):
                    pass  # client went away; polling is the safety net
                self.close_connection = True

        cfg = self._service.config
        self._httpd = ThreadingHTTPServer((cfg.bind, cfg.port), _Handler)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="dcent-fleet-serve-http",
            daemon=True,
        )
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:  # pragma: no cover — best-effort
                pass
        if self._thread is not None:
            self._thread.join(timeout=5.0)


def service_banner(service: FleetBatchService) -> str:
    cfg = service.config
    lines = [
        SERVICE_NAME,
        f"  bind: {cfg.bind}:{cfg.port}"
        + ("" if cfg.bind in LOOPBACK_BINDS else "  (NOT loopback — operator choice)"),
        "",
        "GET  /api/fleet-batch/healthz           liveness",
        "GET  /api/fleet-batch/inventory         controller proxy | ?targets= plan grammar | ?filter= expression",
        "POST /api/fleet-batch/control           remote-control PLAN (pause|resume|scaling_reset; plan-only)",
        "POST /api/fleet-batch/config             tuning|cooling apply PLAN (dry-run default;",
        "                                       execute=true needs ack:YES; fan-floor law)",
        "POST /api/fleet-batch/export             device-export PLAN (json|csv; reads-only GETs)",
        "POST /api/fleet-batch/bitaxe-config      AxeOS tuning|cooling PLAN (option-list",
        "                                       bounding law; dry-run default; ack:YES; fan-floor law)",
        "POST /api/fleet-batch/bitaxe-export      AxeOS device-export PLAN (reads-only GETs)",
        "POST /api/fleet-batch/convert           {mode,targets,max_parallel,timeout_s,",
        "                                       scan_records_text,artifact,ack} -> {job_id}",
        "POST /api/fleet-batch/rollback          {mode,targets,max_parallel,timeout_s,",
        "                                       kind_pin,ack,states} -> {job_id}",
        "GET  /api/fleet-batch/jobs              job list",
        "GET  /api/fleet-batch/jobs/:id          partial | final batch report (poll)",
        "POST /api/fleet-batch/jobs/:id/abort    SIGINT semantics",
        "WS   /api/fleet-batch/jobs/:id/events   BatchJobEvent frames (optional)",
        "",
        "Gates (fail-closed): live convert needs a retained dry-run plan +",
        "artifact + ack:YES; live rollback needs ack:YES; rollback dry-run",
        "needs states coverage. Batches run in-process through the CLI's",
        "own core (dcent-migrate / dcent-rollback per device, every tool",
        "gate intact). The service adds no device reach of its own.",
        "",
        f"Fund DCENT_OS: {FUND_URL}",
    ]
    return "\n".join(lines) + "\n"


def service_info(service: FleetBatchService) -> dict[str, Any]:
    cfg = service.config
    return {
        "service": SERVICE_NAME,
        "bind": cfg.bind,
        "port": cfg.port,
        "loopback_only": cfg.bind in LOOPBACK_BINDS,
        "controller_base": cfg.controller_base or None,
        "contract": {
            "POST /api/fleet-batch/convert": "{mode,targets,max_parallel,timeout_s,scan_records_text,artifact[,ack]} -> 202 {job_id}",
            "POST /api/fleet-batch/rollback": "{mode,targets,max_parallel,timeout_s,kind_pin[,ack,states]} -> 202 {job_id}",
            "POST /api/fleet-batch/config": "{kind:tuning|cooling,payload,targets[,execute,ack]} -> 200 config plan",
            "POST /api/fleet-batch/export": "{targets[,format:json|csv]} -> 200 export plan (reads-only)",
            "POST /api/fleet-batch/bitaxe-config": "{kind,payload,targets[,asic_options,asic_models,execute,ack,restart]} -> 200 AxeOS config plan (option-list bounded)",
            "POST /api/fleet-batch/bitaxe-export": "{targets[,format:json|csv]} -> 200 AxeOS export plan (reads-only)",
            "GET /api/fleet-batch/jobs/:id": "partial | final BatchReport | RollbackBatchReport",
            "POST /api/fleet-batch/jobs/:id/abort": "SIGINT semantics",
            "WS /api/fleet-batch/jobs/:id/events": "BatchJobEvent frames (optional; poll fallback)",
        },
        "gates": [
            "live convert: retained dry-run coverage + artifact + ack YES",
            "live rollback: ack YES",
            "rollback dry-run: states coverage for every target",
        ],
        "fund": FUND_URL,
    }


__all__ = [
    "DEFAULT_BIND",
    "DEFAULT_PORT",
    "LOOPBACK_BINDS",
    "MAX_PARALLEL_LIMIT",
    "FleetBatchService",
    "FleetBatchServiceConfig",
    "FleetBatchHTTPServer",
    "BatchJob",
    "ServiceRefusal",
    "check_ack_gate",
    "check_live_convert_gates",
    "check_rollback_dry_run_states",
    "parse_target_payload",
    "parse_targets_payload",
    "parse_targets_text",
    "parse_mode",
    "records_coverage",
    "service_banner",
    "service_info",
    "uncovered_targets",
    "ws_accept_key",
    "ws_send_text",
]
