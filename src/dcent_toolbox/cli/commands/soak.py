# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent soak`` — per-FSM live-soak harness (Wave I Lane C).

Operationalizes ``PRODUCTION-READINESS-MATRIX.md`` §8: the 5 default-off
FSMs + Stratum V2 must each be promoted to ``enabled=true`` ONE AT A TIME on
a healthy unit and soaked before a production claim.

This command is the **safe, read-only / planning** half of the harness:

- default (no flags)  -> prints the ordered per-FSM PLAN. ``device_contact:
  none`` — contacts nothing.
- ``--observe``       -> polls ``/api/status`` read-only to capture a baseline
  + an SLA verdict against the *current* state. ``device_contact: get_only``
  — HTTP GET only, never writes config, never enables an FSM, never touches
  fans or NAND.

The **destructive** enable+restart+soak (reversible ``/tmp`` staging) lives in
the ``dcent_soak.sh`` helper shipped with the DCENT_OS firmware
(github.com/DCentralTech/DCENT_OS) and requires an explicit operator ``--yes``
there. This command never performs it — keeping the toolbox side fail-safe and
unit-testable.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any, Optional

from rich.console import Console
from rich.markup import escape

# NOTE: ``httpx`` is imported lazily inside ``_fetch_status`` (its only call
# site) so this module — and therefore the whole ``dcent`` CLI — stays
# importable on a pruned distribution that lacks the optional HTTP dep. Every
# other heavy-dep command (serve/tui/stratum) gates its imports the same way.

# Per-FSM SLA: final hashrate must stay within this fraction of baseline.
HASHRATE_TOLERANCE = 0.05
# Default "hot" chip-temp ceiling (matches dcentrald thermal "hot_temp_c").
DEFAULT_HOT_TEMP_C = 65.0
# Stratum V2 soak SLA (matrix §8).
SV2_MIN_SHARES = 50
SV2_MIN_MINUTES = 30

_DEFAULT_PORT = 8080
_DEFAULT_INTERVAL_S = 30.0
_DEFAULT_MINUTES = 10
_DEFAULT_TIMEOUT = 10.0

# Ordered FSM registry (matrix §8 enable order). Each: name -> (section, key,
# endpoint, description). `key`'s presence/truthiness is the enable signal.
FSM_REGISTRY: tuple[tuple[str, str, str, str, str], ...] = (
    ("thermal_supervisor", "thermal.supervisor", "enabled", "/api/thermal/supervisor",
     "6-layer thermal supervisor FSM"),
    ("bad_chip", "autotune.bad_chip", "enabled", "/api/chips",
     "per-chip bad-chip blacklist FSM"),
    ("dps", "thermal", "dps_enabled", "/api/thermal/supervisor",
     "Dynamic Performance Scaling thermal governor"),
    ("smart_failover", "stratum", "smart_failover_enabled", "/api/pools.failover",
     "pool-failover smart-switch sub-FSM"),
    ("vnish_phase", "autotune.vnish_phase", "enabled", "/api/status",
     "VNish-shape 5-phase autotune adapter"),
    ("sv2", "pool", "sv2_url", "/api/status",
     "Stratum V2 (Noise_NX) — set pool.sv2_url to a live SV2 pool"),
)

# build_plan() unpacks each row into exactly 5 names; guard the static data so
# a mis-sized entry fails loudly at import rather than as a cryptic unpack error.
assert all(len(row) == 5 for row in FSM_REGISTRY), "FSM_REGISTRY entries must have exactly 5 elements"

# Endpoint enable-field where it differs from the registry `key`. The thermal
# supervisor endpoint reports `configured_enabled` (rest.rs:8539-8583), not the
# operator-facing TOML `enabled`. Everything else uses the registry `key`.
ENABLE_FIELD_OVERRIDE = {"thermal_supervisor": "configured_enabled"}


def fsm_names() -> list[str]:
    return [row[0] for row in FSM_REGISTRY]


def _nested_get(payload: Any, dotted: str) -> Any:
    cur = payload
    for part in dotted.split('.'):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def enable_state(payload: Any, field: str) -> Optional[bool]:
    """Read an enable field from a payload. True/False/None(unobservable). Pure."""
    if not isinstance(payload, dict):
        return None
    v = _nested_get(payload, field)
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return bool(v.strip())
    if isinstance(v, (int, float)):
        return v != 0
    return None


def evaluate_enable_proof(
    plan: list[dict[str, str]],
    payloads: dict[str, Optional[dict[str, Any]]],
) -> dict[str, Any]:
    """Prove each selected FSM is actually enabled from its own endpoint. Pure.

    ``payloads`` maps ``endpoint -> payload|None`` (None = unreachable). A field
    that is absent, unreadable, or falsy fails closed (``all_enabled`` False);
    only a positively-observed truthy enable field counts as proven-enabled.
    """
    results: dict[str, Any] = {}
    reasons: list[str] = []
    all_enabled = bool(plan)
    if not plan:
        reasons.append('no FSM selected — nothing to prove enabled')
    for p in plan:
        field = ENABLE_FIELD_OVERRIDE.get(p['fsm'], p['key'])
        st = enable_state(payloads.get(p['endpoint']), field)
        results[p['fsm']] = {
            'endpoint': p['endpoint'], 'field': field,
            'enabled': st is True, 'state': st,
        }
        if st is not True:
            all_enabled = False
            reasons.append(
                f"{p['fsm']}: enable-signal {field} "
                + (
                    'not observable at ' + p['endpoint']
                    + ' (unreachable/absent) — cannot prove FSM enabled'
                    if st is None
                    else f'={st!r} — FSM not enabled'
                )
            )
    return {'all_enabled': all_enabled, 'fsm': results, 'reasons': reasons}


def combine_observe_verdict(sla: dict[str, Any], proof: dict[str, Any]) -> dict[str, Any]:
    """Fold the SLA verdict with the enable-proof gate. Fail-closed. Pure.

    PASS requires BOTH the SLA PASS AND every selected FSM proven enabled. When
    the FSM is not proven enabled the verdict is the new non-PASS
    ``FSM_NOT_ENABLED`` (exit 1), never a clean PASS on unenabled FSM state.
    """
    if not proof['all_enabled']:
        return {
            **sla,
            'verdict': 'FSM_NOT_ENABLED',
            'reasons': proof['reasons'] + sla.get('reasons', []),
            'enable_proof': proof,
        }
    return {**sla, 'enable_proof': proof}


def build_plan(fsm_filter: Optional[str]) -> list[dict[str, str]]:
    """Resolve the ordered per-FSM plan. Pure (testable).

    ``fsm_filter`` is a comma list of names; ``None``/empty selects all.
    Unknown names are ignored (the plan only contains real FSMs).
    """
    selected = None
    if fsm_filter:
        selected = {n.strip() for n in fsm_filter.split(",") if n.strip()}
    plan: list[dict[str, str]] = []
    for name, section, key, endpoint, desc in FSM_REGISTRY:
        if selected is not None and name not in selected:
            continue
        target = "<sv2 pool url>" if name == "sv2" else "true"
        plan.append({
            "fsm": name,
            "toml": f"[{section}].{key} = {target}",
            "endpoint": endpoint,
            "description": desc,
            "section": section,
            "key": key,
        })
    return plan


def evaluate_sla(
    baseline_hashrate_ghs: float,
    samples: list[dict[str, float]],
    hot_temp_c: float = DEFAULT_HOT_TEMP_C,
) -> dict[str, Any]:
    """Compute a per-FSM soak verdict from a sample series. Pure (testable).

    Each sample: ``{"hashrate_ghs", "max_temp_c", "rejected"}``. SLA:
      * hashrate: last sample >= (1 - tol) * baseline
      * temps:    every sample's max_temp_c < hot_temp_c
      * rejects:  rejected count did not increase across the window
    """
    reasons: list[str] = []
    if not samples:
        return {"verdict": "FAIL", "reasons": ["no samples collected"]}

    final_hr = float(samples[-1].get("hashrate_ghs", 0.0))
    worst_temp = max(float(s.get("max_temp_c", 0.0)) for s in samples)

    # S5-1: a soak can only PASS if it actually OBSERVED the unit mining under
    # load with real telemetry. A non-positive baseline (unit not mining at the
    # first poll) makes the hashrate floor 0.0 so ANY reading trivially clears it;
    # a non-positive final reading means the unit isn't mining at the end; an
    # all-zero temp series (empty `chains` / no thermal telemetry) makes the temp
    # SLA vacuous. In each case the soak proved nothing, so it must NOT PASS —
    # fail closed to INSUFFICIENT_DATA (the caller treats any non-PASS as exit 1,
    # so a matrix-§8 promotion is never granted on a soak that observed nothing).
    insufficient: list[str] = []
    if baseline_hashrate_ghs <= 0.0:
        insufficient.append(
            f"baseline hashrate {baseline_hashrate_ghs:.1f} GH/s non-positive "
            "(unit not mining at first poll) — no real hashrate floor to hold"
        )
    if final_hr <= 0.0:
        insufficient.append(
            f"final hashrate {final_hr:.1f} GH/s non-positive "
            "(unit not mining at end of window)"
        )
    if worst_temp <= 0.0:
        insufficient.append(
            "no thermal telemetry (all samples max_temp_c<=0) — cannot confirm "
            "the unit stayed under the hot threshold"
        )
    if insufficient:
        return {
            "verdict": "INSUFFICIENT_DATA",
            "reasons": insufficient,
            "hashrate_ok": False,
            "temps_ok": False,
            "rejects_ok": False,
            "final_hashrate_ghs": final_hr,
            "baseline_hashrate_ghs": baseline_hashrate_ghs,
            "worst_temp_c": worst_temp,
        }

    floor = baseline_hashrate_ghs * (1.0 - HASHRATE_TOLERANCE)
    hashrate_ok = final_hr >= floor
    if not hashrate_ok:
        reasons.append(
            f"hashrate {final_hr:.1f} GH/s below floor {floor:.1f} "
            f"({HASHRATE_TOLERANCE*100:.0f}% under baseline {baseline_hashrate_ghs:.1f})"
        )

    temps_ok = worst_temp < hot_temp_c
    if not temps_ok:
        reasons.append(f"max chip temp {worst_temp:.1f}C >= hot threshold {hot_temp_c:.1f}C")

    first_rej = float(samples[0].get("rejected", 0.0))
    last_rej = float(samples[-1].get("rejected", 0.0))
    rejects_ok = last_rej <= first_rej
    if not rejects_ok:
        reasons.append(f"rejected shares grew {first_rej:.0f} -> {last_rej:.0f}")

    verdict = "PASS" if (hashrate_ok and temps_ok and rejects_ok) else "FAIL"
    return {
        "verdict": verdict,
        "reasons": reasons,
        "hashrate_ok": hashrate_ok,
        "temps_ok": temps_ok,
        "rejects_ok": rejects_ok,
        "final_hashrate_ghs": final_hr,
        "baseline_hashrate_ghs": baseline_hashrate_ghs,
        "worst_temp_c": worst_temp,
    }


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "soak",
        help="Plan / observe a per-FSM live soak (matrix §8). Read-only & safe.",
        description=(
            "Per-FSM live-soak harness. Default prints the ordered enable PLAN "
            "(device_contact: none). --observe polls /api/status read-only for "
            "a baseline + SLA verdict (device_contact: get_only). It NEVER "
            "enables an FSM, edits config, touches fans, or writes NAND — the "
            "destructive reversible enable is dcent_soak.sh --yes."
        ),
    )
    parser.add_argument("miner_ip", nargs="?", help="Miner IP / hostname (required for --observe)")
    parser.add_argument("--fsm", default="", help=f"Comma list to soak (default all: {','.join(fsm_names())})")
    parser.add_argument("--minutes", type=int, default=_DEFAULT_MINUTES, help=f"Soak window minutes (default {_DEFAULT_MINUTES})")
    parser.add_argument("--interval", type=float, default=_DEFAULT_INTERVAL_S, help=f"Poll interval seconds (default {_DEFAULT_INTERVAL_S})")
    parser.add_argument("--port", type=int, default=_DEFAULT_PORT, help=f"dcentrald API port (default {_DEFAULT_PORT})")
    parser.add_argument("--timeout", type=float, default=_DEFAULT_TIMEOUT, help="Per-request HTTP timeout")
    parser.add_argument("--observe", action="store_true", help="Read-only poll for a baseline + SLA verdict (no enable)")
    parser.add_argument("--max-iterations", type=int, default=0, help="Cap --observe polls (0=window-derived; for tests/CI)")
    parser.add_argument("--json", dest="output_format", action="store_const", const="json", default="table", help="Output as JSON")
    parser.set_defaults(func=run)


def run(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    plan = build_plan(args.fsm)

    if not args.observe:
        _print_plan(plan, console, fmt)
        sys.exit(0)

    if not args.miner_ip:
        console.print("[red]--observe requires a miner_ip[/red]")
        sys.exit(2)
    _run_observe(args, plan, console, fmt)


def _print_plan(plan: list[dict[str, str]], console: Console, fmt: str) -> None:
    if fmt == "json":
        sys.stdout.write(json.dumps({
            "device_contact": "none",
            "mode": "plan",
            "order": [p["fsm"] for p in plan],
            "plan": plan,
            "sla": {
                "per_fsm": "final hashrate within 5% of baseline, max temp < hot, no new rejects",
                "sv2": f">={SV2_MIN_SHARES} accepted shares / >={SV2_MIN_MINUTES} min / 0 OOM / 0 V1 regression",
            },
            "execute_with": "dcent_soak.sh <ip> --yes  (DCENT_OS firmware repo github.com/DCentralTech/DCENT_OS; reversible /tmp, never NAND, never raises fans)",
        }, indent=2) + "\n")
        return
    console.print("[bold]dcent soak — PLAN[/bold]  (device_contact: none — nothing contacted)")
    console.print("  One FSM at a time, matrix §8 order. Each is reversible /tmp staging; never NAND; never raises fans.")
    for i, p in enumerate(plan, 1):
        console.print(f"  {i}. [cyan]{p['fsm']}[/cyan]  set {escape(p['toml'])}  -> poll {p['endpoint']}")
        console.print(f"     {p['description']}")
    console.print(f"  SLA (per FSM): final hashrate within {HASHRATE_TOLERANCE*100:.0f}% of baseline, max temp < hot, no new rejects.")
    console.print(f"  SLA (SV2): >={SV2_MIN_SHARES} shares / >={SV2_MIN_MINUTES} min / 0 OOM / 0 V1 regression.")
    console.print("  [yellow]Execute the actual reversible enable with:[/yellow] dcent_soak.sh <ip> --yes  (DCENT_OS firmware repo github.com/DCentralTech/DCENT_OS)")


def _fetch_status(url: str, timeout: float) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    try:
        import httpx
    except ImportError as exc:
        return None, f"httpx unavailable: {exc}"
    try:
        resp = httpx.get(url, timeout=timeout)
        resp.raise_for_status()
        payload = resp.json()
    except httpx.HTTPError as exc:
        return None, f"HTTP error: {exc}"
    except ValueError as exc:
        # httpx's Response.json() decodes via stdlib json, so a malformed body
        # raises json.JSONDecodeError, which subclasses ValueError.
        return None, f"JSON decode error: {exc}"
    if not isinstance(payload, dict):
        return None, f"unexpected payload shape: {type(payload).__name__}"
    return payload, None


def status_sample(payload: dict[str, Any]) -> dict[str, float]:
    """Extract the SLA-relevant fields from an /api/status payload. Pure."""
    chains = payload.get("chains", []) or []
    temps = [float(c.get("temp_c", 0.0)) for c in chains if isinstance(c, dict)]
    return {
        "hashrate_ghs": float(payload.get("hashrate_ghs", 0.0) or 0.0),
        "accepted": float(payload.get("accepted", 0.0) or 0.0),
        "rejected": float(payload.get("rejected", 0.0) or 0.0),
        "max_temp_c": max(temps) if temps else 0.0,
    }


def _run_observe(args: argparse.Namespace, plan: list[dict[str, str]], console: Console, fmt: str) -> None:
    url = f"http://{args.miner_ip}:{args.port}/api/status"
    iters = args.max_iterations or max(1, int((args.minutes * 60) / args.interval))
    samples: list[dict[str, float]] = []
    errors = 0
    for i in range(iters):
        if i:
            time.sleep(args.interval)
        payload, err = _fetch_status(url, args.timeout)
        if err is not None or payload is None:
            errors += 1
            if fmt == "table":
                console.print(f"  poll {i+1}/{iters}: [yellow]unreachable[/yellow] — {err}")
            continue
        s = status_sample(payload)
        samples.append(s)
        if fmt == "table":
            console.print(f"  poll {i+1}/{iters}: hashrate_ghs={s['hashrate_ghs']:.1f} max_temp_c={s['max_temp_c']:.1f}")

    baseline = samples[0]["hashrate_ghs"] if samples else 0.0

    # CE-380: read-only per-FSM enable proof. Fetch each UNIQUE selected
    # endpoint once and prove the FSM under soak is actually enabled — a soak
    # of an FSM that is OFF proves nothing, so PASS is gated on it. GET-only;
    # device_contact stays get_only. None on any error → fail closed.
    enable_payloads: dict[str, Optional[dict[str, Any]]] = {}
    for ep in {p["endpoint"] for p in plan}:
        payload, _ = _fetch_status(f"http://{args.miner_ip}:{args.port}{ep}", args.timeout)
        enable_payloads[ep] = payload
    sla = evaluate_sla(baseline, samples)
    verdict = combine_observe_verdict(sla, evaluate_enable_proof(plan, enable_payloads))
    if fmt == "json":
        sys.stdout.write(json.dumps({
            "device_contact": "get_only",
            "mode": "observe",
            "miner_ip": args.miner_ip,
            "url": url,
            "order": [p["fsm"] for p in plan],
            "samples": samples,
            "poll_errors": errors,
            "verdict": verdict,
        }, indent=2) + "\n")
        sys.exit(0 if verdict["verdict"] == "PASS" else 1)
    console.print(f"[bold]observe verdict:[/bold] {verdict['verdict']}")
    proof = verdict.get("enable_proof", {})
    for fsm, info in proof.get("fsm", {}).items():
        st = info.get("state")
        label = "enabled" if info.get("enabled") else (
            "UNOBSERVABLE" if st is None else f"NOT-ENABLED ({st!r})"
        )
        style = "green" if info.get("enabled") else "yellow"
        console.print(
            f"  [{style}]{fsm}[/{style}]: enable-signal {info.get('field')} "
            f"@ {info.get('endpoint')} -> {label}"
        )
    for r in verdict.get("reasons", []):
        console.print(f"  - {r}")
    sys.exit(0 if verdict["verdict"] == "PASS" else 1)
