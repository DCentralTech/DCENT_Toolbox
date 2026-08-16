# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""W13.D3 — ``dcent pvt show`` / ``dcent pvt validate`` subcommands.

Read-only PVT (Process-Voltage-Temperature) envelope inspection +
validation for the 15 BHB42xxx SKUs.

- ``dcent pvt show <SKU>`` — print the PVT envelope + freq/volt levels
  table for a SKU. By default reads the local Python mirror in
  ``dcent_toolbox.pvt_data`` (``device_contact: none``); pass
  ``--miner-ip <IP>`` to fetch the live envelope from
  ``/api/miner/pvt-table`` instead (read-only HTTP — ``device_contact:
  get_only``).
- ``dcent pvt validate --sku <SKU> --freq <MHz> --volt <mV>`` — local
  envelope check. Exit 0 when the (freq, volt) point lies inside the
  SKU envelope, non-zero when outside. Prints envelope info on failure
  so operators / scripts can self-correct. ``device_contact: none``.

Source: ``RE_DELIVERABLES/RE_DELIVERABLES/pvt_tables.h`` +
``RE_DELIVERABLES/RE_DELIVERABLES/levels_json_pvt_validation.md`` +
dcentos/dcentrald/dcentrald-silicon-profiles/src/bm1362.rs.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Optional

import httpx
from rich.console import Console
from rich.table import Table

from dcent_toolbox.pvt_data import (
    PVT_ENVELOPES,
    PvtEnvelope,
    all_skus,
    get_envelope,
    validate,
)


# Default HTTP timeout (seconds) for the optional ``--miner-ip`` path.
_DEFAULT_HTTP_TIMEOUT = 10.0


def register(subparsers: argparse._SubParsersAction) -> None:
    """Register the ``pvt`` parent command + ``show`` / ``validate`` subs."""
    pvt = subparsers.add_parser(
        "pvt",
        help="Show or validate a SKU's PVT envelope (Process-Voltage-Temperature)",
        description=(
            "Inspect or validate the operating envelope of a BHB42xxx "
            "hashboard SKU. Local-only by default (device_contact: none); "
            "pass --miner-ip on `pvt show` to fetch the live envelope "
            "from /api/miner/pvt-table (device_contact: get_only)."
        ),
    )
    pvt_sub = pvt.add_subparsers(dest="pvt_subcommand")
    # No default func on the parent; require a subcommand.
    pvt.set_defaults(func=_run_parent)

    # === pvt show ====================================================
    show = pvt_sub.add_parser(
        "show",
        help="Print PVT envelope + freq/volt levels table for a SKU",
        description=(
            "Print the operating envelope (freq/volt min/max, chain "
            "topology, family flags) and the canonical freq/volt levels "
            "table for a BHB42xxx SKU. Defaults to the local Python "
            "mirror; pass --miner-ip to fetch the live envelope from "
            "the daemon."
        ),
    )
    show.add_argument(
        "sku",
        help=(
            "BHB42xxx SKU id (e.g. BHB42601, BHB42803). Unknown SKUs "
            "fall back to the BHB42601 envelope (matches stock "
            "PVT_FALLBACK behaviour)."
        ),
    )
    show.add_argument(
        "--miner-ip",
        default=None,
        help=(
            "Optional miner IP. When provided, fetches the live PVT "
            "envelope from http://<IP>/api/miner/pvt-table instead of "
            "the local Python mirror. device_contact: get_only."
        ),
    )
    show.add_argument(
        "--timeout",
        type=float,
        default=_DEFAULT_HTTP_TIMEOUT,
        help=f"HTTP timeout for --miner-ip (default: {_DEFAULT_HTTP_TIMEOUT}s)",
    )
    show.add_argument(
        "--json",
        dest="output_format",
        action="store_const",
        const="json",
        default="table",
        help="Output as JSON",
    )
    show.set_defaults(func=run_show)

    # === pvt validate ================================================
    val = pvt_sub.add_parser(
        "validate",
        help="Local envelope check for a (freq, volt) point",
        description=(
            "Local-only validator. Exits 0 when (freq, volt) lies "
            "inside the SKU envelope, non-zero with envelope info on "
            "failure. Never contacts a miner."
        ),
    )
    val.add_argument("--sku", required=True, help="BHB42xxx SKU id")
    val.add_argument(
        "--freq",
        type=int,
        required=True,
        dest="freq_mhz",
        help="Frequency in MHz",
    )
    val.add_argument(
        "--volt",
        type=int,
        required=True,
        dest="volt_mv",
        help="Voltage in millivolts",
    )
    val.add_argument(
        "--json",
        dest="output_format",
        action="store_const",
        const="json",
        default="table",
        help="Output as JSON",
    )
    val.set_defaults(func=run_validate)


def _run_parent(args: argparse.Namespace) -> None:
    """Parent dispatcher — print usage when no subcommand was given."""
    console = Console()
    console.print(
        "[yellow]Usage:[/yellow] dcent pvt {show,validate} ... "
        "(see `dcent pvt --help`)"
    )
    sys.exit(2)


# ---------------------------------------------------------------------------
# show
# ---------------------------------------------------------------------------


def run_show(args: argparse.Namespace) -> None:
    """``dcent pvt show <SKU> [--miner-ip IP]`` entrypoint."""
    console = Console()
    sku = args.sku
    fmt = getattr(args, "output_format", "table")

    miner_ip: Optional[str] = getattr(args, "miner_ip", None)

    if miner_ip:
        # device_contact: get_only — read-only HTTP fetch.
        env_dict, source = _fetch_live_pvt(miner_ip, sku, args.timeout, console, fmt)
        device_contact = "get_only"
    else:
        env = get_envelope(sku)
        env_dict = _envelope_to_dict(env)
        source = "local"
        device_contact = "none"

    # Note when the requested SKU was unrecognised and we fell back.
    fallback_note: Optional[str] = None
    canonical_local = sku
    for prefix in ("CVCtrl_", "BBCtrl_", "AMLCtrl_"):
        if canonical_local.startswith(prefix):
            canonical_local = canonical_local[len(prefix):]
            break
    if source == "local" and canonical_local not in PVT_ENVELOPES:
        fallback_note = (
            f"SKU {sku!r} not in BHB42xxx registry — defaulted to "
            "BHB42601 envelope (matches stock PVT_FALLBACK)."
        )

    if fmt == "json":
        out: dict[str, Any] = {
            "sku_requested": sku,
            "source": source,
            "device_contact": device_contact,
            "envelope": env_dict,
        }
        if fallback_note:
            out["fallback_note"] = fallback_note
        sys.stdout.write(json.dumps(out, indent=2) + "\n")
        return

    # Table output
    if fallback_note:
        console.print(f"[yellow]NOTE:[/yellow] {fallback_note}")

    console.print(
        f"[bold]PVT envelope[/bold] — SKU [bold cyan]{env_dict['name']}[/bold cyan] "
        f"(source: [italic]{source}[/italic]; device_contact: {device_contact})"
    )

    summary = Table(show_header=False, box=None, pad_edge=False)
    summary.add_column(style="bold")
    summary.add_column()
    summary.add_row("Frequency range", f"{env_dict['freq_min']}-{env_dict['freq_max']} MHz")
    if env_dict["voltage_fixed"]:
        summary.add_row(
            "Voltage",
            f"{env_dict['volt_min']} mV [yellow](FIXED)[/yellow]",
        )
    else:
        summary.add_row(
            "Voltage range",
            f"{env_dict['volt_min']}-{env_dict['volt_max']} mV",
        )
    summary.add_row("Chains", str(env_dict["chain_count"]))
    summary.add_row("ASICs/chain", str(env_dict["asics_per_chain"]))
    summary.add_row("Grade support", "yes" if env_dict["grade"] else "no")
    summary.add_row(
        "Mix levels",
        "yes (per-chain freq targets)" if env_dict["mix_levels_supported"] else "no",
    )
    psu_binding = env_dict["requires_apw12_plus"]
    if psu_binding is None:
        psu_binding_label = "unresolved (install blocked)"
    elif psu_binding:
        psu_binding_label = "yes (exact binding)"
    else:
        psu_binding_label = "no (exact binding)"
    summary.add_row("Requires APW12+", psu_binding_label)
    summary.add_row(
        "Inverted curve",
        "yes (freq down -> volt up)" if env_dict["inverted_curve"] else "no",
    )
    console.print(summary)

    levels = env_dict["levels"]
    if levels:
        lt = Table(title=f"Freq/Volt levels ({len(levels)} tier(s))")
        lt.add_column("Freq (MHz)", justify="right")
        lt.add_column("Volt (mV)", justify="right")
        for freq, volt in levels:
            lt.add_row(str(freq), str(volt))
        console.print(lt)


def _envelope_to_dict(env: PvtEnvelope) -> dict[str, Any]:
    """Serialise a PvtEnvelope to a JSON-friendly dict."""
    return {
        "name": env.name,
        "freq_min": env.freq_min,
        "freq_max": env.freq_max,
        "volt_min": env.volt_min,
        "volt_max": env.volt_max,
        "voltage_fixed": env.voltage_fixed,
        "mix_levels_supported": env.mix_levels_supported,
        "requires_apw12_plus": env.requires_apw12_plus,
        "inverted_curve": env.inverted_curve,
        "chain_count": env.chain_count,
        "asics_per_chain": env.asics_per_chain,
        "grade": env.grade,
        "levels": [list(row) for row in env.levels],
    }


def _fetch_live_pvt(
    miner_ip: str,
    sku: str,
    timeout: float,
    console: Console,
    fmt: str,
) -> tuple[dict[str, Any], str]:
    """Fetch live PVT table from /api/miner/pvt-table.

    Returns (envelope_dict, source_label). Falls back to the local mirror
    on transport errors / dcentrald-down so scriptable callers always get
    a usable envelope back.
    """
    url = f"http://{miner_ip}/api/miner/pvt-table"
    try:
        resp = httpx.get(url, params={"sku": sku}, timeout=timeout)
        resp.raise_for_status()
        payload = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        msg = f"miner /api/miner/pvt-table fetch failed: {exc}; falling back to local mirror"
        if fmt == "table":
            console.print(f"[yellow]WARN:[/yellow] {msg}")
        env = get_envelope(sku)
        return _envelope_to_dict(env), "local_fallback"

    # Normalise — accept either a flat envelope dict or a nested
    # ``{"envelope": {...}}`` shape.
    env_dict = payload.get("envelope", payload) if isinstance(payload, dict) else payload
    if not isinstance(env_dict, dict) or "name" not in env_dict:
        # Unexpected shape — fall back to local.
        if fmt == "table":
            console.print(
                "[yellow]WARN:[/yellow] /api/miner/pvt-table returned "
                "unexpected payload; falling back to local mirror"
            )
        env = get_envelope(sku)
        return _envelope_to_dict(env), "local_fallback"
    return env_dict, "miner"


# ---------------------------------------------------------------------------
# validate
# ---------------------------------------------------------------------------


def run_validate(args: argparse.Namespace) -> None:
    """``dcent pvt validate --sku S --freq F --volt V`` entrypoint.

    Exit 0 if the (freq, volt) point lies in the SKU envelope, exit 1
    if outside. Prints envelope info on failure.
    """
    console = Console()
    fmt = getattr(args, "output_format", "table")

    result = validate(args.sku, args.freq_mhz, args.volt_mv)
    env = result.envelope

    if fmt == "json":
        out: dict[str, Any] = {
            "sku": args.sku,
            "device_contact": "none",
            "freq_mhz": args.freq_mhz,
            "volt_mv": args.volt_mv,
            "passed": result.passed,
            "unknown_sku": result.unknown_sku,
            "freq_ok": result.freq_ok,
            "volt_ok": result.volt_ok,
            "envelope": _envelope_to_dict(env),
        }
        if result.detail:
            out["detail"] = result.detail
        sys.stdout.write(json.dumps(out, indent=2) + "\n")
        sys.exit(0 if result.passed else 1)

    if result.passed:
        console.print(
            f"[green]PASS[/green] — {args.sku} @ {args.freq_mhz} MHz / "
            f"{args.volt_mv} mV is inside envelope "
            f"[{env.freq_min}-{env.freq_max} MHz, "
            f"{env.volt_min}-{env.volt_max} mV]"
        )
        sys.exit(0)

    if result.unknown_sku:
        # S5-3: an unknown/mistyped SKU is not a FAIL "outside envelope" — it was
        # never validated against a real envelope at all. Say so and exit non-zero.
        console.print(
            f"[red]UNKNOWN SKU[/red] — '{args.sku}' is not a recognised PVT "
            "envelope; NOT validated (BHB42601 fallback shown for reference only)."
        )
        if result.detail:
            console.print(f"  detail: {result.detail}")
        sys.exit(1)

    console.print(
        f"[red]FAIL[/red] — {args.sku} @ {args.freq_mhz} MHz / "
        f"{args.volt_mv} mV is outside envelope"
    )
    if result.detail:
        console.print(f"  detail: {result.detail}")
    console.print(
        f"  envelope: freq [{env.freq_min}-{env.freq_max}] MHz, "
        f"volt [{env.volt_min}-{env.volt_max}] mV"
        + (" [yellow](FIXED-V SKU)[/yellow]" if env.voltage_fixed else "")
    )
    sys.exit(1)
