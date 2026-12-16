# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""dcent stratum — unified Stratum V1 / V2 swiss-knife parent.

Six subcommands fold the previously-standalone weapons (~2.2k LOC) +
the clean-room V2 implementation into the toolbox surface:

* ``dcent stratum proxy`` — transparent MITM port-forward between a
  V1 miner and a V1 upstream pool. Wraps :class:`StratumProxy` from
  ``tools/stratum_proxy.py`` (1271 LOC).
* ``dcent stratum tap`` — passive parse of a captured Stratum log or
  pcap. Extracts every JSON-RPC message + every ``mining.submit``.
* ``dcent stratum verify-share`` — replay one share through ckpool's
  exact validation pipeline. Wraps ``tools/verify_share.py``.
* ``dcent stratum vbits-histogram`` — BIP320 version-rolling
  distribution from a captured log. **Closes R10-4 (lab unit BIP320 vbits
  histogram)**.
* ``dcent stratum v2-client`` — **EXPERIMENTAL** SV2 client: connect to
  a V2 pool, open a standard mining channel, report state. No encrypted
  Noise handshake (see caveat below) — plaintext / test-pool only.
* ``dcent stratum v2-proxy`` — **EXPERIMENTAL** V1<->V2 translation
  proxy: legacy V1 miner on the listen side, V2 on the upstream side.
  Translates ``mining.notify`` <-> ``NewMiningJob``+``SetNewPrevHash``
  and ``mining.submit`` <-> ``SubmitSharesStandard``. Plaintext /
  test-pool only.

The standalone ``tools/stratum_proxy.py`` and ``tools/verify_share.py``
scripts still work (their ``if __name__ == "__main__":`` paths are
untouched). This parent gives them a discoverable home inside
``dcent --help``.

.. warning::

   **The SV2 client + proxy are EXPERIMENTAL — NOT a first-class /
   production SV2 implementation.** They are clean-room (S5.4) from the
   public SV2 spec (MIT/Apache-licensed, no GPL vendoring). The Noise_NX
   handshake state machine is real (HKDF/CipherState/SymmetricState/
   Act1/Act2/Split + ChaChaPoly+SHA256) **but the secp256k1+EllSwift DH
   primitive is a placeholder X25519 stand-in (TODO(S5.4-noise))**. That
   stand-in is self-consistent but is **NOT byte-compatible with any
   real SV2 pool** — there is no working encrypted handshake. Use is
   therefore restricted to a local plaintext / no-encryption SV2 test
   endpoint. To guard against accidentally aiming the incomplete SV2
   transport at a real pool, both ``v2-client`` and ``v2-proxy`` REFUSE
   a non-localhost upstream unless ``--allow-non-localhost-lab`` is
   passed explicitly for a controlled lab endpoint.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, List, Optional

from rich.console import Console
from rich.table import Table

# NOTE: ``StratumProxy`` and ``parse_pool_url`` are standalone-backed
# (tools/stratum_proxy.py) and are imported lazily inside run_proxy()
# — NOT here at module top — so this command module (eagerly imported
# by cli.commands at every ``dcent`` invocation) stays importable in a
# pruned pip distribution. Only ``dcent stratum proxy`` needs them.
from dcent_toolbox.core.stratum import (
    BIP320_MASK,
    build_histogram,
    format_ascii_histogram,
    histogram_to_csv,
    histogram_to_json,
    parse_log_file,
    verify_share,
)
from dcent_toolbox.core.stratum.tap import parse_capture


# ---------------------------------------------------------------------------
# register()
# ---------------------------------------------------------------------------


def register(subparsers: argparse._SubParsersAction) -> None:
    """Register the ``dcent stratum`` parent and its 4 subcommands."""
    p = subparsers.add_parser(
        "stratum",
        help="Stratum V1 swiss-knife (proxy / tap / verify-share / vbits-histogram)",
        description=(
            "Four Stratum V1 weapons folded into one parent. proxy runs a "
            "transparent MITM between miner and pool with full JSON-RPC "
            "decode + share stats. tap parses captured proxy logs / pcaps "
            "and reports every message. verify-share replays one share "
            "through ckpool's exact validation pipeline. vbits-histogram "
            "extracts the BIP320 version-rolling distribution from a "
            "capture (closes R10-4 lab unit vbits histogram diagnostic)."
        ),
    )
    sub = p.add_subparsers(dest="stratum_action", help="Stratum action")

    # --- proxy ---------------------------------------------------
    proxy_p = sub.add_parser(
        "proxy",
        help="Transparent Stratum V1 MITM proxy (miner <-> pool)",
        description=(
            "Listen on a local port, forward all JSON-RPC traffic to the "
            "upstream pool, decode + log every message in both directions, "
            "and print a session summary on disconnect. Wraps "
            "tools/stratum_proxy.py (which remains usable standalone)."
        ),
    )
    proxy_p.add_argument(
        "listen",
        help="Listen spec: 'host:port' or just 'port' (binds 0.0.0.0)",
    )
    proxy_p.add_argument(
        "pool",
        help="Upstream pool URL: stratum+tcp://host:port",
    )
    proxy_p.add_argument(
        "--log",
        default=None,
        help="Append log to this file (in addition to stdout)",
    )
    proxy_p.add_argument(
        "--bench-capture",
        help="Create a private benchmark share-outcome JSONL file",
    )
    proxy_p.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress stdout; log file only",
    )
    proxy_p.add_argument(
        "--debug",
        action="store_true",
        help="Log raw JSON messages alongside decoded summaries",
    )
    proxy_p.set_defaults(func=run_proxy)

    # --- tap -----------------------------------------------------
    tap_p = sub.add_parser(
        "tap",
        help="Passive parse of a captured Stratum log or pcap",
        description=(
            "Walk a capture file (stratum_proxy.py log OR raw JSON-RPC "
            "lines OR pcap if scapy is installed) and emit every "
            "Stratum message we recognise. Read-only; no network. "
            "Useful as a building block before vbits-histogram or "
            "verify-share."
        ),
    )
    tap_p.add_argument(
        "capture",
        help="Path to a captured Stratum log / pcap / JSON-RPC stream",
    )
    tap_p.add_argument(
        "--filter",
        choices=("all", "submit", "notify", "configure"),
        default="all",
        help="Only emit messages matching this method (default: all)",
    )
    tap_p.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Stop after N matching messages",
    )
    tap_p.add_argument(
        "--format",
        choices=("table", "json", "raw"),
        default="table",
        help="Output format. raw = one JSON object per line",
    )
    tap_p.set_defaults(func=run_tap)

    # --- verify-share -------------------------------------------
    vs_p = sub.add_parser(
        "verify-share",
        help="Offline share verification (ckpool flip_80 + SHA-256d)",
        description=(
            "Replay one share through ckpool's exact validation pipeline. "
            "Either pass --share-json (a JSON dict with all the fields) "
            "or every field as a separate --flag. Returns exit 0 if the "
            "share meets the target at the supplied difficulty, 1 if it "
            "doesn't, 2 on input error."
        ),
    )
    vs_p.add_argument(
        "--share-json",
        default=None,
        help=(
            "Path to a JSON file with keys: extranonce1_hex, "
            "extranonce2_size, job_id, prev_hash_hex, coinbase1_hex, "
            "coinbase2_hex, merkle_branches_hex (list), version_hex, "
            "nbits_hex, ntime_hex, extranonce2_hex, submit_ntime_hex, "
            "submit_nonce_hex, difficulty"
        ),
    )
    vs_p.add_argument("--extranonce1-hex", default=None)
    vs_p.add_argument("--extranonce2-size", type=int, default=8)
    vs_p.add_argument("--job-id", default=None)
    vs_p.add_argument("--prev-hash-hex", default=None)
    vs_p.add_argument("--coinbase1-hex", default=None)
    vs_p.add_argument("--coinbase2-hex", default=None)
    vs_p.add_argument(
        "--merkle-branches-hex",
        action="append",
        default=None,
        help="Repeatable hex branch (use one --merkle-branches-hex per branch)",
    )
    vs_p.add_argument("--version-hex", default=None)
    vs_p.add_argument("--nbits-hex", default=None)
    vs_p.add_argument("--ntime-hex", default=None)
    vs_p.add_argument("--extranonce2-hex", default=None)
    vs_p.add_argument("--submit-ntime-hex", default=None)
    vs_p.add_argument("--submit-nonce-hex", default=None)
    vs_p.add_argument(
        "--target-difficulty",
        type=float,
        default=256.0,
        help="Pool difficulty (default 256, matches Public Pool default)",
    )
    vs_p.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format",
    )
    vs_p.set_defaults(func=run_verify_share)

    # --- vbits-histogram ----------------------------------------
    vb_p = sub.add_parser(
        "vbits-histogram",
        help="BIP320 version-rolling histogram from a Stratum capture (R10-4)",
        description=(
            "Parse a captured Stratum log / pcap, extract the BIP320 "
            "version-rolling field from every mining.submit, and emit "
            "an ASCII bar chart + JSON + CSV. Closes RE Round 10 item "
            "R10-4 (lab unit BB BIP320 vbits histogram). Mask: 0x"
            f"{BIP320_MASK:08x} (positions 13..28)."
        ),
    )
    vb_p.add_argument(
        "capture",
        help="Path to a captured Stratum log / pcap / JSON-RPC stream",
    )
    vb_p.add_argument(
        "--format",
        choices=("ascii", "json", "csv", "all"),
        default="ascii",
        help="Output format. 'all' prints ASCII then a JSON block",
    )
    vb_p.add_argument(
        "--top",
        type=int,
        default=16,
        help="How many top masked-vbits values to render (default: 16)",
    )
    vb_p.add_argument(
        "--bar-width",
        type=int,
        default=50,
        help="ASCII bar chart width in chars (default: 50)",
    )
    vb_p.add_argument(
        "--out",
        default=None,
        help="Write output to this file instead of stdout",
    )
    vb_p.set_defaults(func=run_vbits_histogram)

    # --- v2-client ----------------------------------------------
    v2c_p = sub.add_parser(
        "v2-client",
        help=(
            "EXPERIMENTAL SV2 client (no encrypted handshake; "
            "plaintext / test-pool only)"
        ),
        description=(
            "EXPERIMENTAL clean-room SV2 client (S5.4) — NOT a "
            "first-class / production SV2 implementation. Connects to a "
            "V2 pool, sends SetupConnection, opens one "
            "OpenStandardMiningChannel, streams "
            "NewMiningJob/SetNewPrevHash/SetTarget into the "
            "channel-state report, then exits after --duration seconds. "
            "NO ENCRYPTED NOISE HANDSHAKE: the secp256k1+EllSwift DH "
            "primitive is a placeholder X25519 stand-in "
            "(TODO(S5.4-noise)) that is self-consistent but NOT "
            "real-pool byte-compatible, so this works only against a "
            "plaintext / no-encryption SV2 endpoint. A non-localhost "
            "pool is REFUSED unless --allow-non-localhost-lab is passed "
            "explicitly for a controlled lab endpoint. --noise opts into "
            "the still-incompatible X25519 stand-in for local testing."
        ),
    )
    v2c_p.add_argument(
        "pool",
        help="V2 pool URL: host:port (no stratum+tcp:// prefix needed)",
    )
    v2c_p.add_argument(
        "--user",
        default="dcent.worker",
        help="user_identity for OpenStandardMiningChannel (default dcent.worker)",
    )
    v2c_p.add_argument(
        "--hashrate",
        type=float,
        default=1e12,
        help="nominal_hash_rate in H/s for the channel open (default 1 TH/s)",
    )
    v2c_p.add_argument(
        "--duration",
        type=float,
        default=10.0,
        help="seconds to stay connected after open (default 10)",
    )
    v2c_p.add_argument(
        "--insecure-no-noise",
        action="store_true",
        default=True,
        help=(
            "Skip Noise (plaintext frames). Default ON for localhost "
            "test endpoints until real secp256k1+EllSwift DH lands "
            "(TODO(S5.4-noise)). Non-localhost lab endpoints also "
            "require --allow-non-localhost-lab."
        ),
    )
    v2c_p.add_argument(
        "--noise",
        dest="insecure_no_noise",
        action="store_false",
        help=(
            "Force the placeholder X25519 Noise stand-in on. NOT "
            "real-pool compatible - local testing only; non-localhost "
            "lab endpoints also require --allow-non-localhost-lab."
        ),
    )
    v2c_p.add_argument(
        "--allow-non-localhost-lab",
        action="store_true",
        default=False,
        help=(
            "Permit a non-localhost SV2 lab/test endpoint despite the "
            "lack of a real-pool-compatible encrypted handshake. Real "
            "SV2 pools remain unsupported."
        ),
    )
    v2c_p.add_argument(
        "--format", choices=("text", "json"), default="text",
        help=(
            "Final report format (default text). The global --json "
            "flag is also honored and overrides this."
        ),
    )
    v2c_p.set_defaults(func=run_v2_client)

    # --- v2-proxy -----------------------------------------------
    v2p_p = sub.add_parser(
        "v2-proxy",
        help=(
            "EXPERIMENTAL V1<->V2 translation proxy (no encrypted "
            "upstream handshake; plaintext / test-pool only)"
        ),
        description=(
            "EXPERIMENTAL clean-room SV2<->V1 translation proxy (S5.4) "
            "— NOT a first-class / production SV2 implementation. "
            "Listens on a local port for legacy V1 miners (stratum+tcp "
            "JSON-RPC), connects upstream to a V2 pool, and translates "
            "mining.notify <-> NewMiningJob+SetNewPrevHash and "
            "mining.submit <-> SubmitSharesStandard. Uses standard SV2 "
            "channels (pool builds the coinbase). The upstream V2 leg "
            "has NO encrypted Noise handshake (placeholder X25519 "
            "stand-in, TODO(S5.4-noise) — not real-pool compatible), so "
            "a non-localhost upstream is REFUSED unless "
            "--allow-non-localhost-lab is passed explicitly for a "
            "controlled lab endpoint."
        ),
    )
    v2p_p.add_argument(
        "listen",
        help="Listen spec: 'host:port' or just 'port' (binds 0.0.0.0)",
    )
    v2p_p.add_argument(
        "pool",
        help="Upstream V2 pool: host:port",
    )
    v2p_p.add_argument(
        "--insecure-no-noise",
        action="store_true",
        default=True,
        help=(
            "Skip Noise on the upstream V2 leg (default ON for "
            "localhost test endpoints, TODO(S5.4-noise)). "
            "Non-localhost lab endpoints also require "
            "--allow-non-localhost-lab."
        ),
    )
    v2p_p.add_argument(
        "--noise",
        dest="insecure_no_noise",
        action="store_false",
        help=(
            "Force the placeholder X25519 Noise stand-in on. NOT "
            "real-pool compatible - local testing only; non-localhost "
            "lab endpoints also require --allow-non-localhost-lab."
        ),
    )
    v2p_p.add_argument(
        "--allow-non-localhost-lab",
        action="store_true",
        default=False,
        help=(
            "Permit a non-localhost upstream SV2 lab/test endpoint "
            "despite the lack of a real-pool-compatible encrypted "
            "handshake. Real SV2 pools remain unsupported."
        ),
    )
    v2p_p.set_defaults(func=run_v2_proxy)

    def _no_subcommand(_args: argparse.Namespace) -> None:
        # Standardized group-command contract: no subcommand -> print the
        # group help and exit 2 (usage error), matching `dcent asic`.
        p.print_help(sys.stderr)
        sys.exit(2)

    p.set_defaults(func=_no_subcommand)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _parse_listen_spec(spec: str) -> tuple[str, int]:
    """Parse 'host:port' or 'port' into (host, port). Bare port -> 0.0.0.0."""
    spec = spec.strip()
    if ":" in spec:
        host, _, port_s = spec.rpartition(":")
        host = host or "0.0.0.0"
        return host, int(port_s)
    return "0.0.0.0", int(spec)


_LOCALHOST_HOSTS = frozenset(
    {
        "127.0.0.1",
        "::1",
        "[::1]",
        "localhost",
        "0.0.0.0",
        "",
    }
)


def _is_localhost(host: str) -> bool:
    """True if ``host`` is a loopback / wildcard address.

    Used to gate the SV2 no-encrypted-handshake limitation: a real
    (non-localhost) pool must never receive incomplete SV2 transport by
    accident, so the operator has to opt in with
    --allow-non-localhost-lab for controlled lab endpoints.
    """
    h = (host or "").strip().lower()
    if h in _LOCALHOST_HOSTS:
        return True
    # 127.0.0.0/8 loopback block.
    if h.startswith("127."):
        return True
    return False


def _resolve_local_format(
    args: argparse.Namespace,
    local_attr: str,
    *,
    json_value: str = "json",
    csv_value: Optional[str] = None,
) -> str:
    """Resolve the effective output format for a stratum subcommand.

    The stratum subcommands predate the global ``--json``/``--csv``
    flags (cli.common) and each carry a local ``--format`` with their
    own choice set. Honor the global flag when it is explicitly set so
    ``dcent stratum verify-share --json …`` is not a silent no-op:

    * global ``--json``  -> ``json_value`` (every subcommand has a json mode)
    * global ``--csv``   -> ``csv_value`` if the subcommand supports csv,
                            else fall back to the local ``--format``
                            (do NOT silently emit a table when csv was asked)
    * global default (``table``) or unset -> the local ``--format``

    Returns the effective format string for the handler to branch on.
    """
    local = getattr(args, local_attr, None)
    global_fmt = getattr(args, "output_format", "table")
    if global_fmt == "json":
        return json_value
    if global_fmt == "csv":
        return csv_value if csv_value is not None else (local or "table")
    return local if local is not None else "table"


def _csv_unsupported_error(console: Console, subcommand: str) -> None:
    """Emit the documented 'csv unsupported' error and exit non-zero.

    The global ``--csv`` contract: a command either yields CSV or a
    documented error — never a silent table. Subcommands whose output
    isn't tabular (the SV2 channel report, the verify-share verdict)
    take this path rather than no-op'ing.
    """
    console.print(
        f"[red]ERROR:[/red] `dcent stratum {subcommand}` does not support "
        "--csv output (its result is not tabular). Use --json or the "
        "default text format."
    )
    sys.exit(2)


def _write_or_print(text: str, out_path: Optional[str], console: Console) -> None:
    if out_path:
        Path(out_path).write_text(text, encoding="utf-8")
    else:
        # Use plain print so the caller can pipe to a file cleanly
        # without rich markup interpretation. console is kept for the
        # status / error paths only.
        _ = console
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")


# ---------------------------------------------------------------------------
# proxy
# ---------------------------------------------------------------------------


def run_proxy(args: argparse.Namespace) -> None:
    console = Console()
    # Lazy: the proxy engine wraps the standalone tools/stratum_proxy.py
    # which only exists in a source checkout. Importing here (not at
    # module top) keeps the whole ``dcent`` CLI importable in a pruned
    # pip distribution; this subcommand surfaces a clean operator-facing
    # error (not a traceback) only if actually invoked without tools/.
    try:
        from dcent_toolbox.core.stratum import StratumProxy, parse_pool_url
    except ImportError as exc:
        console.print(
            "[red]ERROR:[/red] the stratum proxy engine is unavailable "
            f"in this distribution: {exc}"
        )
        console.print(
            "[dim]Run from a source checkout (tools/stratum_proxy.py) "
            "to use `dcent stratum proxy`. The tap / verify-share / "
            "vbits-histogram subcommands work without it.[/dim]"
        )
        sys.exit(2)
    try:
        listen_host, listen_port = _parse_listen_spec(args.listen)
    except (ValueError, TypeError) as exc:
        console.print(f"[red]ERROR:[/red] bad --listen spec: {exc}")
        sys.exit(2)
    if listen_host not in ("0.0.0.0", ""):
        # Wrapped class only binds 0.0.0.0; tell the operator clearly
        # rather than silently dropping the host. (Listening on a
        # non-wildcard interface is a future enhancement to the
        # underlying StratumProxy.)
        console.print(
            f"[yellow]NOTE:[/yellow] StratumProxy binds 0.0.0.0; "
            f"--listen host '{listen_host}' is informational only."
        )
    try:
        pool_host, pool_port = parse_pool_url(args.pool)
    except ValueError as exc:
        console.print(f"[red]ERROR:[/red] bad --pool URL: {exc}")
        sys.exit(2)
    proxy = StratumProxy(
        listen_port=listen_port,
        pool_host=pool_host,
        pool_port=pool_port,
        log_file=args.log,
        quiet=args.quiet,
        debug=args.debug,
        bench_capture=args.bench_capture,
    )
    if proxy.start() is False:
        sys.exit(1)


# ---------------------------------------------------------------------------
# tap
# ---------------------------------------------------------------------------


def run_tap(args: argparse.Namespace) -> None:
    console = Console()
    capture = Path(args.capture).expanduser()
    if not capture.is_file():
        console.print(f"[red]ERROR:[/red] capture file not found: {capture}")
        sys.exit(2)

    messages = parse_capture(capture)
    if args.filter != "all":
        method = f"mining.{args.filter}"
        messages = [m for m in messages if m.method == method]
    if args.limit is not None:
        messages = messages[: args.limit]

    # Honor the global --json/--csv; fall back to the local --format.
    # tap has no csv mode -> a global --csv is a documented error.
    if getattr(args, "output_format", "table") == "csv":
        _csv_unsupported_error(console, "tap")
    fmt = _resolve_local_format(args, "format")
    if fmt == "raw":
        for m in messages:
            sys.stdout.write(m.raw_json + "\n")
        return
    if fmt == "json":
        out = [
            {
                "direction": m.direction,
                "timestamp": m.timestamp,
                "source_line": m.source_line,
                "method": m.method,
                "id": m.msg_id,
                "params": m.params,
            }
            for m in messages
        ]
        sys.stdout.write(json.dumps(out, indent=2, default=str) + "\n")
        return

    table = Table(title=f"Stratum messages in {capture.name}")
    table.add_column("Line", justify="right")
    table.add_column("Direction")
    table.add_column("Method")
    table.add_column("ID", justify="right")
    table.add_column("Params summary", overflow="fold")
    for m in messages:
        params_repr = _short_params(m.params)
        table.add_row(
            str(m.source_line),
            m.direction,
            m.method or "-",
            str(m.msg_id) if m.msg_id is not None else "-",
            params_repr,
        )
    console.print(table)
    console.print(f"[green]{len(messages)} message(s) parsed[/green]")


def _short_params(params: Any) -> str:
    if params is None:
        return "-"
    if isinstance(params, list):
        if not params:
            return "[]"
        parts = []
        for p in params[:6]:
            s = repr(p)
            if len(s) > 24:
                s = s[:21] + "..."
            parts.append(s)
        more = "" if len(params) <= 6 else f" +{len(params) - 6}"
        return "[" + ", ".join(parts) + more + "]"
    if isinstance(params, dict):
        keys = list(params.keys())[:4]
        more = "" if len(params) <= 4 else f" +{len(params) - 4}"
        return "{" + ", ".join(keys) + more + "}"
    s = repr(params)
    return s if len(s) <= 80 else s[:77] + "..."


# ---------------------------------------------------------------------------
# verify-share
# ---------------------------------------------------------------------------


def _share_kwargs_from_args(args: argparse.Namespace) -> dict[str, Any]:
    """Assemble verify_share kwargs from either --share-json or flags."""
    kwargs: dict[str, Any] = {}
    if args.share_json:
        path = Path(args.share_json).expanduser()
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        kwargs.update(data)
    # Flag overrides
    field_map = {
        "extranonce1_hex": args.extranonce1_hex,
        "extranonce2_size": args.extranonce2_size,
        "job_id": args.job_id,
        "prev_hash_hex": args.prev_hash_hex,
        "coinbase1_hex": args.coinbase1_hex,
        "coinbase2_hex": args.coinbase2_hex,
        "merkle_branches_hex": args.merkle_branches_hex,
        "version_hex": args.version_hex,
        "nbits_hex": args.nbits_hex,
        "ntime_hex": args.ntime_hex,
        "extranonce2_hex": args.extranonce2_hex,
        "submit_ntime_hex": args.submit_ntime_hex,
        "submit_nonce_hex": args.submit_nonce_hex,
        "difficulty": args.target_difficulty,
    }
    for k, v in field_map.items():
        if v is not None:
            kwargs[k] = v
    return kwargs


REQUIRED_VERIFY_FIELDS = (
    "extranonce1_hex",
    "job_id",
    "prev_hash_hex",
    "coinbase1_hex",
    "coinbase2_hex",
    "version_hex",
    "nbits_hex",
    "ntime_hex",
    "extranonce2_hex",
    "submit_ntime_hex",
    "submit_nonce_hex",
)


def run_verify_share(args: argparse.Namespace) -> None:
    console = Console()
    # Honor the global --json/--csv up front; verify-share has no csv mode
    # -> a global --csv is a documented error (checked before any other
    # validation so the operator sees the format error, not a field error).
    if getattr(args, "output_format", "table") == "csv":
        _csv_unsupported_error(console, "verify-share")
    try:
        kwargs = _share_kwargs_from_args(args)
    except (OSError, json.JSONDecodeError) as exc:
        console.print(f"[red]ERROR:[/red] reading --share-json: {exc}")
        sys.exit(2)
    kwargs.setdefault("merkle_branches_hex", [])
    kwargs.setdefault("difficulty", args.target_difficulty)
    kwargs.setdefault("extranonce2_size", args.extranonce2_size)

    missing = [f for f in REQUIRED_VERIFY_FIELDS if not kwargs.get(f)]
    if missing:
        console.print(
            f"[red]ERROR:[/red] missing required field(s): {', '.join(missing)}"
        )
        console.print(
            "Provide --share-json with all fields OR every --<field>-hex flag."
        )
        sys.exit(2)

    try:
        result = verify_share(**kwargs)
    except (ValueError, TypeError) as exc:
        console.print(f"[red]ERROR:[/red] verify_share failed: {exc}")
        sys.exit(2)

    # Global --csv was already rejected above; resolve --json vs --format.
    fmt = _resolve_local_format(args, "format")
    if fmt == "json":
        sys.stdout.write(
            json.dumps(
                {
                    "verified": result.verified,
                    "no_flip_meets": result.no_flip_meets,
                    "swap_nonce_meets": result.swap_nonce_meets,
                    "swap_nonce_no_flip_meets": result.swap_nonce_no_flip_meets,
                    "difficulty": result.difficulty,
                    "job_id": result.job_id,
                    "submit_nonce_hex": result.submit_nonce_hex,
                    "submit_ntime_hex": result.submit_ntime_hex,
                    "coinbase_hash_hex": result.coinbase_hash_hex,
                    "merkle_root_hex": result.merkle_root_hex,
                    "header_raw_hex": result.header_raw_hex,
                    "header_flipped_hex": result.header_flipped_hex,
                    "hash_be_display_hex": result.hash_be_display_hex,
                    "target_hex": result.target_hex,
                },
                indent=2,
            )
            + "\n"
        )
    else:
        for line in result.summary_lines():
            console.print(line)

    sys.exit(0 if result.verified else 1)


# ---------------------------------------------------------------------------
# vbits-histogram
# ---------------------------------------------------------------------------


def run_vbits_histogram(args: argparse.Namespace) -> None:
    console = Console()
    capture = Path(args.capture).expanduser()
    if not capture.is_file():
        console.print(f"[red]ERROR:[/red] capture file not found: {capture}")
        sys.exit(2)

    messages = parse_capture(capture)
    hist = build_histogram(messages)

    # Honor the global --json/--csv; this subcommand has both modes so
    # neither global flag is a no-op. Local --format wins when neither
    # global flag is set.
    fmt = _resolve_local_format(args, "format", csv_value="csv")
    out_path = args.out

    if fmt == "ascii":
        text = format_ascii_histogram(
            hist, top_n=args.top, bar_width=args.bar_width
        )
        _write_or_print(text, out_path, console)
        return
    if fmt == "json":
        text = json.dumps(histogram_to_json(hist), indent=2)
        _write_or_print(text, out_path, console)
        return
    if fmt == "csv":
        _write_or_print(histogram_to_csv(hist), out_path, console)
        return
    if fmt == "all":
        ascii_text = format_ascii_histogram(
            hist, top_n=args.top, bar_width=args.bar_width
        )
        json_text = json.dumps(histogram_to_json(hist), indent=2)
        combined = ascii_text + "\n\n--- JSON ---\n" + json_text
        _write_or_print(combined, out_path, console)
        return


# ---------------------------------------------------------------------------
# v2-client / v2-proxy — clean-room SV2 (S5.4)
# ---------------------------------------------------------------------------


def _ensure_sv2_on_path() -> None:
    """Add ``projects/stratum-analyzer/src`` to ``sys.path`` if missing."""
    here = Path(__file__).resolve()
    # commands -> cli -> dcent_toolbox -> src -> dcent-toolbox -> projects -> repo
    candidates = [here.parents[5] if len(here.parents) > 5 else None]
    for cand in candidates:
        if cand is None:
            continue
        sv2_src = cand / "projects" / "stratum-analyzer" / "src"
        if (sv2_src / "sv2" / "__init__.py").is_file():
            if str(sv2_src) not in sys.path:
                sys.path.insert(0, str(sv2_src))
            return
    # Fallback: walk up looking for the package.
    for parent in here.parents:
        sv2_src = parent / "projects" / "stratum-analyzer" / "src"
        if (sv2_src / "sv2" / "__init__.py").is_file():
            if str(sv2_src) not in sys.path:
                sys.path.insert(0, str(sv2_src))
            return


def _parse_host_port(spec: str, default_host: str = "0.0.0.0") -> tuple[str, int]:
    """Parse 'host:port' or bare 'port'. Strips an optional scheme prefix."""
    s = spec.strip()
    for prefix in ("stratum+tcp://", "stratum2+tcp://", "tcp://"):
        if s.startswith(prefix):
            s = s[len(prefix) :]
    if "/" in s:
        s = s.split("/", 1)[0]
    if ":" in s:
        host, _, port_s = s.rpartition(":")
        return (host or default_host), int(port_s)
    return default_host, int(s)


def run_v2_client(args: argparse.Namespace) -> None:
    import asyncio

    console = Console()
    _ensure_sv2_on_path()
    try:
        from sv2.client import StratumV2Client  # type: ignore
    except ImportError as exc:
        console.print(
            f"[red]ERROR:[/red] cannot import sv2 package: {exc}. "
            "Check projects/stratum-analyzer/src/sv2/ exists."
        )
        sys.exit(2)

    try:
        host, port = _parse_host_port(args.pool, default_host="127.0.0.1")
    except ValueError as exc:
        console.print(f"[red]ERROR:[/red] bad pool spec: {exc}")
        sys.exit(2)

    # SV2 honesty guard: there is NO real-pool-compatible encrypted
    # handshake (the secp256k1+EllSwift DH is a placeholder X25519
    # stand-in, TODO(S5.4-noise)). Refuse every non-localhost endpoint
    # unless the operator explicitly marks it as a controlled lab target.
    if not _is_localhost(host) and not getattr(
        args, "allow_non_localhost_lab", False
    ):
        console.print(
            f"[red]ERROR:[/red] refusing to connect to non-localhost pool "
            f"'{host}:{port}' without a real-pool-compatible encrypted "
            "handshake."
        )
        console.print(
            "[yellow]This SV2 client is EXPERIMENTAL: it has no working "
            "encrypted Noise handshake (secp256k1+EllSwift DH is a "
            "TODO(S5.4-noise) X25519 stand-in, not real-pool compatible). "
            "The current SV2 transport is for localhost/test endpoints "
            "unless a controlled lab override is supplied.[/yellow]"
        )
        console.print(
            "[dim]Re-run against a localhost / test pool, or pass "
            "--allow-non-localhost-lab only for a controlled non-localhost "
            "lab endpoint.[/dim]"
        )
        sys.exit(2)
    if not _is_localhost(host):
        console.print(
            "[yellow]WARNING:[/yellow] non-localhost SV2 lab override is "
            "active; this transport is not real-pool compatible."
        )

    # Honor the global --json/--csv; fall back to the local --format.
    # The SV2 channel report has no csv mode -> a global --csv is a
    # documented error.
    if getattr(args, "output_format", "table") == "csv":
        _csv_unsupported_error(console, "v2-client")
    report_fmt = _resolve_local_format(args, "format")

    events: list[str] = []

    async def on_event(msg: str) -> None:
        events.append(msg)
        if report_fmt == "text":
            console.print(f"[dim]·[/dim] {msg}")

    async def main() -> int:
        cli = StratumV2Client(
            host,
            port,
            user_identity=args.user,
            nominal_hash_rate=args.hashrate,
            insecure_no_noise=args.insecure_no_noise,
            on_event=on_event,
        )
        try:
            await cli.connect()
        except OSError as exc:
            console.print(f"[red]ERROR:[/red] cannot connect: {exc}")
            return 2
        ok = await cli.setup_connection()
        if not ok:
            await cli.close()
            return 1
        ch = await cli.open_standard_channel()
        if not ch.is_open:
            await cli.close()
            return 1
        await cli.run_until(args.duration)
        await cli.close()
        if report_fmt == "json":
            sys.stdout.write(
                json.dumps(
                    {
                        "pool": f"{host}:{port}",
                        "noise": (
                            "off (insecure_no_noise)"
                            if args.insecure_no_noise
                            else "stand-in (X25519 — TODO(S5.4-noise))"
                        ),
                        "channel": {
                            "channel_id": ch.channel_id,
                            "group_channel_id": ch.group_channel_id,
                            "target_hex": (
                                ch.target.hex() if ch.target else None
                            ),
                            "jobs_seen": len(ch.jobs),
                            "shares_submitted": ch.shares_submitted,
                            "shares_accepted": ch.shares_accepted,
                            "shares_rejected": ch.shares_rejected,
                        },
                        "events": events,
                    },
                    indent=2,
                )
                + "\n"
            )
        else:
            console.print(f"[green]final:[/green] {ch.summary()}")
        return 0

    sys.exit(asyncio.run(main()))


def run_v2_proxy(args: argparse.Namespace) -> None:
    import asyncio

    console = Console()
    _ensure_sv2_on_path()
    try:
        from sv2.proxy import StratumProxyServer  # type: ignore
    except ImportError as exc:
        console.print(
            f"[red]ERROR:[/red] cannot import sv2 package: {exc}. "
            "Check projects/stratum-analyzer/src/sv2/ exists."
        )
        sys.exit(2)

    try:
        listen_host, listen_port = _parse_host_port(args.listen)
        pool_host, pool_port = _parse_host_port(
            args.pool, default_host="127.0.0.1"
        )
    except ValueError as exc:
        console.print(f"[red]ERROR:[/red] bad host:port: {exc}")
        sys.exit(2)

    # SV2 honesty guard (upstream V2 leg): refuse every non-localhost
    # upstream endpoint unless the operator explicitly marks it as a
    # controlled lab target. Same rationale as v2-client: the Noise DH is
    # a TODO(S5.4-noise) X25519 stand-in, not real-pool compatible.
    if not _is_localhost(pool_host) and not getattr(
        args, "allow_non_localhost_lab", False
    ):
        console.print(
            f"[red]ERROR:[/red] refusing to connect the upstream V2 leg to "
            f"non-localhost pool '{pool_host}:{pool_port}' without a "
            "real-pool-compatible encrypted handshake."
        )
        console.print(
            "[yellow]This SV2 proxy is EXPERIMENTAL: the upstream V2 leg "
            "has no working encrypted Noise handshake (secp256k1+EllSwift "
            "DH is a TODO(S5.4-noise) X25519 stand-in, not real-pool "
            "compatible). The current upstream SV2 transport is for "
            "localhost/test endpoints unless a controlled lab override is "
            "supplied.[/yellow]"
        )
        console.print(
            "[dim]Point --pool at a localhost / test pool, or pass "
            "--allow-non-localhost-lab only for a controlled non-localhost "
            "lab endpoint.[/dim]"
        )
        sys.exit(2)
    if not _is_localhost(pool_host):
        console.print(
            "[yellow]WARNING:[/yellow] non-localhost SV2 lab override is "
            "active; this upstream transport is not real-pool compatible."
        )

    async def on_event(msg: str) -> None:
        console.print(f"[dim]·[/dim] {msg}")

    async def main() -> int:
        srv = StratumProxyServer(
            listen_host,
            listen_port,
            pool_host,
            pool_port,
            insecure_no_noise=args.insecure_no_noise,
            on_event=on_event,
        )
        try:
            await srv.serve_forever()
        except KeyboardInterrupt:
            console.print("[yellow]proxy stopped (Ctrl-C)[/yellow]")
            return 0
        return 0

    try:
        sys.exit(asyncio.run(main()))
    except KeyboardInterrupt:
        sys.exit(0)


__all__ = ["register"]
