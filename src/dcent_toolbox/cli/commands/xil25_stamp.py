# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""xil25-stamp command — the lab unit unit-identity stamp minting ceremony.

ADV-S19-07 (2026-11-05 round-5 armada red-team, HIGH) closed the
self-mint hole in the ADV-S18-02 unit-identity stamp: the old ceremony
(``printf '%s\\n' "$(cat /sys/class/net/eth0/address)" >
/etc/dcentos/xil25_unit_identity``) let ANY root shell on ANY sibling unit
mint a stamp from its own MAC and silently skip the LOKI-L4 chip-rail
ladder adjudication. The stamp is now an operator-signed line (Ed25519
over ``MAC ‖ "xil25"``); this command is the ONLY minter, and it runs
offline on the operator host — never on a unit.

Ceremony (once per fleet, once per grandfathered unit):

    # 1. On the operator host (offline): generate the fleet operator key.
    dcent xil25-stamp keygen --output-private-key ~/.xil25-stamp-operator.key

    # 2. Build the fleet image with the PUBLIC half pinned at compile time
    #    (same registry convention as DCENT_MANIFEST_PUBLIC_KEY_HEX):
    #    export DCENT_XIL25_UNIT_IDENTITY_PUBLIC_KEY_HEX=<printed public key hex>
    #    BEFORE scripts/build-dcentrald.sh (the pin compiles in there via
    #    option_env!) and scripts/build_in_docker.sh (Phase 5 then proves
    #    the staged binary embeds every pinned key). Release capsules
    #    building the am2-s19j (lab unit-fleet) image REFUSE to run without the
    #    pin (ADV-S20-07); dev builds stay keyless and grandfather no one.

    # 3. Per grandfathered lab unit unit, mint the stamp from the unit's LIVE
    #    primary-interface MAC (read it ON the unit, mint OFF the unit):
    dcent xil25-stamp mint --private-key ~/.xil25-stamp-operator.key \
        --mac 7a:c9:2e:11:22:33

    # 4. Desk-side self-check before pasting:
    dcent xil25-stamp verify --public-key-hex <public key hex> \
        --stamp '<minted line>' --mac 7a:c9:2e:11:22:33

    # 5. ON the unit, as root (the daemon requires root-owned, mode 0400
    #    or 0600 — read-only 0400 is the safer convention):
    #    printf '%s\\n' '<minted line>' > /etc/dcentos/xil25_unit_identity
    #    chown root:root /etc/dcentos/xil25_unit_identity
    #    chmod 400 /etc/dcentos/xil25_unit_identity

The private key NEVER ships on a unit: whoever holds it can mint a valid
stamp for any MAC, which is the (disclosed) top residual of the fixed
model — the previous residual (one-printf self-mint on any sibling) is
closed.
"""

from __future__ import annotations

import argparse
import os
import stat
import sys

from dcent_toolbox.core.xil25_unit_stamp import (
    PRIVATE_KEY_HEX_LEN,
    PUBLIC_KEY_HEX_LEN,
    STAMP_TAG,
    Xil25StampError,
    generate_operator_key,
    mint_stamp_line,
    normalize_mac,
    private_key_file_is_lawful,
    verify_stamp_line,
)

FUND = "Support development: https://d-central.tech/fund/"

_INSTALL_HINT = (
    "ON the unit, as root:\n"
    "  printf '%s\\n' '<the minted line above>' "
    "> /etc/dcentos/xil25_unit_identity\n"
    "  chown root:root /etc/dcentos/xil25_unit_identity\n"
    "  chmod 400 /etc/dcentos/xil25_unit_identity\n"
    "(the daemon refuses any other owner and any mode looser than "
    "owner-only 0400/0600 — ADV-S19-07 convention bar, ADV-S20-12: "
    "read-only 0400 accepted; chmod 600 also lawful)"
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "xil25-stamp",
        help="Mint/verify the operator-signed lab unit unit-identity stamp "
        "(ADV-S19-07 ceremony; offline)",
        description=(
            "The lab unit unit-identity stamp ceremony. The stamp "
            "(/etc/dcentos/xil25_unit_identity on the unit) must be an "
            "Ed25519-signed line minted OFFLINE under the fleet operator "
            "key; the daemon carries only the public half "
            "(DCENT_XIL25_UNIT_IDENTITY_PUBLIC_KEY_HEX at build time) and "
            "refuses self-minted bare-MAC stamps. This command never "
            "contacts a unit."
        ),
        epilog=FUND,
    )
    actions = p.add_subparsers(dest="xil25_stamp_action", required=True)

    keygen = actions.add_parser(
        "keygen",
        help="Generate the fleet operator Ed25519 keypair (offline, once per fleet)",
        epilog=FUND,
    )
    keygen.add_argument(
        "--output-private-key",
        required=True,
        help="Fresh path for the private key (64 hex chars, written mode 0600; "
        "refuses to overwrite an existing file). NEVER copy it onto a unit.",
    )

    mint = actions.add_parser(
        "mint",
        help="Mint the operator-signed stamp line for one unit's MAC",
        epilog=FUND,
    )
    mint.add_argument(
        "--private-key",
        required=False,
        help="Path to the operator private key file (owner-only mode 0400 "
        "or 0600 required — 0400, read-only, is the safer convention)",
    )
    mint.add_argument(
        "--mac",
        required=True,
        help="The unit's LIVE primary-interface MAC (any separator shape; "
        "normalized before signing)",
    )

    verify = actions.add_parser(
        "verify",
        help="Desk-side check of a stamp line against a public key + live MAC",
        epilog=FUND,
    )
    verify.add_argument(
        "--public-key-hex",
        action="append",
        required=True,
        dest="public_keys_hex",
        help="Operator public key hex (64 chars); repeat for the "
        "current,previous rotation list",
    )
    verify.add_argument(
        "--stamp",
        required=True,
        help="The stamp line to check (or a path to a file containing it)",
    )
    verify.add_argument(
        "--mac",
        required=True,
        help="The live MAC the stamp must pin (any separator shape)",
    )

    for action in (keygen, mint, verify):
        action.set_defaults(func=run)


def _read_private_key(path: str) -> bytes:
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            raise Xil25StampError(f"private key {path!r} is not a regular file")
        if not private_key_file_is_lawful(path):
            mode = oct(st.st_mode & 0o777)
            # ADV-S20-12: the advice must only ever TIGHTEN. `chmod 400`
            # lands any unlawful mode on the strictest lawful one; telling
            # the operator `chmod 600` used to widen a read-only 0400 key
            # (0400 is lawful since the same fix and never reaches here).
            raise Xil25StampError(
                f"refusing to mint: private key {path!r} has mode {mode} — "
                "the mint authority must be owner-only 0400 or 0600 "
                "(chmod 400 it — never widen a private key's mode)"
            )
        with open(path, "r", encoding="ascii") as handle:
            text = handle.read().strip()
    except OSError as error:
        raise Xil25StampError(f"cannot read private key {path!r}: {error}") from error
    if len(text) != PRIVATE_KEY_HEX_LEN:
        raise Xil25StampError(
            f"private key {path!r} must hold exactly {PRIVATE_KEY_HEX_LEN} hex chars"
        )
    try:
        return bytes.fromhex(text)
    except ValueError as error:
        raise Xil25StampError(f"private key {path!r} is not hex: {error}") from error


def _run_keygen(args: argparse.Namespace) -> int:
    path = args.output_private_key
    if os.path.exists(path):
        print(
            f"refusing to overwrite existing private key {path!r}", file=sys.stderr
        )
        return 1
    key_pair = generate_operator_key()
    # O_EXCL: refuse a lost race against a concurrent create.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(key_pair.private_bytes.hex() + "\n")
    os.chmod(path, 0o600)  # umask-proof
    public_hex = key_pair.public_bytes.hex()
    print(f"operator private key written: {path} (mode 0600 — NEVER ship it on a unit)")
    print("(for long-term storage `chmod 400` it — read-only is the safer "
          "convention and mint accepts it)")
    print(f"operator public key hex:      {public_hex}")
    print(
        "pin the PUBLIC half into the fleet image build env:\n"
        f"  DCENT_XIL25_UNIT_IDENTITY_PUBLIC_KEY_HEX={public_hex}"
    )
    return 0


def _run_mint(args: argparse.Namespace) -> int:
    if not args.private_key:
        print("--private-key is required for mint", file=sys.stderr)
        return 1
    try:
        private_key = _read_private_key(args.private_key)
        line = mint_stamp_line(private_key, args.mac)
    except Xil25StampError as error:
        print(f"refusing to mint: {error}", file=sys.stderr)
        return 1
    normalized = normalize_mac(args.mac) or args.mac
    print(line)
    print()
    print(f"pinned MAC (normalized): {normalized}")
    print(_INSTALL_HINT)
    return 0


def _run_verify(args: argparse.Namespace) -> int:
    public_keys: list[bytes] = []
    for public_hex in args.public_keys_hex:
        if len(public_hex) != PUBLIC_KEY_HEX_LEN:
            print(
                f"public key must be exactly {PUBLIC_KEY_HEX_LEN} hex chars: "
                f"{public_hex!r}",
                file=sys.stderr,
            )
            return 1
        try:
            public_keys.append(bytes.fromhex(public_hex))
        except ValueError as error:
            print(f"public key is not hex: {error}", file=sys.stderr)
            return 1
    stamp = args.stamp
    if os.path.isfile(stamp):
        try:
            with open(stamp, "r", encoding="utf-8") as handle:
                stamp = handle.read()
        except OSError as error:
            print(f"cannot read stamp file {args.stamp!r}: {error}", file=sys.stderr)
            return 1
    ok = verify_stamp_line(stamp, args.mac, public_keys)
    print(f"stamp verifies: {ok}")
    if not ok:
        print(
            "the daemon will REFUSE this stamp (fail-closed: bad shape, MAC "
            "mismatch, or signature failure — re-mint with "
            "`dcent xil25-stamp mint`)",
            file=sys.stderr,
        )
    return 0 if ok else 1


def run(args: argparse.Namespace) -> int:
    try:
        if args.xil25_stamp_action == "keygen":
            return _run_keygen(args)
        if args.xil25_stamp_action == "mint":
            return _run_mint(args)
        if args.xil25_stamp_action == "verify":
            return _run_verify(args)
    except Xil25StampError as error:
        print(f"refused: {error}", file=sys.stderr)
        return 1
    print(f"unknown xil25-stamp action {args.xil25_stamp_action!r}", file=sys.stderr)
    return 1
