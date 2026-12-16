# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""ADV-S19-07 — the lab unit unit-identity stamp minting ceremony.

Covers the toolbox minter/verifier (core/xil25_unit_stamp.py) and the
ceremony CLI (cli/commands/xil25_stamp.py):

- keygen + mint + verify round-trip,
- the cross-language golden vector (byte-identical to the daemon-side
  Rust test in wave55a_recipe_guard.rs — Ed25519 is deterministic),
- tamper refusals: wrong key, wrong MAC, stale stamp on a sibling,
- THE ADV-S19-07 pin: the old one-printf bare-MAC self-mint never
  verifies, even with a perfectly matching MAC,
- the private-key mode bar and the CLI refusals.
"""

from __future__ import annotations

import os
import stat
from argparse import Namespace

import pytest

from dcent_toolbox.core.xil25_unit_stamp import (
    PRIVATE_KEY_HEX_LEN,
    STAMP_TAG,
    Xil25StampError,
    generate_operator_key,
    mint_stamp_line,
    normalize_mac,
    private_key_file_is_lawful,
    verify_stamp_line,
)
from dcent_toolbox.cli.commands import xil25_stamp as cli

# Seed 0x07 x32 + mac 7a:c9:2e:11:22:33 — the SAME vector the daemon-side
# Rust inline test pins (wave55a_recipe_guard.rs
# xil25_stamp_round_trips_under_the_minting_key). Ed25519 signing is
# deterministic, so python-minted and rust-minted lines must be
# byte-identical: this is the interop proof without running cargo here.
GOLDEN_SEED = bytes([0x07] * 32)
GOLDEN_MAC = "7a:c9:2e:11:22:33"
GOLDEN_STAMP_LINE = (
    "xil25-unit-identity-v1 7ac92e112233 "
    "dcbfdf8cb153ef468f6039018e457bd8efc0a17b759b6b09fb2407fe7745e9fb"
    "2748d732a083e9fb7f45f9ce7a5d244f82e4e56f51c611f5a3865776eb1ed00d"
)


@pytest.fixture()
def operator():
    return generate_operator_key(GOLDEN_SEED)


def test_golden_vector_matches_the_daemon_side_rust_pin():
    assert mint_stamp_line(GOLDEN_SEED, GOLDEN_MAC) == GOLDEN_STAMP_LINE


def test_normalize_mac_matches_the_daemon_shapes():
    assert normalize_mac("7a:c9:2e:11:22:33") == "7ac92e112233"
    assert normalize_mac("7A-C9-2E-11-22-33") == "7ac92e112233"
    assert normalize_mac(" 7ac92e112233\n") == "7ac92e112233"
    # Fail-closed shapes (mirrors normalize_mac_for_unit_identity).
    for bad in [
        "",
        "   ",
        "not-a-mac",
        "7ac92e11223",       # 11 digits
        "7ac92e1122334",     # 13 digits
        "7ac92e11223g",      # non-hex
        "00:00:00:00:00:00",  # unprogrammed
        "ff:ff:ff:ff:ff:ff",  # broadcast
    ]:
        assert normalize_mac(bad) is None, bad


def test_mint_refuses_non_mac_inputs():
    with pytest.raises(Xil25StampError):
        mint_stamp_line(GOLDEN_SEED, "00:00:00:00:00:00")
    with pytest.raises(Xil25StampError):
        mint_stamp_line(GOLDEN_SEED, "not-a-mac")
    with pytest.raises(Xil25StampError):
        mint_stamp_line(b"short", GOLDEN_MAC)


def test_verify_round_trip_and_mac_shape_independence(operator):
    line = mint_stamp_line(operator.private_bytes, GOLDEN_MAC)
    keys = [operator.public_bytes]
    assert verify_stamp_line(line, "7a:c9:2e:11:22:33", keys)
    assert verify_stamp_line(line, "7AC92E112233", keys)
    assert verify_stamp_line(f"  {line} \n", "7ac92e112233", keys)


def test_verify_refuses_wrong_key(operator):
    line = mint_stamp_line(operator.private_bytes, GOLDEN_MAC)
    other = generate_operator_key(bytes([0x09] * 32))
    assert not verify_stamp_line(line, GOLDEN_MAC, [other.public_bytes])
    # Rotation list: the (current, previous) pair still accepts.
    assert verify_stamp_line(
        line, GOLDEN_MAC, [other.public_bytes, operator.public_bytes]
    )
    # Empty / short key lists fail closed (keyless-build law).
    assert not verify_stamp_line(line, GOLDEN_MAC, [])
    assert not verify_stamp_line(line, GOLDEN_MAC, [b"\x00" * 31])


def test_verify_refuses_wrong_and_stale_macs(operator):
    line = mint_stamp_line(operator.private_bytes, GOLDEN_MAC)
    keys = [operator.public_bytes]
    # Wrong live MAC (stamp pins a different unit).
    assert not verify_stamp_line(line, "7a:c9:2e:44:55:66", keys)
    # THE ADV-S19-07 clone case: a sibling carrying the ORIGINAL unit's
    # stamp (valid signature, stale pin) REFUSES — and the sibling cannot
    # re-mint because it holds only the public key.
    assert not verify_stamp_line(line, "aa:bb:cc:dd:ee:01", keys)


def test_verify_refuses_the_one_printf_self_mint(operator):
    # THE ADV-S19-07 pin: the old ceremony — any root shell printing the
    # unit's OWN live MAC into the stamp file — must never verify, even
    # though the MAC "matches" perfectly. Only the operator-signed line
    # does. (The daemon runs this same refusal plus the root-owned
    # 0400/0600 mode check.)
    keys = [operator.public_bytes]
    for self_minted in [
        "7a:c9:2e:11:22:33",
        "7ac92e112233",
        "7A:C9:2E:11:22:33\n",
        " 7a:c9:2e:11:22:33 ",
    ]:
        assert not verify_stamp_line(self_minted, "7a:c9:2e:11:22:33", keys)


def test_verify_refuses_tampered_and_malformed_lines(operator):
    line = mint_stamp_line(operator.private_bytes, GOLDEN_MAC)
    keys = [operator.public_bytes]
    # Flip one signature nibble.
    tampered = line[:-1] + ("1" if line[-1] == "0" else "0")
    assert not verify_stamp_line(tampered, GOLDEN_MAC, keys)
    # Truncated signature, wrong tag, extra field, empty, garbage.
    for malformed in [
        f"{STAMP_TAG} 7ac92e112233 {line[-120:]}",
        f"xil25-unit-identity-v2 {line[len(STAMP_TAG) + 1:]}",
        f"{line} extra",
        "",
        "not a stamp at all",
    ]:
        assert not verify_stamp_line(malformed, GOLDEN_MAC, keys)


def test_keygen_determinism_and_shapes():
    key_a = generate_operator_key(GOLDEN_SEED)
    key_b = generate_operator_key(GOLDEN_SEED)
    assert key_a.private_bytes == key_b.private_bytes
    assert key_a.public_bytes == key_b.public_bytes
    assert len(key_a.public_bytes) == 32
    with pytest.raises(Xil25StampError):
        generate_operator_key(b"\x00" * 31)


# ----- CLI ceremony -----


def test_cli_keygen_writes_0600_and_refuses_overwrite(tmp_path):
    key_path = tmp_path / "operator.key"
    rc = cli.run(
        Namespace(xil25_stamp_action="keygen", output_private_key=str(key_path))
    )
    assert rc == 0
    text = key_path.read_text(encoding="ascii").strip()
    assert len(text) == PRIVATE_KEY_HEX_LEN
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    # Refuses to clobber an existing key.
    rc = cli.run(
        Namespace(xil25_stamp_action="keygen", output_private_key=str(key_path))
    )
    assert rc == 1


def test_cli_mint_then_verify_end_to_end(tmp_path, capsys):
    key_path = tmp_path / "operator.key"
    assert (
        cli.run(
            Namespace(
                xil25_stamp_action="keygen", output_private_key=str(key_path)
            )
        )
        == 0
    )
    capsys.readouterr()  # drain the keygen banner
    rc = cli.run(
        Namespace(
            xil25_stamp_action="mint",
            private_key=str(key_path),
            mac=GOLDEN_MAC,
        )
    )
    assert rc == 0
    line = capsys.readouterr().out.splitlines()[0]
    assert line.startswith(STAMP_TAG)

    # Public key: derive from the same seed (deterministic keygen path is
    # os.urandom in the CLI, so re-derive for the verify leg).
    public_hex = generate_operator_key(
        bytes.fromhex(key_path.read_text(encoding="ascii").strip())
    ).public_bytes.hex()

    rc = cli.run(
        Namespace(
            xil25_stamp_action="verify",
            public_keys_hex=[public_hex],
            stamp=line,
            mac=GOLDEN_MAC,
        )
    )
    # The minted line must verify (rc 0)…
    assert rc == 0
    # …and the verify leg accepts a stamp FILE too.
    stamp_file = tmp_path / "stamp"
    stamp_file.write_text(line + "\n", encoding="utf-8")
    assert (
        cli.run(
            Namespace(
                xil25_stamp_action="verify",
                public_keys_hex=[public_hex],
                stamp=str(stamp_file),
                mac=GOLDEN_MAC,
            )
        )
        == 0
    )
    # …while the self-minted bare MAC never does.
    assert (
        cli.run(
            Namespace(
                xil25_stamp_action="verify",
                public_keys_hex=[public_hex],
                stamp="7a:c9:2e:11:22:33",
                mac=GOLDEN_MAC,
            )
        )
        == 1
    )


def test_private_key_mode_bar_accepts_stricter_0400(tmp_path):
    # ADV-S20-12: read-only 0400 is the SAFER convention for the mint
    # authority and must not refuse. The old exact-0600 equality rejected
    # it, and the CLI then advised `chmod 600` — ADDING the owner-write
    # bit to a read-only private key.
    key_path = tmp_path / "operator.key"
    key_path.write_text(GOLDEN_SEED.hex() + "\n", encoding="ascii")
    os.chmod(key_path, 0o400)
    assert private_key_file_is_lawful(str(key_path))
    # The two lawful owner-only modes, and everything looser refuses.
    key_path.chmod(0o600)
    assert private_key_file_is_lawful(str(key_path))
    for loose in (0o644, 0o640, 0o604, 0o666, 0o400 | 0o077, 0o000, 0o200):
        key_path.chmod(loose)
        assert not private_key_file_is_lawful(str(key_path)), oct(loose)


def test_cli_mint_accepts_stricter_0400_private_key(tmp_path, capsys):
    # ADV-S20-12 end to end: a chmod-400 operator key mints without any
    # refusal — the stricter convention is lawful, not an error to fix.
    key_path = tmp_path / "operator.key"
    key_path.write_text(GOLDEN_SEED.hex() + "\n", encoding="ascii")
    os.chmod(key_path, 0o400)
    rc = cli.run(
        Namespace(
            xil25_stamp_action="mint",
            private_key=str(key_path),
            mac=GOLDEN_MAC,
        )
    )
    assert rc == 0
    assert capsys.readouterr().out.startswith(STAMP_TAG)


def test_cli_mint_refuses_loose_private_key_mode(tmp_path, capsys):
    key_path = tmp_path / "operator.key"
    key_path.write_text(GOLDEN_SEED.hex() + "\n", encoding="ascii")
    os.chmod(key_path, 0o644)  # the refusal trigger
    assert not private_key_file_is_lawful(str(key_path))
    rc = cli.run(
        Namespace(
            xil25_stamp_action="mint",
            private_key=str(key_path),
            mac=GOLDEN_MAC,
        )
    )
    assert rc == 1
    err = capsys.readouterr().err
    # The refusal names BOTH lawful modes (0400 or 0600)…
    assert "0400" in err
    assert "0600" in err
    # …and the advice only ever TIGHTENS: `chmod 400` is suggested, the
    # widening `chmod 600` advice of the ADV-S20-12 defect is gone.
    assert "chmod 400" in err
    assert "chmod 600" not in err


def test_cli_mint_requires_private_key():
    assert (
        cli.run(Namespace(xil25_stamp_action="mint", private_key=None, mac=GOLDEN_MAC))
        == 1
    )
