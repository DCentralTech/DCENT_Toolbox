# SPDX-License-Identifier: GPL-3.0-only
"""InMemoryBootenv — pure-Python redundant U-Boot environment fake with
schedulable power-loss injection, built per the F04 fake-transport gap report
recommendation 3 (internal development notes
fake-transport-gap-report-v1.md``, section 3.3), as the test-support model for
the I05 stock-revert lane.

Two redundant copies, each ``CRC32(flag + data) | flag | key=value\\0...``.
``write_env_script`` has ``fw_setenv --script`` semantics: batched edits,
redundant-copy-atomic commit, last-good copy wins on read after ANY power-loss
point, and a deterministic replay path (:meth:`InMemoryBootenv.replay_script`)
for recovery. This is the modeled substitute for raw ``dd``/``nandwrite`` on a
weak-ECC env partition (which is forbidden — the am2 mtd4 rule); the model
enforces that env mutation happens through exactly this API.

Power-loss points (one-shot, raise :class:`PowerLoss`, a BaseException — a cut
cannot run an in-process rollback handler):

* ``BEFORE_COPY_A`` — before any media touch: old env stays authoritative.
* ``MID_COPY_A(wrote_vars=k)`` — the inactive copy is torn mid-write (its CRC
  area is still erased, so it can never win): old env stays authoritative.
* ``BETWEEN_COPIES`` — copy A fully committed (new flag): the last-good copy
  A must win on read — the new env is authoritative.
* ``MID_COPY_B(wrote_vars=k)`` — the second (converging) write is torn; copy
  A remains authoritative: new env.
* ``AFTER_COMMIT`` — both copies hold the new env: new env.

Observable invariant proven by the test suite: after every point above a read
returns EITHER the exact old env or the exact new env — never torn, never
mixed — and at least one copy stays valid at all times.
"""

from __future__ import annotations

import struct
import zlib

ENV_COPY_BYTES = 0x20000  # one 128 KiB environment copy (am2-class geometry)


class PowerLoss(BaseException):
    """Modeled process death: media state persists, the call does not return."""


class BootenvError(ValueError):
    pass


class PowerLossAt:
    """Where the next ``write_env_script`` aborts (F04 recommendation 3.3)."""

    BEFORE_COPY_A = "before_copy_a"
    BETWEEN_COPIES = "between_copies"
    AFTER_COMMIT = "after_commit"

    @staticmethod
    def mid_copy_a(wrote_vars: int) -> tuple:
        return ("mid_copy_a", wrote_vars)

    @staticmethod
    def mid_copy_b(wrote_vars: int) -> tuple:
        return ("mid_copy_b", wrote_vars)


def _encode(flag: int, entries) -> bytes:
    data = b"".join(
        key.encode("ascii") + b"=" + value.encode("ascii") + b"\x00"
        for key, value in entries
    ) + b"\x00\x00"
    data = data.ljust(ENV_COPY_BYTES - 5, b"\x00")
    if len(data) != ENV_COPY_BYTES - 5:
        raise BootenvError("environment entries exceed the copy size")
    return struct.pack("<I", zlib.crc32(bytes([flag]) + data)) + bytes([flag]) + data


def _parse(copy: bytes):
    if len(copy) != ENV_COPY_BYTES:
        raise BootenvError("copy size differs")
    crc, flag = struct.unpack("<IB", copy[:5])
    if crc != zlib.crc32(copy[4:]):
        return None  # torn/erased copy — never authoritative
    data = copy[5:]
    end = data.find(b"\x00\x00")
    if end < 0:
        raise BootenvError("environment copy lacks double-NUL termination")
    entries = []
    for record in data[:end].split(b"\x00") if end else ():
        key, sep, value = record.partition(b"=")
        if not sep or not key or any(byte < 32 or byte > 126 for byte in record):
            raise BootenvError("invalid environment record")
        entries.append((key.decode("ascii"), value.decode("ascii")))
    return flag, tuple(entries)


class InMemoryBootenv:
    """Two redundant copies with fw_setenv save/replay semantics."""

    def __init__(self, initial_entries=None):
        entries = tuple(initial_entries or ())
        # Copy 0 authoritative (flag 1), copy 1 stale (flag 0): exactly one
        # valid, authoritative copy exists from construction onward.
        self._copies = [_encode(1, entries), _encode(0, entries)]
        self.power_loss = None  # one-shot: consumed by the next save
        self.saves = 0

    # --- reads (env_import_redund semantics: last-good copy wins) ----------

    def read_state(self):
        """(entries dict, authoritative_copy_index, flag) for observation."""
        parsed = [_parse(copy) for copy in self._copies]
        valid = [index for index, item in enumerate(parsed) if item is not None]
        if not valid:
            raise BootenvError("no valid environment copy — must be impossible")
        if len(valid) == 1:
            winner = valid[0]
        else:
            a, b = valid[0], valid[1]
            # Newer copy: its flag is exactly one ahead (mod 256). Equal flags
            # must mean identical data under this protocol; anything else is
            # a modeled-state bug, raised loudly.
            first, second = parsed[a], parsed[b]
            if first[0] == second[0]:
                if first[1] != second[1]:
                    raise BootenvError("two valid copies disagree — protocol bug")
                winner = a
            elif (first[0] - second[0]) % 256 == 1:
                winner = a
            elif (second[0] - first[0]) % 256 == 1:
                winner = b
            else:
                raise BootenvError("flag distance is neither 0 nor 1")
        flag, entries = parsed[winner]
        return dict(entries), winner, flag

    def read_env(self) -> dict:
        return self.read_state()[0]

    def copy_raw(self, index: int) -> bytes:
        return self._copies[index]

    # --- writes (fw_setenv --script semantics, two-phase commit) -----------

    def _apply(self, current: dict, script) -> tuple:
        entries = dict(current)
        for key, value in script:
            if not key or "=" in key or "\x00" in key or (value is not None and "\x00" in value):
                raise BootenvError("invalid fw_setenv script entry")
            if value is None:
                entries.pop(key, None)
            else:
                entries[key] = value  # absolute set/delete; replay is idempotent
        return tuple(sorted(entries.items()))

    def write_env_script(self, script) -> dict:
        """Batched, redundant-copy-atomic save with one-shot power loss.

        Phase A writes the new environment into the NON-authoritative copy
        (erased, then programmed var-by-var, CRC last). A completed phase A
        makes that copy authoritative (flag one ahead). Phase B converges the
        remaining copy to the same content (flag ahead again), so after the
        full save both copies agree — the fallback is never destroyed while
        stale, and every interruption point leaves >=1 valid copy.
        """
        current, winner, flag = self.read_state()
        new_entries = self._apply(current, script)
        new_flag = (flag + 1) % 256
        stale = 1 - winner
        loss = self.power_loss
        self.power_loss = None  # one-shot

        if loss == PowerLossAt.BEFORE_COPY_A:
            raise PowerLoss()

        # Phase A: program the stale copy var-by-var; CRC written last.
        partial = b"\xff" * ENV_COPY_BYTES
        self._copies[stale] = partial
        prefix = b""
        for wrote_vars, (key, value) in enumerate(new_entries):
            prefix += key.encode("ascii") + b"=" + value.encode("ascii") + b"\x00"
            self._copies[stale] = (b"\xff" * 5 + prefix).ljust(ENV_COPY_BYTES, b"\xff")
            if loss == PowerLossAt.mid_copy_a(wrote_vars + 1):
                raise PowerLoss()
        self._copies[stale] = _encode(new_flag, new_entries)
        # Phase A complete: the last-good copy (stale, now new-flag) wins.

        if loss == PowerLossAt.BETWEEN_COPIES:
            raise PowerLoss()

        # Phase B: converge the other copy the same way.
        other = winner
        self._copies[other] = b"\xff" * ENV_COPY_BYTES
        prefix = b""
        for wrote_vars, (key, value) in enumerate(new_entries):
            prefix += key.encode("ascii") + b"=" + value.encode("ascii") + b"\x00"
            self._copies[other] = (b"\xff" * 5 + prefix).ljust(ENV_COPY_BYTES, b"\xff")
            if loss == PowerLossAt.mid_copy_b(wrote_vars + 1):
                raise PowerLoss()
        self._copies[other] = _encode((new_flag + 1) % 256, new_entries)

        if loss == PowerLossAt.AFTER_COMMIT:
            raise PowerLoss()

        self.saves += 1
        # After phase B the converged copy is one flag ahead: authoritative.
        return {"committed": True, "keys": [key for key, _ in script],
                "authoritative_copy": other, "entries": dict(new_entries)}

    def replay_script(self, script) -> dict:
        """Deterministic recovery path: the same absolute script re-applied.

        ``fw_setenv --script`` with absolute values is idempotent, so replay
        after any interruption point lands on the same committed state.
        """
        return self.write_env_script(script)
