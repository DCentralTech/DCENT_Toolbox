# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Strict adapter boundary for the independent monotonic authority hardware.

The adapter serializes fresh counter reads, compare-and-advance calls, and
authority signing while checking every result against the immutable authority
profile.  Injected callbacks are integration seams, not evidence that an HSM,
non-resettable counter, rollback protection, or production key custody exists.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core.nano3_fixture_k230_deployment_profile import (
    Nano3FixtureK230MonotonicAuthorityProfile,
)


_MAX_COUNTER = 0x7FFF_FFFF_FFFF_FFFF


class Nano3FixtureK230MonotonicAuthorityHardwareError(RuntimeError):
    """The authority hardware integration failed closed."""


Nano3FixtureK230AuthorityCounterReader = Callable[[str], int]
Nano3FixtureK230AuthorityCounterAdvancer = Callable[[str, int, str], int]
Nano3FixtureK230AuthorityHardwareSigner = Callable[[bytes], bytes]


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityHardwarePosture:
    authority_id: str
    journal_generation_id: str
    observed_counter: int
    hardware_backed_counter_required: bool = field(default=True, init=False)
    rollback_protection_required: bool = field(default=True, init=False)
    durable_append_required: bool = field(default=True, init=False)
    hardware_backed_counter_proven: bool = field(default=False, init=False)
    rollback_protection_proven: bool = field(default=False, init=False)
    production_key_custody_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


def _counter(value: object, context: str) -> int:
    if type(value) is not int or not 0 <= value <= _MAX_COUNTER:
        raise Nano3FixtureK230MonotonicAuthorityHardwareError(
            f"{context} must be a bounded nonnegative integer"
        )
    return value


def _sha256(value: object, context: str) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * 64
    ):
        raise Nano3FixtureK230MonotonicAuthorityHardwareError(
            f"{context} must be a lowercase nonzero SHA-256"
        )
    return value


class Nano3FixtureK230MonotonicAuthorityHardware:
    """Exact serialized counter/signer adapter for one journal generation."""

    def __init__(
        self,
        *,
        authority_profile: Nano3FixtureK230MonotonicAuthorityProfile,
        journal_generation_id: str,
        counter_reader: Nano3FixtureK230AuthorityCounterReader,
        counter_advancer: Nano3FixtureK230AuthorityCounterAdvancer,
        signer: Nano3FixtureK230AuthorityHardwareSigner,
    ):
        if type(authority_profile) is not Nano3FixtureK230MonotonicAuthorityProfile:
            raise Nano3FixtureK230MonotonicAuthorityHardwareError(
                "exact monotonic authority profile is required"
            )
        if type(journal_generation_id) is not str or not journal_generation_id:
            raise Nano3FixtureK230MonotonicAuthorityHardwareError(
                "authority hardware journal generation is required"
            )
        if not all(callable(item) for item in (counter_reader, counter_advancer, signer)):
            raise Nano3FixtureK230MonotonicAuthorityHardwareError(
                "authority hardware requires counter read/advance and signer adapters"
            )
        self._profile = authority_profile
        self._generation = journal_generation_id
        self._reader = counter_reader
        self._advancer = counter_advancer
        self._signer = signer
        self._lock = threading.Lock()

    @property
    def authority_profile(self) -> Nano3FixtureK230MonotonicAuthorityProfile:
        return self._profile

    @property
    def journal_generation_id(self) -> str:
        return self._generation

    def _read_unlocked(self) -> int:
        try:
            value = self._reader(self._generation)
        except Exception as exc:
            raise Nano3FixtureK230MonotonicAuthorityHardwareError(
                f"authority hardware counter read failed: {exc}"
            ) from exc
        return _counter(value, "authority hardware counter")

    def current(self) -> int:
        """Return one fresh exact counter observation."""

        with self._lock:
            return self._read_unlocked()

    def advance(self, *, expected_counter: int, request_sha256: str) -> int:
        """Compare-and-advance exactly once, with fresh pre/post reads."""

        expected = _counter(expected_counter, "authority expected counter")
        request_sha = _sha256(request_sha256, "authority advance request")
        if expected >= _MAX_COUNTER:
            raise Nano3FixtureK230MonotonicAuthorityHardwareError(
                "authority hardware counter is exhausted"
            )
        with self._lock:
            before = self._read_unlocked()
            if before != expected:
                raise Nano3FixtureK230MonotonicAuthorityHardwareError(
                    "authority hardware counter differs before compare-and-advance"
                )
            try:
                advanced = self._advancer(self._generation, expected, request_sha)
            except Exception as exc:
                raise Nano3FixtureK230MonotonicAuthorityHardwareError(
                    f"authority hardware counter advance failed: {exc}"
                ) from exc
            advanced = _counter(advanced, "authority advanced counter")
            if advanced != expected + 1:
                raise Nano3FixtureK230MonotonicAuthorityHardwareError(
                    "authority hardware counter did not advance exactly once"
                )
            after = self._read_unlocked()
            if after != advanced:
                raise Nano3FixtureK230MonotonicAuthorityHardwareError(
                    "authority hardware post-advance read differs"
                )
            return advanced

    def sign(self, payload: bytes) -> bytes:
        """Sign immutable bytes and verify the result against the pinned key."""

        if type(payload) is not bytes or not payload:
            raise Nano3FixtureK230MonotonicAuthorityHardwareError(
                "authority signing payload must be nonempty immutable bytes"
            )
        with self._lock:
            try:
                signature = self._signer(payload)
            except Exception as exc:
                raise Nano3FixtureK230MonotonicAuthorityHardwareError(
                    f"authority hardware signing failed: {exc}"
                ) from exc
            if type(signature) is not bytes or len(signature) != 64:
                raise Nano3FixtureK230MonotonicAuthorityHardwareError(
                    "authority hardware signature must be exactly 64 immutable bytes"
                )
            try:
                Ed25519PublicKey.from_public_bytes(self._profile.authority_public_key).verify(
                    signature, payload
                )
            except (InvalidSignature, ValueError) as exc:
                raise Nano3FixtureK230MonotonicAuthorityHardwareError(
                    "authority hardware signature differs from the pinned key"
                ) from exc
            return signature

    @property
    def posture(self) -> Nano3FixtureK230MonotonicAuthorityHardwarePosture:
        return Nano3FixtureK230MonotonicAuthorityHardwarePosture(
            authority_id=self._profile.authority_id,
            journal_generation_id=self._generation,
            observed_counter=self.current(),
        )


__all__ = [
    "Nano3FixtureK230MonotonicAuthorityHardwareError",
    "Nano3FixtureK230AuthorityCounterReader",
    "Nano3FixtureK230AuthorityCounterAdvancer",
    "Nano3FixtureK230AuthorityHardwareSigner",
    "Nano3FixtureK230MonotonicAuthorityHardwarePosture",
    "Nano3FixtureK230MonotonicAuthorityHardware",
]
