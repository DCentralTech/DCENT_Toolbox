"""Recorded / synthetic transport fixtures for the e2e/integration tier.

NO live miner is ever contacted. These doubles replay deterministic,
recorded-shape transport transcripts so the e2e tests can drive the real
toolbox code paths offline:

* :class:`RecordedSSHSession` — a duck-typed stand-in for the persistent
  ``SSHSession`` the installer uses (``upload_bytes`` / ``exec_command`` /
  ``close`` / ``is_connected`` / ``user`` / ``password``). It answers
  ``exec_command`` from a recorded command->output transcript (longest-prefix
  match), so a test can replay a realistic ``GATHER_STATE`` recon transcript
  AND fail a specific later command to simulate a mid-flow error.

* :func:`gather_transcript` — builds a ``GATHER_STATE_CMD``-shaped stdout
  string (KEY=value lines + ``GATHER_DONE`` sentinel) that
  ``preflight.parse_miner_state`` consumes. Recorded shapes for a stock S9
  (am1) and a BraiinsOS S19j Pro Zynq (am2) are provided as constants.

* :func:`dcentos_system_info` — a synthetic ``/api/system/info`` JSON body
  for the DCENT_OS post-flash telemetry observation step.

The transcripts here are the e2e tier's "recorded fixtures": deterministic
captures of the byte shapes the real planner / observer parse, checked into
the repo so the integration tests are reproducible without hardware.
"""

from __future__ import annotations

from typing import Any


# ---------------------------------------------------------------------------
# Recorded GATHER_STATE transcripts (KEY=value + GATHER_DONE sentinel)
# ---------------------------------------------------------------------------


def gather_transcript(
    *,
    firmware_type: str,
    model: str,
    hwid: str,
    soc: str,
    uio_count: int,
    arch: str = "armv7l",
    firmware_version: str = "stock",
    hostname: str = "miner",
    mac: str = "aa:bb:cc:dd:ee:ff",
    mtd_count: int = 3,
    kernel_ver: str = "4.6.0-xilinx",
    has_ubi: str = "no",
    extra_lines: tuple[str, ...] = (),
) -> str:
    """Return a GATHER_STATE_CMD-shaped stdout string.

    Mirrors ``dcent_toolbox.core.preflight.GATHER_STATE_CMD`` output: a block
    of ``KEY=value`` lines terminated by the ``GATHER_DONE`` sentinel
    ``create_install_plan`` requires (a transcript missing the sentinel is
    treated as a truncated/fail-closed gather).
    """
    lines = [
        f"KERNEL_VER={kernel_ver}",
        f"HOSTNAME={hostname}",
        f"ARCH={arch}",
        f"MAC={mac}",
        f"FW_TYPE={firmware_type}",
        f"FW_VER={firmware_version}",
        f"SOC={soc}",
        f"UIO_COUNT={uio_count}",
        f"MTD_COUNT={mtd_count}",
        f"HAS_UBI={has_ubi}",
        "HAS_FLASH_ERASE=yes",
        "HAS_NANDWRITE=yes",
        "HAS_UBIUPDATEVOL=yes",
        "HAS_UBIFORMAT=yes",
        "HAS_NANDDUMP=yes",
        "HAS_SHA256SUM=yes",
        "TMP_FREE_KB=180000",
        "RAM_MB=512",
        "NAND_BLOCK0=ok",
        f"HWID={hwid}",
        f"MODEL={model}",
        *extra_lines,
        "GATHER_DONE",
    ]
    return "\n".join(lines) + "\n"


def stock_s9_gather() -> str:
    """Recorded shape for a stock Bitmain S9 (am1 / Zynq XILINX)."""
    return gather_transcript(
        firmware_type="stock",
        model="Antminer S9",
        hwid="am1-s9",
        soc="zynq",
        uio_count=12,
        firmware_version="stock",
        mtd_count=3,
    )


def braiinsos_s19jpro_zynq_gather() -> str:
    """Recorded shape for a BraiinsOS S19j Pro Zynq (am2 / BM1362).

    HWID contains ``am2`` and ``uio_count >= 19`` so the detector resolves
    ``am2`` / ``am2-s19jpro-zynq`` (the live `lab unit` class), reachable
    runtime-only with a local ``--runtime-binary`` and no package.
    """
    return gather_transcript(
        firmware_type="braiinsos",
        model="Antminer S19j Pro",
        hwid="am2",
        soc="zynq",
        uio_count=19,
        firmware_version="22.08.1-plus",
        mtd_count=5,
    )


# ---------------------------------------------------------------------------
# Recorded DCENT_OS post-flash telemetry (/api/system/info)
# ---------------------------------------------------------------------------


def dcentos_system_info(
    *,
    version: str,
    model: str,
    board_target: str,
) -> dict[str, Any]:
    """Synthetic ``/api/system/info`` JSON body the OTA observer parses."""
    return {
        "version": version,
        "model": model,
        "boardTarget": board_target,
        "uptime": 4242,
    }


# ---------------------------------------------------------------------------
# Recorded SSH session double (duck-typed to the installer's SSHSession)
# ---------------------------------------------------------------------------


class RecordedSSHSession:
    """Replay a recorded command->output transcript over a fake SSH session.

    Duck-typed to the 5-method surface the installer's ``SSHSession`` exposes
    (``upload_bytes`` / ``exec_command`` / ``close`` / ``is_connected`` /
    ``user`` / ``password``). ``exec_command`` resolves an answer by
    longest-matching-substring against ``transcript`` (a dict of
    command-substring -> (exit_code, stdout)); ``default`` is returned when
    nothing matches. ``fail_substr`` forces a non-zero/failed answer for any
    command containing that substring, so a test can replay a clean recon then
    fail a specific later step (simulated mid-flow error).
    """

    def __init__(
        self,
        *,
        transcript: dict[str, tuple[int, str]] | None = None,
        default: tuple[int, str] = (0, ""),
        user: str = "root",
        password: str = "root",
        fail_substr: str | None = None,
        fail_answer: tuple[int, str] = (1, ""),
    ) -> None:
        self.transcript = dict(transcript or {})
        self.default = default
        self.user = user
        self.password = password
        self._fail_substr = fail_substr
        self._fail_answer = fail_answer
        self.uploaded: list[tuple[bytes, str, int]] = []
        self.commands: list[str] = []
        self.closed = False
        self._connected = True

    async def connect(self) -> None:
        return None

    async def upload_bytes(
        self, data: bytes, remote_path: str, mode: int = 0o644
    ) -> None:
        self.uploaded.append((data, remote_path, mode))

    async def exec_command(self, cmd: str, timeout: float = 30.0):
        self.commands.append(cmd)
        if self._fail_substr is not None and self._fail_substr in cmd:
            return self._fail_answer
        best_key = ""
        for key in self.transcript:
            if key in cmd and len(key) > len(best_key):
                best_key = key
        if best_key:
            return self.transcript[best_key]
        return self.default

    def close(self) -> None:
        self.closed = True

    @property
    def is_connected(self) -> bool:
        return self._connected
