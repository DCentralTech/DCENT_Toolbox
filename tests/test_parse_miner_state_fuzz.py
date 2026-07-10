"""Robustness of parse_miner_state against a malformed / hostile miner response.

Priority 4 (installation reliability): `dcent install` runs parse_miner_state on the
GATHER_STATE SSH command output — data the target miner controls. A corrupt, truncated,
or hostile response (a wedged firmware, a MITM, a partial read) must NEVER crash the
planner; it must always return a MinerState so the install path can decide safely
(and its own gates fail closed on the missing fields). This pins that no future edit
introduces a raw int()/index/json.loads that a bad response can trip.
"""

import random

from dcent_toolbox.core.preflight import MinerState, parse_miner_state


def test_parse_miner_state_never_crashes_on_arbitrary_output():
    rng = random.Random(0xC0FFEE)  # deterministic / reproducible
    # Key names the parser keys off, so structured cases reach deep branches.
    keys = [
        "uio_count", "mtd_count", "firmware_type", "firmware_version", "board",
        "chip", "model", "psu", "STATE", "connector", "eeprom", "dspic",
        "kernel_version", "dcentos_version", "=", ":", "|", "",
    ]
    seps = ["=", ":", " ", "\t", "|"]
    for _ in range(3000):
        lines = []
        for _ in range(rng.randint(0, 40)):
            mode = rng.randint(0, 3)
            if mode == 0:
                k = rng.choice(keys)
                sep = rng.choice(seps)
                v = "".join(chr(rng.randint(0, 0xD7FF)) for _ in range(rng.randint(0, 20)))
                lines.append(f"{k}{sep}{v}")
            elif mode == 1:
                lines.append("".join(chr(rng.randint(1, 0xD7FF)) for _ in range(rng.randint(0, 60))))
            elif mode == 2:
                lines.append(rng.choice(keys) + "=" + "A" * rng.randint(0, 5000))
            else:
                lines.append("")
        blob = "\n".join(lines)
        st = parse_miner_state(blob)  # MUST NOT raise on any input
        assert isinstance(st, MinerState)


def test_parse_miner_state_explicit_edge_inputs():
    for edge in [
        "", "\n", "\0", "=", ":", "|||",
        "uio_count=", "uio_count=notanumber", "mtd_count=-1",
        "firmware_version=" + "x" * 10000,
        "\n".join(["a=b"] * 2000),
        "firmware_type\x00=\x00dcentos",
        ":=:=:=", "===", "key" * 1000,
    ]:
        assert isinstance(parse_miner_state(edge), MinerState)
