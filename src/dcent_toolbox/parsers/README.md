# `dcent_toolbox.parsers` — Vendor firmware container parsers

Pure-Python parsers for vendor firmware container formats. Read-only on
the input artifact, no network contact, no privileged operations.

## Modules

### `microbt_container`

MicroBT WhatsMiner stock firmware container parser. Supports all three
generations of the `.bin` upgrade format:

| Generation                | Magic        | Entry count | Encryption                              | Years |
| ------------------------- | ------------ | ----------- | --------------------------------------- | ----- |
| `Generation.GEN1`         | `fe 0a 79 8c` | n/a         | XOR(0x78) over gzip(tar) — fully reversible | 2017-2020 |
| `Generation.GEN2_FAT`     | `3f 0a 64 ae` | 3           | AES-ECB fixed key (we don't have it)     | 2022 M2x |
| `Generation.GEN3_SINGLE_SOC` | `3f 0a 64 ae` | 4         | Chained AES (CBC/CTR/XTS — TBD)         | 2024-2025 M50/M60 |

#### Quickstart

```python
from pathlib import Path
from dcent_toolbox.parsers import microbt_container as wm

# Identify
gen = wm.identify_path("Whatsminer-M2x-all-20220919.15.bin")
assert gen == wm.Generation.GEN2_FAT

# Parse outer header
with open("Whatsminer-M2x-all-20220919.15.bin", "rb") as fh:
    outer = wm.parse_header(fh.read(4096))
print(outer.entry_count, [e.soc_tag for e in outer.entries])
# 3 ['h3', 'h6os', 'h616']

# Extract sub-payloads
results = wm.extract_payloads(
    "Whatsminer-M2x-all-20220919.15.bin", "/tmp/wm_extract"
)
for r in results:
    print(r.soc_tag, r.payload_size, r.encrypted, r.output_path)

# Gen-1 full plaintext recovery
plain_tar = wm.decrypt_gen1(open("upgrade-whatsminer-h6-20190404.18.bin","rb").read()[32:])
```

#### Public API

* `identify(bytes) -> Generation` / `identify_path(path) -> Generation`
* `parse_header(bytes) -> Gen1Header | Gen2OuterHeader | Gen3OuterHeader`
* `parse_inner_header(bytes) -> InnerHeader`
* `extract_payloads(file_path, output_dir) -> list[ExtractedSoc]`
* `decrypt_gen1(payload_bytes) -> tar_bytes`
* `decrypt_gen2_socpayload(bytes, soc_tag, key=None) -> bytes | None`
* `asdict(obj) -> dict` (JSON-safe view of any dataclass in this module)

#### Out of scope (open questions)

1. **Gen-2/Gen-3 AES decryption.** We don't have the eFuse-derived key
   and don't yet know whether Gen-3 uses CBC, CTR, or XTS. The
   `decrypt_gen2_socpayload(..., key=...)` signature exists but raises
   `NotImplementedError` so tests + tooling pin the contract today and
   slot in the AES path on the day a key arrives.
2. **Gen-1 `+0x0C` checksum algorithm.** Stored as opaque 4 bytes in
   `Gen1Header.checksum`.

#### Tests

```bash
cd the toolbox
pytest tests/test_microbt_container.py -v
```

The tests use four canonical firmware specimens from D-Central's research
archive. They are skipped gracefully (`pytest.skip`) when those files
aren't present, so the suite stays green without them.

#### Source annotations

Every byte-layout claim in `microbt_container.py` is annotated inline
with its source. Where the on-disk byte layout disagreed with the
reference wording (entry-slot offset/size live at `+0x20/+0x24`, not
`+0x28/+0x2C` — the SoC tag occupies the bytes after family, with no
8-byte gap), the source code calls the discrepancy out inline so future
reviewers can re-cross-reference.
