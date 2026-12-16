# S9 bounded FPGA writer

First-party GPL-3.0-only source, adapted from the repository's
`dcentos/scripts/first_install/am2_nand_window.c`.

The manifest records the retained source/executable hashes. The application
also pins the reviewed pair in `core/s9_nand_tool.py`; a manifest alone cannot
authorize a new prebuilt. Both Windows and Linux hosts consume this same
static ARM executable. An explicit bundle is selected with
`DCENT_S9_NAND_TOOL_BUNDLE` or the stock install API's `nand_tool_bundle`.

This candidate was built on the Ubuntu build host with
`arm-linux-gnueabihf-gcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0`, using
`-std=c11 -O2 -Wall -Wextra -Werror -static -march=armv7-a
-mfpu=vfpv3-d16 -mfloat-abi=hard`. Full source is retained for rebuilding and
relinking. The target executable includes the build host toolchain's GNU C
runtime; release packaging must retain that toolchain/runtime provenance and
applicable corresponding-source/relink materials.

To produce a candidate bundle on a build host:

```python
from pathlib import Path
from dcent_toolbox.core.s9_nand_tool import build_bundle
build_bundle(Path("s9-tool-bundle"))
```

Fresh compilation is causal within that process. Moving the output to another
host requires a reviewed app pin before it is admitted as a retained bundle.
The helper's `--version` works without root and was executed through qemu-arm.
Actual check/write operations require root, exact stock-S9 map and device
identity, good capacity inside the fixed physical window, erased good pages,
bounded mapped writes and ECC-observed readback. Known bad PEBs are skipped
inside the window; a new write failure is terminal. The helper performs no
erase, environment write, selector change or reboot.

Ordinary-file boot/env tests and nandsim qualify their stated API boundaries.
They do not establish physical S9 NAND/ECC, U-Boot boot, PL behavior or
power-loss durability.

## Stock95 extension (2026-11-08)

Source SHA256: `cdea04b7c8014b32dcb378951046d16f0618d6ed3a616089f2007eb8ebd973ea`.
Packaged ARM SHA256: `adeb2ef6935ec8aebd2ff246aaf56d939c8cfdbf1edf46e7b3ba62ab2b8c58aa`.
Static executable size: 494212 bytes. The controlled compiler recipe remains
`build_bundle()` in `core/s9_nand_tool.py`; repeated builds match exactly.
The original stock3 function body is byte-identical after renaming its entry
point; `check` and `write` retain their prior behavior. `--version` remains v1.
The additive capability output is exactly:

```
stock3-check-write-v1
stock95-read-verify-inactive-install-v1
```

The new verbs admit only the exact ten-row 95 MiB S9 slot map. `stock95-read
BANK 164570 EXCLUSIVE_OUT` and `stock95-verify BANK FILE` read either FPGA bank
through a bounded logical known-good-block map. `stock95-check BANK FILE` and
`stock95-install BANK FILE` require the inactive bank, derived independently
from a unique kernel UBI selector and actual UBI0 MTD/volume identity. Payload
extent is exactly 164570 bytes; signature and the actual donor gzip SHA256 are
the signed-capsule coordinator's responsibility. No runtime override can replace
devices, map, selector, source bytes or admission paths.

Install verifies capacity and stable RAM payload before the first erase. Only
known-good PEBs within the dedicated 2 MiB partition are erased; every page uses
an explicit mapped offset. New erase errors, program errors and partial writes
are terminal. Full good-window erase/ECC/readback validation precedes success.
The active FPGA, environment and every other partition remain outside the write
surface. Read output is exclusively created as a root-owned 0600 regular file.

Validation is tracked in the NAND lane's stock95 evidence. Native Linux MTD API
faults and packaged ARM execution through the separately qualified QEMU MTD
adapter are distinct scopes; neither establishes physical board/PL boot.

## Carrier-env extension (historical retained pair)

Source SHA256: `4aee0c938052cf9835937b08748a92b5bb56343bc09e49f5ec31a4a2727e1663`.
Packaged ARM SHA256: `191b1d7b1c933980fcb7b29fa3f1f11f4cb10d00614d90bc18ebcb809bbd7da0`.
Adds `carrier-env-read EXCLUSIVE_OUT` on the ten-row profile's `/dev/mtd4`
redundant environment pair while retaining all prior `stock3` and `stock95-*`
interfaces and exact `--capabilities` output.

## Stock3 boot-path write hardening extension (WP-39)

Source SHA256: `2e41faa02d45ab0033e2c91bdfb15acfc21c46042212bbcf3bd962ed6ed4b481`.
Packaged ARM SHA256: `5fd9609e2edc1bae44b73e556418dc21820b01594556bc06879649f7ea3ae83c`.
Static executable size: 560464 bytes. Built twice in distinct temp directories on
the Ubuntu Linux build host with
`arm-linux-gnueabihf-gcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0` via
`build_bundle()` in `core/s9_nand_tool.py`; both builds produced byte-identical
SHA256 `5fd9609e2edc1bae44b73e556418dc21820b01594556bc06879649f7ea3ae83c`, and
`qemu-arm` verified `--version` (`dcent-s9-nand-window-v1`) and `--capabilities`
(`stock3-check-write-v1` / `stock95-read-verify-inactive-install-v1`) byte-for-byte.

### Admitted stock3 window table

| Role | MTD | Physical start | Extent limit | Mapping & validation |
|---|---|---|---|---|
| `fsbl` | `/dev/mtd0` (`BOOT.bin-env-dts-kernel`, 32 MiB) | `0x000000` | `0x080000` (512 KiB) | Fixed physical blocks; zero bad blocks in required extent; strict ECC readback |
| `uboot` | `/dev/mtd0` (`BOOT.bin-env-dts-kernel`, 32 MiB) | `0x080000` | `0x280000` (2560 KiB, `< 0x300000`) | Fixed physical blocks; zero bad blocks in required extent; strict ECC readback |
| `fpga1` | `/dev/mtd0` (`BOOT.bin-env-dts-kernel`, 32 MiB) | `0x300000` | `0x200000` (2 MiB) | Existing good-block mapped `check`/`write` + `stock3-boot-verify fpga1` |
| `fpga2` | `/dev/mtd0` (`BOOT.bin-env-dts-kernel`, 32 MiB) | `0x500000` | `0x200000` (2 MiB) | Existing good-block mapped `check`/`write` + `stock3-boot-verify fpga2` |
| `env1` | `/dev/mtd0` (`BOOT.bin-env-dts-kernel`, 32 MiB) | `0x700000` | `0x020000` (exact 128 KiB) | Fixed 1-PEB bank; 5-byte header/CRC32/terminator/no-LF; strict ECC readback |
| `env2` | `/dev/mtd0` (`BOOT.bin-env-dts-kernel`, 32 MiB) | `0x720000` | `0x020000` (exact 128 KiB) | Fixed 1-PEB bank; 5-byte header/CRC32/terminator/no-LF; strict ECC readback |
| `fit` | `/dev/mtd2` (`upgrade-rootfs`, 80 MiB) | `0x000000` | `0x1600000` (22 MiB, inside future `firmware2` tail) | Fixed physical blocks; zero bad blocks in required extent; strict ECC readback |

`/dev/mtd1` (`angstram-rootfs`, 144 MiB) remains permanently outside write
authority. No CLI argument or environment variable can select an arbitrary MTD
or offset. `--version` (`dcent-s9-nand-window-v1`) and `--capabilities`
(`stock3-check-write-v1\nstock95-read-verify-inactive-install-v1\n`) remain
byte-identical for `build_stock95_capsule.py` compatibility.

### ECC policy, partial-write outcome, and simulation scope

- **Per-read strict ECC delta (`page_read_strict`)**: Around each 2048-byte
  read on freshly programmed fixed boot/env pages (`fsbl`, `uboot`, `fit`,
  `env1`, `env2`), `ECCGETSTATS` is sampled before and after `pread`. Any
  unavailable telemetry, any increment in `failed`, or any increment in
  `corrected` (even when logical bytes match) aborts immediately. Cumulative
  media-wide counters are never compared to zero.
- **Legacy ECC compatibility**: Pre-existing `page_read()` behavior on `fpga1`,
  `fpga2`, `stock95-*`, and `carrier-env-read` (and separate AM2 helpers) is
  preserved unchanged.
- **Partial-write outcome**: Preflight checks all seven regions before the
  first erase (`flash_erase /dev/mtd0 0 0`). Once `mtd0` erase begins, a
  subsequent write or strict readback failure stops immediately before later
  regions (including `env1`/`env2`), cleanup, completion, or automatic reboot;
  a partially erased boot partition requires operator recovery (WP-41/WP-50).
- **Simulation scope**: Ordinary-file adapters and Linux `nandsim` qualify
  window bounds, MTD ioctl contracts, and kernel ECC delta refusal; they do not
  establish physical S9 pl35x ECC, U-Boot boot, PL loading, or power-loss
  durability.

### Host cross-rebuild and pin procedure

On a Linux build host with `arm-linux-gnueabihf-gcc` and `qemu-arm` installed:

```bash
cd the toolbox
python3 - <<'PY'
import hashlib, json, shutil
from pathlib import Path
from dcent_toolbox.core.s9_nand_tool import build_bundle, NAME, SOURCE

b1 = Path("/tmp/s9-nand-rebuild-1")
b2 = Path("/tmp/s9-nand-rebuild-2")
shutil.rmtree(b1, ignore_errors=True)
shutil.rmtree(b2, ignore_errors=True)
d1 = build_bundle(b1)
d2 = build_bundle(b2)
assert d1 == d2, "non-reproducible static ARMv7 build"
src_sha = hashlib.sha256(SOURCE.read_bytes()).hexdigest()
exe_sha = hashlib.sha256(d1).hexdigest()
print(f"REPRODUCIBLE_BUILD source_sha256={src_sha} executable_sha256={exe_sha} bytes={len(d1)}")
PY
qemu-arm /tmp/s9-nand-rebuild-1/s9-nand-window-armv7 --version
qemu-arm /tmp/s9-nand-rebuild-1/s9-nand-window-armv7 --capabilities
```

After verifying both builds are byte-identical and `--capabilities` matches
byte-for-byte, copy `/tmp/s9-nand-rebuild-1/s9-nand-window-armv7` and
`manifest.json` into `src/dcent_toolbox/_s9_install/`, add `(src_sha, exe_sha)`
to `REVIEWED_BUILDS` in `src/dcent_toolbox/core/s9_nand_tool.py`, and re-run
`pytest tests/test_s9_nand_tool.py tests/test_s9_carrier_env_crc.py tests/test_s9_stock95_window.py`.
