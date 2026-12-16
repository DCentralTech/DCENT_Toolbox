# Third-Party Notices

DCENT_Toolbox is licensed under the GNU General Public License v3.0 (see
[`LICENSE`](LICENSE)). It incorporates, derives from, or interoperates with the
third-party works listed below. This file is provided to preserve the upstream
copyright and license notices that those works require, and to credit the
projects whose published research made this toolbox possible.

Nothing here grants you rights beyond those in each upstream's own license.
Where a license is GPL-compatible, the combined work is distributed under
GPL-3.0; please consult each upstream repository for its authoritative terms.

---

## Incorporated / derived material (attribution required)

### skot/amlogic-cb-tools

- **Upstream:** https://github.com/skot/amlogic-cb-tools
- **License:** GNU General Public License v3.0 (GPL-3.0)
- **Pinned reference revision:** `2439d6061c20d0294da66875f2fa6390c25b0ffb` (tracked under WP-35; Toolbox records GPL-3.0 here and `dcentrald-api-types/src/deployed_eeprom.rs` removed its earlier unverified MIT comment so both implementations defer to the authoritative license headers at the exact upstream revision)
- **Used in:** `src/dcent_toolbox/parsers/hashboard_eeprom.py`,
  `src/dcent_toolbox/unlocks/eeprom_decrypt.py`

The Antminer hash-board EEPROM decryption support — the XXTEA / 32-bit-XOR
algorithm and the candidate key tables (`KEY_LARGE` / `KEY_SMALL`) — is derived
from, and kept byte-identical to, the key material and `eeprom_antminer`
decoder published in `skot/amlogic-cb-tools`. Our implementation is read-only
(decrypt/decode of a dump you already hold); it adds no new key material.
Copyright of the original algorithm and key tables remains with the
`amlogic-cb-tools` authors under GPL-3.0.

---

## Driver / API / protocol references

These projects are not redistributed wholesale, but their published drivers,
APIs, and protocol documentation were studied and referenced while building the
corresponding backends and parsers. They are credited here in gratitude and for
provenance.

### bitaxeorg/ESP-Miner

- **Upstream:** https://github.com/bitaxeorg/ESP-Miner
- **License:** GNU General Public License v3.0 (GPL-3.0)
- **Referenced for:** BM1397/BM1366/BM1368/BM1370 ASIC-driver behaviour and the
  AxeOS HTTP API surface used by `src/dcent_toolbox/backends/bitaxe.py`.

### UpstreamData/pyasic

- **Upstream:** https://github.com/UpstreamData/pyasic
- **License:** Apache License 2.0
- **Referenced for:** multi-vendor miner API compatibility, model/firmware
  detection conventions, and the read/write surface modelled by the toolbox
  backends.

### UpstreamData/asic-rs

- **Upstream:** https://github.com/UpstreamData/asic-rs (pyasic successor)
- **License:** Apache License 2.0 (per upstream; consult the repository for
  authoritative terms)
- **Referenced for:** the vendor/model matrix and the asic-rs interop shim in
  `src/dcent_toolbox/integrations/asic_rs.py`.

---

## Bundled first-party helpers (`src/dcent_toolbox/_tools/`)

The following helpers are first-party D-Central code, originally developed in
the D-Central monorepo and vendored into the package so the advanced ASIC-RE
commands work from a plain `pip install`. They are part of this project and are
distributed under the same GPL-3.0 license:

- `fpga_register_scanner.py`
- `init_sequence_generator.py`
- `pic_protocol_analyzer.py`
- `stratum_proxy.py`
- `ssh_cmd.js`
- `sftp_put.js`

---

## Optional runtime dependencies

Optional Python dependencies (e.g. `rich`, `httpx`, `paramiko`, `grpcio`,
`sounddevice`, `esptool`, `pyserial`) are installed from PyPI under their own
licenses and are not redistributed in this source tree. See each package's PyPI
page for its license.
