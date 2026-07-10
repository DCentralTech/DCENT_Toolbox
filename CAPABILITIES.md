# DCENT_Toolbox — Capabilities

A feature reference for DCENT_Toolbox: what each subsystem does, and how
honest the toolbox is about what is *proven* versus *built but not yet
exercised on live hardware*. For the quickstart and per-board install reality,
see [README.md](./README.md).

DCENT_Toolbox is an operator-first, local-only Bitcoin miner toolbox that
combines four real vendor backends (Bitmain / MicroBT WhatsMiner /
Canaan-Avalon / BitAxe), DCENT_OS install planning for Antminers and
DCENT_OS-for-ESP OTA/USB routes for Bitaxe-class devices, multi-firmware
recovery, locked-stock install + per-vendor revert, install planning,
artifact inspection, a headless fleet service, and mining proof. It ships
**~75 top-level commands** and a
**4,500+-test offline suite (0 failed)**, under GPL-3.0 / MIT with no
cloud tether, no DevFee, and no license-server gating.

---

## Reading status honestly

This document is proof-ladder honest. A CLI command is not the same thing as a
proven route; upload acceptance is not mining proof; Stratum V2 is experimental
with no encrypted Noise handshake; and the locked-stock install / per-vendor
revert / fleet OTA / native-installer rails are **code-complete and
unit-tested but operator-gated** — every such module stops at the
live-execution boundary (planner + command-construction only; no live miner is
contacted in tests). Use `dcent support --flash-readiness`, `dcent install
--list-routes`, and command-specific `--dry-run`/`--plan` output for current
operator truth.

| Metric | Value |
|---|---|
| Top-level commands | ~75 (run `dcent --help` for the live list) |
| Test suite | 4,500+ offline tests, 0 failed |
| Vendor backends | 4 real (Bitmain, MicroBT WhatsMiner, Canaan/Avalon, BitAxe) + a read-only generic cgminer fallback for Unknown gear |
| Firmware coverage | 6 — Bitmain stock / BraiinsOS+ / LuxOS / VNish / DCENT_OS / DCENT_OS for ESP |
| Board-family coverage | 7 — am1-XIL / am2-XIL / am3-BB / am3-AML / cv1835 / bcb100 / esp32-s3 |
| Native-mining-proof platforms (live-validated) | 5 — am1-s9 / am2-s19pro S19 Pro / am3-aml S21 / am3-bb S19j Pro / am2-XIL S19j Pro |

---

## Vendor backends

Multi-vendor detection sets `make=BITMAIN` **only on a positive Bitmain
signal**; Unknown gear routes to a read-only `GenericCgminerBackend`, never a
silent Bitmain write path.

- **Bitmain** — stock / BraiinsOS+ / LuxOS / VNish / DCENT_OS, full read
  surface plus route-scoped write paths where the board/firmware/proof gates
  support them.
- **MicroBT WhatsMiner** — BTMiner write-API token crypto (`get_token` →
  `md5_crypt(password, salt)` → SHA-256 → AES-256-ECB null-padded + `newsalt`
  signature), which enables WhatsMiner OTA.
- **Canaan / Avalon** — cgminer JSON-RPC (port 4028) + `ascset` privileged
  writes; `PROD=AvalonMiner` positive detection.
- **BitAxe / DCENT_OS for ESP** — AxeOS-compatible surface (settings PATCH,
  ASIC tuning bounds, statistics, identify/locate, wifi scan, OTA + NVS) plus
  DCENT_axe manifest validation and USB first-flash helpers for Max, Ultra,
  Supra, Gamma, Hex Ultra, and Hex Supra.

`pyasic` is deprecated as of 2026; the toolbox integrates **asic-rs** (Rust,
Apache-2.0, Python bindings) with a wide device matrix (Avalon / Innosilicon /
Goldshell / Auradine / IceRiver / Hammer) and a not-installed fallback.

---

## Firmware & board coverage

Six firmware ecosystems detected and driven: Bitmain stock, BraiinsOS+, LuxOS,
VNish, DCENT_OS, and DCENT_OS for ESP / DCENT_axe — one tool for detection,
inspection, recovery planning, and route-specific install support.

Seven control-board families understood: am1-XIL (Zynq 7010), am2-XIL (Zynq
7007S), am3-BB (AM335x BeagleBone), am3-AML (Amlogic A113D), cv1835 (Cvitek
CV1835), bcb100 (STM32MP15), and esp32-s3 (Bitaxe-class DCENT_OS for ESP).
Persistent install support remains route- and
evidence-specific — run `dcent support --flash-readiness` and `dcent install
--list-routes` before assuming a write path is proven for a given unit.

---

## Recovery & reverse-engineering

These are the live-validated capabilities — exercised against real hardware:

- **SSH Enabler** (`dcent unlock` / `install --auto-unlock`) — a 5-method
  web-CGI cascade: pre-July-2019 RSA bypass, July-2019+ `runme.sh` web-unlock
  for signed stock, CVE-2018-11220 hostname injection, signed-FIP AES-256-CBC
  unlock (base64→gzip packaging, reverse-engineered from field tooling and
  reproduced open-source), and an API enabler. This is authenticated-CGI
  command injection (web-admin password on port 80), NOT an auth bypass. Both
  Zynq generations are web-unlockable; BeagleBone gets the 22322 root-privesc;
  Amlogic Mar-2024..Aug-2025 gets a brick-safe assisted USB-OTG downgrade.
  Amlogic Sept-2025+ and CVitek are hardware-fused with no software enable (see
  the per-board matrix in the README). **Code-complete / tested / reviewed, NOT
  live-proven.**
- **BMU dual-scheme verifier** (`extract-bmu` / `verify-bmu` / `decrypt-bmu-s21`)
  — RSA-2048 stock two-layer + RSA-4096 OTA + S21 AES-CBC.
- **EEPROM XXTEA decrypt** (`dcent eeprom`) — read-only CLI probe/decrypt with
  the Skot keys baked in; lower-level write code stays gated outside casual
  operator workflows.
- **dsPIC fw=0x86 recovery** (`pic-recovery dspic-reflash-fw86`) — refused by
  the daemon, restored by the lab binary (confirm-bricked token gating).
- **Mining-proof verifier** (`dcent verify-mining`) — V1–V14 cold-boot ladder,
  60s/120s/180s budgets, PROVEN/PARTIAL/FAILED/UNVERIFIABLE classification.
- **15-IOC firmware audit** (`dcent audit`, DCENT-2026-001..015) + **backdoor
  cleaner** (`dcent clean`) — removes the `atlas@anthill.farm` SSH backdoor,
  kills the `monitor-ipsig` phone-home, clears the device blacklist, and blocks
  the embedded DevFee on affected third-party firmware images; persistence
  depends on the firmware's storage behavior.
- **NAND backup ritual** + **rootfs-window readback/restore** — recovery-grade,
  board-family-aware.
- **SD-card builders** for am1 / am2 / am3-BB. One am3-BB flow (Phase 1B)
  embeds a closed-source third-party VNish vendor `boot.bin` as the first stage
  — bounded bench-proof use only; see the README "Vendor-blob disclosure".
- **7 preflight gates** — retired-MAC blocklist, eFuse-burn no-override,
  universal root-hash check, VNish IOC scan, NEC 210.20(A) breaker check,
  SKU×PSU compatibility, XIL G5/G6/G7.

---

## Locked-stock install & per-vendor revert

Mission-core install surface — all planner + command-construction (no live
miner contacted in tests; live write/execute is operator-gated):

- **`dcent install --auto-unlock`** — any-firmware → revert-to-stock →
  DCENT_OS in one command (dry-run default, `--yes` gated, proof-ladder
  throughout). Runs the board-appropriate SSH-enable for LOCKED stock first
  (Zynq web-CGI cascade for both generations / BeagleBone 22322 root-privesc /
  assisted Amlogic OTG).
- **`dcent amlogic-unlock`** — assisted USB-OTG downgrade driver for
  Mar-2024..Aug-2025 locked Amlogic A113D (flash a pre-lock signed Bitmain
  image over the front-panel micro-USB to drop below the lock cutover, then
  chain the existing rootfs-window writer). **Brick-safe**: `validate_pre_burn`
  fails CLOSED on unknown/cross model (`MODEL_UNKNOWN` / `MODEL_MISMATCH`).
  Sept-2025+ port-fused boards are hard-BLOCKED (control-board swap only). Live
  burn is operator-gated.
- **Per-vendor revert-to-stock for all four firmwares** — BraiinsOS
  recovery-mode NAND rewrite (`needs_recovery`, proof pending), VNish
  dashd `POST /api/v1/firmware/remove` (remove-accepted ≠ stock-observed),
  DCENT_OS/LuxOS `uninstall.sh` (live).
- **U-Boot/UART console rescue** + a **Zynq RSA_EN unlock-state classifier**.

The per-board reality (which boards are software-flashable, which need a
physical rail, which are hardware-fused) is in the README's per-board matrix —
read the install lane through that matrix, not as a blanket "any-board OTA".

---

## Fleet, power & automation

- **`dcent serve`** — headless fleet daemon with a hand-rolled Prometheus
  `/metrics` exporter (no new required dependency; `127.0.0.1` default), a
  `/status` JSON endpoint, the rules scheduler on-tick, and
  Telegram/email/webhook alerting sinks. systemd unit shipped.
- **`dcent sitemap`** — rack heatmap + HTML export.
- **`dcent curtail` / `sleep` / `wake`** — grid / demand-response power
  management (reversible; `wake` restores pre-curtail state).
- **`dcent pdu`** — Smart-PDU / Home-Assistant outlet control (Shelly / Tasmota
  / Synaccess / HA) for units with no software power control.
- **`dcent rules`** — local automation engine (YAML triggers/actions + SQLite
  audit log). Validate rules with a site-specific dry-run before unattended use.
- **`dcent autopilot`** — local profit-aware loop (hashprice + power price +
  penalty knobs). Treat dry-run/status as mandatory setup.
- **`dcent ota update-fleet`** — batch A/B sysupgrade (`fw_setenv`-atomic) +
  DCENT_OS-for-ESP Bitaxe OTA, full proof-ladder; live execution operator-gated.
- **`dcent bot`** — safe-by-construction Telegram chat-ops: OFF by default,
  requires enable + token + a non-empty chat-ID allowlist; destructive ops need
  a single-use TTL in-chat typed-confirm (the chat analogue of `--yes` +
  proof-ladder) and route only to existing backend paths.

---

## Inspection, forensics & live hardware

- **`dcent unpack diff` + `dcent diff fleet`** — binary-tree firmware diffing
  and fleet-wide version/tamper comparison.
- **`dcent stratum`** — local Stratum recording, replay, vbits histograms, and
  share re-validation.
- **`dcent live`** — devmem peek/poke + probe-chain + FPGA regdump, the
  live-hardware-as-a-debugger trio.
- **`dcent forensics anomaly`** — a checked expert system encoding the
  reverse-engineering corpus (PIC heartbeat starvation, dsPIC fw=0x86, BIP320
  rejection, RX-zero, and more).
- **`dcent fleet map` + `dcent fleet matrix`** — keygen-aesthetic live
  nonce-stream + sparkline + chiptune fleet dashboard.
- **`dcent fingerprint`** — six board types + an applicable-exploit-feasibility
  table (unimplemented vectors are honestly marked "manual / not-automated").
- **`dcent env-vars`** — lists the known `DCENT_*` environment gates with scope,
  default, effect, and safety classification (registry at
  `core/env_registry.py`).

Stratum V2: a clean-room SV2 client + V1↔V2 proxy exist, but SV2 is honestly
labelled **experimental with no encrypted Noise handshake** — it refuses a
non-localhost connection without `--insecure-no-noise` (plaintext / test-pool
only). Real secp256k1 + EllSwift Noise is not yet implemented.

---

## Terminal UI

`dcent tui` opens a keygen-style Textual dashboard (100+ tool specs, FX
components, optional chiptune audio). Highlights:

- A boot splash with a `decode_chars` rolling-cipher logo reveal
  (`dcent tui --intro`) and the D-Central particles logo (mini / medium / large
  variants, gentle pulse animation, `L`-keybind toggle).
- Operator wizards reusing the `ProofLadderConfirm` + `ArgPromptModal`
  infrastructure: recovery (`Ctrl+R`), space-heater conversion (`Ctrl+H`),
  fleet onboarding (`Ctrl+F`), revert-to-stock (`Ctrl+B`), and RE-session
  (`Ctrl+E`).
- An S99-verify V1–V14 panel on the per-miner detail screen.
- Effects honor the opt-out contract: `B` toggles FX, `--no-fx` parks the
  animations.

---

## Distribution

A PyInstaller one-file spec (`packaging/pyinstaller/dcent.spec`) + a
cross-platform `build.py` + a 3-OS GitHub Actions build matrix are in the tree
for planned standalone `dcent` executables on Windows / macOS / Linux.
Codesigning / notarization / Authenticode is gated on operator-held secrets —
no keys live in the repo, and signed binaries are release artifacts, not a live
install path yet.

---

## Do-not-regress guarantees

These are engineering guarantees baked into the code and process — never
regress them:

1. SSH-enabler 5-method cascade.
2. BMU dual-scheme verifier (RSA-2048 + RSA-4096 + S21 AES-CBC).
3. EEPROM XXTEA read/decrypt + guarded lower-level I²C writer.
4. dsPIC fw=0x86 daemon refusal + lab-binary recovery.
5. EEPROM HAL write-protect (am2 0x50-0x57 denylist).
6. Destructive PIC ops gated on the `recovery-tool` Cargo feature.
7. `voltage_mv ≤ 14,500` clamp for am2.
8. `fan_max_pwm ≤ 30` for home use — enforced at the `dcent fan set` CLI
   (JSON/CSV too), not wizard-only.
9. Never write 0 to the FPGA CTRL_REG after UART traffic.
10. Never fire-and-forget MiscCtrl writes.
11. PIC heartbeat fail → voltage cut, NOT fan blast.
12. Restore-verified install gating.
13. The 5-platform native-mining proof contract (proof of mining, not a blanket install-ready claim).
14. GPL-3.0 firmware / MIT-Apache-2.0 tools licensing.
15. 100% local execution — no cloud tether.
16. 0% DevFee, 0% pool-fee adder.
17. Multi-vendor detection sets `make=BITMAIN` only on a positive Bitmain
    signal; Unknown gear → read-only `GenericCgminerBackend`, never a silent
    Bitmain write path.
18. `dcent bot` chat-ops OFF by default; destructive ops require enable + token
    + chat-ID allowlist + single-use TTL in-chat typed-confirm, and route only
    to existing backend paths.
19. SV2 stays honestly labelled experimental (no encrypted Noise; refuses
    non-localhost without `--insecure-no-noise`) until real Noise lands.
20. `fw_setenv`-only NAND env flip (libubootenv redundant-copy-atomic); never
    raw `dd`/`nandwrite` on weak-ECC NAND.
21. Installer signing stays operator-gated — no signing keys in the repo.
22. `--csv` produces CSV or a documented error — never a silent table fallback;
    secrets redacted from JSON/CSV by default; `--password-out` written `0600`.

---

## Links

- [README.md](./README.md) — quickstart + per-board install reality
- [DEVELOPMENT.md](./DEVELOPMENT.md) — developer orientation + build/test
- [LICENSE](./LICENSE) — GPL-3.0
