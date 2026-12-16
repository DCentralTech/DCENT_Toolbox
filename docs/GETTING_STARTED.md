# Getting Started

DCENT_Toolbox is a single command — `dcent` — that scans, detects, audits, diagnoses, and (when you
ask it to) unlocks and flashes Bitcoin miners on your own network. This guide gets you from install
to your first useful commands.

> ⚠️ The unlock/flash features are for hardware **you own or are authorized to administer.** See
> [SECURITY.md](../SECURITY.md).

## 1. Install

```bash
cd DCENT_Toolbox
pip install -e .
```

Requires **Python 3.9+**. Until the full public source export and PyPI package
are published, install from a complete source checkout/export. Works on Windows,
macOS, and Linux. A source install gives you the full scan / detect / audit /
install / diagnose CLI; the SSH transport (paramiko) is included by default, so
it works out of the box on Windows too.

Optional extras (combine freely):

```bash
pip install -e ".[tui]"        # the keygen-style Textual dashboard
pip install -e ".[audio]"      # chiptune playback in the TUI
pip install -e ".[axe]"        # BitAxe USB-serial flashing (esptool)
pip install -e ".[all]"        # everything
```

Prefer a single binary with no Python install? That is a planned release
artifact; it is not published yet.

Confirm it's working:

```bash
dcent --version
dcent --help
```

## 2. The canonical first step: `dcent doctor`

Whatever you're trying to do, start here. `dcent doctor` is **read-only and never destructive** — it
triages a miner in seconds and tells you exactly what to do next.

```bash
dcent doctor 192.168.1.50
```

It reports the vendor, firmware, control board, reachability, and a recommended next command.

### Planning to install DCENT_OS? Check readiness first

`dcent preflight` is the pre-install companion to doctor: it checks **your computer**
(Python, OS, SSH library), your miner's **model support** from the generated DCENT_OS
support matrix (installable / engine-beta / management-only — honest, never hand-claimed),
and whether the miner **answers** on the ports an install needs (SSH vs web-only), all in
plain-language PASS/FIX rows:

```bash
dcent preflight 192.168.1.50 --model am1-s9            # with model support verdict
dcent preflight 192.168.1.50 --model am1-s9 --origin stock   # + first-install route from stock
dcent preflight                                        # computer-only check
```

Every non-PASS row tells you exactly what to do next. The full five-step install
walkthrough (with "what you'll see" and "if X goes wrong") is the
[DCENT_OS Quickstart](https://github.com/DCentralTech/DCENT_OS/blob/main/QUICKSTART.md).

## 3. Discover your miners

```bash
# Scan a subnet
dcent scan --range 192.168.1.0/24

# Identify firmware on one host
dcent detect 192.168.1.50

# Full status (hashrate, temps, fans, pools, boards)
dcent info 192.168.1.50
```

## 4. Common workflows

```bash
# Map a unit's SoC, boot source, and what's possible on it
dcent fingerprint 192.168.1.50

# Audit firmware for hidden backdoors / telemetry / dev-fee (read-only)
dcent audit 192.168.1.50

# See the install routes the toolbox knows, then dry-run one (no changes made)
dcent install --list-routes
dcent install --dry-run 192.168.1.50 -f dcentos-sysupgrade-<board>.tar

# Open the keygen-style dashboard (needs the [tui] extra)
dcent tui
```

**Get firmware:** there is no published immutable HTTPS URL yet. Name the
expected signed package with `dcent artifact --board <target>`, place that
file locally, and inspect it with `dcent package inspect <path>` before any
plan. Pin-hash is not Ed25519 proof. For Bitaxe/ESP OTA/USB `.bin` images,
keep the companion signed manifest and `DCENT_OTA_PUBLIC_KEY_HEX` next to
the local file.

### Installing on a Bitaxe / ESP miner

DCENT_OS for ESP devices (Bitaxe-class boards) installs over HTTP OTA or USB serial —
there is no SSH/NAND step. `dcent doctor <ip>` auto-detects a Bitaxe and points you here.

```bash
# Running device (already on AxeOS/DCENT_axe): OTA autoroute — install auto-detects the
# Bitaxe and routes to the ESP OTA path. Dry-run first (no changes made).
dcent install 192.168.1.42 -f <board>-update.bin --dry-run

# First flash of a fresh ESP32 over USB serial (needs the [axe] extra: esptool):
dcent flash --list-ports                       # find the USB serial port
dcent flash --serial COM3 -f <board>-factory.bin --dry-run

# Or use the guided wizard: open the TUI, then Ctrl+Shift+A
dcent tui
```

> OTA/USB `.bin` images require their companion signed manifest in the same directory
> and `DCENT_OTA_PUBLIC_KEY_HEX` — the toolbox verifies the board target and payload
> hashes before contacting the device.

Every destructive action is **gated**: it runs in dry-run/plan mode by default and only acts when you
add `--yes`. See [CONFIGURATION.md](CONFIGURATION.md) for flags, output formats, and the proof-ladder
vocabulary the tool uses to stay honest about what it actually did.

## 5. Built-in help

```bash
dcent help getting-started     # guided topics
dcent help                     # list all help topics
dcent env-vars                 # the DCENT_* environment switches and what they do
```

## Where to next

- [Supported platforms](PLATFORMS.md) — which miners, firmwares, and boards are covered.
- [Configuration](CONFIGURATION.md) — CLI flags, environment variables, the proof-ladder.
- [FAQ](FAQ.md) — common questions.
- [CAPABILITIES.md](../CAPABILITIES.md) — the full feature reference.
- Found a bug or have a question? See [CONTRIBUTING.md](../CONTRIBUTING.md). Security issue? See
  [SECURITY.md](../SECURITY.md).
