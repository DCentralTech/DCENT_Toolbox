# Changelog

All notable changes to **DCENT_Toolbox** are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
this project uses a date-stamped milestone scheme rather than strict
SemVer point releases (it ships as one continuously-developed tool).

> Note: `dcent changelog` is a *separate* command that reports **miner
> firmware** release notes (LuxOS / BraiinsOS / VNish / DCENT_OS), not
> this file. This CHANGELOG tracks the toolbox itself.

## [Unreleased]

### Maturity tiers warn instead of refusing: `--accept-risk` (2026-10-06)

Operator policy: installs are never prevented by a maturity label. Lab
preview (`lab_only`) and Developer preview (`denied`) targets now show a
specific risk warning and continue after one explicit acknowledgement —
typing `yes` at the prompt, or the new generic `--accept-risk` flag on
`dcent install`, `dcent ota update-fleet` and the guided `--image` flow.
JSON plans carry `risk_warning` / `risk_acknowledged`; unacknowledged runs
add a `risk_acknowledgement_required` error. `--accept-risk` implies the
route-specific maturity acknowledgements but never waives signature
verification, identity checks, or the physical-damage overrides
(`--accept-degraded-hardware`, `--accept-retired-target`, evidence-gap
double gate). The board advisor and OTA coverage report the tier label
(`install_tier_label`) and whether a board is `installable_with_risk_ack`.

### Terminology normalization: "unlocks and enablers" (2026-08-25)

Public-framing pass that completes the unlock/enabler vocabulary adoption
across the whole surface — code, CLI, TUI, and docs — with **zero change to
capability behavior** (every unlock path, payload, and install rail is
functionally identical):

- Renamed the internal package `src/dcent_toolbox/exploits/` →
  `src/dcent_toolbox/unlocks/` (import path `dcent_toolbox.unlocks`; all
  imports updated repo-wide). The TUI wrapper module
  `tui/tools/wrappers/exploit.py` → `unlock.py`; the TUI tool category
  `exploit` → `unlock`; test modules `test_exploits.py`/`test_new_exploits.py`
  → `test_unlocks.py`/`test_new_unlocks.py`.
- Renamed public identifiers to match: `ExploitFeasibility` →
  `UnlockFeasibility`, `ApplicableExploit` → `ApplicableUnlock`, and the
  `dcent fingerprint` flag `--runnable-exploits` → `--runnable-unlocks`
  (JSON field `exploits_count` → `unlocks_count`). Automation consumers
  should switch to the new names; the tool is pre-PyPI, so no deprecation
  window is provided.
- Swept all operator-facing prose (README, SECURITY, FAQ, CAPABILITIES,
  DEVELOPMENT, THIRD_PARTY_NOTICES, and active planning docs) from
  "exploit" wording to **unlock / enabler** wording. Historical wave
  evidence under `docs/dev/` and `docs/reviews/` deliberately retains the
  original wording — those are immutable evidence records, not product
  language.
- The authorization banner now reads "unlock/enabler, credential-recovery,
  EEPROM, and firmware-audit capabilities" (same scope, same authorized-use
  terms).

### Pre-public-release hardening (2026-06-02)

Full production-readiness review ahead of the public GitHub release (20-slice
expert audit → 243 findings → per-file verify-then-fix):

- **Security (P0):** fixed a dead-on-arrival VNish key-removal call (it invoked
  `ssh_command` with the wrong signature and unpacked a `str | None` as a
  tuple, so it crashed on every call); `shlex.quote`'d all root-credential
  interpolation into remote shell commands (`miner_hardener`, `vnish_cleaner`,
  and the web-upload payload) to close an injection/robustness gap; stopped
  storing the working SSH credential on `DiagReport` so it cannot leak via
  `repr`/`to_dict`/a saved report.
- **Correctness:** repaired the defects surfaced by the audit (EEPROM bus-scan
  early-exit, upgrade-window parser, BeagleBone root-password handoff, an
  over-trimmed institutional-memory gap heuristic, dead-code branches, and
  assorted MEDIUM/LOW issues), each fixed minimally and behind the existing
  proof-ladder/safety gates. Risk-laden or test-pinned findings were documented
  rather than changed speculatively.
- **Licensing:** added the GPL-3.0 `LICENSE` file and a one-line
  `SPDX-License-Identifier` header to every source file.
- **Professionalism:** removed competitor-comparison/positioning framing from
  the README, the NFO, and source comments (legitimate interop references kept);
  replaced `SUPREMACY.md` with a neutral `CAPABILITIES.md`; stripped internal
  sprint/wave scaffolding labels from comments; renamed the internal
  `supremacy_s2_*` TUI modules to descriptive names. (Some `wave4_*`/`wave5b_*`
  integration-scaffolding module filenames are retained as stable import paths
  rather than renamed; they are internal-only and carry no user-facing strings.)
- **Regression safety:** added `tests/test_prerelease_hardening.py`; full suite
  green.

### Test suite — production-blocker closeout (2026-06-02, truth + safety pass)

- **Corrected the false "3058 tests, 0 failures, suite green" claim.** The
  authoritative full-run numbers (Windows, per-test `--timeout=90
  --timeout-method=thread`) are **3712 collected; 3667 passed, 45 skipped, 0
  failed**. The suite is genuinely green; the old hard-coded "3058 / 0
  failures" string did not reproduce (real collection had grown and the suite
  hung mid-run).
- **Fixed a Windows-IOCP suite hang.** `test_install_executor_transport.py`'s
  two persistent-flash truncation tests materialized a real ~27 MB tarball to
  force `upload_resilient` onto its chunked path; a deliberately-failed chunk
  in the UNRESOLVED transport mode then escalated to a real paramiko
  `_try_ssh_connect` socket against an offline lab unit, which blocks in
  a thread-pool executor that `asyncio.wait_for` / pytest-timeout's `thread`
  method cannot cancel — hanging the whole suite on the IOCP
  `GetQueuedCompletionStatus`. Fix is test-only and preserves the
  fail-closed/truncation SAFETY contract: shrink the chunked-upload ceiling
  via monkeypatch so a tiny payload still exercises the real chunked branch,
  and stub the last-resort session escalation so a short/failed upload aborts
  fail-closed at the transport layer instead of opening a real socket. The
  same real-paramiko-on-unreachable-IP hang affected
  `test_recover_umbrella.py` (its `_stub_all_steps` patched non-existent
  `_run_<step>` attrs, so the real `run_doctor`/`fingerprint_board` SSH probes
  ran live); rewired to stub the actual `_step_*` coroutines and corrected the
  envelope-shape + step-name + conditional-unlock expectations to the real
  `recover.run_recover` contract.
- **Fixed two stale test assertions** (no source change): `test_accept_drop`'s
  size-guard test now matches the keygen-themed uppercase `░▒▓ TERMINAL TOO
  SMALL ▓▒░` header case-insensitively; `test_sftp_put_large_file`'s
  timeout-path fake subprocess gained the `kill()`/`wait()` methods the
  fail-closed `_terminate(proc)` reaper calls on a real process.
- **`test_switch_firmware_sh_byte_identical` reconciled — the module runs
  again** (17 passed; the remaining skips are environmental, e.g. hosts without
  `hexdump`). The earlier CLI-contract divergence between the `.py` and `.sh`
  firmware-switch scripts was resolved, so the byte-identity proof no longer
  needs quarantining. Its remaining wall-clock cost is deferred out of the
  default fast lane behind a `slow` marker (full CI runs it).

### Safety (2026-05-22 multi-agent review wave)

- **`dcent fan set` / `dcent fan auto` now require `--yes` to write.**
  Both perform live fan-PWM writes and previously executed with no
  confirmation gate (even in `--json` / `--csv`). They now mirror the
  flash/install gate: tty → interactive `y/N`; structured output without
  `--yes` → fail-closed `confirmation_required` envelope and **no write**.
- **`dcent harden` now requires `--yes` to write.** It rotates the root
  password + applies firewall/telemetry changes; same gate as above so a
  stray invocation can't silently lock you out of a miner.
- New shared `cli.common.confirmation_gate` helper centralises the
  destructive-write `--yes` convention so commands can't drift from it.

### Discoverability (same wave)

- **Discovery funnel:** `dcent scan` / `detect` / `fingerprint` / `info`
  now print a `Next: dcent doctor <ip>` hint in table mode (the canonical
  first step was previously only in `--help`). `--json` / `--csv` output
  stays machine-clean.

### TUI (same wave)

- Title-bar tagline now rotates through 8 scene taglines (~8 s, on the
  existing fleet tick — no new timer; static under `--no-fx`).
- Fixed `B` (FX toggle) desyncing the auto-parking RasterBars — it now
  drives all FX to one unified state.
- Live network scan progress now surfaces in the status strip
  (`LiveMinerDataSource.get_discovery_status()`).
- Boot-splash particles logo wiring fixed (was silently using the ANSI
  fallback forever — wrong import path); title bar shows the real version.
- Manual `add_target` now reuses the shared poll-concurrency semaphore
  (was minting an unbounded `Semaphore(1)` per add — a re-lag vector).
- F1 help now lists the `O` / `A` / `Ctrl+L` DEVICES-table actions.

### For recovery techs

- `dcent recover <ip>` umbrella: non-interactive plan-only chain
  (doctor → fingerprint → unlock-plan → backup-plan → install-plan)
  with proof-ladder roll-up.
- did-you-mean fuzzy command suggestion on argparse error.
- suggested-next-command footer on install/verify-mining/unlock
  failure modes.

### For hackers & researchers

- `dcent fingerprint --runnable-unlocks`: copy-pasteable unlock
  lines per board.
- Destructive runnables prefixed with
  `# DESTRUCTIVE — confirm before running:` so a paste lands as a
  comment first.

### For fleet operators

- (Multi-backend leaderboard deferred to next wave.)

### For TUI users

- Persistent status strip above F-key footer (discovery state, poll
  cadence, paused/muted/FX, fleet size, error count).
- Centered welcome overlay when no nodes are on the wire.
- F1 help: new QUICK GOALS block + risk-coloured destructive chord
  highlights.
- Removed dead `D = diff` stub binding from ProofLadderConfirm.
- Per-miner error state surfaced in the DEVICES table Status column.
- Demoscene polish: logo sub-credit (DCENTRAL RELEASE GROUP), GREETZ
  ring split, exit cracktro card module.
- Perf: RasterBars demoted to single-frame-then-park; GroupTag added
  to `B`-toggle set.
- `dcent help bench` and `dcent help support` persona workflows for
  bench developers and D-Central support operators.
- TUI OutputPanel proof-state hints that explain ambiguous states
  conservatively without changing structured `ToolResult` output.
- TUI command-palette easter eggs `read-bitcoin-whitepaper` and
  `read-cyberspace-independence`, both opening bundled local readings
  inside the TUI with no network or miner contact.
- TUI empty-fleet and dry-run copy now state when no scan has run and
  avoid implying that all dry-runs have zero target contact.
- TUI command palette wizard entries (`bmu-wizard`, `sdcard-wizard`)
  now open their modal flow without falling through into the generic
  tool launcher.
- TUI greetz credits now attribute scene/music work to D-Central, add
  pleb miner/hash grinder/heatpunk/cypherpunk/Bitcoiner/open-source
  miner greetings, de-duplicate ckpool/Braiins mentions, and avoid
  irrelevant location copy.

### Safety & integrity

- SHA256 pin on bundled BraiinsOS `.tar.gz`; fail-closed if
  tampered/swapped.
- CLI `dcent install` evidence-gap target gate (a known non-root stock
  unit) — requires `--accept-evidence-gap-target` + typed-ack + `--yes`
  (triple gate).
- CLI `dcent tune set --voltage` enforces hard cap ≤14500 mV (no
  override flag).
- `fan.py` / `tune.py` `proof_ladder_state` no longer leaks
  non-canonical `command_acknowledged` token.
- New positive proof-ladder test: every `success=True` envelope must
  carry `proof_ladder_state` + `proof_scope`.
- 7 missing `DCENT_*` env-vars added to the registry (TG/SMTP
  notifications, HOME, TOOLS_DIR, REVERT_DONE).
- Operator-first README/CAPABILITIES/NFO copy pass that separates
  shipped commands, route proof, lab-only paths, and roadmap claims.

### Production-readiness pass (2026-05-16)

- **CRITICAL: pip-installed `dcent` was 100% non-functional.** The
  "fold standalone tools" modules
  (`core.stratum.proxy`, `core.asic.{init_gen,pic_analyze}`) eagerly
  resolved repo-root `tools/*.py` scripts that do not exist in a
  pruned wheel, hard-failing at import and taking the entire CLI down.
  The editable install + pytest `pythonpath` masked it in dev. Fixed
  with PEP 562 lazy `__getattr__` (honoring the modules' own
  documented graceful-degradation contract) + static enum mirrors
  (`init_gen.CHIP_FAMILIES`, `pic_analyze.KNOWN_MODELS`) so argparse
  registration never forces a tool load. Drift-guarded by
  `tests/test_asic_standalone_static_mirror.py`.
- `cli/commands/unpack.py` merge corruption (S3.3/S3.4 wave): `dcent
  unpack diff` table/csv output never ran and `dcent unpack
  whatsminer` table mode raised `NameError`. Both printer functions
  reconstructed.
- `unlocks/firmware_unpacker.py`: duplicate magic-signature dict key
  (`b"\x55\x42\x49\x23"` ≡ `b"UBI#"`) silently mis-detected every UBI
  image as `ubi_ec`. Deduplicated.
- `dcent --version` (was unrecognized).
- Ruff bug-class lint gate (`select = F, E9`), GREEN, wired into CI.
- CI: clean-wheel-install smoke (build + install + run with no source
  on path) — permanent guard against the pip-install-dead regression
  class; CI now also triggers on the canonical `master` branch.
- Project `CHANGELOG.md` (this file); `.gitignore` hardened (build
  artifacts, egg-info, sandbox/probe scratch untracked).

## [2.5.0] — 2026-05-15/16 — capability expansion + TUI polish

- **Capability expansion** (multi-agent, 1 day): `dcent
  doctor`, `sdcard write`, `install --list-routes/--route`, `help
  <topic>`, `ssh`, `env-vars`, particles logo/boot splash; 18 TUI
  wizards + S99verify V1–V14 tab + verify-mining terminal proof;
  `dcent stratum/asic` parents, `unpack diff`/`diff fleet` (binary
  firmware diff), `unpack whatsminer`; `rules` automation engine,
  `autopilot` profit loop, `[autotune.power_target]` PI controller,
  pool CSV, PyInstaller installers; gRPC, TunerMode 6-variant, DPS
  walker, Stratum V2 client + V2↔V1 proxy, AutoUpgrade, PoolGroups,
  `locate`, `factory-reset`; `live devmem/probe-chain/fpga-regdump`,
  `forensics anomaly` (25-rule expert system), `fleet map+matrix`,
  asic-rs scaffold, Tauri desktop scaffold. 1481 → 2478 tests.
- **TUI / demoscene polish:** THE DROP (pool-accepted-share
  copperbar + chiptune sting, now fires on real hardware), DAC palette
  + `NO_COLOR` resolver, `dcent nfo`, GroupTag, swagger `--no-fx`,
  CommandPalette ranked matcher. 2478 → 3047 → 3058 tests.

## Earlier anchors

- **2.x** — multi-vendor backends (Bitmain/BraiinsOS/VNish/DCENT_OS/
  LuxOS/BitAxe/WhatsMiner), SSH NAND install pipeline, proof-
  ladder truth-state contracts, unlock/unlock arsenal, Textual keygen
  TUI (waves 1–7).
- **1.x** — original single-file S9 management tool
  (`dcent_toolbox_v1.py`, retained as a test/reference fixture).

---

Made by hackers, for hackers. GPL-3.0. No cloud. No devfee.

[Unreleased]: https://github.com/DCentralTech/DCENT_Toolbox/compare/v2.5.0...HEAD
[2.5.0]: https://github.com/DCentralTech/DCENT_Toolbox/releases/tag/v2.5.0
