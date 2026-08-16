# DCENT_Toolbox build log

## 2026-08-13 — G58 S19k Track1 `/tmp` accepted a pool share

**Why:** Admit/API was not the goal. DCENT_OS on S19k AML required
passthrough work TX after bosminer engage.

**What happened on `.88`**

- `kill -9` bosminer **and** bos-tools (S99 stop is forbidden — GPIO437=1)
- First frame `55 AA 21 36` Closed11d; GetAddress 77 chips on ttyS1
- solo.ckpool.org **ACCEPTED** share #1
- GPIO437 stayed 0; no NAND; no `fw_setenv`

**Toolbox still not production GO.** Track1 default remains mining-off
`/tmp` dashboard. Mining-on is this authorized lab recipe only.

## 2026-08-13 — G57 toolbox-driven Track1 /tmp (not production GO)

**Why:** Toolbox could name Track1 but could not drive it. Planner SSH
used paramiko `look_for_keys=False` (missed the working host key).
Default Amlogic runtime binary was aarch64. Generic `--runtime-only`
stops bosminer. Empty-slot EEPROM 0x50 blocked a mining-off /tmp stage.

**What shipped**

- `s19k_track1_runtime`: ELF32 ARM-only gate, mining-off config gate,
  OpenSSH host-key session, `/tmp` stage that never kills bosminer
- `_try_ssh_connect` Phase-3 OpenSSH host-key fallback
- Track1 `execute_install` interceptor (no NAND, no `fw_setenv`)
- Live `.88`: `dcent install --route braiinsos-amlogic-s19k-runtime
  --runtime-only --yes` staged
  `/tmp/dcentrald_bench_t1_20260813122734_6388` pid=2410
- bosminer pid 1472 still present after stage
- `flash_allowed=false`; no invented HTTPS URL

**Still not production-ready:** no signed public S19k package URL;
NAND/customer-writable still false; envelope can still say
`device_online_after_upload` for a /tmp dashboard; Python launch
required; stock first-install evidence-gap; mining_claimed=false.

**Not claimed:** GOAL COMPLETE; competitor superiority; mining.

## 2026-08-13 — G56 live .88 identify + Homer firmware + Track1 plan honesty

**Why:** Warehouse S19k Pro at `192.168.1.88` was powered for a
read-only identify. Detect recovered SKU from 4028 DEVDETAILS after
Braiins `DT_MODEL=Amlogic`, but Homer/`next_action` still said
`track=unknown` because firmware was not passed into `build_homer_plan`.
Live `dcent install --route braiinsos-amlogic-s19k-runtime --plan` then
blocked as stock first-install refuse + fake SSH credential rejection
even after detect authenticated as root.

**What shipped**

- `build_homer_plan(..., firmware=)` and capability next-action name
  Track1 when firmware is Braiins
- Detect `--capabilities` on `.88`: `amlogic-s19k` / `braiinsos` /
  BM1366 / root SSH / `customer_writable=false`
- Track1 planner no longer treats stock first-install refuse as a
  blocker; detect-authenticated SSH is not `ssh:auth-rejected`
- CLI Track1 state is `not_ready`, never password `dry_run_ready`;
  next action is the host helper, not a write
- `execution_allowed=false`; no invented HTTPS URL

**Live remaining (updated same day):** operator authorized Track1 `/tmp`.
Staged `/tmp/dcentrald_bench_t1_20260813121444_g56` on `.88`.
`dcentrald` PID 1814, `admission=MiningInactive`, HTTP 8080 / CGMiner
14028. Identity `/etc/dcentos/board_target=am3-s19k`. gpio437 left at
0 (unread-write). No NAND, no `fw_setenv`, no reboot, no bosminer kill.
Not mining-claimed.

**Not claimed:** customer-writable S19k; mining; GOAL COMPLETE.

## 2026-08-13 — G55 S19k Track1 helper resolved + statically proven

**Why:** G54 named `scripts/dcentrald_s19k_tmp_trial.sh` as a string.
`--route --explain-only` did not attach the helper, packages, or
write-block. An operator could not prove the /tmp helper exists or
that it never flashes.

**What shipped**

- `resolve_s19k_track1_helper` / `inspect_s19k_track1_helper`
- Required: honesty locks, `/tmp`, `am3-s19k`
- Forbidden: `flash_erase` / `nandwrite` / `--yes` / invented GitHub URL
- Track1 plan carries `helper.present` + sha256 + `static_ok`
- `dcent install --route braiins-ssh-tmp --explain-only` emits
  `s19k_aml_install`
- `create_install_plan` stamps the same object
- `execution_allowed=false`

**Remaining physical gap:** host-key SSH + armhf `dcentrald` on a
Braiins S19k AML (lab unit is stock non-root). No live flash.

**Not claimed:** customer-writable S19k; GOAL COMPLETE.

## 2026-08-13 — G54 S19k AML named DCENT_OS install plan

**Why:** S19k Pro Amlogic could be identified and prepared, but
CLI/TUI never emitted one machine-readable DCENT_OS install
transaction (Track1 `/tmp` vs Track2 stock planner + package +
`--plan` command). Homer also invented Track1 when firmware was empty.

**What shipped**

- `plan_s19k_aml_dcentos_install` on unique `amlogic-s19k`
- Stock → Track2 `amlogic-s19k-stock-rootfs_window_lab` + USB-OTG + write-block
- Braiins → Track1 `braiinsos-amlogic-s19k-runtime` + host helper
- CVitek S19k and S21 refused; model-only incomplete
- Wizard + `install --simple` attach `s19k_aml_install`
- `execution_allowed=false`; no invented HTTPS URL

**Remaining physical gap:** lab unit stock non-root; no restore-verified
root SSH; no witnessed NAND. Live flash not authorized.

**Not claimed:** customer-writable S19k; stock_go; GOAL COMPLETE.

## 2026-08-13 — G53 ARP vendor hint + --from-arp replay

**Why:** BTCTools/Braiins show MAC/OUI on the first discover row.
`parse_arp_table` already had MAC and left `vendor_hint` empty. Scan
could not replay a captured ARP listing.

**What shipped**

- `vendor_hint_from_mac` for held prefixes only: `00:0a:35` → xilinx,
  `32:30:41` → bitmain
- Hint is never `board_target`; identity stays incomplete
- `dcent scan --plan --neighbors --from-arp FILE` replays `arp -a`
  with no miner contact
- No invented HTTPS URL; no extra IEEE OUI list

**Not claimed:** Braiins-class scan speed; live UDP; full OUI
database; GOAL COMPLETE; competitor superiority.

## 2026-08-13 — G52 stock HTTP kernel SoC (3.14 vs 4.x xilinx)

**Why:** G51 only helped after SSH `SOC=`. Stock locked miners
speak `get_system_info.cgi`. Toolbox already unique-picked AM3-BB from
`am33`. Held Xilinx kernel strings were ignored, so S19j Pro HTTP
stayed model-only ambiguous.

**What shipped**

- Held S9 `3.14.0-xilinx` → AM1 evidence `…:xilinx-3.14`
- Held S17/S19 `4.6.0-xilinx` / `4.x.x-xilinx` → AM2 `…:xilinx-4`
- Bare `xilinx` is recorded, not a unique family
- `family_and_soc_from_evidence` + `--from-facts` consume those tokens
- Live `detect` apply_unique after HTTP CGI
- No invented Amlogic/meson HTTP token (none held)
- No invented HTTPS URL; write-block unchanged

**Not claimed:** published download; customer-writable stock S19 /
S19k / S21; HTTP Amlogic identity; GOAL COMPLETE; competitor superiority.

## 2026-08-13 — G51 SSH/HTTP SoC feeds Identify without guessing zynq

**Why:** `observations_from_miner` stripped `platform.board_family`
unless a catalog `board_target` already existed, and never copied
`ssh:soc=*`. Live `detect --capabilities` / install plan / wizard
treated an SSH-identified S19k Pro as model-only ambiguous
(amlogic vs cv1835) and skipped Amlogic USB-OTG prepare.

**What shipped**

- `soc_from_evidence` + `hardware_identity_from_miner` in
  `device_capabilities`
- `_family_from_soc("amlogic")` is `amlogic`; generic `zynq` stays
  empty (`{am1,am2}`)
- `observations_from_miner` keeps hardware-justified family + soc
- `apply_unique_platform_identity` drops non-unique `ssh:soc=zynq`
  `am2` guesses; unique S19k + `ssh:soc=amlogic` writes `amlogic-s19k`
- Live `detect` now re-runs that writer *after* `SOC=` / hints, so the
  detect row matches the capability ladder. Generic `SOC=zynq` no longer
  writes AM2; ePIC `antminer-xilinx` hwrevision still does.
- Wizard/Confirm identity carries soc, firmware, SSH port/auth
- `first_install_write_block` now refuses `status=refused` +
  `packages=not-applicable` (unique `amlogic-s19j` SSH identity). Unique
  S9 and S19j Pro Xilinx upgrade packages stay outside that gate.
- No invented HTTPS URL; S19k / S19j Amlogic stay non-writable.

**Not claimed:** published download; customer-writable stock S19 /
S19k / S21; GOAL COMPLETE; competitor superiority.

## 2026-08-13 — G50 Confirm threads selected-miner identity

**Why:** After G49, palette/device-menu/fleet ArgPrompt still sent
`source=auto` without the selected miner's model/board/family, so
Confirm could not pre-stream refuse S19k unless the operator typed
those keys.

**What shipped**

- `bind_install_identity_args` on palette `_after_args` and fleet
  `_after_fleet_args` (device-menu uses the same `_launch_tool`)
- DisplayMiner `IP · Model` + core `platform.board_target`; `unknown`
  is not a board
- Real ArgPrompt defaults (`source=auto` + shipped bools) + S19k /
  model-only S19j / unique `am2-s19` / unique S9
- Bulk Confirm fail-closed: write-blocked host, mixed identities, or
  unbound N>1 refuse before `yes=True`
- InstallWizard contexts also read core `_miners` board_target
- No invented HTTPS URL or stock S19 capsule

**Critic:** first pass MISS (1 HIGH: host[0] smear on bulk). Same-session
harden. Re-review PASS.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G49 Confirm install execute uses first-install write-block

**Why:** After G48, palette/device-menu/fleet ProofLadderConfirm still
injected `yes=True` on install without the shared write-block.

**What shipped**

- `confirm_install_execute_block` on Confirm execute before `stream_tool`
- ArgPrompt `source=auto` is not identity (does not false-block S9)
- Explicit S19k / model-only S19j / am2-s19 refuse before stream
- A2d-2 `yes=True` remains for unblocked execute
- No invented HTTPS URL or stock S19 capsule

**Critic:** first pass MISS (1 HIGH: `source=auto` incomplete-blocked
unique S9). Same-session harden. Re-review PASS.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G48 wizard execute uses first-install write-block

**Why:** After G47, InstallWizard still passed `yes=True` to live
`install` without the shared first-install write-block. Unique S19k
and model-only S19j Pro could reach the install tool.

**What shipped**

- `wizard_execute_block` on authorise, Plan `can_advance`, execute,
  and plan entry
- Unique S9 still executes with `yes=True` (A2d-1)
- S19k / ambiguous S19j / base-S19 evidence-gap never call install
- No invented HTTPS URL or stock S19 capsule

**Critic:** PASS (0 CRITICAL / 0 HIGH). 2 MEDIUM (plan still called
install; execute tests only S19k) closed same-session.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G47 InstallWizard admits named artifacts only

**Why:** Wizard artifact filter used route family + first catalog
match. Ambiguous identity dumped every tar. S19k could sit next to an
S21 package in the same picker.

**What shipped**

- `admit_wizard_artifacts` / `wizard_artifact_can_advance` on the
  shared locator expected filenames
- Ambiguous / incomplete identity admits nothing
- S19k refuses S21 filenames; no invented HTTPS URL
- Braiins SSH exception is unique S9 stock-s9 only (pinned)

**Critic:** PASS (0 CRITICAL / 0 HIGH). MEDIUM Braiins-SSH second
ladder pinned same-session.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G46 telemetry tabs plan-only + authorized live fetch

**Why:** After G45, Overview/Pools/Tuning/Thermal/Boards/Security still
live-invoked info/pools-get/fan-get/tune-get/audit/fingerprint on first
visit and the 5s timer.

**What shipped**

- Those tools join `ssh_read_requires_plan`
- `pools get --plan` / wrapper plan mode do not SSH
- Each tab: refresh plan-only; Y after ProofLadderConfirm
- Unwrap shipped CLI envelopes so Y paints real telemetry
- Probe on Boards always goes through Confirm
- No invented HTTPS URL or stock S19 capsule

**Critic:** first pass MISS (1 HIGH: apply used mock keys). Same-session
harden. Re-review PASS (0 CRITICAL / 0 HIGH). Residual: Boards Y is
info-only; fingerprint stays fail-closed by omission.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G45 Verify tab plan-only + authorized s99verify fetch

**Why:** After G44, S99VerifyTab still raw-SSH cats `/tmp/s99verify.json`
on first visit, R, and the 5s timer.

**What shipped**

- `s99verify-fetch` tool with plan mode (no SSH)
- Verify tab refresh is plan-only; Y fetches after ProofLadderConfirm
- Plan refresh does not wipe or re-SSH a prior authorized envelope
- Empty authorized live shows empty-state; bad JSON does not wipe
- No invented HTTPS URL or stock S19 capsule

**Critic:** PASS (0 CRITICAL / 0 HIGH). 2 MEDIUM (empty live painted
plan-gated; parse-fail wiped envelope) closed same-session. Residual:
other detail tabs still live-refresh info/fan-get/audit.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G44 authorized Logs fetch after Confirm

**Why:** After G43, Logs refresh is plan-only and there was no Confirm path back into the tab, so live excerpts could never appear.

**What shipped**

- `DetailTab.request_authorized_live` + `extract_diagnose_log_lines`
- Logs `Y` fetches live diagnose via ProofLadderConfirm
- Plan-gated results stay empty; live results populate the tab
- No invented HTTPS URL or stock S19 capsule

**Critic:** first pass MISS (2 HIGH: `ok=False` extract empty; 5s
refresh wiped live lines). Same-session harden. Re-review PASS
(0 CRITICAL / 0 HIGH). Residual: S99VerifyTab still raw-SSH on
refresh; other detail tabs still live-refresh info/fan-get/audit.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G43 Logs tab diagnose is plan-only

**Why:** Miner-detail Logs tab called diagnose through `_invoke` with no `plan_only`, so tab refresh silently SSH-diagnosed.

**What shipped**

- `ssh_read_requires_plan` + `DetailTab._invoke` defaults plan-only for diagnose/backup-save/backup-nand
- Logs tab shows plan-gated copy instead of fake logs
- Tests drive shipped `_invoke` / Logs refresh
- No invented HTTPS URL or stock S19 capsule

**Critic:** PASS (0 CRITICAL / 0 HIGH). Residual: other detail tabs
still live-refresh via info/fan-get/audit; Logs no longer shows live
excerpts.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G42 diagnose/backup-save click plans first

**Why:** diagnose had plan mode but click skipped Confirm. backup-save had no `--plan` and SSH-saved config on click. Stock S19 first-install stays evidence-gap (capsule not invented).

**What shipped**

- `tui_click_requires_confirm` includes diagnose and backup-save
- `backup save --plan` does not SSH/HTTP or write files
- TUI backup-save has plan mode; plan contact is none
- No invented HTTPS URL or stock S19 capsule

**Critic:** PASS (0 CRITICAL / 0 HIGH). Residual: Logs tab still
live-diagnoses; execute after Y still contacts the miner.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G41 TUI backup-nand click plans first

**Why:** Palette/click still used the read fast path (`plan_only=False`) because `risk="read"` skipped Confirm, so click SSH-read `/proc/mtd`.

**What shipped**

- `tui_click_requires_confirm` — backup-nand click must confirm/plan
- MainScreen `_after_args` and fleet `_after_fleet_args` consume it
- Tests drive shipped `_after_args` / helper
- No invented HTTPS URL or stock S19 capsule

**Critic:** PASS (0 CRITICAL / 0 HIGH). Residual: authorized execute
still lists MTD; diagnose/backup-save stay on the live read path.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G40 TUI backup-nand plan mode never SSH-reads MTD

**Why:** TUI `backup-nand` had `has_plan_mode=False` and ignored `plan_only`, so Confirm skipped plan and SSH-read `/proc/mtd`.

**What shipped**

- `_BACKUP_NAND_SPEC.has_plan_mode=True`
- `_run_backup_nand` passes `dry_run=plan_only`; plan contact is none
- `backup nand --plan --json` emits a dry_run_ready envelope
- No invented HTTPS URL or stock S19 capsule

**Critic:** PASS (0 CRITICAL / 0 HIGH). Residual: palette/click
still live-lists MTD because `risk="read"` skips Confirm.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G39 recover/sanitize backup nand is --plan

**Why:** Recover WARN/PASS still suggested `dcent backup nand <ip>`. That CLI had no `--plan` and SSH-read `/proc/mtd` on copy-paste.

**What shipped**

- `dcent backup nand --plan` / `--dry-run` does not contact miners
- Recover `_step_backup_nand_plan` emits `--plan`
- `sanitize_next_command` plans `dcent backup …`
- No invented HTTPS URL or stock S19 capsule

**Critic:** PASS (0 CRITICAL / 0 HIGH). Residual: help/README still
show the live inventory form; TUI wrapper has no plan mode.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G38 recover skips NAND backup plan after doctor refuse

**Why:** After doctor FAIL/ERROR, recover skipped install/unlock but still PASSed `backup_nand_plan` and suggested `dcent backup nand <ip>`.

**What shipped**

- `run_recover` skips `backup_nand_plan` when doctor refuses writes
- Doctor WARN still plans backup
- Tests drive shipped `_step_doctor` + `run_recover`
- No invented HTTPS URL or stock S19 capsule

**Critic:** PASS (0 CRITICAL / 0 HIGH). Residual: fingerprint still
runs after refuse; WARN backup suggestion has no `--plan`.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G37 credentials ERROR + fingerprint SKIPPED refuse writes

**Why:** Recovery TUI Full/Install still launched after credentials ERROR or fingerprint SKIPPED (Bitaxe ESP short-circuit). Dirty `--yes` / `--confirm-bricked` still rendered in TUI findings.

**What shipped**

- `doctor_refuses_writes` refuses credentials ERROR and fingerprint SKIPPED
- Recovery NAND/install is refused on ESP short-circuit (wrong path)
- Recovery TUI findings use `sanitize_suggested_commands`
- Known board + unverifiable still allows stock install
- No invented HTTPS URL or stock S19 capsule

**Critic:** PASS (0 CRITICAL / 0 HIGH). Residual: Recovery `quick`
rarely produces credentials ERROR; Verify-only also blocked on refuse.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G36 doctor/recover sanitize write next-actions

**Why:** VNish doctor footer suggested `dcent clean <ip>` without `--plan`. Check-level `suggested_next_command` was copied unsanitized.

**What shipped**

- Shared `sanitize_next_command` plans `unlock`/`clean`, strips `--yes`/`--confirm-bricked`
- `_derive_suggested_commands` sanitizes every outgoing suggestion
- Recover `_plan_only_suggestion` uses the same helper
- No invented HTTPS URL or stock S19 capsule

**Critic:** PASS (0 CRITICAL / 0 HIGH). Residual: check-level JSON
not rewritten; ESP rail unsanitized (already dry-run); credentials
ERROR still write-ok.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G35 doctor/recover never emit destructive next-actions

**Why:** Doctor footer suggested `pic-recovery ... --confirm-bricked` and `dcent unlock` without `--plan`. Recover only stripped `--yes`.

**What shipped**

- Doctor unlock suggestions are `--plan`
- fw=0x86 pic-recovery suggestion omits `--confirm-bricked`
- Recover `_plan_only_suggestion` strips `--confirm-bricked` and plans unlock
- No invented HTTPS URL or stock S19 capsule

**Critic:** PASS (0 CRITICAL / 0 HIGH). Residual: unsanitized
check-level suggestions; `dcent clean` without `--plan`.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G34 unidentified fingerprint refuses Recovery writes

**Why:** Fingerprint UNKNOWN is WARNING, not ERROR. Recovery TUI Full/Install still launched on an unidentified board.

**What shipped**

- Fingerprint WARNING (board type unidentified) is a write refuse
- Known board + unverifiable mining-proof still allows stock install
- Tests drive shipped `doctor_refuses_writes`, RecoveryWizard, `_step_doctor`
- No invented HTTPS URL or stock S19 capsule

**Critic:** PASS (0 CRITICAL / 0 HIGH). Residual: fingerprint SKIPPED
(Bitaxe) fail-open; doctor `--confirm-bricked` / unlock-without-plan
footer; credentials ERROR still write-ok.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G33 fingerprint ERROR refuses Recovery writes

**Why:** `doctor_refuses_writes` only watched preflight/verify_mining ERROR. Fingerprint ERROR (board identity failed) still allowed TUI Full/Install.

**What shipped**

- Fingerprint ERROR is a write refuse
- Unverifiable mining-proof without ERROR still allows stock install
- Tests drive shipped `doctor_refuses_writes`, RecoveryWizard, `_step_doctor`
- No invented HTTPS URL or stock S19 capsule

**Critic:** PASS (0 CRITICAL / 0 HIGH). Residual: credentials ERROR
still write-ok; fingerprint UNKNOWN stays WARNING.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G32 doctor ERROR refuses Recovery writes

**Why:** `doctor_exit_code` stays 0 for offline ERROR rows. Recovery TUI treated exit 0 as write-ok, so Full/Install launched after preflight/verify_mining ERROR.

**What shipped**

- `doctor_refuses_writes(report)` — None / BLOCKER / preflight or verify_mining ERROR
- TUI `_writes_refused` and recover `_step_doctor` consume it
- Unverifiable mining-proof without ERROR still allows stock install
- Process exit stays 0 for offline errors
- No invented HTTPS URL or stock S19 capsule

**Critic:** PASS (0 CRITICAL / 0 HIGH). Same-session: missing doctor
report always refuses writes.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G31 recover never suggests --yes

**Why:** Recover's contract forbids plumbing `--yes`. `_step_install_plan` still suggested `dcent install <ip> --yes`; unlock did the same. Stock S19 still has no capsule (not invented).

**What shipped**

- Install/unlock next commands are `--plan` only
- `_plan_only_suggestion` strips leftover `--yes` from the aggregate
- Tests drive shipped `_step_install_plan`, `_step_unlock_plan`, and `run_recover`

**Critic:** PASS (0 CRITICAL / 0 HIGH). Same-session: leaked `--yes`
through `run_recover` is stripped.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G30 recover skips install plan after doctor FAIL

**Why:** G29 made Recovery TUI refuse writes on doctor BLOCKER, but `run_recover` still called `create_install_plan`.

**What shipped**

- Doctor FAIL/ERROR → `install_plan` SKIPPED (refused)
- Doctor WARN still plans install (stock unit may need first-install)
- No `--yes` on the skipped row
- No invented HTTPS URL

**Critic:** PASS (0 CRITICAL / 0 HIGH). Same-session: doctor ERROR
also skips unlock plan.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G29 Recovery consumes doctor_exit_code

**Why:** RecoveryWizard always logged green "doctor done" and offered Full/Install. `dcent recover` ignored `doctor_exit_code`.

**What shipped**

- TUI stores `doctor_exit_code`; BLOCKER refuses write paths
- Unverifiable mining-proof is yellow (cannot certify); stock Full/Install still allowed
- `recover._step_doctor` maps 2→FAIL, 1→WARN
- No invented HTTPS URL; stock S19 capsule stays empty

**Critic:** PASS (0 CRITICAL / 0 HIGH). Same-session: missing doctor
refuses writes; Full pick + exit-1 advance pinned.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G28 Doctor exits 1 when mining-proof cannot certify

**Why:** G27 made unverifiable mining-proof WARNING, but `dcent doctor` still exited 0 unless a BLOCKER existed. Automation treated “cannot certify” as success.

**What shipped**

- `doctor_exit_code` / CLI `_exit_code`: blocker=2, unverifiable/FAIL mining-proof=1, else 0
- Happy-path fixture now uses unique S9 proven artifacts
- No invented HTTPS URL; stock S19 capsule stays empty

**Critic:** PASS (0 CRITICAL / 0 HIGH). Same-session: batch BLOCKER
outranks unverifiable (exit 2).

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G27 Doctor UNVERIFIABLE mining-proof is WARNING

**Why:** G26 stopped PROVEN, but Doctor mapped UNVERIFIABLE to INFO ("informational only"). Blank-identity / T21 / missing-artifact units still looked healthy.

**What shipped**

- `UNVERIFIABLE` → `WARNING`, never INFO or PASS
- Summary says cannot certify DCENT_OS mining-PROVEN
- Next-command walker treats WARNING unverifiable like the old INFO case
- No invented HTTPS URL; stock S19 capsule stays empty

**Critic:** PASS (0 CRITICAL / 0 HIGH).

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G26 blank-identity artifacts cannot be mining-PROVEN

**Why:** `verify_mining_proof` skipped admission when board_target/family were empty and defaulted the yield floor to AM2=22. Green timestamps then classified PROVEN. Doctor calls that verifier.

**What shipped**

- Admission always runs
- Blank-identity green artifacts are UNVERIFIABLE
- Doctor `_check_verify_mining` is not PASS/PROVEN on those artifacts
- Unique T21/S21 stay blocked; unique S9 / S19j Pro XIL+BB fixtures still PROVEN
- S21 Phase 4A fixture is no longer treated as customer mining-PROVEN

**Critic:** PASS (0 CRITICAL / 0 HIGH). Same-session: blank identity
no longer inherits the AM2=22 yield floor.

**Not claimed:** published HTTPS URL; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G25 live verify-mining uses fail-closed admission

**Why:** G24 blocked `--from-facts` / planner, but live `dcent verify-mining <ip>` skipped admission and could SSH / claim proof. TUI called `_verify_with_wait` directly.

**What shipped**

- Live IP path (no facts, no local fixtures) runs `plan_verify_admission` first
- Unique T21 / leftover S21 emit admission blocked and do not SSH
- `_verify_with_wait` (TUI) returns unverifiable, never proven
- Unique S9 still proceeds
- Observe hook is injectable; tests do not contact miners

**Critic:** MISS (1 HIGH: `--csv` / suite detect) then harden.
`--csv` errors first; autouse observe hook; blocked wait returns now.

**Not claimed:** published HTTPS URL; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G24 verify will not mining-PROVE refused T21 / leftover S21

**Why:** Repo still has no immutable HTTPS URL for XIL1/XIL3 (hashes only; operator must pass `--s9-url`). Stock `am2-s19` still has no capsule. G23 critic residual: unique refused T21 / leftover S21 were admitted as mining-proven with "stock first-install is not blocking."

**What shipped**

- `plan_verify_admission` uses `first_install_write_block`
- Unique T21 / CVitek S21 / S21 Hydro / Amlogic S21 / T19 verify is blocked
- T21 is not S21 (looks_like_s21 excludes t21)
- S19k still admitted with refused S21 floor
- Unique S9 and S19j Pro upgrade stay admitted
- No invented HTTPS URL; stock S19 capsule stays empty

**Critic:** PASS (0 CRITICAL / 0 HIGH). Same-session: poisoned
`first_install` stamp cannot admit T21.

**Not claimed:** published download; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G23 leftover T21 / S21 alias write-block

**Why:** G22 closed unstamped Amlogic S21, but catalog leftovers (`cv1835-s21`, `s21-hydro-xil`) stayed `unsupported` and T21/T19 were not SKU tokens. Unstamped `execute_install` then failed later with "requires a firmware package".

**What shipped**

- `SKU_T21` / `SKU_T19` distinct from S21; T21 is never classified as S21
- Leftover targets added to the refused first-install map
- `unsupported` + blocked SKU now write-blocks leftover aliases
- Homer refuses a customer first-install capsule for those SKUs
- Stock `am2-s19` capsule stays empty (no Pro / j / XIL3 inherit)
- Unstamped T21 / CVitek S21 / S21 Hydro / T19 `execute_install` refuse first

**Critic:** PASS (0 CRITICAL / 0 HIGH). Same-session: `miner=None`
resolve now plans from `board_target`.

**Not claimed:** customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G22 unstamped S21 executor write-block

**Why:** `first_install=None` + S21 skipped the write-block because context only searched for `"s19"`. Execute then failed later on "requires a firmware package".

**What shipped**

- `_stock_first_install_context` uses `classify_s19_sku` (S19-class and S21-class)
- Unstamped S21 / S19k `execute_install` / `resume_install` refuse first
- Unstamped S9 is not pulled into this gate

**Critic:** PASS (0 CRITICAL / 0 HIGH).

**Not claimed:** customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G21 stock S19-class first-install lanes

**Why:** Unique S21 / S19 Pro `refused` did not write-block, so a local filename could make first-install look plan-ready. Evidence-gap pointed at `install --plan`.

**What shipped**

- `first_install_write_block` refuses stock first-install SKUs (S21 / S19 Pro / S19k / XP / base) even when a filename exists
- Unique S19j Pro Xilinx + named XIL3 stays `lane=upgrade` (not write-blocked)
- Evidence-gap / no-capsule next_action is `dcent fingerprint`
- S21 Pro / XP aliases added to the refused first-install map

**Critic:** PASS (0 CRITICAL / 0 HIGH).

**Not claimed:** customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G20 unlock rehearsal builds the payload, never uploads

**Why:** Prepare ranked the rail but unlock `--plan` / `--from-facts` never ran the shipped builders. Operators could not see the exact bytes that would be uploaded.

**What shipped**

- `plan_unlock_rehearsal` builds `signature.tar.gz` or the Jul-31 runme tar in-process
- sha256 matches the shipped builders; `uploaded=false`
- S19k / Aug-2019+ / model-only build no Zynq archive
- Stock `am2-s19` first-install stays write-blocked
- `unlock --from-facts` and `install --simple` carry `rehearsal`

**Critic:** PASS (0 CRITICAL / 0 HIGH). Wizard `firmware_version` forwarded same session.

**Not claimed:** live unlock; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G19 prepare selects the unlock rail from firmware facts

**Why:** Prepare listed five Zynq unlock methods as equals. Operators still had to know pre-July vs Jul-31 vs SD.

**What shipped**

- `plan_access_preparation` calls shipped `classify_sig_bypass`
- Pre-July S9 → `pre-july`; Jul-31 → `july2019`; Aug-2019+ → SD `--dry-run`
- S19k stays USB-OTG; S19j Pro model-only stays observe
- `execution_allowed` stays false; no `--yes`
- Stock `am2-s19` first-install remains write-blocked

**Critic:** PASS (0 CRITICAL / 0 HIGH).

**Not claimed:** executed unlock; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G18 unstubbed local inspect / plan-ready

**Why:** G17 plan-ready was only proven by stubbing `inspect_ok`. Unique S9 could not honestly become plan-ready.

**What shipped**

- Local pin file (`DCENT_ARTIFACT_PIN_FILE`): filename + sha256 + catalog board. `url=` rows refused
- Real `inspect_located_artifact` + `probe_archive_signature` on a local tar
- Authority-v1 required; unsigned-lab near-miss is not inspect_ok
- Pin-hash is not Ed25519; `write_allowed` stays false
- Stock `am2-s19` stays write-blocked even with a local S9 package

**Critic:** MISS (1 HIGH: unsigned-lab near-miss) then harden.

**Not claimed:** published HTTPS URL; customer-writable stock S19; GOAL COMPLETE.

## 2026-08-13 — G17 first-install readiness composer

**Why:** Identify / prepare / artifact / first-install existed as separate objects. Nothing answered “is this miner plan-ready for DCENT_OS first-install?” without implying a write.

**What shipped**

- `plan_first_install_readiness` composes those planners
- `install --simple` JSON `readiness`; wizard bundle matches
- `write_allowed` / `execution_allowed` / `fetch` stay false
- S19k identity refuses an S21 package name; invented HTTPS URLs are refused
- Pin-hash is not Ed25519

**Critic:** MISS (2 HIGH: dead S19k≠S21 AND; invented URL unread) then harden.

**Not claimed:** customer-writable stock S19; published download URL; GOAL COMPLETE.

## 2026-08-13 — G16 detector stops writing marketing names as board identity

**Why:** `_sync_platform_basics` still copied `miner.model` into `board_target` and guessed `amlogic` from an `s19j`/`s21` substring. Capability dropped that at the profile boundary; live `detect` JSON and other consumers still saw the poison.

**What shipped**

- `_sync_platform_basics` no longer copies the marketing model or guesses family from S19j/S21/S19/S9 substrings
- `apply_unique_platform_identity` writes catalog ids only when the capability ladder is unique (S9 → `am1-s9`)
- Poisoned leftover marketing targets are cleared; S19k marketing text is not remapped to `amlogic-s19k`
- `Miner.to_dict()` does not copy `model` into `board_target`

**Critic:** MISS (1 HIGH: S19k marketing target remapped to `amlogic-s19k`) then harden.

**Not claimed:** customer-writable stock S19; published download URL; GOAL COMPLETE.

## 2026-08-13 — G15 map/matrix empty-scan + Homer S19 package refuse

**Why:** Fleet map/matrix still did `or DEFAULT_CIDR` when `--scan` was empty. Help taught `/24` as default discover. Homer could still invite a named Pro/j file on base S19.

**What shipped**

- Empty map/matrix/`dcent tui --scan` stays neighbour-first (`""`)
- Getting-started/fleet/app/nfo discovery examples no longer default a `/24`
- Homer `am2-s19` firmware step is blocked and refuses Pro / j Pro / XIL3, even if a filename list is poisoned

**Critic:** PASS (0 CRITICAL / 0 HIGH). Homer order hardened same session.

**Not claimed:** customer-writable stock S19 first-install; GOAL COMPLETE.

## 2026-08-13 — G14 leftover /24 defaults are neighbour-first

**Why:** G13 fixed fleet status, but leaderboard / bot / serve / TUI wrappers still defaulted to `192.168.1.0/24` and empty range revived that CIDR.

**What shipped**

- leaderboard / bot / serve argparse defaults are empty (neighbour-first)
- `ServeConfig.DEFAULT_SCAN=""`; `_default_scan` uses `is_neighbour_first_range` + `neighbour_first_identify`
- TUI scan/fleet wrappers keep empty range empty (no `/24` fallback)
- Tests drive shipped parsers, `_default_scan`, and `_run_fleet_status`

**Critic:** PASS (0 CRITICAL / 0 HIGH).

**Not claimed:** Braiins-class scan speed; GOAL COMPLETE.

## 2026-08-13 — G13 fleet neighbour-first (no CIDR required)

**Why:** Fleet status defaulted to `192.168.1.0/24` via `parse_network`. Onboarding required a CIDR and skipped ARP.

**What shipped**

- `core/fleet_discovery.py` — neighbour-first plan; explicit CIDR is presence-then-identify only
- `discover_fleet()` no longer expands a /24 into identify; ARP first
- `dcent fleet status` default range empty; update/export/map/matrix match
- FleetOnboardingWizard empty CIDR = `neighbour_first_identify`
- Fleet rows attach capability (S19 model-only stays ambiguous)

**Critic:** PASS (0 CRITICAL / 0 HIGH). Focused suite 98 passed.

**Not claimed:** Braiins-class scan speed; GOAL COMPLETE.

## 2026-08-13 — G12 fail-closed Verify admission

**Why:** North Star Verify could still emit `proven` without unique identity, and S19k could inherit the S21/Amlogic 80-chip yield floor.

**What shipped**

- `core/verify_admission.py` — blocked on ambiguous/incomplete identity and stock first-install write-block statuses
- `verify_mining_proof` refuses PROVEN when admission would block (`am2-s19`)
- S19k never uses amlogic/am3-aml 80, including `--partial-yield-floor 80`
- `install --simple` JSON `verify`; `verify-mining --from-facts` skips SSH when blocked
- InstallWizard does not call the verify tool when admission is blocked

**Not claimed:** live mining-proof; S19k yield pin; GOAL COMPLETE.

## 2026-08-13 — G11 stock S19-class first-install intelligence

**Why:** G8/G9 refuse writes but first_install did not name SKU class, the existing stock evidence-gap routes, or that base S19 has no customer capsule. A one-file hash pin is not possible without inventing bytes.

**What shipped**

- `classify_s19_sku()` — base S19 ≠ Pro ≠ j Pro ≠ k ≠ XP ≠ S21
- first_install JSON: `sku_class`, `stock_route_id`, `signed_package_names`, `required_next_observations`, `candidate_board_families`, `no_customer_stock_capsule`
- Unique `am2-s19` stays evidence-gap / write-blocked; no S19 Pro / XIL3 package names
- Unique Pro/j stay `refused` (upgrade lane) but name `stock-am2-s19pro-evidence-gap` / `stock-am2-s19jpro-zynq-evidence-gap`
- Model-only S19 / S19j / S19k / S21 / S19 XP stay ambiguous/incomplete so the executor write-block still fires

**Critic:** MISS (1 HIGH: early SKU refuse skipped write-block) then harden.

**Not claimed:** customer-writable stock S19 first-install; GOAL COMPLETE.

## 2026-08-13 — G10 one-file packaging readiness (no published download)

**Why:** North Star starts at Download → Launch. HTTPS firmware URL is still unpublished (G6). Packaging had not been attacked this campaign.

**What shipped**

- `core/packaging_readiness.py` — inspect one-file spec + maintainer spec, fund link, advertised unpublished GitHub release URLs, optional local binary magic/size
- `dcent package readiness` and `install --simple` JSON `packaging`
- `dcent.spec` and `packaging/pyinstaller.spec` both declare prepare/artifact/fund + G1–G9 cores
- Operator-facing GitHub `DCENT_OS/releases` download ads removed from help/doctor/axe wizard/GETTING_STARTED
- Size-only or NUL blobs cannot set `python_runtime_required=False`
- `customer_downloadable=false`, `published_url=None`, no `--yes`

**Critic:** MISS (2 HIGH) then harden: dual spec scanned; magic+Python-required. Focused suite 110 passed.

**Not claimed:** published one-file download; live HTTPS DCENT_OS URL; codesign; GOAL COMPLETE.

## 2026-08-12 — G9 executor write-block + shared neighbour-first identify

**Why:** G8 planned first_install but `execute_install` could still run if `planner_outcome=supported`. TUI/fleet empty-ARP still had a 6-port CIDR leftover in serve/live defaults.

**What shipped**

- `first_install_write_block()` gates `execute_install` and `resume_install` before any stage
- `create_install_plan` adds that reason to `plan.blockers`
- Stock `am2-s19` evidence-gap and model-only S19 cannot execute
- S9 `first_install=unsupported` does not trip the gate
- `neighbour_first_identify()` shared by TUI live source and `dcent serve`

**Not claimed:** customer-writable stock S19; GOAL COMPLETE.

## 2026-08-12 — G8 neighbour-first (empty/stale ARP) + stock S19 first-install

**Why:** Empty ARP still dropped into a 6-port /24 identify. Stock base S19 had no fail-closed first-install object and could be confused with Pro / j Pro / k / S21.

**What shipped**

- Stale ARP (`FAILED` / no MAC) is excluded from `ips()`
- Empty/stale ARP → presence-probe plan, then `scan_hosts` on responders only
- `plan_stock_s19_first_install()` + `install --simple` / `create_install_plan` `first_install`
- Unique `am2-s19` → `stock-am2-s19-evidence-gap`, `customer_writable=false`, `--plan` only
- Marketing S19 ambiguous; S19 Pro / j Pro / S19k / S21 refused

**Not claimed:** customer-writable stock S19 flash; GOAL COMPLETE.

## 2026-08-12 — G7 TUI shared profile + ARP/UDP discovery

**Why:** InstallWizard still used `family` as if it were a board. Discover still required a CIDR.

**What shipped**

- `core/wizard_identity.py` + Target/Artifact/Plan steps consume G1–G6 capability/prepare/artifact
- `core/lan_discovery.py` — parse ARP/`ip neigh`, UDP IP-report candidates, no CIDR required
- `dcent scan --neighbors` scans those IPs via `scan_hosts`
- Windows `Interface:` line is not a neighbour
- MAC/model never become `board_target`

**Critic:** MISS (2 HIGH). Harden: default scan uses ARP neighbours when present; `--listen` is consumed; TUI rescan prefers neighbours; S19j Pro marketing name no longer unique-picks AM2.

**Not claimed:** Braiins-class scan speed; live UDP on this bench; GOAL COMPLETE.

## 2026-08-12 — G6 plan-gated fetch (no invented URL)

**Why:** After G5 names the file, Homer still could not fetch it and steps 6–7 needed to stay blocked until inspect.

**What shipped**

- `core/artifact_catalog.py` — XIL1/XIL3 SHA256 pins from the committed beta ledger; `url=None`
- `core/artifact_fetch.py` — `plan_artifact_fetch` + `inspect_located_artifact` + `build_artifact_stage`
- Operator HTTPS URLs (including github.com/DCentralTech/DCENT_OS/releases/...) are refused
- `dcent artifact` / `install --simple` JSON include `fetch_plan` + `inspect`
- Homer steps 5–7 blocked until present **and** inspect_ok; install never ready from this checklist

**Validation:** focused suite 95 passed. Independent critic **PASS** (0 CRITICAL / 0 HIGH). Same-session MEDIUM: Homer step 6 title is now “Inspect the local package”, not “genuine”.

**Not claimed:** live HTTPS download, Ed25519 proof, first-install write, GOAL COMPLETE.

## 2026-08-12 — G5 plan-only signed-package locator

**Why:** After Identify + Prepare, Homer still said “we will pick the image” while the operator had to already know `DCENTOS_XIL1_S9_…` vs `dcentos-sysupgrade-am3-s19kpro.tar`. Naming the exact package is the first honest Install step that can ship without live hardware.

**What shipped**

- `core/artifact_locator.py` — `locate_signed_artifact()` on the G1 capability profile
- `dcent artifact --from-facts/--board [--search DIR]`
- `install --simple` JSON and `create_install_plan` carry an `artifact` object
- Expected names from flash-readiness basenames + `dcentos-sysupgrade-<target>.tar`
- S19k expected names include `am3-s19k` / `am3-s19kpro`; S21 names never do (and the reverse)
- Local search is opt-in (`--search` / `DCENT_ARTIFACT_DIR`); no default monorepo walk, no fetch
- `signature_status=not_verified` — filename match is not Ed25519 proof
- Homer step 5 no longer claims Toolbox downloads the image

**Validation**

- Independent critic: MISS (0 CRITICAL, 3 HIGH) — see `internal development notes`
- Harden: vendor/lab names dropped; CVitek S19k no longer gets AML tars; Homer/`--simple` table names the file
- Focused suite after harden: 82 passed (`test_artifact_locator` + install_ux + prepare + planner + device_capabilities)
- CLI captures under `%TEMP%\grok-goal-24822afc579c\implementer\g5-*.json`

**Not claimed**

- No live miner contact, no NAND write, no HTTPS fetch
- Does not make S19-class first-install a customer path
- Found file is not a verified signed release

## 2026-08-12 — G1 capability-driven identity

**Why:** North Star Identify was the highest-impact code-side hole that could be closed without live hardware. `dcent install --simple` required the operator to already know `am1-s9` / `am2-s19jpro-zynq`. Catalog `lookup_by_model` is generation-wide first-match and is not an install classifier. S19j Pro / S19k / S21 marketing names are not control boards.

**What shipped**

- `src/dcent_toolbox/core/device_capabilities.py` — observations → fail-closed `DeviceCapabilityProfile`
- `dcent install --simple --from-facts <json>` plus `--board` now share that engine
- `dcent detect --capabilities` attaches the same profile to JSON rows
- Status vocabulary: beta / experimental / recovery-only / detected-but-unsupported / ambiguous / incomplete
- S19k: BM1366 NoPic, BHB5690x allowlist, BHB686* refuse, never equated with S21
- Stock Amlogic access prep points at `amlogic-unlock --dry-run`, not the generic Zynq unlock cascade
- Unknown SSH facts no longer pretend unlock is required

**Validation**

- `py -3 -m pytest tests/test_device_capabilities.py tests/test_install_ux.py` → 39 passed
- Neighbor set (methods, controlboard selector, detect, command surface, customer language, S19k honesty) → 198 passed
- CLI: `dcent install --simple --board am1-s9 --json` emits Homer fields + `capability`

**Critic:** MISS on first pass (live detect poisoned Identify; conflicts did not fail closed; `ssh_available` lied). Harden landed the same day.

**Not claimed**

- No live miner contact
- Does not write NAND, does not fetch artifacts, does not replace `create_install_plan`
- Does not make S19-class first-install a customer path
- Does not delete `detector._sync_platform_basics` (other callers still see the heuristic)

## 2026-08-12 — G4 plan-only Prepare/Unlock stage

- `core/prepare_access.py` `plan_access_preparation()` is the North Star Prepare stage.
- `dcent prepare --from-facts/--board` and `dcent unlock --from-facts` are local-only.
- `install --simple --json` and `create_install_plan` carry a `prepare` object.
- S9 stock/no-SSH plans the 5-method Zynq cascade; S19k Amlogic plans USB-OTG; S19j Pro model-only observes.

## 2026-08-12 — G3 scan identify + planner share one profile

- `scanner._identify` calls `detector._detect_via_http` / `_detect_via_api` (digest-challenge before root HTML, DCENT/VNish APIs, 4433 V3). No SSH.
- `create_install_plan` attaches `capability` and, when SSH is closed, uses that profile instead of `_infer_board_family_from_detected_model("s19j" → amlogic)`.
- Tests: digest-only stock confirm, 4433-only WhatsMiner, planner S19j Pro model-only stays unknown.

## 2026-08-12 — G2 scan default + capability

- `dcent scan` with no `--range` uses `local_default_cidr()` (this machine's /24), not hardcoded `192.168.1.0/24`.
- `dcent scan --capabilities --json` attaches the G1 fail-closed profile; S19j Pro model-only stays ambiguous.

## 2026-08-12 — G1 critic harden

- Catalog-only `board_target` (aliases applied; marketing names dropped)
- `observations_from_miner` drops guessed family unless the target is a catalog id
- Any blocker clears identity
- Access prep only after a catalog target
- BHB5690x cannot identify an S21
- `dcent detect --capabilities --dry-run` emits an incomplete profile (flag is not a no-op)

---

## Website docs silo — Maximum Gauntlet Loop (2026-08-14)

Shipped a 6-page DCENT_Toolbox documentation silo on d-central.tech, wired bidirectionally
to the DCENT_OS docs gauntlet campaign. Content produced by a multi-agent gauntlet:
6 pages x 2 competing drafters -> judge (reject uncited/overclaiming) -> SEO/wiring pass ->
adversarial honesty critic (verdict FIX-FIRST, 23 issues) -> repo-verified remediation
(the critic over-rejected several REAL flags/extras) -> re-critic (verdict SHIP).

Pages (children of /dcent-toolbox/ pillar 82804):
- /dcent-toolbox/getting-started/   (90502) — install (source checkout + Python), first command
- /dcent-toolbox/commands/           (90503) — ~75 commands by group, read-only vs mutating
- /dcent-toolbox/compatibility/      (90504) — 4 backends / 6 firmwares / 7 control boards + confidence
- /dcent-toolbox/discovery/          (90505) — read-only discover/audit/diagnose
- /dcent-toolbox/install-dcent-os/   (90506) — honest DCENT_OS routes (S9 public only; rest lab-gated)
- /dcent-toolbox/faq/                (90507) — FAQPage

Honesty law enforced end-to-end: no PyPI/binary/GUI download claims (source checkout only);
S9 is the ONLY public network-write DCENT_OS route; "command exists" != "validated on that miner".

Mechanism (mu-plugins, mirrors the DCENT_OS docs silo):
- dcentral-dcent-toolbox-docs-content.php  — [dc_toolbox_doc page=".."] router, single-sourced install block
- dcentral-dcent-toolbox-docs-schema.php   — TechArticle via dc_schema_final_jsonld (the ONLY surviving
  channel; the central schema consolidator strips Article nodes added via rank_math/json_ld). Allowlist
  option dc_tbx_doc_types. FAQ gets FAQPage via dcentral-heading-faq-schema.php allowlist (page 90507).
- dcentral-dcent-toolbox-docs-wiring.php   — pillar doc index + DCENT_OS->Toolbox companion links (the_content)
- llms.txt line 384 corrected (removed false "pip install dcent-toolbox"); 6 doc URLs added.

Verified on bare origin render: TechArticle/FAQPage emitted, robots index,follow, shortcodes expanded,
0 forbidden strings, all 6 in page-sitemap, public 200.
