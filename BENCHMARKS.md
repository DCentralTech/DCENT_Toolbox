# DCENT_Toolbox benchmarks

Record comparable measurements. Host: Windows, Python 3.12, toolbox tree `the toolbox`. Date: 2026-08-12.

## G55 S19k Track1 helper inspect (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G55 + neighbors | 176 passed / 4.04 s | honesty + wizard + capabilities + prepare + first-install |
| Helper present + static_ok | true / true, execution_allowed=false | `inspect_s19k_track1_helper` on shipped script |
| `--route braiins-ssh-tmp --explain-only` | `amlogic-s19k` + Track1 + helper sha256 | real `dcent` entry |
| Two launches | identical JSON | same command |

## G54 S19k AML DCENT_OS install plan (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G54 + neighbors | 189 passed / 6.95 s | honesty + wizard + capabilities + prepare + first-install |
| Stock S19k + `soc=amlogic` | route `amlogic-s19k-stock-rootfs_window_lab`, package `am3-s19k`, write-block, `execution_allowed=false` | `plan_s19k_aml_dcentos_install` + `install --simple --from-facts` |
| Braiins S19k AML | route `braiinsos-amlogic-s19k-runtime`, helper `scripts/dcentrald_s19k_tmp_trial.sh` | same |
| CVitek S19k / S21 / model-only | refused / incomplete, no route | shipped helper |
| Two `dcent` launches | identical JSON | `--json install --simple --from-facts` |

## G53 ARP vendor hint (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G53 + neighbors | 57 passed / 2.01 s | lan_discovery + scan + fleet discover + neighbour-first |
| `32:30:41:…` ARP row | vendor_hint=`bitmain`, board_target empty | `parse_arp_table` + `scan --plan --from-arp` |
| `00:0a:35:…` ARP row | vendor_hint=`xilinx`, board_target empty | same |
| Unknown OUI | vendor_hint empty | same |
| Two `dcent` launches | identical JSON | `--json scan --plan --neighbors --from-arp` |

## G52 stock HTTP kernel SoC (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G52 + neighbors | 202 passed / 9.99 s | detector + capabilities + identity + detect + prepare + wizard + first-install |
| S19j Pro + held `4.6.0-xilinx` CGI | `am2-s19jpro-zynq`, prepare `stock-ssh-enable`, no `--yes` | live `detect_firmware` + `install --simple --from-facts` |
| S9 + held `3.14.0-xilinx` CGI | `am1-s9` | live `detect_firmware` |
| S19k + generic `xilinx` CGI | ambiguous, no board | same |
| Two `dcent` launches | identical JSON | `--json install --simple --from-facts` |

## G51 SSH/HTTP SoC identity (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G51 + neighbors | 195 passed / 9.74 s | capabilities + identity sync + detector SSH finalize + prepare + wizard + detect + first-install |
| `_family_from_soc("amlogic")` | `amlogic` | shipped helper |
| `_family_from_soc("zynq")` | `""` (not am2) | shipped helper |
| S19k Pro + `ssh:soc=amlogic` | `amlogic-s19k`, experimental; access preparation is `s19k-aml-access-evidence-gap`, not USB-OTG; not customer-writable | `observations_from_miner` + `install --simple --from-facts` |
| S19j Pro + `ssh:soc=zynq` | ambiguous, no board_target | same |
| S21 + `soc=amlogic` | `amlogic-s21`, not S19k | same |
| Two `dcent` launches | identical JSON; no `--yes`; no invented HTTPS URL | `py -3 -m dcent_toolbox --json install --simple --from-facts` |

## G50 Confirm identity thread (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G50 + neighbors | 75 passed / 2.17 s | wizard + A2d + confirm + bind |
| ArgPrompt `source=auto` + S19k miner | refuse, no stream | bind + Confirm execute |
| ArgPrompt + model-only S19j Pro | refuse | bind helper |
| ArgPrompt + unique `am2-s19` | evidence-gap refuse | bind helper |
| ArgPrompt + unique S9 | no block; stream allowed | bind + Confirm execute |
| Bulk S9 + S19k (both orders) | refuse, no stream | bind stamp |
| Bulk two unique S9 | no block | same identity |
| Bulk S9 + `am2-s19jpro-zynq` | mixed refuse | bind stamp |
| Unbound bulk `source=auto` | refuse | `_install_identity_checked` |

## G49 Confirm install write-block (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G49 + neighbors | 58 passed / 2.68 s | wizard + A2d + confirm |
| `source=auto` only | no block | shipped `install_identity_ctx` |
| `board=am1-s9` + auto | no block | shipped helper |
| `board=amlogic-s19k` + auto | refuse, no stream | shipped Confirm execute |

## G48 wizard execute write-block (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G48 + neighbors | 94 passed / 2.18 s | wizard + A2d-1 + first-install |
| Unique S9 execute | `yes=True`, plan_only=False | shipped `_run_execute` |
| Unique S19k execute | no install call, contact=none | shipped `wizard_execute_block` |
| Model-only S19j Pro | no install call | shipped helper |
| Unique am2-s19 | evidence-gap refuse | shipped helper |

## G47 InstallWizard named-artifact admission (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G47 + neighbors | 74 passed / 1.89 s | wizard + locator + lan discovery |
| Model-only S19j Pro catalog | 0 admitted | shipped `admit_wizard_artifacts` |
| Unique S9 + S21 tar | only `dcentos-sysupgrade-am1-s9.tar` | shipped helper |
| Unique S19k + S21 tar | 0 admitted | shipped helper |

## G46 telemetry tabs plan-only + authorized fetch (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G46 + neighbors | 50 passed / 4.52 s | miner detail + backup plan + pools |
| Neighbor wrappers | 101 passed / 2.45 s | s99verify + tool bridge |
| `_invoke("info")` default | `plan_only=True` | shipped `ssh_read_requires_plan` |
| `pools-get` plan | no CLI | shipped wrapper short-circuit |
| Shipped info envelope | 25.0 TH/s from `miner.status` | shipped `unwrap_info_row` |

## G45 Verify tab plan-only + authorized fetch (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G45 + neighbors | 62 passed / 5.20 s | s99verify tab + backup plan + miner detail |
| Verify `_do_refresh` | no SSH | injected `ssh_fetch` call count 0 |
| `s99verify-fetch --plan` | `device_contact=none` | shipped wrapper |
| `request_authorized_live` | pushes ProofLadderConfirm | shipped `DetailTab` |
| Plan refresh after live | envelope kept, no re-SSH | shipped keep-live |

## G44 authorized Logs fetch after Confirm (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G44 + neighbors | 29 passed / 4.84 s | miner detail + backup plan |
| Refresh diagnose | still `plan_only=True` | shipped `_invoke` |
| `request_authorized_live` | pushes ProofLadderConfirm | shipped `DetailTab` |
| Plan result → lines | `[]` | shipped `extract_diagnose_log_lines` |
| Live result → lines | excerpts applied | shipped `_apply_authorized_live` |

## G43 Logs tab diagnose is plan-only (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G43 + neighbors | 80 passed / 5.75 s | miner detail + backup plan + wrappers |
| Logs `_invoke("diagnose")` | `plan_only=True` | shipped `DetailTab._invoke` |
| `_invoke("info")` | `plan_only=False` | shipped helper |
| Plan result as logs | empty lines, plan-gated copy | shipped `LogsTab._do_refresh` |

## G42 diagnose/backup-save click plans first (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G42 + neighbors | 100 passed / 7.92 s | backup plan + wrappers + command surface |
| `tui_click_requires_confirm(diagnose)` | True | shipped helper |
| `tui_click_requires_confirm(backup-save)` | True | shipped helper |
| `backup save --plan` | no SSH/HTTP, no files | shipped `_run_save` |
| Stock S19 capsule | not invented | evidence-gap remains |

## G41 TUI backup-nand click plans first (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G41 + neighbors | 96 passed / 7.88 s | backup nand plan + wrappers + command surface |
| `tui_click_requires_confirm(backup-nand)` | True | shipped helper |
| `_after_args` | ProofLadderConfirm, no direct | shipped MainScreen method |
| Fleet `_after_fleet_args` | not `_run_fleet_read` | shipped mixin |

## G40 TUI backup-nand plan mode (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G40 | 59 passed / 1.07 s | backup nand plan + wrappers |
| Neighbors | 131 passed / 2.22 s | + recover + doctor |
| `_BACKUP_NAND_SPEC.has_plan_mode` | True | shipped spec |
| `plan_only=True` detect/mtd | 0 / 0 | shipped `_run_backup_nand` + `_run_nand` |
| TUI plan contact | none / dry_run_ready | shipped helper |

## G39 recover/sanitize backup nand is --plan (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G39 + neighbors | 234 passed / 2.61 s | backup nand plan + recover + doctor + wizards + fingerprint |
| recover `_step_backup_nand_plan` | `dcent backup nand <ip> --plan` | shipped helper |
| `sanitize_next_command` bare backup | appends `--plan` | shipped helper |
| `backup nand --plan` | no `detect_firmware` / `list_mtd_partitions` | shipped `_run_nand` |

## G38 recover skips NAND backup plan after doctor refuse (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G38 + neighbors | 129 passed / 1.92 s | recover + doctor + persona wizards |
| After real `_step_doctor` refuse | `backup_nand_plan` SKIPPED | shipped `run_recover` |
| `dcent backup nand` in next-actions | absent | shipped orchestrator |
| Doctor WARN still plans backup | invoked | shipped `run_recover` |

## G37 Recovery credentials/SKIPPED write refuse + TUI sanitize (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G37 + neighbors | 127 passed / 2.21 s | doctor + persona wizards + recover |
| Credentials ERROR `doctor_refuses_writes` | True | shipped helper |
| Fingerprint SKIPPED (ESP) | True | shipped helper |
| Known board + unverifiable | False (stock still allowed) | shipped helper |
| TUI dirty `--yes` / `--confirm-bricked` | stripped | shipped RecoveryWizard + `sanitize_suggested_commands` |

## G36 doctor/recover sanitize write next-actions (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G36 + neighbors | 119 passed / 1.90 s | doctor + persona wizards + recover |
| `dcent clean` | `--plan` | shipped `sanitize_next_command` |
| leaked check-level clean | rewritten to `--plan` | shipped `_derive_suggested_commands` |
| recover wrapper | same helper | shipped `_plan_only_suggestion` |

## G35 doctor/recover plan-only next-actions (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G35 + neighbors | 117 passed / 2.00 s | doctor + persona wizards + recover |
| fw=0x86 `--confirm-bricked` | absent | shipped `_derive_suggested_commands` |
| stock `dcent unlock` | `--plan` | shipped helper |
| recover strip | `--confirm-bricked` removed | shipped `_plan_only_suggestion` |

## G34 unidentified fingerprint write admission (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G34 + neighbors | 115 passed / 1.94 s | doctor + persona wizards + recover |
| Fingerprint UNKNOWN `doctor_refuses_writes` | True | shipped helper |
| Known board + unverifiable | False (stock still allowed) | shipped helper |
| TUI install pick | refused | shipped RecoveryWizard |
| recover `_step_doctor` | FAIL | shipped function |

## G33 fingerprint ERROR write admission (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G33 + neighbors | 111 passed / 1.96 s | doctor + persona wizards + recover |
| Fingerprint ERROR `doctor_refuses_writes` | True | shipped helper |
| TUI install pick | refused | shipped RecoveryWizard |
| recover `_step_doctor` | FAIL | shipped function |

## G32 doctor ERROR write admission (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G32 + neighbors | 108 passed / 1.86 s | doctor + persona wizards + recover |
| ERROR report `doctor_exit_code` | 0 | shipped helper |
| Same report `doctor_refuses_writes` | True | shipped helper |
| TUI install pick | refused | shipped RecoveryWizard |

## G31 recover never suggests --yes (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused recover suite | 12 passed / 0.89 s | `test_recover_umbrella.py` |
| Supported install suggestion | `--plan --json`, no `--yes` | shipped `_step_install_plan` |
| Unlock suggestion | `--plan`, no `--yes` | shipped `_step_unlock_plan` + `run_recover` |

## G30 recover skip install after doctor FAIL (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused recover suite | 59 passed / 1.46 s | `test_recover_umbrella` + persona wizards |
| Doctor FAIL → install_plan | SKIPPED, `_step_install_plan` not called | shipped `run_recover` |
| Doctor WARN → install_plan | still planned | same |

## G29 Recovery doctor_exit_code (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G29 + neighbors | 116 passed / 3.35 s | persona wizards + recover umbrella + doctor |
| Blocker advance / install pick | refused | shipped RecoveryWizard |
| recover `_step_doctor` | FAIL on 2, WARN on 1 | shipped function |

## G28 Doctor fail-closed exit (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused Doctor suite | 38 passed / 6.10 s | `tests/test_doctor.py` |
| Unverifiable WARNING exit | 1 | shipped `doctor_exit_code` |
| Unique S9 proven exit | 0 | same |

## G27 Doctor UNVERIFIABLE mapping (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused Doctor suite | 35 passed / 2.30 s | `tests/test_doctor.py` |
| Blank-identity / missing artifacts / T21 | `WARNING`, not INFO/PASS | shipped `_check_verify_mining` |

## G26 blank-identity mining-proof (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Focused G26 + neighbors | 60 passed / 2.98 s | verifier + doctor blank-identity + verify_admission |
| Blank-identity green artifacts | `unverifiable` (was `proven`) | scratch `g26-blank.json` |

## G25 live verify-mining admission (desk, 2026-08-13)

No live miner. Observe hook injected.

| Metric | Value | How |
|---|---|---|
| Focused G25 + neighbors | 32 passed / 2.75 s | `test_verify_admission` + `test_verify_mining_toolspec` |
| Live T21 / leftover S21 | admission `blocked`, no SSH | scratch `g25-pytest.txt` |
| Live S9 | proceeds (`partial` mock) | same |

## G24 verify admission for refused T21 / leftover S21 (desk, 2026-08-13)

No live miner. No HTTP. Catalog URLs remain `null`.

| Metric | Value | How |
|---|---|---|
| Focused G24 + neighbors | 67 passed / 12.51 s | `test_verify_admission` + first_install + stock_s19 |
| Unique T21 / cv1835-s21 / s21-hydro verify | `blocked`, `mining_proof_allowed=false` | scratch `g24-verify.json` |
| Unique S9 / S19j Pro upgrade | `admitted` | same |
| S19k yield floor | `refused-s19k-s21-floor` | same |
| Catalog XIL1/XIL3 `url` | `null` / `unpublished` | same; SHA256SUMS has hashes only |

## G23 leftover first-install aliases (desk, 2026-08-13)

No live miner. In-process after import.

| Metric | Value | How |
|---|---|---|
| Focused G23 + Homer/readiness neighbors | 75 passed / 2.69 s | `test_stock_s19_first_install` + `test_first_install_readiness` + `test_install_ux` |
| Unstamped T21 / cv1835-s21 / s21-hydro / T19 execute | first_install refuse (not "requires a firmware package") | scratch `g23-aliases.json` |
| Stock `am2-s19` capsule | `[]` / `none` | same measurement; no XIL3 inherit |
| Unstamped S9 write-block | `null` (not pulled into this gate) | same measurement |

## G1 identity / capability profile (desk)

| Metric | Value | How |
|---|---|---|
| `import dcent_toolbox` | 0.055 s | `time.perf_counter` after process start |
| First `build_capability_profile` (cold catalog) | 307 ms | S9 model-only; pays `install_methods` / board catalog load |
| Subsequent profiles | 0.10–0.14 ms | S19j Pro ambiguous, S19j Pro+am2, S19k+amlogic, S21 ambiguous |
| `dcent install --simple --board am1-s9 --json` | 0.332 s | in-process CLI handler |
| Focused tests | 39 passed / 0.86 s | `test_device_capabilities` + `test_install_ux` |
| Neighbor regression | 198 passed / 39.55 s | identity, Homer, routes, detect, command surface, customer language |

No LAN scan timing this increment. Empty `/24` implied cost from code: `ceil(254/50)×1s ≈ 6s` of TCP connects before identify. Not measured on the wire.

## G5 artifact locator (desk, 2026-08-12)

Host: Windows, Python 3.12. Numbers from `time.perf_counter` in-process after `import dcent_toolbox`.

| Metric | Value | How |
|---|---|---|
| First `build_flash_readiness` index (cold) | 0.742 s | `artifact_locator._readiness_index()` — one-time route walk |
| Warm `locate_signed_artifact` (unique board) | 0.83 ms | mean of 60 calls (S9 / AM2 S19j Pro / S19k) after index cache |
| Ambiguous S19j Pro model-only locate | 0.33 ms | returns before readiness walk |
| Focused G5 tests | 13 passed in the artifact module; neighbor 84 then 26 after cache | `test_artifact_locator` + prepare + planner |

No package download timing. No live-miner timing. Cold index cost is flash-readiness, not network.

## G6 fetch plan (desk, 2026-08-12)

No HTTP was performed. Plan construction is in-process after the G5 index cache.

| Metric | Value | How |
|---|---|---|
| Focused G5+G6 suite | 95 passed / 2.31 s | artifact_fetch + locator + install_ux + prepare + planner + device_capabilities |
| `dcent artifact --board am1-s9 --json` fetch.url | `null` | CLI capture `g6-artifact-s9.json` |
| Invented GitHub release URL | `refused`, url kept `null` | `g6-artifact-s9-invented-url.json` |

## G7 wizard + ARP/UDP (desk, 2026-08-12)

No live miner contact. ARP parse is text-only in tests.

| Metric | Value | How |
|---|---|---|
| Focused G7 + scan/wizard/identity | 136 passed / 4.62 s | test_lan_discovery + wizard + scan + artifact + capabilities |
| `discover_without_cidr` fixture | 2 neighbours, `cidr_required=false` | Windows `arp -a` fixture (after skipping Interface:) |

## G8 (desk, 2026-08-12)

| Metric | Value | How |
|---|---|---|
| Focused G8 + neighbors | 82 passed / 3.25 s | lan_discovery + stock_s19 + wizard + artifact + prepare |
| Empty ARP dry-run range | `presence-probe:<local/24>` | `test_scan_dry_run_empty_arp_plans_presence_probe` |

## G22 unstamped S21 executor (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Unstamped S21 write-block | refused / sku=s21 | scratch `g22-unstamped-s21.json` |
| Unstamped S21 execute | success=false, first_install refuse | same |
| Unstamped S9 write-block | None | same |
| Focused G22 + neighbors | 65 passed / 3.18 s | stock_s19 + readiness + verify + unlock |

## G21 stock S19-class first-install lanes (desk, 2026-08-13)

No live miner.

| Metric | Value | How |
|---|---|---|
| Four in-process plans | 815 ms | scratch `g21-am2-s19.json` etc. |
| Unique `am2-s19` | evidence-gap / first-install / write-block | scratch `g21-am2-s19.json` |
| Unique S21 | refused / first-install / write-block | scratch `g21-s21.json` |
| Unique S19j Pro | refused / upgrade / no write-block | scratch `g21-s19j.json` |
| Focused G21 + neighbors | 95 passed / 3.85 s | stock_s19 + readiness + verify + unlock |

## G20 unlock rehearsal (desk, 2026-08-13)

No miner contact. Payload built in-process.

| Metric | Value | How |
|---|---|---|
| S9 pre-July rehearsal | 384 ms / 2592 bytes | scratch `g20-bench.txt` / `g20-s9-prejuly.json` |
| sha256 vs shipped builder | match | same capture |
| Focused G20 + neighbors | 108 passed / 3.53 s | unlock_rehearsal + prepare + readiness + wizard |

## G19 prepare rail selection (desk, 2026-08-13)

No live miner. No unlock execution.

| Metric | Value | How |
|---|---|---|
| Four in-process plans | 665 ms | scratch `g19-s9-prejuly.json` etc. |
| Focused G19 + neighbors | 128 passed / 2.99 s | prepare + readiness + sig_bypass + Homer |
| Pre-July S9 | `pre-july` / FLASHABLE | scratch `g19-s9-prejuly.json` |
| Aug 2019 S9 | `sd-card` / RAIL_SHIFT | scratch `g19-s9-aug.json` |

## G18 unstubbed inspect / plan-ready (desk, 2026-08-13)

No live miner. No HTTP. Real tar + local pin.

| Metric | Value | How |
|---|---|---|
| Unique S9 plan-ready | 883 ms | scratch `g18-bench.txt` / `g18-plan-ready.json` |
| Focused G18 + neighbors | 197 passed / 5.24 s | g18 readiness + artifact contract/fetch/locator + Homer |
| `ed25519_verified` | false | pin-hash only fixture |
| `write_allowed` | false | same capture |

## G17 first-install readiness (desk, 2026-08-13)

No live miner. No HTTP fetch.

| Metric | Value | How |
|---|---|---|
| Four in-process plans | 725 ms first batch (catalog cold) | scratch `g17-bench.txt` |
| Focused G17 + neighbors | 151 passed / 4.63 s | first_install_readiness + verify + Homer + artifact |
| S19j Pro model-only | `observe` / identity | scratch `g17-s19j-model-only.json` |
| Unique `am2-s19` | `blocked` / first_install | scratch `g17-am2-s19.json` |
| Unique S9, no package | `blocked` / artifact | scratch `g17-s9-no-pkg.json` |

## G16 detector identity (desk, 2026-08-13)

No live miner. In-process after import.

| Metric | Value | How |
|---|---|---|
| First `_sync_platform_basics` (S9) | 34.0 ms | scratch `g16-bench.txt` (pays capability/catalog) |
| Focused G16 + neighbors | 235 passed / 11.68 s | platform_identity_sync + detector + capabilities + detect + S19k honesty |
| S19j Pro detect row | `board_target=""`, `board_family=""` | scratch `g16-detect-s19jpro.json` |
| S9 detect row | `am1-s9` / `am1` | scratch `g16-detect-s9.json` |
| Poisoned S19k target | dropped, not `amlogic-s19k` | scratch `g16-poison-s19k.json` |

## G15 map/matrix + Homer S19 refuse (desk, 2026-08-13)

No live LAN.

| Metric | Value | How |
|---|---|---|
| Focused G15 + neighbors | 74 passed / 3.62 s | stock_s19 + install_ux + neighbour_first_defaults + live_data_source |
| Empty map `--scan` | `""` not `192.168.1.0/24` | `_build_fleet_map_data_source` |
| Homer am2-s19 + XIL3 name | blocked; filename not shown | `test_homer_am2_s19_ignores_poisoned_pro_filename` |

## G14 leftover /24 defaults (desk, 2026-08-13)

No live LAN.

| Metric | Value | How |
|---|---|---|
| Focused G14 + neighbors | 96 passed / 3.66 s | neighbour_first_defaults + fleet_discovery + serve_daemon + tool_bridge |
| leaderboard/bot/serve default | neighbour-first (`""`) | shipped argparse parsers |
| `_default_scan("")` | `neighbour_first_identify`, not `scan_network` | patched identify capture |

## G13 fleet neighbour-first (desk, 2026-08-13)

No live LAN. ARP/presence injected.

| Metric | Value | How |
|---|---|---|
| Focused G13 + neighbors | 98 passed / 3.51 s | fleet_discovery + persona wizards + fleet status/update + lan_discovery |
| Default `fleet status` range | empty / neighbour-first | `run_status_default` + mocked `discover_fleet` |
| Injected presence | 1 IP probed, not /24 | `test_discover_fleet_probes_only_presence_responders` |

## G12 Verify admission (desk, 2026-08-13)

No live miner. No SSH on blocked `--from-facts`.

| Metric | Value | How |
|---|---|---|
| Focused G12 + neighbors | 80 passed / 2.83 s | verify_admission + verifier_mining_proof + install_wizard |
| `install --simple --board am2-s19` verify | `blocked` | scratch `g12-simple-am2-s19-verify.json` |
| `install --simple --board am1-s9` verify | `admitted` | scratch `g12-simple-s9-verify.json` |
| Unique S19k yield floor | `None` / `refused-s19k-s21-floor` | scratch `g12-s19k-admission.json` |

## G11 stock S19 first-install intelligence (desk, 2026-08-13)

No live miner. In-process after import.

| Metric | Value | How |
|---|---|---|
| Focused G11 + neighbors | 91 passed / 3.91 s | stock_s19 + artifact_locator + install_ux + device_capabilities |
| `install --simple --board am2-s19` first_install | `evidence-gap`, `sku_class=base-s19`, packages `[]` | scratch `g11-simple-am2-s19.json` |
| `install --simple --board am2-s19pro` | `refused`, `stock_route_id=stock-am2-s19pro-evidence-gap`, `execution_allowed=false` | scratch `g11-simple-am2-s19pro.json` |
| S9 first_install | `unsupported` | scratch `g11-simple-s9.json` |

## G10 packaging readiness (desk, 2026-08-13)

No PyInstaller build. No HTTP. Numbers from `time.perf_counter` after `import dcent_toolbox`.

| Metric | Value | How |
|---|---|---|
| First `assess_packaging_readiness` | 7.288 ms | scratch `g10-assess-ms.txt` |
| Warm mean of 20 | 5.735 ms | scratch `g10-assess-warm-ms.txt` |
| Focused G10 + neighbors | 110 passed / 2.88 s | packaging_readiness + pyinstaller_spec + artifact + install_ux + help + two publication-help tests |
| `dcent package readiness --json` status | `unpublished` | scratch `g10-package-readiness.json` |
| Invented toolbox download URL | `refused`, `published_url=null` | scratch `g10-package-readiness-invented-url.json` |

## Not yet measured

cold GUI start · idle RAM · active-scan RAM · 100-miner / 1000-miner discover · TUI frame time · package size · install preparation time
