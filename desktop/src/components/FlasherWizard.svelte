<script lang="ts">
  // SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
  // SPDX-License-Identifier: GPL-3.0-only
  //
  // DCENT_OS Sovereign Flasher — 4-Step Guided Provisioning Wizard.
  // Beats Torii v0.1.4 & DirtyOS 0.1-RC4 across all target archetypes:
  //   1) Multi-Transport Auto-Discover (Antminer LAN SSH/SD, Bitaxe/NerdQAxe++ USB JTAG,
  //      Avalon Nano 3S K230 USB/OTA) with `--print-plan` dry-run preview
  //   2) Custody Gate (Mandatory NAND/NVS Backup + Ed25519/SHA-256 Verify + A5 Risk Ack)
  //   3) Live Flash + Phosphor-Green Wire Console (bundled sidecar discovery + live logs)
  //   4) Post-Flash Telemetry & First-Share Proof (live status poll until online & hashing)

  import { invoke } from '@tauri-apps/api/core';
  import { listen, type UnlistenFn } from '@tauri-apps/api/event';
  import { onDestroy, onMount } from 'svelte';

  export type TransportKind = 'lan' | 'usb' | 'k230';

  type SidecarStatus = {
    binary_path: string;
    source: string;
    bundled: boolean;
    available: boolean;
    detail: string;
  };

  type DiscoveredTarget = {
    id: string;
    transport: TransportKind;
    address: string;
    model: string;
    board_target: string;
    asic: string;
    firmware: string;
    route_hint: string;
    descriptor_source?: string;
    uart_peek_confidence?: string;
    vid_pid?: string | null;
    cable_label?: string | null;
    manufacturer?: string | null;
    product?: string | null;
    serial_number?: string | null;
    is_usb_uart_bridge?: boolean | null;
    is_dcentral_cable?: boolean | null;
    k230_model?: string | null;
  };

  type DiscoverResult = {
    transport: string;
    targets: DiscoveredTarget[];
    raw_log: string;
  };

  type PlanResult = {
    ok: boolean;
    target: string;
    transport: string;
    dry_run_only: boolean;
    risk_warning: string | null;
    channel_label: string;
    ds4432u_scope?: string | null;
    plan_text: string;
    raw_json: unknown;
  };

  type BackupResult = {
    ok: boolean;
    backup_path: string;
    backup_sha256: string;
    restore_verified: boolean;
    redacted_password_warning: boolean;
    detail: string;
  };

  type VerifyResult = {
    ok: boolean;
    verified: boolean;
    sha256: string;
    ed25519_status: string;
    signer_fingerprint: string;
    board_match: string;
    detail: string;
  };

  type FlashResult = {
    ok: boolean;
    exit_code: number;
    stage: string;
    wire_log: string[];
    detail: string;
  };

  type TelemetrySnapshot = {
    online: boolean;
    hashing: boolean;
    first_share_accepted: boolean;
    version: string;
    slot: string;
    hashrate_ths: number | null;
    power_w: number | null;
    max_temp_c: number | null;
    accepted_shares: number;
    posture: string;
    raw_json: unknown;
  };

  type WireEventPayload = {
    stream: 'stdout' | 'stderr' | 'meta';
    line: string;
  };

  let { sidecar = null }: { sidecar?: SidecarStatus | null } = $props();

  let step = $state<1 | 2 | 3 | 4>(1);

  // Step 1: Multi-Transport Auto-Discover + --print-plan
  let activeTransport = $state<TransportKind>('lan');
  let cidr = $state('192.168.1.0/24');
  let firmwarePath = $state('');
  let manualAddress = $state('');
  let k230Model = $state<'nano3' | 'nano3s' | 'avalonq' | ''>('');
  let k230ReleaseManifest = $state('');
  let k230ReleaseSignature = $state('');
  let k230RollbackArtifact = $state('');
  let k230BackupManifest = $state('');
  let k230FullBackupReceipt = $state('');
  let postFlashHost = $state('');
  let discovering = $state(false);
  let discoverError = $state<string | null>(null);
  let targets = $state<DiscoveredTarget[]>([]);
  let selectedTarget = $state<DiscoveredTarget | null>(null);

  let planning = $state(false);
  let planError = $state<string | null>(null);
  let planResult = $state<PlanResult | null>(null);

  // Step 2: Custody Gate (Backup + Verify + A5 Risk Ack)
  let backupDir = $state('./dcent-custody-backups');
  let backingUp = $state(false);
  let backupError = $state<string | null>(null);
  let backupResult = $state<BackupResult | null>(null);

  let verifying = $state(false);
  let verifyError = $state<string | null>(null);
  let verifyResult = $state<VerifyResult | null>(null);

  let acceptRisk = $state(false);
  let acceptDs4432uRisk = $state(false);
  let ds4432uScope = $state('');
  let assumeOrigin = $state('');
  let postInstallPosture = $state<'mining' | 'idle'>('mining');
  let preserveBidirectionalConfig = $state(true);
  let typedAck = $state('');

  // Step 3: Live Flash + Wire Console
  let flashing = $state(false);
  let flashError = $state<string | null>(null);
  let flashResult = $state<FlashResult | null>(null);
  let wireLogs = $state<WireEventPayload[]>([]);
  let flashStage = $state<'idle' | 'backup' | 'verify' | 'write' | 'readback' | 'reboot' | 'done' | 'failed'>('idle');

  // Step 4: Post-Flash Telemetry & First-Share Proof
  let watching = $state(false);
  let watchError = $state<string | null>(null);
  let pollCount = $state(0);
  let telemetry = $state<TelemetrySnapshot | null>(null);
  let pollTimer: ReturnType<typeof setInterval> | null = null;
  let unlistenWire: UnlistenFn | null = null;

  const effectiveAddress = $derived(selectedTarget?.address || manualAddress.trim());
  const custodyGateUnlocked = $derived(
    Boolean(
      effectiveAddress &&
        firmwarePath.trim() &&
        backupResult?.ok &&
        verifyResult?.verified &&
        acceptRisk &&
        typedAck.trim().toUpperCase() === 'I ACCEPT'
    )
  );

  onMount(async () => {
    try {
      unlistenWire = await listen<WireEventPayload>('flash-wire-log', (event) => {
        wireLogs = [...wireLogs.slice(-499), event.payload];
        const lower = event.payload.line.toLowerCase();
        if (lower.includes('readback') || lower.includes('verify')) {
          flashStage = 'readback';
        } else if (lower.includes('reboot') || lower.includes('reset')) {
          flashStage = 'reboot';
        } else if (lower.includes('write') || lower.includes('flash') || lower.includes('upload')) {
          flashStage = 'write';
        }
      });
    } catch {
      // Running in browser preview without Tauri IPC bridge.
    }
  });

  onDestroy(() => {
    stopWatch();
    if (unlistenWire) {
      unlistenWire();
    }
  });

  async function runDiscover(transport: TransportKind) {
    activeTransport = transport;
    discovering = true;
    discoverError = null;
    try {
      const res = (await invoke('dcent_discover', {
        transport,
        cidr: transport === 'lan' ? cidr.trim() : null,
      })) as DiscoverResult;
      targets = res.targets;
      if (res.targets.length > 0 && !selectedTarget) {
        selectedTarget = res.targets[0];
        if (
          transport === 'k230' &&
          (res.targets[0].k230_model === 'nano3' ||
            res.targets[0].k230_model === 'nano3s' ||
            res.targets[0].k230_model === 'avalonq')
        ) {
          k230Model = res.targets[0].k230_model;
        }
      }
    } catch (err) {
      discoverError = String(err);
    } finally {
      discovering = false;
    }
  }

  async function runPrintPlan() {
    if (!effectiveAddress) {
      planError = 'Select a discovered target or enter an IP / serial port first.';
      return;
    }
    if (activeTransport === 'k230' && !k230Model) {
      planError = 'Select the exact K230 Avalon model (nano3 / nano3s / avalonq) before running dry-run plan.';
      return;
    }
    planning = true;
    planError = null;
    planResult = null;
    try {
      planResult = (await invoke('dcent_plan', {
        req: {
          target: effectiveAddress,
          transport: activeTransport,
          firmware_path: firmwarePath.trim() || null,
          assume_origin: assumeOrigin.trim() || null,
          post_install_posture: postInstallPosture,
          preserve_config: preserveBidirectionalConfig,
          k230_model: activeTransport === 'k230' ? k230Model || null : null,
          k230_release_manifest: activeTransport === 'k230' ? k230ReleaseManifest.trim() || null : null,
          k230_release_signature: activeTransport === 'k230' ? k230ReleaseSignature.trim() || null : null,
          k230_rollback_artifact: activeTransport === 'k230' ? k230RollbackArtifact.trim() || null : null,
        },
      })) as PlanResult;
      if (planResult.ds4432u_scope) {
        ds4432uScope = planResult.ds4432u_scope;
      }
    } catch (err) {
      planError = String(err);
    } finally {
      planning = false;
    }
  }

  async function runCustodyBackup() {
    if (!effectiveAddress) {
      backupError = 'Target address is required before taking a custody backup.';
      return;
    }
    if (activeTransport === 'k230' && !k230Model) {
      backupError = 'Select the exact K230 Avalon model (nano3 / nano3s / avalonq) before running K230 fingerprint.';
      return;
    }
    backingUp = true;
    backupError = null;
    try {
      backupResult = (await invoke('dcent_backup', {
        req: {
          target: effectiveAddress,
          transport: activeTransport,
          output_dir: backupDir.trim() || './dcent-custody-backups',
          preserve_config: preserveBidirectionalConfig,
          k230_model: activeTransport === 'k230' ? k230Model || null : null,
        },
      })) as BackupResult;
    } catch (err) {
      backupError = String(err);
    } finally {
      backingUp = false;
    }
  }

  async function runCryptoVerify() {
    if (!firmwarePath.trim()) {
      verifyError = 'Provide a local DCENT_OS firmware artifact path to verify SHA-256 & Ed25519 signature.';
      return;
    }
    if (activeTransport === 'k230' && !k230Model) {
      verifyError = 'Select the exact K230 Avalon model (nano3 / nano3s / avalonq) before verifying K230 release bundle.';
      return;
    }
    verifying = true;
    verifyError = null;
    try {
      verifyResult = (await invoke('dcent_verify', {
        req: {
          firmware_path: firmwarePath.trim(),
          board_target: selectedTarget?.board_target || null,
          transport: activeTransport,
          k230_model: activeTransport === 'k230' ? k230Model || null : null,
          k230_release_manifest: activeTransport === 'k230' ? k230ReleaseManifest.trim() || null : null,
          k230_release_signature: activeTransport === 'k230' ? k230ReleaseSignature.trim() || null : null,
          k230_rollback_artifact: activeTransport === 'k230' ? k230RollbackArtifact.trim() || null : null,
        },
      })) as VerifyResult;
    } catch (err) {
      verifyError = String(err);
    } finally {
      verifying = false;
    }
  }

  async function runLiveFlash() {
    if (!custodyGateUnlocked) {
      flashError = 'Custody Gate locked: complete Backup, Ed25519 Verify, and explicit A5 risk ack first.';
      return;
    }
    if (activeTransport === 'k230' && !k230Model) {
      flashError = 'Select the exact K230 Avalon model (nano3 / nano3s / avalonq) before flashing.';
      return;
    }
    step = 3;
    flashing = true;
    flashError = null;
    flashResult = null;
    wireLogs = [
      {
        stream: 'meta',
        line: `[CUSTODY] target=${effectiveAddress} transport=${activeTransport} posture=${postInstallPosture} sha256=${verifyResult?.sha256 ?? 'unverified'}`,
      },
    ];
    flashStage = 'write';
    try {
      const res = (await invoke('dcent_flash', {
        req: {
          target: effectiveAddress,
          transport: activeTransport,
          firmware_path: firmwarePath.trim(),
          backup_dir: backupResult?.backup_path || backupDir.trim(),
          accept_risk: acceptRisk,
          accept_ds4432u_risk: acceptDs4432uRisk,
          ds4432u_scope: acceptDs4432uRisk ? ds4432uScope.trim() || null : null,
          assume_origin: assumeOrigin.trim() || null,
          post_install_posture: postInstallPosture,
          preserve_config: preserveBidirectionalConfig,
          board_target: selectedTarget?.board_target || null,
          k230_model: activeTransport === 'k230' ? k230Model || null : null,
          k230_release_manifest: activeTransport === 'k230' ? k230ReleaseManifest.trim() || null : null,
          k230_release_signature: activeTransport === 'k230' ? k230ReleaseSignature.trim() || null : null,
          k230_rollback_artifact: activeTransport === 'k230' ? k230RollbackArtifact.trim() || null : null,
          backup_manifest: activeTransport === 'k230' ? k230BackupManifest.trim() || null : null,
          full_backup_receipt: activeTransport === 'k230' ? k230FullBackupReceipt.trim() || null : null,
        },
      })) as FlashResult;
      flashResult = res;
      if (res.wire_log.length > 0 && wireLogs.length <= 1) {
        wireLogs = [
          ...wireLogs,
          ...res.wire_log.map((line) => ({ stream: 'stdout' as const, line })),
        ];
      }
      flashStage = res.ok ? 'done' : 'failed';
      if (!res.ok) {
        flashError = res.detail || `Flash exited with status ${res.exit_code}`;
      }
    } catch (err) {
      flashStage = 'failed';
      flashError = String(err);
      wireLogs = [...wireLogs, { stream: 'stderr', line: `[ERROR] ${String(err)}` }];
    } finally {
      flashing = false;
    }
  }

  async function pollTelemetryOnce() {
    if (!effectiveAddress) return;
    watchError = null;
    pollCount += 1;
    try {
      const snap = (await invoke('dcent_telemetry_watch', {
        target: effectiveAddress,
        transport: activeTransport,
        postFlashHost: postFlashHost.trim() || null,
        k230Model: activeTransport === 'k230' ? k230Model || null : null,
      })) as TelemetrySnapshot;
      telemetry = snap;
      if (snap.online && (snap.first_share_accepted || (postInstallPosture === 'idle' && snap.posture === 'idle'))) {
        stopWatch();
      }
    } catch (err) {
      watchError = String(err);
    }
  }

  function startWatch() {
    stopWatch();
    step = 4;
    watching = true;
    pollCount = 0;
    void pollTelemetryOnce();
    pollTimer = setInterval(() => {
      void pollTelemetryOnce();
    }, 4000);
  }

  function stopWatch() {
    watching = false;
    if (pollTimer !== null) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  function prettyJson(v: unknown): string {
    try {
      return JSON.stringify(v, null, 2);
    } catch {
      return String(v);
    }
  }
</script>

<div class="wizard-root">
  <!-- 4-Step Tactical Progress Spine -->
  <nav class="step-spine" aria-label="Sovereign Flasher Steps">
    <button
      class="step-node"
      class:active={step === 1}
      class:done={step > 1}
      onclick={() => (step = 1)}
    >
      <span class="step-num">01</span>
      <span class="step-label">AUTO-DISCOVER & PLAN</span>
    </button>
    <button
      class="step-node"
      class:active={step === 2}
      class:done={step > 2}
      onclick={() => (step = 2)}
    >
      <span class="step-num">02</span>
      <span class="step-label">CUSTODY GATE</span>
    </button>
    <button
      class="step-node"
      class:active={step === 3}
      class:done={step > 3}
      onclick={() => (step = 3)}
    >
      <span class="step-num">03</span>
      <span class="step-label">LIVE FLASH & WIRE</span>
    </button>
    <button
      class="step-node"
      class:active={step === 4}
      onclick={() => (step = 4)}
    >
      <span class="step-num">04</span>
      <span class="step-label">FIRST-SHARE PROOF</span>
    </button>
  </nav>

  {#if sidecar && !sidecar.available}
    <div class="alert-banner danger">
      <strong>SIDECAR FALLBACK NOTICE:</strong> {sidecar.detail}
    </div>
  {/if}

  <!-- STEP 1: MULTI-TRANSPORT AUTO-DISCOVER + --PRINT-PLAN -->
  {#if step === 1}
    <section class="panel">
      <div class="panel-head">
        <div>
          <p class="kicker">STEP 01 // MULTI-TRANSPORT AUTO-DISCOVER</p>
          <h2 class="panel-title">Select Mining Hardware &amp; Preview Dry-Run Plan</h2>
        </div>
        <div class="transport-bar">
          <button
            class:btn-primary={activeTransport === 'lan'}
            onclick={() => runDiscover('lan')}
            disabled={discovering}
          >
            ANTMINER LAN (SSH/SD)
          </button>
          <button
            class:btn-primary={activeTransport === 'usb'}
            onclick={() => runDiscover('usb')}
            disabled={discovering}
          >
            BITAXE / NERDQAXE++ (USB JTAG + 3s PEEK)
          </button>
          <button
            class:btn-primary={activeTransport === 'k230'}
            onclick={() => runDiscover('k230')}
            disabled={discovering}
          >
            AVALON K230 (NANO 3 / 3S / Q USB)
          </button>
        </div>
      </div>

      <div class="control-row">
        {#if activeTransport === 'lan'}
          <label class="field-group">
            <span class="kicker">CIDR Subnet</span>
            <input type="text" bind:value={cidr} placeholder="192.168.1.0/24" />
          </label>
        {/if}
        {#if activeTransport === 'k230'}
          <label class="field-group">
            <span class="kicker">Avalon K230 Model (29F1:0230 shared)</span>
            <select bind:value={k230Model}>
              <option value="">-- Select or fingerprint --</option>
              <option value="nano3">Avalon Nano 3 (128 MiB SPI-NAND)</option>
              <option value="nano3s">Avalon Nano 3S (256 MiB SPI-NAND)</option>
              <option value="avalonq">Avalon Q (512 MiB SPI-NAND — fail-closed)</option>
            </select>
          </label>
        {/if}
        <label class="field-group grow">
          <span class="kicker">Target IP / Serial Port (auto-filled or manual)</span>
          <input
            type="text"
            bind:value={manualAddress}
            placeholder={selectedTarget ? selectedTarget.address : '192.168.1.50 or /dev/ttyACM0 or COM5'}
          />
        </label>
        <label class="field-group grow">
          <span class="kicker">Signed Release Artifact (.tar.gz / .bin / .kdimg.gz / .aup)</span>
          <input
            type="text"
            bind:value={firmwarePath}
            placeholder={activeTransport === 'usb' ? '/path/to/dcentaxe-factory.bin' : activeTransport === 'k230' ? '/path/to/dcent-nano3s.kdimg.gz' : '/path/to/dcent-os-0.11.0-am1-s9-sysupgrade.tar.gz'}
          />
        </label>
      </div>

      {#if activeTransport === 'k230'}
        <div class="control-row">
          <label class="field-group grow">
            <span class="kicker">K230 Release Manifest (.release.json)</span>
            <input type="text" bind:value={k230ReleaseManifest} placeholder="Optional override (defaults to <firmware>.release.json)" />
          </label>
          <label class="field-group grow">
            <span class="kicker">K230 Detached Signature (.sig)</span>
            <input type="text" bind:value={k230ReleaseSignature} placeholder="Optional override (defaults to <manifest>.sig)" />
          </label>
          <label class="field-group grow">
            <span class="kicker">K230 Rollback Artifact (.kdimg)</span>
            <input type="text" bind:value={k230RollbackArtifact} placeholder="Optional override (defaults to manifest sibling)" />
          </label>
        </div>
      {/if}

      <div class="action-row">
        <button class="btn-primary" onclick={() => runDiscover(activeTransport)} disabled={discovering}>
          {discovering ? 'DISCOVERING…' : `DISCOVER (${activeTransport.toUpperCase()})`}
        </button>
        <button onclick={runPrintPlan} disabled={planning || !effectiveAddress}>
          {planning ? 'COMPUTING PLAN…' : 'RUN --PRINT-PLAN (DRY-RUN)'}
        </button>
        <button
          class="btn-primary push-right"
          onclick={() => (step = 2)}
          disabled={!effectiveAddress}
        >
          PROCEED TO CUSTODY GATE -&gt;
        </button>
      </div>

      {#if discoverError}
        <div class="alert-banner danger">{discoverError}</div>
      {/if}

      {#if targets.length > 0}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>TRANSPORT</th>
                <th>ADDRESS</th>
                <th>MODEL / BOARD</th>
                <th>ASIC</th>
                <th>FIRMWARE</th>
                <th>ROUTE HINT</th>
              </tr>
            </thead>
            <tbody>
              {#each targets as t}
                <tr
                  class:selected={selectedTarget?.id === t.id}
                  onclick={() => {
                    selectedTarget = t;
                    manualAddress = t.address;
                    if (
                      t.transport === 'k230' &&
                      (t.k230_model === 'nano3' || t.k230_model === 'nano3s' || t.k230_model === 'avalonq')
                    ) {
                      k230Model = t.k230_model;
                    }
                  }}
                >
                  <td><span class="chamfer-badge amber">{t.transport}</span></td>
                  <td><code>{t.address}</code></td>
                  <td>{t.model || t.board_target}</td>
                  <td>{t.asic || '—'}</td>
                  <td>{t.firmware || 'unknown'}</td>
                  <td>{t.route_hint || 'auto'}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {:else if !discovering}
        <p class="empty-hint mono">
          No devices discovered yet. Pick a transport above to scan LAN miners, enrich USB COM descriptors + 3s read-only UART console peek, or probe K230 MaskROM.
        </p>
      {/if}

      {#if planError}
        <div class="alert-banner danger">{planError}</div>
      {/if}

      {#if planResult}
        <div class="panel panel-cyan" style="margin-top: 12px;">
          <div class="panel-head">
            <div>
              <p class="kicker">PRE-FLIGHT --PRINT-PLAN OUTPUT (ZERO DEVICE WRITES)</p>
              <strong>Target: <code>{planResult.target}</code> · Channel: <code>{planResult.channel_label}</code></strong>
            </div>
            <span class="chamfer-badge {planResult.ok ? 'verified' : 'amber'}">
              {planResult.ok ? 'DRY-RUN READY' : 'REVIEW REQUIRED'}
            </span>
          </div>
          {#if planResult.risk_warning}
            <div class="alert-banner" style="margin: 8px 0;">{planResult.risk_warning}</div>
          {/if}
          <pre class="code-box">{planResult.plan_text || prettyJson(planResult.raw_json)}</pre>
        </div>
      {/if}
    </section>

  <!-- STEP 2: CUSTODY GATE (BACKUP + ED25519 VERIFY + A5 RISK ACK) -->
  {:else if step === 2}
    <section class="grid-2">
      <div class="panel">
        <p class="kicker">STEP 02A // MANDATORY CUSTODY BACKUP</p>
        <h2 class="panel-title">NAND / NVS / Pool &amp; Network Preservation</h2>
        <p class="desc">
          Before writing a single block, capture a verifiable backup of stock NAND / EEPROM / NVS
          along with bidirectional pool &amp; network configuration.
        </p>

        <div class="control-row">
          <label class="field-group grow">
            <span class="kicker">Local Custody Backup Directory</span>
            <input type="text" bind:value={backupDir} />
          </label>
        </div>

        {#if activeTransport === 'k230'}
          <div class="control-row">
            <label class="field-group grow">
              <span class="kicker">Nano 3S Config Backup Manifest JSON (--backup-manifest)</span>
              <input type="text" bind:value={k230BackupManifest} placeholder="/path/to/nano3s-backup-manifest.json" />
            </label>
            <label class="field-group grow">
              <span class="kicker">Full NAND Backup Receipt JSON (--full-backup-receipt)</span>
              <input type="text" bind:value={k230FullBackupReceipt} placeholder="/path/to/nano3s-full-backup-receipt.json" />
            </label>
          </div>
        {/if}

        <label class="check-row">
          <input type="checkbox" bind:checked={preserveBidirectionalConfig} />
          <span>Preserve bidirectional pool &amp; network settings (warn on redacted passwords)</span>
        </label>

        <div class="action-row">
          <button class="btn-primary" onclick={runCustodyBackup} disabled={backingUp || !effectiveAddress}>
            {backingUp ? 'CAPTURING BACKUP…' : 'TAKE CUSTODY BACKUP'}
          </button>
          {#if backupResult?.ok}
            <span class="chamfer-badge verified">BACKUP VERIFIED</span>
          {/if}
        </div>

        {#if backupError}
          <div class="alert-banner danger">{backupError}</div>
        {/if}

        {#if backupResult}
          <div class="alert-banner {backupResult.ok ? 'success' : 'danger'}" style="margin-top: 8px;">
            <div><strong>Path:</strong> <code>{backupResult.backup_path}</code></div>
            <div><strong>SHA-256:</strong> <code>{backupResult.backup_sha256 || 'recorded'}</code></div>
            <div><strong>Restore-Verified:</strong> {backupResult.restore_verified ? 'YES' : 'BACKUP CAPTURED'}</div>
            <div>{backupResult.detail}</div>
          </div>
          {#if backupResult.redacted_password_warning}
            <div class="alert-banner" style="margin-top: 8px;">
              <strong>REDACTED PASSWORD WARNING:</strong> Source config contains redacted pool/Wi-Fi password markers. Supply real credentials before mining.
            </div>
          {/if}
        {/if}
      </div>

      <div class="panel panel-green">
        <p class="kicker">STEP 02B // CRYPTOGRAPHIC VERIFY-BEFORE-WRITE GATE</p>
        <h2 class="panel-title">Ed25519 Signature &amp; SHA-256 Proof</h2>
        <p class="desc">
          Verifies local payload SHA-256 digest, Ed25519 release signature, and target board identity
          before unlocking any flash rail.
        </p>

        <div class="control-row">
          <label class="field-group grow">
            <span class="kicker">Artifact Path</span>
            <input type="text" bind:value={firmwarePath} placeholder="/path/to/signed-capsule.tar.gz" />
          </label>
        </div>

        <div class="action-row">
          <button class="btn-verified" onclick={runCryptoVerify} disabled={verifying || !firmwarePath.trim()}>
            {verifying ? 'VERIFYING ED25519 + SHA-256…' : 'VERIFY SIGNATURE & DIGEST'}
          </button>
          {#if verifyResult}
            <span class="chamfer-badge {verifyResult.verified ? 'verified' : 'refused'}">
              {verifyResult.verified ? 'ED25519 VERIFIED' : 'REFUSED'}
            </span>
          {/if}
        </div>

        {#if verifyError}
          <div class="alert-banner danger">{verifyError}</div>
        {/if}

        {#if verifyResult}
          <pre class="code-box" style="margin-top: 8px;">{`STATUS:      ${verifyResult.ed25519_status}
SHA-256:     ${verifyResult.sha256}
SIGNER KEY:  ${verifyResult.signer_fingerprint}
BOARD MATCH: ${verifyResult.board_match}
DETAIL:      ${verifyResult.detail}`}</pre>
        {/if}
      </div>
    </section>

    <section class="panel" style="margin-top: 12px;">
      <p class="kicker">STEP 02C // AMENDMENT A5 DISCLOSURE &amp; EXPLICIT RISK ACKNOWLEDGEMENT</p>
      <p class="desc">
        DCENT_OS channels (Beta / Experimental / Lab Preview) are honest disclosure labels, never
        arbitrary install blocks. Review the route, confirm origin/hardware flags if applicable,
        and explicitly acknowledge before flashing.
      </p>

      <div class="control-row">
        <label class="field-group">
          <span class="kicker">Post-Install Posture (A7 Default = Mining)</span>
          <select bind:value={postInstallPosture}>
            <option value="mining">mining (A7 default — hash once pool set)</option>
            <option value="idle">idle (staged commissioning — wait for operator start)</option>
          </select>
        </label>
        <label class="field-group">
          <span class="kicker">Optional --assume-origin (W1-D34)</span>
          <input type="text" bind:value={assumeOrigin} placeholder="e.g. stock (leave blank if DCENT OTA)" />
        </label>
        <label class="field-group">
          <span class="kicker">Type "I ACCEPT" to arm flasher</span>
          <input type="text" bind:value={typedAck} placeholder="I ACCEPT" />
        </label>
      </div>

      <label class="check-row">
        <input type="checkbox" bind:checked={acceptRisk} />
        <span><code>--accept-risk</code> — I have reviewed the channel evidence class, backup receipt, and recovery path.</span>
      </label>

      {#if activeTransport === 'usb' || activeTransport === 'lan'}
        <label class="check-row">
          <input type="checkbox" bind:checked={acceptDs4432uRisk} />
          <span><code>--accept-ds4432u-risk</code> — Required ONLY for DS4432U ESP revisions (Max 2.2/102, Ultra 0.11/201–205, Supra 400/401, NerdAxe 4004).</span>
        </label>
        {#if acceptDs4432uRisk}
          <div class="control-row">
            <label class="field-group grow">
              <span class="kicker">Exact DS4432U Scope Token (from pre-flight plan)</span>
              <input
                type="text"
                bind:value={ds4432uScope}
                placeholder="ds-install-v2@<device>@<family>@<rev>@<route>@<sha256>"
              />
            </label>
          </div>
        {/if}
      {/if}

      <div class="action-row">
        <button onclick={() => (step = 1)}>&lt;- BACK TO DISCOVER</button>
        <button
          class="btn-primary push-right"
          onclick={runLiveFlash}
          disabled={!custodyGateUnlocked || flashing}
        >
          {custodyGateUnlocked ? 'EXECUTE SOVEREIGN FLASH ->' : 'CUSTODY GATE LOCKED (COMPLETE BACKUP + VERIFY + ACK)'}
        </button>
      </div>
    </section>

  <!-- STEP 3: LIVE FLASH + WIRE CONSOLE -->
  {:else if step === 3}
    <section class="panel panel-green">
      <div class="panel-head">
        <div>
          <p class="kicker">STEP 03 // LIVE FLASH &amp; WIRE CONSOLE</p>
          <h2 class="panel-title">
            Flashing <code>{effectiveAddress || '(none)'}</code> via <code>{activeTransport.toUpperCase()}</code>
          </h2>
        </div>
        <span
          class="chamfer-badge {flashStage === 'done'
            ? 'verified'
            : flashStage === 'failed'
              ? 'refused'
              : 'amber'}"
        >
          STAGE: {flashStage.toUpperCase()}
        </span>
      </div>

      <div class="stage-rail">
        {#each ['backup', 'verify', 'write', 'readback', 'reboot'] as s}
          <div
            class="stage-pill"
            class:active={flashStage === s}
            class:done={flashStage === 'done' ||
              ['backup', 'verify'].includes(s)}
          >
            {s.toUpperCase()}
          </div>
        {/each}
      </div>

      {#if flashError}
        <div class="alert-banner danger" style="margin: 10px 0;">{flashError}</div>
      {/if}

      <pre class="wire-console" aria-live="polite">{#if wireLogs.length === 0}[WIRE] Ready. Complete Step 2 Custody Gate and launch flash to stream live serial / SSH / HTTP-1.1 OTA wire logs.{:else}{#each wireLogs as entry}<span class:err-line={entry.stream === 'stderr'} class:warn-line={entry.stream === 'meta'}>{entry.line}
</span>{/each}{/if}</pre>

      <div class="action-row" style="margin-top: 12px;">
        <button onclick={() => (step = 2)} disabled={flashing}>&lt;- CUSTODY GATE</button>
        <button onclick={() => (wireLogs = [])} disabled={flashing}>CLEAR CONSOLE</button>
        <button class="btn-primary push-right" onclick={startWatch} disabled={flashing}>
          WATCH POST-FLASH TELEMETRY &amp; FIRST-SHARE PROOF -&gt;
        </button>
      </div>
    </section>

  <!-- STEP 4: POST-FLASH TELEMETRY & FIRST-SHARE PROOF -->
  {:else}
    <section class="panel panel-green">
      <div class="panel-head">
        <div>
          <p class="kicker">STEP 04 // POST-FLASH TELEMETRY &amp; FIRST-SHARE PROOF</p>
          <h2 class="panel-title">Live Miner Bring-Up Watcher — <code>{effectiveAddress || 'unselected'}</code></h2>
        </div>
        <div class="action-row" style="margin: 0;">
          <button class="btn-primary" onclick={startWatch} disabled={watching || !effectiveAddress}>
            {watching ? `POLLING (#${pollCount})…` : 'START LIVE POLL'}
          </button>
          <button onclick={stopWatch} disabled={!watching}>STOP</button>
        </div>
      </div>

      {#if watchError}
        <div class="alert-banner danger" style="margin: 10px 0;">{watchError}</div>
      {/if}

      {#if activeTransport === 'usb' || activeTransport === 'k230'}
        <div class="control-row">
          <label class="field-group grow">
            <span class="kicker">Post-Flash LAN IP / mDNS Hostname (optional — e.g. bitaxe.local)</span>
            <input
              type="text"
              bind:value={postFlashHost}
              placeholder={activeTransport === 'usb' ? 'bitaxe.local or 192.168.1.x (leave blank for serial/NVS verify)' : '192.168.1.x (leave blank for read-only K230 USB probe)'}
            />
          </label>
        </div>
      {/if}

      <div class="kpi-strip">
        <div class="kpi-tile">
          <span class="kicker">REACHABILITY</span>
          <strong class="kpi-val {telemetry?.online ? 'ok' : ''}">
            {telemetry?.online ? 'ONLINE' : 'WAITING…'}
          </strong>
        </div>
        <div class="kpi-tile">
          <span class="kicker">HASHRATE</span>
          <strong class="kpi-val">
            {telemetry?.hashrate_ths != null ? `${telemetry.hashrate_ths.toFixed(2)} TH/s` : '—'}
          </strong>
        </div>
        <div class="kpi-tile">
          <span class="kicker">WALL POWER / TEMP</span>
          <strong class="kpi-val">
            {telemetry?.power_w != null ? `${telemetry.power_w.toFixed(0)} W` : '—'} ·
            {telemetry?.max_temp_c != null ? `${telemetry.max_temp_c.toFixed(1)} °C` : '—'}
          </strong>
        </div>
        <div class="kpi-tile">
          <span class="kicker">FIRST-SHARE PROOF</span>
          <strong class="kpi-val {telemetry?.first_share_accepted ? 'ok' : ''}">
            {telemetry?.first_share_accepted
              ? `ACCEPTED (${telemetry.accepted_shares})`
              : telemetry?.posture === 'idle'
                ? 'IDLE POSTURE'
                : 'PENDING'}
          </strong>
        </div>
      </div>

      {#if telemetry}
        <div class="alert-banner {telemetry.first_share_accepted ? 'success' : ''}" style="margin: 12px 0;">
          <strong>VERSION:</strong> <code>{telemetry.version}</code> ·
          <strong>SLOT:</strong> <code>{telemetry.slot}</code> ·
          <strong>POSTURE:</strong> <code>{telemetry.posture}</code>
        </div>
        <pre class="code-box">{prettyJson(telemetry.raw_json)}</pre>
      {:else}
        <p class="empty-hint mono">
          Click START LIVE POLL to watch <code>{effectiveAddress || 'target'}</code> reboot into DCENT_OS and verify online telemetry &amp; first accepted share.
        </p>
      {/if}

      <div class="action-row" style="margin-top: 12px;">
        <button onclick={() => (step = 3)}>&lt;- WIRE CONSOLE</button>
        {#if effectiveAddress && activeTransport === 'lan'}
          <a
            class="open-dash-link push-right"
            href={`http://${effectiveAddress}/`}
            target="_blank"
            rel="noreferrer"
          >
            OPEN DCENT_OS DASHBOARD (http://{effectiveAddress}/) -&gt;
          </a>
        {/if}
      </div>
    </section>
  {/if}
</div>

<style>
  .wizard-root {
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .step-spine {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 8px;
  }

  .step-node {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 10px 12px;
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    text-align: left;
  }

  .step-node.active {
    border-color: var(--accent);
    background: var(--accent-soft);
    color: var(--text-primary);
  }

  .step-node.done {
    border-color: var(--term-green-border);
    color: var(--term-green);
  }

  .step-num {
    font-weight: 700;
    color: var(--accent);
  }

  .step-node.done .step-num {
    color: var(--term-green);
  }

  .step-label {
    font-size: 11px;
    letter-spacing: 0.08em;
  }

  .panel-head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
    flex-wrap: wrap;
    margin-bottom: 10px;
  }

  .panel-title {
    margin: 0;
    font-size: 15px;
    font-weight: 700;
    color: var(--text-primary);
  }

  .transport-bar {
    display: flex;
    gap: 6px;
    flex-wrap: wrap;
  }

  .control-row {
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
    margin-bottom: 10px;
  }

  .field-group {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 210px;
  }

  .field-group.grow {
    flex: 1;
  }

  .action-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    margin: 10px 0;
  }

  .push-right {
    margin-left: auto;
  }

  .grid-2 {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
    gap: 12px;
  }

  .check-row {
    display: flex;
    align-items: center;
    gap: 8px;
    margin: 6px 0;
    font-size: 12px;
    color: var(--text-secondary);
    cursor: pointer;
  }

  .desc {
    margin: 4px 0 12px 0;
    color: var(--text-secondary);
    font-size: 12px;
  }

  .table-wrap {
    overflow: auto;
    border: 1px solid var(--border-subtle);
    margin-top: 8px;
  }

  .empty-hint {
    color: var(--text-muted);
    font-size: 12px;
    margin: 12px 0 0 0;
  }

  .stage-rail {
    display: grid;
    grid-template-columns: repeat(5, 1fr);
    gap: 6px;
    margin-bottom: 12px;
  }

  .stage-pill {
    padding: 6px 8px;
    text-align: center;
    font-family: var(--font-mono);
    font-size: 10.5px;
    letter-spacing: 0.1em;
    border: 1px solid var(--border-subtle);
    background: var(--bg-base);
    color: var(--text-muted);
  }

  .stage-pill.active {
    border-color: var(--accent);
    color: var(--accent);
    background: var(--accent-soft);
    font-weight: 700;
  }

  .stage-pill.done {
    border-color: var(--term-green-border);
    color: var(--term-green);
    background: var(--term-green-soft);
  }

  .kpi-strip {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 10px;
    margin: 10px 0;
  }

  .kpi-tile {
    background: var(--bg-base);
    border: 1px solid var(--border-subtle);
    padding: 10px 12px;
    clip-path: var(--chamfer-8);
  }

  .kpi-val {
    display: block;
    font-family: var(--font-mono);
    font-size: 16px;
    color: var(--accent);
    margin-top: 4px;
  }

  .kpi-val.ok {
    color: var(--term-green);
  }

  .open-dash-link {
    font-family: var(--font-mono);
    font-size: 12px;
    font-weight: 700;
    color: var(--bg-void);
    background: var(--term-green);
    padding: 7px 14px;
    text-decoration: none;
    clip-path: var(--chamfer-8);
  }
</style>
