<script lang="ts">
  // SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
  // SPDX-License-Identifier: GPL-3.0-only
  //
  // DCENT_OS Sovereign Flasher & Toolbox Desktop Shell (Tauri v2 + Svelte 5).
  // Views:
  //   * Flasher: 4-step Sovereign Flasher Wizard (Discover -> Custody Gate -> Wire Console -> First-Share Proof)
  //   * Diagnostics: Direct LAN CIDR scan, `dcent doctor`, and `dcent help <topic>` console
  //   * Fleet Manager: Same-origin iframe mount of projects/fleet-manager (/fleet/index.html)

  import { invoke } from '@tauri-apps/api/core';
  import { onMount } from 'svelte';
  import FlasherWizard from './components/FlasherWizard.svelte';

  type SidecarStatus = {
    binary_path: string;
    source: string;
    bundled: boolean;
    available: boolean;
    detail: string;
  };

  type Miner = {
    ip: string;
    model?: string | null;
    firmware?: string | null;
    hashrate_ths?: number | null;
    status?: string | null;
  };

  type DoctorReport = {
    ip: string;
    raw: unknown;
  };

  let view = $state<'flasher' | 'diagnostics' | 'fleet'>('flasher');
  let sidecar = $state<SidecarStatus | null>(null);

  let cidr = $state('192.168.1.0/24');
  let miners = $state<Miner[]>([]);
  let scanning = $state(false);
  let scanError = $state<string | null>(null);

  let selectedIp = $state<string | null>(null);
  let doctor = $state<DoctorReport | null>(null);
  let doctorBusy = $state(false);
  let doctorError = $state<string | null>(null);

  let helpTopic = $state<string | null>(null);
  let helpText = $state<string | null>(null);
  let helpBusy = $state(false);
  let helpError = $state<string | null>(null);

  const HELP_TOPICS = ['recovery', 'install', 'unlock', 're'];

  // Fleet Manager view (same-origin localStorage pin for `dcent fleet-serve`).
  const FLEET_BATCH_SERVICE_KEY = 'dcent-fleet-batch-service-base';
  const FLEET_SERVICE_DEFAULT = 'http://127.0.0.1:9834';

  function readFleetServiceBase(): string {
    try {
      return localStorage.getItem(FLEET_BATCH_SERVICE_KEY) ?? '';
    } catch {
      return '';
    }
  }

  let fleetServiceBaseInput = $state(readFleetServiceBase() || FLEET_SERVICE_DEFAULT);
  let fleetFrameKey = $state(0);
  let fleetNotice = $state<string | null>(null);
  let fleetError = $state<string | null>(null);

  onMount(async () => {
    try {
      sidecar = (await invoke('dcent_sidecar_status')) as SidecarStatus;
    } catch (e) {
      sidecar = {
        binary_path: 'dcent',
        source: 'unavailable',
        bundled: false,
        available: false,
        detail: `Could not query sidecar status: ${String(e)}`,
      };
    }
  });

  function applyFleetServiceBase() {
    fleetNotice = null;
    fleetError = null;
    const normalized = fleetServiceBaseInput.trim().replace(/\/+$/, '');
    try {
      if (normalized) {
        localStorage.setItem(FLEET_BATCH_SERVICE_KEY, normalized);
        fleetNotice = `Batch-service base pinned: ${normalized}. Reloading Fleet GUI…`;
      } else {
        localStorage.removeItem(FLEET_BATCH_SERVICE_KEY);
        fleetNotice = 'Batch-service base cleared. Reloading Fleet GUI…';
      }
      fleetServiceBaseInput = normalized;
      fleetFrameKey += 1;
    } catch (e) {
      fleetError = `Webview localStorage unavailable (${String(e)}). Configure the base URL inside the Fleet GUI Settings bar.`;
    }
  }

  async function doScan() {
    scanning = true;
    scanError = null;
    miners = [];
    try {
      miners = (await invoke('dcent_scan', { cidr })) as Miner[];
    } catch (e) {
      scanError = String(e);
    } finally {
      scanning = false;
    }
  }

  async function doDoctor(ip: string) {
    selectedIp = ip;
    doctorBusy = true;
    doctorError = null;
    doctor = null;
    try {
      doctor = (await invoke('dcent_doctor', { ip })) as DoctorReport;
    } catch (e) {
      doctorError = String(e);
    } finally {
      doctorBusy = false;
    }
  }

  async function doHelp(topic: string) {
    helpTopic = topic;
    helpBusy = true;
    helpError = null;
    helpText = null;
    try {
      helpText = (await invoke('dcent_help_topic', { topic })) as string;
    } catch (e) {
      helpError = String(e);
    } finally {
      helpBusy = false;
    }
  }

  function prettyJson(value: unknown): string {
    try {
      return JSON.stringify(value, null, 2);
    } catch {
      return String(value);
    }
  }
</script>

<header class="shell-header">
  <div class="brand-lockup">
    <!-- Precision geometric 3-node ASIC lattice emblem (<1KB inline SVG) -->
    <svg width="26" height="26" viewBox="0 0 28 28" fill="none" aria-hidden="true">
      <polygon points="14,2 25,8 25,20 14,26 3,20 3,8" stroke="#FAA500" stroke-width="1.6" fill="#070710" />
      <line x1="14" y1="6" x2="21" y2="18" stroke="#FA6700" stroke-width="1.4" />
      <line x1="14" y1="6" x2="7" y2="18" stroke="#FA6700" stroke-width="1.4" />
      <line x1="7" y1="18" x2="21" y2="18" stroke="#FAA500" stroke-width="1.4" />
      <circle cx="14" cy="6" r="2.2" fill="#FAA500" />
      <circle cx="7" cy="18" r="2.2" fill="#00FF41" />
      <circle cx="21" cy="18" r="2.2" fill="#FAA500" />
    </svg>
    <div>
      <div class="brand-title">DCENT_OS<span class="accent">_</span> FLASHER</div>
      <div class="brand-sub">Sovereign Provisioner · v0.11.0</div>
    </div>
  </div>

  <nav class="nav-tabs" aria-label="Primary Views">
    <button class="nav-tab" class:active={view === 'flasher'} onclick={() => (view = 'flasher')}>
      Sovereign Flasher
    </button>
    <button
      class="nav-tab"
      class:active={view === 'diagnostics'}
      onclick={() => (view = 'diagnostics')}
    >
      Doctor &amp; Help
    </button>
    <button class="nav-tab" class:active={view === 'fleet'} onclick={() => (view = 'fleet')}>
      Fleet Manager
    </button>
  </nav>

  {#if sidecar}
    <span
      class="sidecar-pill"
      class:ok={sidecar.available && sidecar.bundled}
      class:warn={sidecar.available && !sidecar.bundled}
      class:err={!sidecar.available}
      title={sidecar.detail}
    >
      {sidecar.available
        ? sidecar.bundled
          ? `SIDECAR BUNDLED`
          : `CLI (${sidecar.source})`
        : `CLI MISSING`}
    </span>
  {/if}
</header>

{#if view === 'flasher'}
  <main style="flex: 1; padding: 16px; min-height: 0;">
    <FlasherWizard {sidecar} />
  </main>
{:else if view === 'diagnostics'}
  <main
    style="flex: 1; padding: 16px; display: grid; grid-template-columns: 1fr 1fr; gap: 16px; min-height: 0;"
  >
    <section class="panel" style="display: flex; flex-direction: column; gap: 12px; min-width: 0;">
      <p class="kicker">LAN SCANNER // DIAGNOSTIC DISCOVERY</p>
      <div style="display: flex; gap: 8px; align-items: center;">
        <input
          id="cidr-input"
          type="text"
          bind:value={cidr}
          placeholder="192.168.1.0/24"
          style="flex: 1; min-width: 0;"
        />
        <button class="btn-primary" onclick={doScan} disabled={scanning || !cidr.trim()}>
          {scanning ? 'SCANNING…' : 'SCAN'}
        </button>
      </div>

      {#if scanError}
        <div class="alert-banner danger">{scanError}</div>
      {/if}

      {#if miners.length > 0}
        <div style="overflow: auto; border: 1px solid var(--border-subtle);">
          <table>
            <thead>
              <tr>
                <th>IP</th>
                <th>Model</th>
                <th>Firmware</th>
                <th style="text-align: right;">TH/s</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {#each miners as m}
                <tr class:selected={selectedIp === m.ip} onclick={() => doDoctor(m.ip)}>
                  <td><code>{m.ip}</code></td>
                  <td>{m.model ?? '—'}</td>
                  <td>{m.firmware ?? '—'}</td>
                  <td style="text-align: right;">
                    {m.hashrate_ths != null ? m.hashrate_ths.toFixed(2) : '—'}
                  </td>
                  <td>{m.status ?? '—'}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {:else if !scanning && !scanError}
        <p class="mono" style="color: var(--text-muted);">
          No miners scanned yet. Enter a CIDR range and press SCAN.
        </p>
      {/if}
    </section>

    <section class="panel panel-green" style="display: flex; flex-direction: column; gap: 12px; min-width: 0;">
      <div>
        <p class="kicker">DOCTOR // LIVE TELEMETRY PROBE</p>
        {#if selectedIp == null}
          <p class="mono" style="color: var(--text-muted);">
            Select a miner on the left to execute <code>dcent doctor --json</code>.
          </p>
        {:else if doctorBusy}
          <p class="mono">Running <code>dcent doctor {selectedIp} --json</code>…</p>
        {:else if doctorError}
          <div class="alert-banner danger">{doctorError}</div>
        {:else if doctor}
          <pre class="wire-console">{prettyJson(doctor.raw)}</pre>
        {/if}
      </div>

      <div>
        <p class="kicker">OPERATOR MANUALS // DCENT HELP</p>
        <div style="display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 8px;">
          {#each HELP_TOPICS as topic}
            <button onclick={() => doHelp(topic)} disabled={helpBusy && helpTopic === topic}>
              help {topic}
            </button>
          {/each}
        </div>
        {#if helpBusy}
          <p class="mono">Running <code>dcent help {helpTopic}</code>…</p>
        {:else if helpError}
          <div class="alert-banner danger">{helpError}</div>
        {:else if helpText}
          <pre class="code-box">{helpText}</pre>
        {/if}
      </div>
    </section>
  </main>
{:else}
  <main style="flex: 1; display: flex; flex-direction: column; padding: 12px 16px; gap: 10px; min-height: 0;">
    <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap;">
      <strong class="mono">DCENT FLEET MANAGER</strong>
      <span class="mono" style="color: var(--text-muted); font-size: 11px;">
        local batch-install controller · /fleet/index.html
      </span>
      <label for="fleet-service-input" class="mono" style="margin-left: auto; font-size: 11px;">
        BATCH SERVICE:
      </label>
      <input
        id="fleet-service-input"
        type="text"
        bind:value={fleetServiceBaseInput}
        placeholder="http://127.0.0.1:9834"
        style="width: 260px;"
      />
      <button class="btn-primary" onclick={applyFleetServiceBase}>APPLY</button>
    </div>
    {#if fleetNotice}
      <div class="alert-banner success">{fleetNotice}</div>
    {/if}
    {#if fleetError}
      <div class="alert-banner danger">{fleetError}</div>
    {/if}
    {#key fleetFrameKey}
      <iframe
        src="fleet/index.html"
        title="DCENT Fleet Manager"
        style="flex: 1; min-height: 0; width: 100%; border: 1px solid var(--border-subtle); background: var(--bg-void);"
      ></iframe>
    {/key}
  </main>
{/if}

<footer class="shell-footer">
  <span>DCENT_OS v0.11.0 · 0% DEV FEE · ED25519 VERIFY-BEFORE-WRITE · ZERO TELEMETRY</span>
  <span>
    <a href="https://d-central.tech/fund/" target="_blank" rel="noreferrer">
      Support Open-Source Mining (d-central.tech/fund)
    </a>
  </span>
</footer>
