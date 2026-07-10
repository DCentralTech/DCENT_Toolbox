<script lang="ts">
  // Landing page for the DCENT_Toolbox desktop scaffold.
  //
  // Layout:
  //   * Top nav with quick links to four `dcent help <topic>` topics.
  //   * Scan section: CIDR input + table of discovered miners.
  //   * Selected miner: doctor report panel (raw JSON pretty-printed).
  //   * Help panel: rendered text from the last help-topic click.
  //
  // No state management lib, no router — this is a scaffold. If/when
  // the UI grows past one screen we can revisit with Svelte stores or
  // a small router.

  import { invoke } from '@tauri-apps/api/core';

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

  async function doScan() {
    scanning = true;
    scanError = null;
    miners = [];
    try {
      const result = (await invoke('dcent_scan', { cidr })) as Miner[];
      miners = result;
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

<header style="padding: 12px 16px; border-bottom: 1px solid #2a2f3a; display: flex; align-items: center; gap: 16px; flex-wrap: wrap;">
  <strong style="font-size: 16px;">DCENT_Toolbox</strong>
  <span style="opacity: 0.6; font-size: 12px;">desktop scaffold · shells out to <code>dcent</code> on $PATH</span>
  <nav style="margin-left: auto; display: flex; gap: 8px; flex-wrap: wrap;">
    {#each HELP_TOPICS as topic}
      <button onclick={() => doHelp(topic)} disabled={helpBusy && helpTopic === topic}>
        help {topic}
      </button>
    {/each}
  </nav>
</header>

<main style="flex: 1; padding: 16px; display: grid; grid-template-columns: 1fr 1fr; gap: 16px; min-height: 0;">
  <!-- LEFT: scan + miner table -->
  <section style="display: flex; flex-direction: column; gap: 12px; min-width: 0;">
    <div style="display: flex; gap: 8px; align-items: center;">
      <label for="cidr-input" style="font-weight: 600;">Scan range:</label>
      <input
        id="cidr-input"
        type="text"
        bind:value={cidr}
        placeholder="192.168.1.0/24"
        style="flex: 1; min-width: 0;"
      />
      <button onclick={doScan} disabled={scanning || !cidr.trim()}>
        {scanning ? 'scanning…' : 'scan'}
      </button>
    </div>

    {#if scanError}
      <pre style="color: #ff8080;">{scanError}</pre>
    {/if}

    {#if miners.length > 0}
      <div style="overflow: auto; border: 1px solid #2a2f3a; border-radius: 4px;">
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
              <tr onclick={() => doDoctor(m.ip)}>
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
      <p style="opacity: 0.6;">No miners scanned yet. Enter a CIDR range and press <strong>scan</strong>.</p>
    {/if}
  </section>

  <!-- RIGHT: doctor + help panels -->
  <section style="display: flex; flex-direction: column; gap: 12px; min-width: 0;">
    <div>
      <h3 style="margin: 0 0 6px 0;">Doctor</h3>
      {#if selectedIp == null}
        <p style="opacity: 0.6;">Click a row on the left to run <code>dcent doctor</code>.</p>
      {:else if doctorBusy}
        <p>Running <code>dcent doctor {selectedIp} --json</code>…</p>
      {:else if doctorError}
        <pre style="color: #ff8080;">{doctorError}</pre>
      {:else if doctor}
        <pre>{prettyJson(doctor.raw)}</pre>
      {/if}
    </div>

    <div>
      <h3 style="margin: 0 0 6px 0;">Help{helpTopic ? ` — ${helpTopic}` : ''}</h3>
      {#if helpTopic == null}
        <p style="opacity: 0.6;">Click one of the help buttons in the top nav.</p>
      {:else if helpBusy}
        <p>Running <code>dcent help {helpTopic}</code>…</p>
      {:else if helpError}
        <pre style="color: #ff8080;">{helpError}</pre>
      {:else if helpText}
        <pre>{helpText}</pre>
      {/if}
    </div>
  </section>
</main>

<footer style="padding: 8px 16px; border-top: 1px solid #2a2f3a; opacity: 0.6; font-size: 12px;">
  scaffold-only · S6.5 · polished UI is post-S6
</footer>
