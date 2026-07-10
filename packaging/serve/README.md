# `dcent serve` — host-side fleet daemon (deployment)

`dcent serve` is a long-running **local** fleet monitor. It discovers / polls
your miners on an interval and exposes:

- `GET /metrics` — Prometheus text exposition (per-miner hashrate / temp / fans /
  power / uptime / accepted+rejected shares, plus fleet aggregates, with
  `ip` / `model` / `firmware` labels).
- `GET /status` — a compact fleet status JSON.
- `GET /healthz` — liveness.

It also runs the existing **rules engine** on every poll tick, so alerts
(webhook / Discord / Telegram / email) fire automatically — no need to
hand-run `dcent rules run-once`. Notification secrets are read from the
environment (`DCENT_NOTIFY_*`) and are **redacted** before they reach any log.

> This is the **host-side** daemon (runs on your workstation / NAS / Pi and
> aggregates the whole fleet). It is **separate** from the on-miner `dcentrald`
> `/metrics` exporter.

## Quick start

```bash
# One-shot scrape (no server) — great for testing / cron:
dcent serve --once --scan 192.168.1.0/24
dcent serve --once --targets 192.168.1.50,192.168.1.51 --json

# Long-running daemon, localhost only (default bind 127.0.0.1):
dcent serve --scan 192.168.1.0/24 --interval 30
curl -s http://127.0.0.1:9833/metrics | head
curl -s http://127.0.0.1:9833/status | python -m json.tool
```

### Binding

The default bind is `127.0.0.1` — **localhost only**. Opt into a wider bind
explicitly with `--bind 0.0.0.0`; if you do, front it with a reverse proxy +
auth (the exporter itself is unauthenticated, by Prometheus convention).

### Dependencies

The Prometheus exporter is **hand-rolled on the Python stdlib** — the base
`dcent serve` needs no extra dependency. (A future `[serve]` extra may add
`prometheus_client` for richer output; the daemon degrades gracefully to the
hand-rolled writer when it is absent.) Alerting reuses the rules engine's
dispatcher (`smtplib` + the already-core `httpx`), so it adds zero new deps.

## Linux — systemd

See [`dcent-serve.service`](dcent-serve.service). Per-user (no root) is the
simplest for a single operator:

```bash
mkdir -p ~/.config/systemd/user
cp dcent-serve.service ~/.config/systemd/user/
# edit ExecStart for your range / fleet
systemctl --user daemon-reload
systemctl --user enable --now dcent-serve
loginctl enable-linger "$USER"   # survive logout
```

System-wide (dedicated unprivileged user) and the hardening directives are
documented in the unit file header.

### Prometheus scrape config

```yaml
scrape_configs:
  - job_name: dcent-fleet
    static_configs:
      - targets: ['127.0.0.1:9833']
```

## Windows — Task Scheduler

Windows has no systemd. Run `dcent serve` as a background task that starts at
boot/logon and restarts on failure. The simplest robust setup:

1. **Find the `dcent` entry point** (pip console script):
   ```powershell
   (Get-Command dcent).Source     # e.g. C:\Python312\Scripts\dcent.exe
   ```

2. **Register a scheduled task** (run as your user, at logon, hidden window).
   Run this PowerShell **as the operator** (not elevated unless you want it to
   run for all users / before logon):

   ```powershell
   $dcent = (Get-Command dcent).Source
   $action = New-ScheduledTaskAction -Execute $dcent `
       -Argument 'serve --bind 127.0.0.1 --port 9833 --scan 192.168.1.0/24 --interval 30'
   $trigger = New-ScheduledTaskTrigger -AtLogOn
   $settings = New-ScheduledTaskSettingsSet `
       -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
       -StartWhenAvailable -DontStopOnIdleEnd -ExecutionTimeLimit 0
   Register-ScheduledTask -TaskName 'DCENT Serve' `
       -Action $action -Trigger $trigger -Settings $settings `
       -Description 'DCENT_Toolbox host-side fleet daemon (dcent serve)'
   ```

   - To start at **boot before logon** (and optionally for SYSTEM), add
     `-User 'SYSTEM'` to `Register-ScheduledTask` (or a service account) and use
     `New-ScheduledTaskTrigger -AtStartup`. Note: SYSTEM has its own `~/.dcent`
     home — set `DCENT_HOME` if you want a shared rules registry.
   - Alert secrets: set machine/user environment variables
     (`setx DCENT_NOTIFY_TG_TOKEN ...`) so the task inherits them, **or** keep
     them in the task's user profile environment. Avoid putting secrets in the
     `-Argument` string (they appear in Task Scheduler's UI).

3. **Verify**:
   ```powershell
   Start-ScheduledTask -TaskName 'DCENT Serve'
   Get-ScheduledTask -TaskName 'DCENT Serve' | Get-ScheduledTaskInfo
   Invoke-WebRequest http://127.0.0.1:9833/status | Select-Object -Expand Content
   ```

4. **Stop / remove**:
   ```powershell
   Stop-ScheduledTask    -TaskName 'DCENT Serve'
   Unregister-ScheduledTask -TaskName 'DCENT Serve' -Confirm:$false
   ```

### Alternative: NSSM (run as a true Windows service)

If you want a real service (auto-restart, runs without any logged-in user)
without writing a service wrapper, [NSSM](https://nssm.cc) works well:

```powershell
nssm install DCENTServe "C:\Python312\Scripts\dcent.exe" `
    serve --bind 127.0.0.1 --port 9833 --scan 192.168.1.0/24 --interval 30
nssm set DCENTServe AppStdout C:\ProgramData\dcent\serve.log
nssm set DCENTServe AppStderr C:\ProgramData\dcent\serve.log
nssm start DCENTServe
```
