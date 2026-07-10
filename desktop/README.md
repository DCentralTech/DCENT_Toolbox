# DCENT_Toolbox Desktop (Tauri 2.0 Scaffold)

A native Windows / macOS / Linux GUI wrapper around the `dcent` CLI. This is
the desktop counterpart to the existing `dcent tui` terminal UI, modeled after
how LuxOS Commander ships native installer apps for non-CLI users.

## Status

**Scaffold-only.** This crate establishes the build wiring (Tauri 2.0 +
Svelte 5 + Vite) and a small set of working commands. It is intentionally NOT
a polished production UI — that is post-S6 follow-up work.

What works today:

- Tauri 2.0 backend with three commands wired through to the `dcent` CLI on
  the operator's `$PATH`:
  - `dcent_scan(cidr)` → shells out to `dcent scan --range <cidr> --json` and
    parses the JSON output into a `Vec<Miner>`.
  - `dcent_doctor(ip)` → shells out to `dcent doctor <ip> --json` and parses
    the report.
  - `dcent_help_topic(topic)` → shells out to `dcent help <topic>` and
    returns the rendered text.
- Minimal Svelte 5 frontend with:
  - CIDR scan input + table of discovered miners.
  - Click-through to a per-miner doctor panel.
  - Top nav linking to `help recovery`, `help install`, `help unlock`, and
    `help re`.

What is deliberately out of scope for the scaffold:

- Polished styling (inline CSS only; no Tailwind / Material / Skeleton).
- Bundling the `dcent` CLI inside the app. The desktop shell ALWAYS shells
  out to whatever `dcent` is on `$PATH`. Operators install `dcent` separately
  (pip install, PyInstaller binary from S4.5, etc.).
- Auto-discovery / live polling / WebSocket bridges to `dcentrald`.
- Fleet pages, install flows, the BMU verifier panel, the recovery wizard —
  all of those continue to live in the CLI and the TUI for now.

## Why Tauri 2.0 (vs Electron, vs pure-web)

- **Small binary.** A Tauri release bundle is typically 5–15 MB vs
  100+ MB for an equivalent Electron app. Matters when the desktop wrapper
  is one tool in a fleet of D-Central installers.
- **Native webview.** Uses WebView2 on Windows, WKWebView on macOS, and
  webkit2gtk on Linux. No bundled Chromium.
- **Rust backend.** Lets us add native helpers later (raw SD writer, NAND
  backup parser, etc.) without re-implementing them in Node.js. Today we
  only shell out to `dcent`, but the door is open.
- **Webview frontend.** Lets the same Svelte components later be reused by
  the existing single-miner web dashboard if/when we converge them.

## Prerequisites

- Rust toolchain (stable, with the host target).
- Node.js 18+ and npm.
- Platform Tauri prerequisites (see <https://v2.tauri.app/start/prerequisites/>):
  - **Windows:** WebView2 (preinstalled on Win11), MSVC build tools.
  - **macOS:** Xcode command-line tools.
  - **Linux:** `webkit2gtk-4.1`, `libsoup-3.0`, build essentials.
- A working `dcent` CLI somewhere on `$PATH` at runtime.

## Build / dev flow

```bash
cd desktop

# 1. install Node deps
npm install

# 2. run a dev server with hot reload (opens the Tauri window)
npm run tauri dev

# 3. produce a release bundle (.msi / .dmg / .AppImage / .deb / .rpm)
npm run tauri build
```

The Cargo workspace lives under `src-tauri/` (per Tauri 2.0 conventions). A
top-level `Cargo.toml` is included for `cargo check` smoke runs from the
desktop root.

## Layout

```
desktop/
├── Cargo.toml                    # workspace root (points to src-tauri/)
├── README.md                     # this file
├── package.json                  # npm deps: @tauri-apps/cli, svelte, vite
├── index.html                    # Vite entry HTML
├── vite.config.js                # Vite config (port 1420 per Tauri default)
├── src/                          # Svelte 5 frontend
│   ├── main.ts                   # mounts <App />
│   ├── App.svelte                # landing page + scan / doctor / help nav
│   └── app.css                   # minimal inline-style globals
└── src-tauri/
    ├── Cargo.toml                # Tauri backend crate
    ├── tauri.conf.json           # app id, window size, build cmds
    ├── build.rs                  # tauri-build hook
    └── src/
        └── main.rs               # 3 #[tauri::command] entry points
```

## Integrating with `dcent`

The desktop app assumes `dcent` is on `$PATH`. On Windows that typically
means either a source-checkout editable install whose venv `Scripts/` directory
is on PATH (`pip install -e .`), or a future packaged binary once packaging task
S4.5 is complete.

If `dcent` is not found, commands fail with a structured error string that
the frontend can display.

The CLI is invoked with `--json` for machine-readable output where
available; for `help <topic>` the raw text is returned.

## Adding new commands later

To add a new `#[tauri::command]`:

1. Define the Rust function in `src-tauri/src/main.rs`.
2. Add it to `tauri::Builder::default().invoke_handler(...)`.
3. Call it from the frontend via `invoke('your_command', { ... })` from
   `@tauri-apps/api/core`.

Keep commands thin — heavy logic should land in the CLI / Rust crates and
be invoked through `dcent`, not duplicated in `src-tauri/`. The whole point
of the scaffold is to remain a thin wrapper.

## License

Same license as the parent `dcent-toolbox` project.
