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
- **Fleet Manager view (W13-H follow-up F-2).** The batch-install GUI from
  the sibling project `projects/fleet-manager` is mounted behind a
  "Fleet Manager" nav tab — see "Fleet Manager mount" below.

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
├── scripts/
│   ├── sync-fleet.mjs            # W13-H F-2: mount fleet-manager dist -> public/fleet/
│   └── sync-fleet.test.mjs       # node:test suite (npm test) — zero extra deps
├── public/fleet/                 # GENERATED (gitignored) — fleet GUI mount point
├── src/                          # Svelte 5 frontend
│   ├── main.ts                   # mounts <App />
│   ├── App.svelte                # Toolbox view (scan/doctor/help) + Fleet Manager view
│   └── app.css                   # minimal inline-style globals
└── src-tauri/
    ├── Cargo.toml                # Tauri backend crate
    ├── tauri.conf.json           # app id, window size, build cmds
    ├── build.rs                  # tauri-build hook
    └── src/
        └── main.rs               # 3 #[tauri::command] entry points
```

## Fleet Manager mount (W13-H follow-up F-2)

The batch-install GUI (`projects/fleet-manager`, React 18 + Vite, owned by
the fleet-GUI lane) is reachable from the shell's navigation as its own
"Fleet Manager" tab. Mechanism — the thinnest one that matches this shell's
convention (nothing checked in, everything generated at build time):

- `scripts/sync-fleet.mjs` runs as the first step of `npm run build` (and
  `npm run dev`). It copies the sibling project's **build output**
  (`projects/fleet-manager/dist`) into the Vite `publicDir`
  (`public/fleet/`, gitignored) and rewrites the copied `index.html`'s
  root-absolute asset refs (`/assets/...`) to document-relative ones
  (`./assets/...`) so the page works mounted at `/fleet/`. The sibling
  project is never edited; its default vite `base: "/"` is adapted on the
  copy, not in its tree.
- `vite build` then copies `public/fleet/` into `dist/fleet/` — which is
  exactly what `tauri.conf.json::build::frontendDist` (`../dist`) serves.
  No tauri.conf.json or Rust change was needed: the existing
  `beforeBuildCommand: "npm run build"` picks the sync up automatically.
- `App.svelte` renders the mounted app in a same-origin
  `<iframe src="fleet/index.html">` with its own title, behind a view tab.
  No router, no React deps in the shell — the two toolchains stay separate.
- **Batch-service base wiring:** the fleet GUI pins its endpoints in
  `localStorage` (keys it owns in `src/api/batchClient.ts` /
  `src/api/controller.ts`). The iframe is same-origin with the shell, so
  the Fleet view's "Batch service" field seeds the GUI's
  `dcent-fleet-batch-service-base` key directly (default shown:
  `http://127.0.0.1:9834`, the `dcent fleet-serve` loopback bind from lane
  F-1) and reloads the iframe. The GUI's own Settings bar stays
  authoritative for both endpoints. If the webview's localStorage is
  unavailable, the shell surfaces that as an explicit error instead of
  failing silently.
- **Honest absence:** if `projects/fleet-manager/dist` has not been built,
  the sync mounts a placeholder page with the exact build commands instead
  of a 404 or a missing nav entry — the shell build never fails on the
  sibling lane's state.

Offline build order (all deps resolve from existing lockfiles/node_modules;
the sync script itself has zero npm dependencies):

```bash
cd projects/fleet-manager && npm install && npm run build   # once, per fleet lane
cd ../dcent-toolbox/desktop && npm install && npm run build # includes the fleet sync
```

Tests: `npm test` (Node's built-in `node --test` runner — no test-framework
dependency added) covers the base-path rewrite, the copy/re-sync semantics,
the placeholder, and an asset-presence gate that fails with instructions if
the fleet GUI build output is missing.

Known runtime caveats (first real desktop run should verify — operator-gated
F-3 territory): localStorage persistence behavior of the `tauri://localhost`
origin under Linux webkit2gtk, and loopback HTTP fetch / WebSocket from the
embedded origin (the F-1 service serves `Access-Control-Allow-Origin: *`,
which is what makes those calls legal).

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
