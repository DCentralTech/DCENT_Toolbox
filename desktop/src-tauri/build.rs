// Tauri 2.0 build hook. The boilerplate is intentionally minimal — all
// real configuration lives in `tauri.conf.json`. This file exists so that
// `tauri-build` can wire up resource bundling, codegen, and platform-
// specific shims at compile time.

fn main() {
    tauri_build::build()
}
