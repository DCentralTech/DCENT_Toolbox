// DCENT_Toolbox desktop — Tauri 2.0 backend.
//
// Three commands shell out to the `dcent` CLI on $PATH and surface the
// result to the Svelte frontend:
//
//   * dcent_scan(cidr)          → `dcent scan --range <cidr> --json`
//   * dcent_doctor(ip)          → `dcent doctor <ip> --json`
//   * dcent_help_topic(topic)   → `dcent help <topic>`
//
// The scaffold deliberately keeps this layer thin. No business logic
// lives here — the CLI is the source of truth. If `dcent` is not on
// $PATH at runtime, commands return a structured error string that the
// frontend can render.

#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

use serde::{Deserialize, Serialize};
use std::process::Stdio;
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

// ---------------------------------------------------------------------------
// Types shared with the frontend
// ---------------------------------------------------------------------------

/// One row returned by `dcent scan --json`. The CLI emits more fields than
/// this; the scaffold only mirrors the columns the landing page renders.
/// Unknown fields are tolerated via `#[serde(default)]` on the Vec<Miner>
/// parse path below.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Miner {
    /// IPv4 / IPv6 address as a string. e.g. "192.168.1.79".
    #[serde(default)]
    pub ip: String,
    /// Operator-friendly model string. e.g. "Antminer S19j Pro".
    #[serde(default)]
    pub model: Option<String>,
    /// Detected firmware family. e.g. "LuxOS", "BraiinsOS", "DCENT_OS",
    /// "stock-Bitmain", "VNish", "unknown".
    #[serde(default)]
    pub firmware: Option<String>,
    /// Hashrate in TH/s if known, else `None`.
    #[serde(default)]
    pub hashrate_ths: Option<f64>,
    /// Free-form status string the CLI used.
    #[serde(default)]
    pub status: Option<String>,
}

/// Doctor report returned by `dcent doctor <ip> --json`. The scaffold
/// keeps the schema permissive — we render whatever JSON the CLI emits
/// as a pre-formatted text block on the frontend. Concrete typed fields
/// can be added later as the CLI's JSON schema stabilizes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    /// The IP that was probed.
    #[serde(default)]
    pub ip: String,
    /// Raw JSON object as returned by `dcent doctor`. Frontend pretty-
    /// prints it.
    #[serde(default)]
    pub raw: serde_json::Value,
}

// ---------------------------------------------------------------------------
// Error surface
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
enum CliError {
    #[error("failed to spawn `dcent`: {0}. is the CLI installed and on $PATH?")]
    Spawn(#[from] std::io::Error),
    #[error("`dcent` exited with status {code}\nstderr:\n{stderr}")]
    NonZero { code: i32, stderr: String },
    #[error("could not parse `dcent` JSON output: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

impl From<CliError> for String {
    fn from(e: CliError) -> String {
        e.to_string()
    }
}

// ---------------------------------------------------------------------------
// Shared subprocess runner
// ---------------------------------------------------------------------------

/// Run `dcent` with the given args, capture stdout+stderr, return stdout
/// as `Vec<u8>` on success. Non-zero exit codes raise `CliError::NonZero`
/// carrying the captured stderr so the frontend can surface useful
/// diagnostics.
async fn run_dcent(args: &[&str]) -> Result<Vec<u8>, CliError> {
    let mut child = Command::new("dcent")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();

    if let Some(mut out) = child.stdout.take() {
        out.read_to_end(&mut stdout_buf).await?;
    }
    if let Some(mut err) = child.stderr.take() {
        err.read_to_end(&mut stderr_buf).await?;
    }

    let status = child.wait().await?;
    if !status.success() {
        let code = status.code().unwrap_or(-1);
        let stderr = String::from_utf8_lossy(&stderr_buf).into_owned();
        return Err(CliError::NonZero { code, stderr });
    }
    Ok(stdout_buf)
}

// ---------------------------------------------------------------------------
// Input hygiene
//
// We don't pass user input through a shell — `tokio::process::Command`
// goes argv-style, so there's no shell injection surface. We still
// sanity-check the values to give a friendlier error than the CLI's
// argparse output, and to refuse obviously-bogus things (newlines, NULs,
// pipe chars, etc.) early.
// ---------------------------------------------------------------------------

fn validate_token(value: &str, label: &str) -> Result<(), CliError> {
    if value.is_empty() {
        return Err(CliError::InvalidInput(format!("{label} must not be empty")));
    }
    if value.len() > 128 {
        return Err(CliError::InvalidInput(format!("{label} too long")));
    }
    if value
        .chars()
        .any(|c| c.is_control() || matches!(c, '|' | ';' | '&' | '`' | '$' | '\\'))
    {
        return Err(CliError::InvalidInput(format!(
            "{label} contains disallowed characters"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tauri commands
// ---------------------------------------------------------------------------

#[tauri::command]
async fn dcent_scan(cidr: String) -> Result<Vec<Miner>, String> {
    validate_token(&cidr, "cidr").map_err(String::from)?;
    let out = run_dcent(&["scan", "--range", &cidr, "--json"])
        .await
        .map_err(String::from)?;

    // The CLI emits either a top-level JSON array or `{ "miners": [...] }`
    // depending on subcommand version. Tolerate both shapes.
    let value: serde_json::Value = serde_json::from_slice(&out).map_err(CliError::from)?;
    let miners: Vec<Miner> = match value {
        serde_json::Value::Array(_) => serde_json::from_value(value).map_err(CliError::from)?,
        serde_json::Value::Object(ref obj) => {
            let arr = obj
                .get("miners")
                .cloned()
                .unwrap_or(serde_json::Value::Array(Vec::new()));
            serde_json::from_value(arr).map_err(CliError::from)?
        }
        _ => Vec::new(),
    };
    Ok(miners)
}

#[tauri::command]
async fn dcent_doctor(ip: String) -> Result<DoctorReport, String> {
    validate_token(&ip, "ip").map_err(String::from)?;
    let out = run_dcent(&["doctor", &ip, "--json"])
        .await
        .map_err(String::from)?;
    let raw: serde_json::Value = serde_json::from_slice(&out).map_err(CliError::from)?;
    Ok(DoctorReport { ip, raw })
}

#[tauri::command]
async fn dcent_help_topic(topic: String) -> Result<String, String> {
    validate_token(&topic, "topic").map_err(String::from)?;
    let out = run_dcent(&["help", &topic]).await.map_err(String::from)?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            dcent_scan,
            dcent_doctor,
            dcent_help_topic
        ])
        .run(tauri::generate_context!())
        .expect("error while running DCENT_Toolbox desktop app");
}
