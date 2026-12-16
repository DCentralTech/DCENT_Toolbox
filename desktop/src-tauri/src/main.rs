// SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
// SPDX-License-Identifier: GPL-3.0-only
//
// DCENT_Toolbox Desktop — Tauri 2.0 Sovereign Flasher Backend.
//
// Discovers a bundled `dcent` sidecar next to the executable (with clear
// fallback to `DCENT_CLI_BIN` or `$PATH`) and exposes typed, argv-safe
// commands for the 4-step Sovereign Flasher Wizard:
//   * dcent_sidecar_status      — report resolved sidecar binary + fallback guidance
//   * dcent_discover            — multi-transport auto-discover (LAN / USB / K230)
//   * dcent_plan                — pre-flight `--print-plan` dry-run (zero writes)
//   * dcent_backup              — mandatory NAND / NVS custody backup
//   * dcent_verify              — Ed25519 signature & SHA-256 verification before write
//   * dcent_flash               — live flash with real-time `flash-wire-log` streaming
//   * dcent_telemetry_watch     — post-flash live status & first-share proof poll
//   * dcent_scan / dcent_doctor / dcent_help_topic — preserved diagnostic commands

#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tauri::Emitter;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

// ---------------------------------------------------------------------------
// Shared frontend types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SidecarStatus {
    pub binary_path: String,
    pub source: String,
    pub bundled: bool,
    pub available: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Miner {
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub firmware: Option<String>,
    #[serde(default)]
    pub hashrate_ths: Option<f64>,
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub raw: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredTarget {
    pub id: String,
    pub transport: String,
    pub address: String,
    pub model: String,
    pub board_target: String,
    pub asic: String,
    pub firmware: String,
    pub route_hint: String,
    #[serde(default)]
    pub descriptor_source: Option<String>,
    #[serde(default)]
    pub uart_peek_confidence: Option<String>,
    #[serde(default)]
    pub vid_pid: Option<String>,
    #[serde(default)]
    pub cable_label: Option<String>,
    #[serde(default)]
    pub manufacturer: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub serial_number: Option<String>,
    #[serde(default)]
    pub is_usb_uart_bridge: Option<bool>,
    #[serde(default)]
    pub is_dcentral_cable: Option<bool>,
    #[serde(default)]
    pub k230_model: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoverResult {
    pub transport: String,
    pub targets: Vec<DiscoveredTarget>,
    pub raw_log: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PlanRequest {
    pub target: String,
    pub transport: String,
    #[serde(default)]
    pub firmware_path: Option<String>,
    #[serde(default)]
    pub assume_origin: Option<String>,
    #[serde(default)]
    pub post_install_posture: Option<String>,
    #[serde(default)]
    pub preserve_config: Option<bool>,
    #[serde(default)]
    pub k230_model: Option<String>,
    #[serde(default)]
    pub k230_release_manifest: Option<String>,
    #[serde(default)]
    pub k230_release_signature: Option<String>,
    #[serde(default)]
    pub k230_rollback_artifact: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlanResult {
    pub ok: bool,
    pub target: String,
    pub transport: String,
    pub dry_run_only: bool,
    pub risk_warning: Option<String>,
    pub channel_label: String,
    pub ds4432u_scope: Option<String>,
    pub plan_text: String,
    pub raw_json: serde_json::Value,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BackupRequest {
    pub target: String,
    pub transport: String,
    pub output_dir: String,
    #[serde(default)]
    pub preserve_config: bool,
    #[serde(default)]
    pub k230_model: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupResult {
    pub ok: bool,
    pub backup_path: String,
    pub backup_sha256: String,
    pub restore_verified: bool,
    pub redacted_password_warning: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VerifyRequest {
    pub firmware_path: String,
    #[serde(default)]
    pub board_target: Option<String>,
    #[serde(default)]
    pub transport: Option<String>,
    #[serde(default)]
    pub k230_model: Option<String>,
    #[serde(default)]
    pub k230_release_manifest: Option<String>,
    #[serde(default)]
    pub k230_release_signature: Option<String>,
    #[serde(default)]
    pub k230_rollback_artifact: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyResult {
    pub ok: bool,
    pub verified: bool,
    pub sha256: String,
    pub ed25519_status: String,
    pub signer_fingerprint: String,
    pub board_match: String,
    pub detail: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FlashRequest {
    pub target: String,
    pub transport: String,
    pub firmware_path: String,
    #[serde(default)]
    pub backup_dir: Option<String>,
    #[serde(default)]
    pub accept_risk: bool,
    #[serde(default)]
    pub accept_ds4432u_risk: bool,
    #[serde(default)]
    pub ds4432u_scope: Option<String>,
    #[serde(default)]
    pub assume_origin: Option<String>,
    #[serde(default)]
    pub post_install_posture: Option<String>,
    #[serde(default)]
    pub preserve_config: bool,
    #[serde(default)]
    pub board_target: Option<String>,
    #[serde(default)]
    pub k230_model: Option<String>,
    #[serde(default)]
    pub k230_release_manifest: Option<String>,
    #[serde(default)]
    pub k230_release_signature: Option<String>,
    #[serde(default)]
    pub k230_rollback_artifact: Option<String>,
    #[serde(default)]
    pub k230_loader: Option<String>,
    #[serde(default)]
    pub backup_manifest: Option<String>,
    #[serde(default)]
    pub full_backup_receipt: Option<String>,
    #[serde(default)]
    pub skip_backup: bool,
    #[serde(default)]
    pub skip_backup_ack: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlashResult {
    pub ok: bool,
    pub exit_code: i32,
    pub stage: String,
    pub wire_log: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WireEventPayload {
    pub stream: String,
    pub line: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetrySnapshot {
    pub online: bool,
    pub hashing: bool,
    pub first_share_accepted: bool,
    pub version: String,
    pub slot: String,
    pub hashrate_ths: Option<f64>,
    pub power_w: Option<f64>,
    pub max_temp_c: Option<f64>,
    pub accepted_shares: u64,
    pub posture: String,
    pub raw_json: serde_json::Value,
}

// ---------------------------------------------------------------------------
// Error surface
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
enum CliError {
    #[error("failed to spawn `{bin}`: {err}. Bundle the dcent sidecar or install `dcent` on $PATH.")]
    Spawn { bin: String, err: std::io::Error },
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
// Bundled sidecar discovery with clear $PATH fallback
// ---------------------------------------------------------------------------

fn sidecar_candidate_names() -> &'static [&'static str] {
    #[cfg(target_os = "windows")]
    {
        &[
            "dcent.exe",
            "dcent-x86_64-pc-windows-msvc.exe",
            "dcent-toolbox.exe",
        ]
    }
    #[cfg(target_os = "macos")]
    {
        &[
            "dcent",
            "dcent-aarch64-apple-darwin",
            "dcent-x86_64-apple-darwin",
            "dcent-toolbox",
        ]
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        &[
            "dcent",
            "dcent-x86_64-unknown-linux-gnu",
            "dcent-aarch64-unknown-linux-gnu",
            "dcent-toolbox",
        ]
    }
}

fn find_on_path(binary_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn resolve_dcent_binary() -> SidecarStatus {
    // 1. Explicit env override for developers / packaged installers.
    if let Ok(override_bin) = std::env::var("DCENT_CLI_BIN") {
        let trimmed = override_bin.trim();
        if !trimmed.is_empty() {
            let path = PathBuf::from(trimmed);
            let exists = path.is_file();
            return SidecarStatus {
                binary_path: trimmed.to_string(),
                source: "env:DCENT_CLI_BIN".to_string(),
                bundled: false,
                available: exists,
                detail: if exists {
                    format!("Using DCENT_CLI_BIN={trimmed}")
                } else {
                    format!("DCENT_CLI_BIN={trimmed} does not exist on disk")
                },
            };
        }
    }

    // 2. Bundled sidecar adjacent to executable (or inside binaries/ or resources/).
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            let search_dirs = [
                exe_dir.to_path_buf(),
                exe_dir.join("binaries"),
                exe_dir.join("resources"),
                exe_dir.join("../Resources"),
            ];
            for dir in &search_dirs {
                for name in sidecar_candidate_names() {
                    let candidate = dir.join(name);
                    if candidate.is_file() {
                        let rendered = candidate.to_string_lossy().into_owned();
                        return SidecarStatus {
                            binary_path: rendered.clone(),
                            source: "bundled-sidecar".to_string(),
                            bundled: true,
                            available: true,
                            detail: format!("Bundled sidecar located at {rendered}"),
                        };
                    }
                }
            }
        }
    }

    // 3. Fallback to `dcent` on $PATH.
    #[cfg(target_os = "windows")]
    let path_probe = find_on_path("dcent.exe").or_else(|| find_on_path("dcent"));
    #[cfg(not(target_os = "windows"))]
    let path_probe = find_on_path("dcent");

    if let Some(found) = path_probe {
        let rendered = found.to_string_lossy().into_owned();
        return SidecarStatus {
            binary_path: rendered.clone(),
            source: "$PATH".to_string(),
            bundled: false,
            available: true,
            detail: format!("Bundled sidecar absent; falling back to $PATH ({rendered})"),
        };
    }

    SidecarStatus {
        binary_path: "dcent".to_string(),
        source: "missing".to_string(),
        bundled: false,
        available: false,
        detail: "No bundled `dcent` sidecar found next to the executable and `dcent` is not on $PATH. Install dcent-toolbox or set DCENT_CLI_BIN.".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Input hygiene & subprocess runners (argv-only, zero shell invocation)
// ---------------------------------------------------------------------------

fn validate_token(value: &str, label: &str) -> Result<(), CliError> {
    if value.is_empty() {
        return Err(CliError::InvalidInput(format!("{label} must not be empty")));
    }
    if value.len() > 160 {
        return Err(CliError::InvalidInput(format!("{label} too long")));
    }
    if value
        .chars()
        .any(|c| c.is_control() || matches!(c, '|' | ';' | '&' | '`' | '$'))
    {
        return Err(CliError::InvalidInput(format!(
            "{label} contains disallowed characters"
        )));
    }
    Ok(())
}

fn validate_path_token(value: &str, label: &str) -> Result<(), CliError> {
    if value.is_empty() {
        return Err(CliError::InvalidInput(format!("{label} must not be empty")));
    }
    if value.len() > 1024 {
        return Err(CliError::InvalidInput(format!("{label} too long")));
    }
    if value.chars().any(|c| c.is_control() || matches!(c, '|' | ';' | '&' | '`' | '$')) {
        return Err(CliError::InvalidInput(format!(
            "{label} contains disallowed control/metacharacters"
        )));
    }
    Ok(())
}

fn resolve_k230_model(explicit: Option<&str>, board_target: Option<&str>) -> Result<String, String> {
    let raw = explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| board_target.map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("");
    let normalized = raw.to_lowercase();
    match normalized.as_str() {
        "nano3" | "avalon-nano3" | "avalon nano 3" => Ok("nano3".to_string()),
        "nano3s" | "avalon-nano3s" | "avalon nano 3s" => Ok("nano3s".to_string()),
        "mini3" | "avalon-mini3" | "avalon mini 3" => Ok("mini3".to_string()),
        "avalonq" | "avalon-q" | "avalon-q-k230" | "avalon q" => Ok("avalonq".to_string()),
        _ => Err(
            "K230 model must be explicitly selected or attested via `dcent k230 fingerprint` (nano3 | nano3s | mini3 | avalonq); VID:PID 29F1:0230 alone is shared across all K230 Avalon boards."
                .to_string(),
        ),
    }
}

fn sanitize_filename_component(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "port".to_string()
    } else {
        trimmed.to_string()
    }
}

async fn detect_k230_model_via_fingerprint() -> Option<(String, String, String, String)> {
    for candidate in ["nano3s", "nano3"] {
        let args = vec![
            "k230".to_string(),
            "fingerprint".to_string(),
            "--model".to_string(),
            candidate.to_string(),
            "--json".to_string(),
        ];
        if let Ok((0, stdout, _stderr)) = run_dcent_capture(&args).await {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&stdout) {
                let accepted = val.get("accepted").and_then(|v| v.as_bool()).unwrap_or(false);
                if accepted {
                    let display = val
                        .get("display_name")
                        .and_then(|v| v.as_str())
                        .unwrap_or(candidate)
                        .to_string();
                    let rev = val
                        .get("accepted_revision")
                        .and_then(|v| v.as_str())
                        .unwrap_or("verified")
                        .to_string();
                    let board_target = match candidate {
                        "nano3" => "avalon-nano3",
                        "nano3s" => "avalon-nano3s",
                        _ => "avalon-k230",
                    }
                    .to_string();
                    return Some((candidate.to_string(), display, board_target, rev));
                }
            }
        }
    }
    None
}

fn push_optional_path_flag(
    args: &mut Vec<String>,
    flag: &str,
    value: &Option<String>,
    label: &str,
) -> Result<(), String> {
    if let Some(ref raw) = value {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            validate_path_token(trimmed, label).map_err(String::from)?;
            args.push(flag.to_string());
            args.push(trimmed.to_string());
        }
    }
    Ok(())
}

async fn run_dcent_capture(args: &[String]) -> Result<(i32, Vec<u8>, Vec<u8>), CliError> {
    let sidecar = resolve_dcent_binary();
    let bin = sidecar.binary_path;

    // Use `.output().await` so stdout and stderr are drained concurrently,
    // avoiding the 64 KiB OS pipe-buffer deadlock on verbose stderr output.
    let output = Command::new(&bin)
        .args(args)
        .output()
        .await
        .map_err(|err| CliError::Spawn { bin, err })?;

    let code = output.status.code().unwrap_or(-1);
    Ok((code, output.stdout, output.stderr))
}

async fn run_dcent(args: &[&str]) -> Result<Vec<u8>, CliError> {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let (code, stdout_buf, stderr_buf) = run_dcent_capture(&owned).await?;
    if code != 0 {
        let stderr = String::from_utf8_lossy(&stderr_buf).into_owned();
        return Err(CliError::NonZero { code, stderr });
    }
    Ok(stdout_buf)
}

// ---------------------------------------------------------------------------
// Tauri commands — Preserved Diagnostics
// ---------------------------------------------------------------------------

#[tauri::command]
async fn dcent_sidecar_status() -> Result<SidecarStatus, String> {
    Ok(resolve_dcent_binary())
}

#[tauri::command]
async fn dcent_scan(cidr: String) -> Result<Vec<Miner>, String> {
    validate_token(&cidr, "cidr").map_err(String::from)?;
    let out = run_dcent(&["scan", "--range", &cidr, "--json"])
        .await
        .map_err(String::from)?;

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
// Tauri commands — 4-Step Sovereign Flasher Pipeline
// ---------------------------------------------------------------------------

#[tauri::command]
async fn dcent_discover(transport: String, cidr: Option<String>) -> Result<DiscoverResult, String> {
    let mode = transport.trim().to_lowercase();
    let mut targets = Vec::new();
    let raw_log: String;

    match mode.as_str() {
        "lan" => {
            let range = cidr.unwrap_or_else(|| "192.168.1.0/24".to_string());
            validate_token(&range, "cidr").map_err(String::from)?;
            let out = run_dcent(&["scan", "--range", &range, "--json"])
                .await
                .map_err(String::from)?;
            raw_log = String::from_utf8_lossy(&out).into_owned();
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out) {
                let rows = if let Some(arr) = val.as_array() {
                    arr.clone()
                } else {
                    val.get("miners")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default()
                };
                for (idx, row) in rows.iter().enumerate() {
                    let ip = row
                        .get("ip")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if ip.is_empty() {
                        continue;
                    }
                    targets.push(DiscoveredTarget {
                        id: format!("lan-{idx}-{ip}"),
                        transport: "lan".to_string(),
                        address: ip,
                        model: row
                            .get("model")
                            .and_then(|v| v.as_str())
                            .unwrap_or("Antminer")
                            .to_string(),
                        board_target: row
                            .get("board_target")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        asic: row
                            .get("asic")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        firmware: row
                            .get("firmware")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown")
                            .to_string(),
                        route_hint: "LAN SSH / SD".to_string(),
                        descriptor_source: Some("lan-probe".to_string()),
                        uart_peek_confidence: None,
                        vid_pid: None,
                        cable_label: None,
                        manufacturer: None,
                        product: None,
                        serial_number: None,
                        is_usb_uart_bridge: None,
                        is_dcentral_cable: None,
                        k230_model: None,
                    });
                }
            }
        }
        "usb" => {
            let args = vec![
                "uart".to_string(),
                "list-ports".to_string(),
                "--json".to_string(),
            ];
            let (_code, stdout, stderr) = run_dcent_capture(&args).await.map_err(String::from)?;
            raw_log = if stdout.is_empty() {
                String::from_utf8_lossy(&stderr).into_owned()
            } else {
                String::from_utf8_lossy(&stdout).into_owned()
            };
            // Parse exact fields emitted by `serial_discovery.py:SerialPortInfo.to_dict()`:
            // device, description, vid_pid, is_usb_uart_bridge, is_dcentral_cable,
            // cable_label, manufacturer, product, serial_number.
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&stdout) {
                let rows = val
                    .get("ports")
                    .and_then(|v| v.as_array())
                    .or_else(|| val.as_array())
                    .cloned()
                    .unwrap_or_default();
                for (idx, row) in rows.iter().enumerate() {
                    let dev = row
                        .get("device")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if dev.is_empty() {
                        continue;
                    }
                    let vid_pid = row
                        .get("vid_pid")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    let is_bridge = row
                        .get("is_usb_uart_bridge")
                        .and_then(|v| v.as_bool());
                    let is_dcentral = row
                        .get("is_dcentral_cable")
                        .and_then(|v| v.as_bool());
                    let cable_label = row
                        .get("cable_label")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    let manufacturer = row
                        .get("manufacturer")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    let product = row
                        .get("product")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    let serial_number = row
                        .get("serial_number")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    let is_espressif_jtag = vid_pid
                        .as_deref()
                        .map(|vp| vp.to_lowercase().starts_with("303a:"))
                        .unwrap_or(false);
                    let model_label = product
                        .clone()
                        .or_else(|| cable_label.clone())
                        .or_else(|| {
                            row.get("description")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.trim().is_empty())
                                .map(|s| s.to_string())
                        })
                        .unwrap_or_else(|| {
                            if is_espressif_jtag {
                                "Espressif ESP32-S3 USB JTAG/Serial".to_string()
                            } else {
                                "USB Serial Device".to_string()
                            }
                        });
                    let route_hint = if is_espressif_jtag {
                        "ESP32-S3 Native USB JTAG / esptool".to_string()
                    } else if is_bridge.unwrap_or(false) {
                        "USB-UART Bridge (ESP32 esptool / UART rescue)".to_string()
                    } else {
                        "USB Serial Port".to_string()
                    };
                    let asic_hint = vid_pid
                        .as_deref()
                        .map(|vp| format!("VID:PID {vp}"))
                        .unwrap_or_else(|| "USB Serial".to_string());
                    targets.push(DiscoveredTarget {
                        id: format!("usb-{idx}-{dev}"),
                        transport: "usb".to_string(),
                        address: dev,
                        model: model_label,
                        board_target: if is_espressif_jtag {
                            "bitaxe-esp32-s3".to_string()
                        } else {
                            "esp32-s3".to_string()
                        },
                        asic: asic_hint,
                        firmware: manufacturer
                            .clone()
                            .unwrap_or_else(|| "USB Serial".to_string()),
                        route_hint,
                        descriptor_source: Some("serial_discovery.to_dict".to_string()),
                        uart_peek_confidence: None,
                        vid_pid,
                        cable_label,
                        manufacturer,
                        product,
                        serial_number,
                        is_usb_uart_bridge: is_bridge,
                        is_dcentral_cable: is_dcentral,
                        k230_model: None,
                    });
                }
            }
        }
        "k230" => {
            let args = vec![
                "flash".to_string(),
                "--k230-list".to_string(),
                "--json".to_string(),
            ];
            let (_code, stdout, stderr) = run_dcent_capture(&args).await.map_err(String::from)?;
            raw_log = if stdout.is_empty() {
                String::from_utf8_lossy(&stderr).into_owned()
            } else {
                String::from_utf8_lossy(&stdout).into_owned()
            };
            // VID:PID 29F1:0230 is shared across Avalon Nano 3, Nano 3S, Mini 3,
            // and Avalon Q. Never hardcode every 29F1:0230 as Nano 3S: attempt
            // bounded read-only `dcent k230 fingerprint`, otherwise present as
            // unselected K230 so the operator chooses nano3 / nano3s / avalonq.
            let attested = detect_k230_model_via_fingerprint().await;
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&stdout) {
                let devices = val
                    .get("devices")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                for (idx, row) in devices.iter().enumerate() {
                    let addr = row
                        .get("address")
                        .and_then(|v| v.as_u64().map(|n| n.to_string()).or_else(|| v.as_str().map(|s| s.to_string())))
                        .or_else(|| row.get("bus_address").and_then(|v| v.as_str().map(|s| s.to_string())))
                        .unwrap_or_else(|| "k230-usb".to_string());
                    let bus = row
                        .get("bus")
                        .and_then(|v| v.as_u64().map(|n| n.to_string()).or_else(|| v.as_str().map(|s| s.to_string())))
                        .unwrap_or_else(|| "0".to_string());
                    let usb_addr = format!("k230-bus{bus}-addr{addr}");
                    let (model_label, board_target, asic_label, fw_label, k230_model) =
                        if let Some((ref km, ref disp, ref bt, ref rev)) = attested {
                            (
                                format!("{disp} (fingerprinted)"),
                                bt.clone(),
                                "K230 SPI-NAND (attested)".to_string(),
                                format!("fingerprint:{rev}"),
                                Some(km.clone()),
                            )
                        } else {
                            (
                                "Canaan K230 USB (29F1:0230 — select nano3 / nano3s / avalonq)"
                                    .to_string(),
                                "k230-unselected".to_string(),
                                "K230 SPI-NAND (select model or run fingerprint)".to_string(),
                                row.get("mode")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("KBURN 29F1:0230")
                                    .to_string(),
                                None,
                            )
                        };
                    targets.push(DiscoveredTarget {
                        id: format!("k230-{idx}-{usb_addr}"),
                        transport: "k230".to_string(),
                        address: usb_addr,
                        model: model_label,
                        board_target,
                        asic: asic_label,
                        firmware: fw_label,
                        route_hint: "K230 KBURN USB (dcent k230 fingerprint + signed release bundle)"
                            .to_string(),
                        descriptor_source: Some(if attested.is_some() {
                            "k230-fingerprint".to_string()
                        } else {
                            "k230-usb-29f1:0230".to_string()
                        }),
                        uart_peek_confidence: None,
                        vid_pid: Some("29f1:0230".to_string()),
                        cable_label: None,
                        manufacturer: Some("Canaan".to_string()),
                        product: Some("K230 KBURN".to_string()),
                        serial_number: None,
                        is_usb_uart_bridge: Some(false),
                        is_dcentral_cable: Some(false),
                        k230_model,
                    });
                }
            }
        }
        other => {
            return Err(format!(
                "Unsupported discovery transport `{other}` (expected lan, usb, or k230)"
            ));
        }
    }

    Ok(DiscoverResult {
        transport: mode,
        targets,
        raw_log,
    })
}

#[tauri::command]
async fn dcent_plan(req: PlanRequest) -> Result<PlanResult, String> {
    validate_token(&req.target, "target").map_err(String::from)?;
    let args: Vec<String> = match req.transport.as_str() {
        "usb" => {
            let fw = req
                .firmware_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "Provide an ESP32 .bin firmware path to preview `dcent flash --dry-run --json`."
                        .to_string()
                })?;
            validate_path_token(fw, "firmware_path").map_err(String::from)?;
            let mut usb_args = vec![
                "flash".to_string(),
                "--serial".to_string(),
                req.target.clone(),
                "--firmware".to_string(),
                fw.to_string(),
                "--dry-run".to_string(),
                "--json".to_string(),
            ];
            if let Some(preserve) = req.preserve_config {
                usb_args.push(if preserve {
                    "--preserve-nvs".to_string()
                } else {
                    "--no-preserve-nvs".to_string()
                });
            }
            usb_args
        }
        "k230" => {
            let k230_model = resolve_k230_model(req.k230_model.as_deref(), None)?;
            if let Some(fw) = req
                .firmware_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                validate_path_token(fw, "firmware_path").map_err(String::from)?;
                let mut k_args = vec![
                    "flash".to_string(),
                    "--k230".to_string(),
                    k230_model,
                    "--firmware".to_string(),
                    fw.to_string(),
                    "--dry-run".to_string(),
                    "--json".to_string(),
                ];
                push_optional_path_flag(
                    &mut k_args,
                    "--k230-release-manifest",
                    &req.k230_release_manifest,
                    "k230_release_manifest",
                )?;
                push_optional_path_flag(
                    &mut k_args,
                    "--k230-release-signature",
                    &req.k230_release_signature,
                    "k230_release_signature",
                )?;
                push_optional_path_flag(
                    &mut k_args,
                    "--k230-rollback-artifact",
                    &req.k230_rollback_artifact,
                    "k230_rollback_artifact",
                )?;
                if req.preserve_config != Some(false) {
                    k_args.push("--no-data-erase".to_string());
                }
                k_args
            } else {
                vec![
                    "k230".to_string(),
                    "fingerprint".to_string(),
                    "--model".to_string(),
                    k230_model,
                    "--plan".to_string(),
                    "--json".to_string(),
                ]
            }
        }
        _ => {
            let mut lan_args = vec![
                "install".to_string(),
                req.target.clone(),
                "--print-plan".to_string(),
                "--json".to_string(),
            ];
            if let Some(ref fw) = req.firmware_path {
                if !fw.trim().is_empty() {
                    validate_path_token(fw, "firmware_path").map_err(String::from)?;
                    lan_args.push("--firmware".to_string());
                    lan_args.push(fw.clone());
                }
            }
            if let Some(ref origin) = req.assume_origin {
                if !origin.trim().is_empty() {
                    validate_token(origin, "assume_origin").map_err(String::from)?;
                    lan_args.push("--assume-origin".to_string());
                    lan_args.push(origin.clone());
                }
            }
            if let Some(ref posture) = req.post_install_posture {
                if posture == "mining" || posture == "idle" {
                    lan_args.push("--post-install-posture".to_string());
                    lan_args.push(posture.clone());
                }
            }
            lan_args
        }
    };

    let (code, stdout, stderr) = run_dcent_capture(&args).await.map_err(String::from)?;
    let stdout_text = String::from_utf8_lossy(&stdout).into_owned();
    let stderr_text = String::from_utf8_lossy(&stderr).into_owned();
    let raw_json: serde_json::Value = serde_json::from_str(&stdout_text)
        .unwrap_or_else(|_| serde_json::json!({ "stdout": stdout_text, "stderr": stderr_text }));

    let first_flash_row = raw_json
        .get("results")
        .and_then(|r| r.as_array())
        .and_then(|arr| arr.first());
    let first_plan_row = raw_json
        .get("plans")
        .and_then(|p| p.as_array())
        .and_then(|arr| arr.first());

    let risk_warning = first_plan_row
        .and_then(|row| row.get("risk_warning"))
        .and_then(|w| w.get("summary"))
        .and_then(|s| s.as_str())
        .or_else(|| {
            first_flash_row
                .and_then(|row| row.get("risk_warning"))
                .and_then(|v| v.as_str())
        })
        .map(|s| s.to_string());

    let ds4432u_scope = first_flash_row
        .and_then(|row| row.get("risk_scope"))
        .and_then(|v| v.as_str())
        .filter(|s| s.starts_with("ds-install-v2@"))
        .or_else(|| {
            first_plan_row
                .and_then(|row| row.get("risk_scope"))
                .and_then(|v| v.as_str())
                .filter(|s| s.starts_with("ds-install-v2@"))
        })
        .map(|s| s.to_string());

    let channel_label = first_plan_row
        .and_then(|row| row.get("risk_warning"))
        .and_then(|w| w.get("tier_label"))
        .and_then(|s| s.as_str())
        .unwrap_or(match req.transport.as_str() {
            "usb" => "ESP32 USB-Serial Dry-Run",
            "k230" => "Avalon K230 Dry-Run",
            _ => "Disclosure Plan",
        })
        .to_string();

    let flash_row_ok = match first_flash_row {
        Some(row) => row
            .get("success")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        None => true,
    };

    Ok(PlanResult {
        ok: code == 0 && flash_row_ok,
        target: req.target,
        transport: req.transport,
        dry_run_only: true,
        risk_warning,
        channel_label,
        ds4432u_scope,
        plan_text: if stdout_text.trim().is_empty() {
            stderr_text
        } else {
            stdout_text
        },
        raw_json,
    })
}

#[tauri::command]
async fn dcent_backup(req: BackupRequest) -> Result<BackupResult, String> {
    validate_token(&req.target, "target").map_err(String::from)?;
    validate_path_token(&req.output_dir, "output_dir").map_err(String::from)?;
    let _ = req.preserve_config;

    match req.transport.as_str() {
        "usb" => {
            let safe_port = sanitize_filename_component(&req.target);
            let out_file = PathBuf::from(&req.output_dir)
                .join(format!("nvs-backup-{safe_port}.bin"))
                .to_string_lossy()
                .into_owned();
            validate_path_token(&out_file, "nvs_output_file").map_err(String::from)?;
            let args = vec![
                "nvs".to_string(),
                "backup".to_string(),
                req.target.clone(),
                "-o".to_string(),
                out_file.clone(),
                "--json".to_string(),
            ];
            let (code, stdout, stderr) = run_dcent_capture(&args).await.map_err(String::from)?;
            let stdout_text = String::from_utf8_lossy(&stdout).into_owned();
            let stderr_text = String::from_utf8_lossy(&stderr).into_owned();
            let parsed: serde_json::Value = serde_json::from_str(&stdout_text).unwrap_or_default();
            let row = parsed.get("result").unwrap_or(&parsed);
            let ok = code == 0
                && row
                    .get("success")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
            let saved_path = row
                .get("output_path")
                .and_then(|v| v.as_str())
                .unwrap_or(&out_file)
                .to_string();
            let backup_sha256 = row
                .get("backup_sha256")
                .or_else(|| row.get("sha256"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let detail = row
                .get("detail")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    if ok {
                        format!("ESP32 NVS partition backed up to {saved_path} via `dcent nvs backup`.")
                    } else {
                        format!("`dcent nvs backup` exited {code}: {}", stderr_text.trim())
                    }
                });
            Ok(BackupResult {
                ok,
                backup_path: saved_path,
                backup_sha256,
                restore_verified: false,
                redacted_password_warning: false,
                detail,
            })
        }
        "k230" => {
            let k230_model = resolve_k230_model(req.k230_model.as_deref(), None)?;
            let args = vec![
                "k230".to_string(),
                "fingerprint".to_string(),
                "--model".to_string(),
                k230_model.clone(),
                "--json".to_string(),
            ];
            let (code, stdout, stderr) = run_dcent_capture(&args).await.map_err(String::from)?;
            let stdout_text = String::from_utf8_lossy(&stdout).into_owned();
            let stderr_text = String::from_utf8_lossy(&stderr).into_owned();
            let parsed: serde_json::Value = serde_json::from_str(&stdout_text).unwrap_or_default();
            let accepted = parsed
                .get("accepted")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let fp_sha = parsed
                .get("fingerprint_sha256")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let verdict = parsed
                .get("verdict")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            Ok(BackupResult {
                ok: code == 0 && accepted,
                backup_path: req.output_dir,
                backup_sha256: fp_sha,
                restore_verified: false,
                redacted_password_warning: false,
                detail: if code == 0 && accepted {
                    format!(
                        "K230 ({k230_model}) read-only NAND admission fingerprint verified ({verdict}). Provide backup manifest / full backup receipt in Step 2 for Nano 3S writes."
                    )
                } else {
                    format!(
                        "K230 fingerprint ({k230_model}) verdict={verdict} rc={code}: {}",
                        if stderr_text.trim().is_empty() {
                            stdout_text.trim()
                        } else {
                            stderr_text.trim()
                        }
                    )
                },
            })
        }
        _ => {
            let args = vec![
                "backup".to_string(),
                "save".to_string(),
                req.target.clone(),
                "--output-dir".to_string(),
                req.output_dir.clone(),
            ];

            let (code, stdout, stderr) = run_dcent_capture(&args).await.map_err(String::from)?;
            let stdout_text = String::from_utf8_lossy(&stdout).into_owned();
            let stderr_text = String::from_utf8_lossy(&stderr).into_owned();
            let parsed: serde_json::Value = serde_json::from_str(&stdout_text).unwrap_or_default();

            let backup_sha256 = parsed
                .get("backup_sha256")
                .or_else(|| parsed.get("sha256"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let restore_verified = parsed
                .get("restore_verified")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let redacted_warning = parsed
                .get("has_redacted_passwords")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| stdout_text.to_lowercase().contains("redacted"));

            Ok(BackupResult {
                ok: code == 0,
                backup_path: parsed
                    .get("backup_path")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&req.output_dir)
                    .to_string(),
                backup_sha256,
                restore_verified,
                redacted_password_warning: redacted_warning,
                detail: if code == 0 {
                    "Custody backup captured via `dcent backup save`.".to_string()
                } else {
                    format!("Backup command exited {code}: {}", stderr_text.trim())
                },
            })
        }
    }
}

#[tauri::command]
async fn dcent_verify(req: VerifyRequest) -> Result<VerifyResult, String> {
    validate_path_token(&req.firmware_path, "firmware_path").map_err(String::from)?;
    if !Path::new(&req.firmware_path).is_file() {
        return Ok(VerifyResult {
            ok: false,
            verified: false,
            sha256: String::new(),
            ed25519_status: "FILE_NOT_FOUND".to_string(),
            signer_fingerprint: String::new(),
            board_match: "unknown".to_string(),
            detail: format!("Firmware file does not exist: {}", req.firmware_path),
        });
    }

    let transport = req.transport.as_deref().unwrap_or("lan").to_lowercase();
    let lower_fw = req.firmware_path.to_lowercase();
    let is_esp_artifact = transport == "usb" || lower_fw.ends_with(".bin");
    let is_k230_artifact = transport == "k230"
        || lower_fw.ends_with(".kdimg")
        || lower_fw.ends_with(".kdimg.gz")
        || lower_fw.ends_with(".aup");

    if is_k230_artifact && lower_fw.ends_with(".aup") {
        let args = vec![
            "k230".to_string(),
            "inspect-aup".to_string(),
            req.firmware_path.clone(),
            "--json".to_string(),
        ];
        let (code, stdout, stderr) = run_dcent_capture(&args).await.map_err(String::from)?;
        let stdout_text = String::from_utf8_lossy(&stdout).into_owned();
        let stderr_text = String::from_utf8_lossy(&stderr).into_owned();
        let parsed: serde_json::Value = serde_json::from_str(&stdout_text).unwrap_or_default();
        let ok = code == 0 && parsed.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
        return Ok(VerifyResult {
            ok,
            verified: ok,
            sha256: parsed
                .get("sha256")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            ed25519_status: if ok {
                "AUP_PAYLOAD_SHA256_VERIFIED".to_string()
            } else {
                "AUP_VERIFICATION_REFUSED".to_string()
            },
            signer_fingerprint: parsed
                .get("hardware_tag")
                .and_then(|v| v.as_str())
                .unwrap_or("canaan-k230-aup")
                .to_string(),
            board_match: parsed
                .get("product")
                .and_then(|v| v.as_str())
                .unwrap_or("avalon-k230")
                .to_string(),
            detail: if ok {
                "Avalon K230 .aup package header and per-item SHA-256 digests verified.".to_string()
            } else {
                format!(
                    "K230 .aup inspection failed (rc={code}): {}",
                    if stderr_text.trim().is_empty() {
                        stdout_text.trim()
                    } else {
                        stderr_text.trim()
                    }
                )
            },
        });
    }

    if is_k230_artifact {
        let k230_model =
            resolve_k230_model(req.k230_model.as_deref(), req.board_target.as_deref())?;
        let mut args = vec![
            "flash".to_string(),
            "--k230".to_string(),
            k230_model.clone(),
            "--firmware".to_string(),
            req.firmware_path.clone(),
            "--dry-run".to_string(),
            "--json".to_string(),
        ];
        push_optional_path_flag(
            &mut args,
            "--k230-release-manifest",
            &req.k230_release_manifest,
            "k230_release_manifest",
        )?;
        push_optional_path_flag(
            &mut args,
            "--k230-release-signature",
            &req.k230_release_signature,
            "k230_release_signature",
        )?;
        push_optional_path_flag(
            &mut args,
            "--k230-rollback-artifact",
            &req.k230_rollback_artifact,
            "k230_rollback_artifact",
        )?;
        let (code, stdout, stderr) = run_dcent_capture(&args).await.map_err(String::from)?;
        let stdout_text = String::from_utf8_lossy(&stdout).into_owned();
        let stderr_text = String::from_utf8_lossy(&stderr).into_owned();
        let parsed: serde_json::Value = serde_json::from_str(&stdout_text).unwrap_or_default();
        let row = parsed
            .get("results")
            .and_then(|r| r.as_array())
            .and_then(|arr| arr.first());
        let ok = code == 0
            && row
                .and_then(|r| r.get("success"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        let detail = row
            .and_then(|r| r.get("detail"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                if stderr_text.trim().is_empty() {
                    stdout_text.trim().to_string()
                } else {
                    stderr_text.trim().to_string()
                }
            });
        return Ok(VerifyResult {
            ok,
            verified: ok,
            sha256: row
                .and_then(|r| r.get("image_sha256"))
                .or_else(|| parsed.get("image_sha256"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            ed25519_status: if ok {
                "K230_RELEASE_ED25519_VERIFIED".to_string()
            } else {
                "K230_BUNDLE_REFUSED".to_string()
            },
            signer_fingerprint: "pinned-dcentral-k230-release-key".to_string(),
            board_match: format!("avalon-{k230_model}"),
            detail,
        });
    }

    // For ESP32 `.bin` + companion signed manifest, DO NOT pass Antminer-only
    // `--release-board-target` (which invokes `select_published_sysupgrade_pair()`).
    let mut args = vec![
        "package".to_string(),
        "inspect".to_string(),
        req.firmware_path.clone(),
        "--json".to_string(),
    ];
    if !is_esp_artifact {
        if let Some(ref board) = req.board_target {
            if !board.trim().is_empty() {
                validate_token(board, "board_target").map_err(String::from)?;
                args.push("--release-board-target".to_string());
                args.push(board.clone());
            }
        }
    }

    let (code, stdout, stderr) = run_dcent_capture(&args).await.map_err(String::from)?;
    let stdout_text = String::from_utf8_lossy(&stdout).into_owned();
    let stderr_text = String::from_utf8_lossy(&stderr).into_owned();
    let parsed: serde_json::Value = match serde_json::from_str(&stdout_text) {
        Ok(v) => v,
        Err(_) => {
            return Ok(VerifyResult {
                ok: false,
                verified: false,
                sha256: String::new(),
                ed25519_status: "VERIFICATION_REFUSED".to_string(),
                signer_fingerprint: String::new(),
                board_match: req.board_target.unwrap_or_else(|| "unknown".to_string()),
                detail: format!(
                    "Fail-closed: `dcent package inspect --json` returned non-JSON output (rc={code}): {}",
                    if stderr_text.trim().is_empty() {
                        stdout_text.trim()
                    } else {
                        stderr_text.trim()
                    }
                ),
            });
        }
    };

    // Fail-closed signature & validity evaluation: absent or unrecognized
    // fields ALWAYS evaluate to `false` (never `.unwrap_or(true)`).
    let valid_flag = parsed.get("valid").and_then(|v| v.as_bool()).unwrap_or(false);
    let sig_status = parsed
        .get("signature_status")
        .or_else(|| parsed.get("archive_signature_status"))
        .or_else(|| parsed.get("proof").and_then(|p| p.get("signature_status")))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_lowercase();
    let sig_bool = parsed
        .get("signature_verified")
        .or_else(|| parsed.get("verified"))
        .or_else(|| parsed.get("proof").and_then(|p| p.get("signature_verified")))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let sig_verified =
        sig_bool || sig_status == "verified" || sig_status == "valid" || sig_status == "signed";
    let verified = code == 0 && valid_flag && sig_verified;

    let firmware_basename = std::path::Path::new(&req.firmware_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    let preferred_payload = if firmware_basename.contains("update") && !firmware_basename.contains("factory") {
        "update"
    } else {
        "factory"
    };
    fn payload_sha_of(entry: &serde_json::Value) -> Option<&str> {
        entry
            .get("local_sha256")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                entry
                    .get("sha256")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
            })
    }
    let esp_payload_sha = parsed
        .get("payloads")
        .and_then(|p| p.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|entry| {
                    let entry_base = entry
                        .get("path")
                        .and_then(|v| v.as_str())
                        .and_then(|p| std::path::Path::new(p).file_name())
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .to_lowercase();
                    !firmware_basename.is_empty()
                        && entry_base == firmware_basename
                        && payload_sha_of(entry).is_some()
                })
                .or_else(|| {
                    arr.iter().find(|entry| {
                        entry.get("name").and_then(|v| v.as_str()) == Some(preferred_payload)
                            && payload_sha_of(entry).is_some()
                    })
                })
                .or_else(|| {
                    arr.iter().find(|entry| {
                        matches!(
                            entry.get("name").and_then(|v| v.as_str()),
                            Some("factory") | Some("update")
                        ) && payload_sha_of(entry).is_some()
                    })
                })
                .or_else(|| arr.iter().find(|entry| payload_sha_of(entry).is_some()))
                .and_then(payload_sha_of)
        })
        .or_else(|| {
            parsed
                .get("factory")
                .or_else(|| parsed.get("update"))
                .and_then(|p| p.get("sha256"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
        });

    Ok(VerifyResult {
        ok: verified,
        verified,
        sha256: parsed
            .get("archive_sha256")
            .or_else(|| parsed.get("sha256"))
            .and_then(|v| v.as_str())
            .or(esp_payload_sha)
            .unwrap_or("")
            .to_string(),
        ed25519_status: if verified {
            "ED25519_VERIFIED".to_string()
        } else if !sig_status.is_empty() {
            format!("REFUSED ({sig_status})")
        } else {
            "VERIFICATION_REFUSED".to_string()
        },
        signer_fingerprint: parsed
            .get("signer_fingerprint")
            .or_else(|| parsed.get("signer_pubkey_hex"))
            .or_else(|| parsed.get("proof").and_then(|p| p.get("key_id")))
            .and_then(|v| v.as_str())
            .unwrap_or("unverified")
            .to_string(),
        board_match: parsed
            .get("board_target")
            .or_else(|| parsed.get("manifest").and_then(|m| m.get("board_target")))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .or(req.board_target)
            .unwrap_or_else(|| "unknown".to_string()),
        detail: if verified {
            if is_esp_artifact {
                "ESP32 .bin + companion Ed25519 manifest & SHA-256 digest verified before write."
                    .to_string()
            } else {
                "Ed25519 signature & SHA-256 digest verified before write.".to_string()
            }
        } else {
            format!(
                "Verification refused (rc={code}, valid={valid_flag}, signature_status={sig_status}): {}",
                if stderr_text.trim().is_empty() {
                    stdout_text.trim()
                } else {
                    stderr_text.trim()
                }
            )
        },
    })
}

#[tauri::command]
async fn dcent_flash(app: tauri::AppHandle, req: FlashRequest) -> Result<FlashResult, String> {
    validate_token(&req.target, "target").map_err(String::from)?;
    validate_path_token(&req.firmware_path, "firmware_path").map_err(String::from)?;
    if !req.accept_risk {
        return Err("Refusing flash without explicit A5 risk acknowledgement (accept_risk=true).".to_string());
    }

    let mut args = match req.transport.as_str() {
        "usb" => vec![
            "flash".to_string(),
            "--serial".to_string(),
            req.target.clone(),
            "--firmware".to_string(),
            req.firmware_path.clone(),
            if req.preserve_config {
                "--preserve-nvs".to_string()
            } else {
                "--no-preserve-nvs".to_string()
            },
            "--yes".to_string(),
        ],
        "k230" => {
            let k230_model =
                resolve_k230_model(req.k230_model.as_deref(), req.board_target.as_deref())?;
            let mut k_args = vec![
                "flash".to_string(),
                "--k230".to_string(),
                k230_model,
                "--firmware".to_string(),
                req.firmware_path.clone(),
                "--yes".to_string(),
            ];
            push_optional_path_flag(
                &mut k_args,
                "--k230-release-manifest",
                &req.k230_release_manifest,
                "k230_release_manifest",
            )?;
            push_optional_path_flag(
                &mut k_args,
                "--k230-release-signature",
                &req.k230_release_signature,
                "k230_release_signature",
            )?;
            push_optional_path_flag(
                &mut k_args,
                "--k230-rollback-artifact",
                &req.k230_rollback_artifact,
                "k230_rollback_artifact",
            )?;
            push_optional_path_flag(
                &mut k_args,
                "--k230-loader",
                &req.k230_loader,
                "k230_loader",
            )?;
            push_optional_path_flag(
                &mut k_args,
                "--backup-manifest",
                &req.backup_manifest,
                "backup_manifest",
            )?;
            push_optional_path_flag(
                &mut k_args,
                "--full-backup-receipt",
                &req.full_backup_receipt,
                "full_backup_receipt",
            )?;
            if req.skip_backup {
                let ack = req
                    .skip_backup_ack
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("");
                if ack.len() != 64 {
                    return Err(
                        "skip_backup requires the exact 64-hex --skip-backup-ack severe-warning identity."
                            .to_string(),
                    );
                }
                validate_token(ack, "skip_backup_ack").map_err(String::from)?;
                k_args.push("--skip-backup".to_string());
                k_args.push("--skip-backup-ack".to_string());
                k_args.push(ack.to_string());
            }
            if req.preserve_config {
                k_args.push("--no-data-erase".to_string());
            }
            k_args
        }
        _ => vec![
            "install".to_string(),
            req.target.clone(),
            "--firmware".to_string(),
            req.firmware_path.clone(),
            "--accept-risk".to_string(),
            "--yes".to_string(),
        ],
    };

    if let Some(ref backup_dir) = req.backup_dir {
        if !backup_dir.trim().is_empty() && req.transport == "lan" {
            validate_path_token(backup_dir, "backup_dir").map_err(String::from)?;
            args.push("--artifact-dir".to_string());
            args.push(backup_dir.clone());
        }
    }
    if req.accept_ds4432u_risk && matches!(req.transport.as_str(), "usb" | "lan") {
        let scope = req
            .ds4432u_scope
            .as_deref()
            .map(str::trim)
            .unwrap_or("");
        if !scope.starts_with("ds-install-v2@") {
            return Err(
                "accept_ds4432u_risk requires an exact `ds-install-v2@...` scope token from the pre-flight plan."
                    .to_string(),
            );
        }
        validate_path_token(scope, "ds4432u_scope").map_err(String::from)?;
        args.push("--accept-ds4432u-risk".to_string());
        args.push(scope.to_string());
    }
    if let Some(ref origin) = req.assume_origin {
        if !origin.trim().is_empty() && req.transport == "lan" {
            validate_token(origin, "assume_origin").map_err(String::from)?;
            args.push("--assume-origin".to_string());
            args.push(origin.clone());
        }
    }
    if let Some(ref posture) = req.post_install_posture {
        if (posture == "mining" || posture == "idle") && req.transport == "lan" {
            args.push("--post-install-posture".to_string());
            args.push(posture.clone());
        }
    }

    let sidecar = resolve_dcent_binary();
    let bin = sidecar.binary_path;

    let mut child = Command::new(&bin)
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| CliError::Spawn {
            bin: bin.clone(),
            err,
        })
        .map_err(String::from)?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let app_out = app.clone();
    let out_task = tokio::spawn(async move {
        let mut lines = Vec::new();
        if let Some(pipe) = stdout_pipe {
            let mut reader = BufReader::new(pipe).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                let _ = app_out.emit(
                    "flash-wire-log",
                    WireEventPayload {
                        stream: "stdout".to_string(),
                        line: line.clone(),
                    },
                );
                lines.push(line);
            }
        }
        lines
    });

    let app_err = app.clone();
    let err_task = tokio::spawn(async move {
        let mut lines = Vec::new();
        if let Some(pipe) = stderr_pipe {
            let mut reader = BufReader::new(pipe).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                let _ = app_err.emit(
                    "flash-wire-log",
                    WireEventPayload {
                        stream: "stderr".to_string(),
                        line: line.clone(),
                    },
                );
                lines.push(format!("[stderr] {line}"));
            }
        }
        lines
    });

    let status = child
        .wait()
        .await
        .map_err(|err| CliError::Spawn { bin, err })
        .map_err(String::from)?;
    let mut wire_log = out_task.await.unwrap_or_default();
    let mut err_lines = err_task.await.unwrap_or_default();
    wire_log.append(&mut err_lines);

    let exit_code = status.code().unwrap_or(-1);
    let ok = status.success();
    Ok(FlashResult {
        ok,
        exit_code,
        stage: if ok { "done".to_string() } else { "failed".to_string() },
        wire_log,
        detail: if ok {
            "Sovereign flash command completed. Proceed to Step 4 to verify online telemetry & first accepted share.".to_string()
        } else {
            format!("Flash command exited with status {exit_code}. Inspect Wire Console output.")
        },
    })
}

#[tauri::command]
async fn dcent_telemetry_watch(
    target: String,
    transport: String,
    post_flash_host: Option<String>,
    k230_model: Option<String>,
) -> Result<TelemetrySnapshot, String> {
    validate_token(&target, "target").map_err(String::from)?;
    let mode = transport.trim().to_lowercase();

    // Post-flash verification for ESP32 USB-serial MUST NOT call `dcent doctor <serial_port>`.
    // If the operator supplied the device's Wi-Fi IP or mDNS hostname (e.g. `bitaxe.local`),
    // query `dcent doctor <host> --json`; otherwise verify USB re-enumeration + read-only NVS.
    if mode == "usb" {
        if let Some(ref host) = post_flash_host {
            let trimmed = host.trim();
            if !trimmed.is_empty() {
                validate_token(trimmed, "post_flash_host").map_err(String::from)?;
                return run_doctor_snapshot(trimmed).await;
            }
        }
        let port_args = vec![
            "uart".to_string(),
            "list-ports".to_string(),
            "--json".to_string(),
        ];
        let (_pcode, pstdout, _pstderr) =
            run_dcent_capture(&port_args).await.map_err(String::from)?;
        let port_json: serde_json::Value = serde_json::from_slice(&pstdout).unwrap_or_default();
        let port_present = port_json
            .get("ports")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .any(|p| p.get("device").and_then(|d| d.as_str()) == Some(target.as_str()))
            })
            .unwrap_or(false);

        let nvs_args = vec![
            "nvs".to_string(),
            "dump".to_string(),
            target.clone(),
            "--json".to_string(),
        ];
        let (ncode, nstdout, nstderr) = run_dcent_capture(&nvs_args).await.map_err(String::from)?;
        let nvs_json: serde_json::Value = serde_json::from_slice(&nstdout).unwrap_or_else(|_| {
            serde_json::json!({
                "stderr": String::from_utf8_lossy(&nstderr).trim().to_string(),
            })
        });
        let nvs_ok = ncode == 0
            && nvs_json
                .get("result")
                .and_then(|r| r.get("success"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

        return Ok(TelemetrySnapshot {
            online: port_present || nvs_ok,
            hashing: false,
            first_share_accepted: false,
            version: if nvs_ok {
                "esp32-usb-nvs-verified".to_string()
            } else if port_present {
                "esp32-usb-enumerated".to_string()
            } else {
                "waiting-usb-reenum".to_string()
            },
            slot: "usb-serial".to_string(),
            hashrate_ths: None,
            power_w: None,
            max_temp_c: None,
            accepted_shares: 0,
            posture: if nvs_ok {
                "usb_serial_verified".to_string()
            } else if port_present {
                "usb_enumerated".to_string()
            } else {
                "booting".to_string()
            },
            raw_json: serde_json::json!({
                "transport": "usb",
                "serial_port": target,
                "port_enumerated": port_present,
                "nvs_probe_ok": nvs_ok,
                "nvs_probe": nvs_json,
                "hint": "Provide the ESP32 mDNS hostname (e.g. bitaxe.local) or LAN IP to poll live /api/system/info telemetry and first-share proof.",
            }),
        });
    }

    if mode == "k230" {
        if let Some(ref host) = post_flash_host {
            let trimmed = host.trim();
            if !trimmed.is_empty() {
                validate_token(trimmed, "post_flash_host").map_err(String::from)?;
                return run_doctor_snapshot(trimmed).await;
            }
        }
        let resolved_model = resolve_k230_model(k230_model.as_deref(), None)?;
        let probe_args = vec![
            "flash".to_string(),
            "--k230".to_string(),
            resolved_model.clone(),
            "--k230-probe-only".to_string(),
            "--json".to_string(),
        ];
        let (code, stdout, stderr) = run_dcent_capture(&probe_args).await.map_err(String::from)?;
        let probe_json: serde_json::Value = serde_json::from_slice(&stdout).unwrap_or_else(|_| {
            serde_json::json!({
                "stderr": String::from_utf8_lossy(&stderr).trim().to_string(),
            })
        });
        let probe_ok = code == 0
            && probe_json
                .get("results")
                .and_then(|r| r.as_array())
                .and_then(|a| a.first())
                .and_then(|row| row.get("success"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        return Ok(TelemetrySnapshot {
            online: probe_ok,
            hashing: false,
            first_share_accepted: false,
            version: format!("k230-{resolved_model}-usb"),
            slot: "k230-spi-nand".to_string(),
            hashrate_ths: None,
            power_w: None,
            max_temp_c: None,
            accepted_shares: 0,
            posture: if probe_ok {
                "k230_probe_online".to_string()
            } else {
                "booting".to_string()
            },
            raw_json: serde_json::json!({
                "transport": "k230",
                "k230_model": resolved_model,
                "probe": probe_json,
                "hint": "Provide the Avalon miner LAN IP after reboot to verify CGMiner / SDK HTTPS telemetry.",
            }),
        });
    }

    run_doctor_snapshot(&target).await
}

async fn run_doctor_snapshot(host: &str) -> Result<TelemetrySnapshot, String> {
    let args = vec![
        "doctor".to_string(),
        host.to_string(),
        "--json".to_string(),
    ];
    let (code, stdout, stderr) = run_dcent_capture(&args).await.map_err(String::from)?;
    let stdout_text = String::from_utf8_lossy(&stdout).into_owned();
    if code != 0 {
        return Ok(TelemetrySnapshot {
            online: false,
            hashing: false,
            first_share_accepted: false,
            version: "booting".to_string(),
            slot: "pending".to_string(),
            hashrate_ths: None,
            power_w: None,
            max_temp_c: None,
            accepted_shares: 0,
            posture: "booting".to_string(),
            raw_json: serde_json::json!({
                "status": "offline_or_rebooting",
                "stderr": String::from_utf8_lossy(&stderr).trim().to_string(),
            }),
        });
    }

    let raw_json: serde_json::Value = serde_json::from_str(&stdout_text).unwrap_or_default();
    let hashrate_ths = raw_json
        .get("hashrate_ths")
        .or_else(|| raw_json.get("summary").and_then(|s| s.get("hashrate_ths")))
        .and_then(|v| v.as_f64());
    let power_w = raw_json
        .get("power_w")
        .or_else(|| raw_json.get("summary").and_then(|s| s.get("power_w")))
        .and_then(|v| v.as_f64());
    let max_temp_c = raw_json
        .get("max_temp_c")
        .or_else(|| raw_json.get("summary").and_then(|s| s.get("max_temp_c")))
        .and_then(|v| v.as_f64());
    let accepted_shares = raw_json
        .get("accepted_shares")
        .or_else(|| raw_json.get("summary").and_then(|s| s.get("accepted_shares")))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let version = raw_json
        .get("version")
        .or_else(|| raw_json.get("firmware_version"))
        .and_then(|v| v.as_str())
        .unwrap_or("online")
        .to_string();
    let slot = raw_json
        .get("active_slot")
        .or_else(|| raw_json.get("slot"))
        .and_then(|v| v.as_str())
        .unwrap_or("A")
        .to_string();
    let posture = raw_json
        .get("posture")
        .or_else(|| raw_json.get("status"))
        .and_then(|v| v.as_str())
        .unwrap_or(if hashrate_ths.unwrap_or(0.0) > 0.0 {
            "mining"
        } else {
            "online"
        })
        .to_string();

    let hashing = hashrate_ths.unwrap_or(0.0) > 0.0;
    let first_share_accepted = accepted_shares > 0;

    Ok(TelemetrySnapshot {
        online: true,
        hashing,
        first_share_accepted,
        version,
        slot,
        hashrate_ths,
        power_w,
        max_temp_c,
        accepted_shares,
        posture,
        raw_json,
    })
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            dcent_sidecar_status,
            dcent_scan,
            dcent_doctor,
            dcent_help_topic,
            dcent_discover,
            dcent_plan,
            dcent_backup,
            dcent_verify,
            dcent_flash,
            dcent_telemetry_watch
        ])
        .run(tauri::generate_context!())
        .expect("error while running DCENT_Toolbox Sovereign Flasher desktop app");
}
