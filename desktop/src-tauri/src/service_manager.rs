use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::Mutex;

#[derive(Default)]
pub struct LocalServiceState {
    pub backend_child: Mutex<Option<Child>>,
}

#[derive(Serialize, Deserialize)]
pub struct ServiceStatus {
    pub managed_pid: Option<u32>,
    pub backend_healthy: bool,
    pub health_payload: Option<serde_json::Value>,
    pub offline_db_path: String,
}

pub fn flaw_state_dir() -> Result<PathBuf, String> {
    let home = dirs::home_dir().ok_or_else(|| "Unable to resolve user home directory".to_string())?;
    let dir = home.join(".flaw");
    fs::create_dir_all(&dir).map_err(|e| format!("Failed creating .flaw state dir: {e}"))?;
    Ok(dir)
}

pub fn probe_backend_health() -> (bool, Option<serde_json::Value>) {
    let client = match reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(2))
        .build()
    {
        Ok(c) => c,
        Err(_) => return (false, None),
    };

    match client.get("http://127.0.0.1:8000/api/v1/health").send() {
        Ok(resp) if resp.status().is_success() => {
            let parsed = resp.json::<serde_json::Value>().ok();
            (true, parsed)
        }
        _ => (false, None),
    }
}

pub fn get_status(state: &LocalServiceState) -> Result<ServiceStatus, String> {
    let mut guard = state
        .backend_child
        .lock()
        .map_err(|_| "Service mutex poisoned".to_string())?;

    let mut pid = None;
    if let Some(child) = guard.as_mut() {
        match child.try_wait() {
            Ok(Some(_)) => {
                *guard = None;
            }
            Ok(None) => {
                pid = Some(child.id());
            }
            Err(_) => {
                *guard = None;
            }
        }
    }

    let (healthy, payload) = probe_backend_health();
    let db_path = flaw_state_dir()?.join("flaw_desktop.db");
    Ok(ServiceStatus {
        managed_pid: pid,
        backend_healthy: healthy,
        health_payload: payload,
        offline_db_path: db_path.to_string_lossy().to_string(),
    })
}

pub fn start_backend(state: &LocalServiceState, repo_backend_dir: Option<String>) -> Result<ServiceStatus, String> {
    let mut guard = state
        .backend_child
        .lock()
        .map_err(|_| "Service mutex poisoned".to_string())?;

    if guard.is_some() {
        drop(guard);
        return get_status(state);
    }

    let state_dir = flaw_state_dir()?;
    let db_path = state_dir.join("flaw_desktop.db");
    let evidence_dir = state_dir.join("evidence");
    fs::create_dir_all(&evidence_dir).map_err(|e| e.to_string())?;

    // Strictly fixed allowlisted invocation — never accepts arbitrary commands from frontend
    let mut cmd = Command::new("python3");
    cmd.args([
        "-m",
        "uvicorn",
        "flaw.main:app",
        "--host",
        "127.0.0.1",
        "--port",
        "8000",
    ]);
    cmd.env("DATABASE_URL", format!("sqlite:///{}", db_path.display()));
    cmd.env("FLAW_STATE_DIR", state_dir.to_string_lossy().to_string());
    cmd.env("FLAW_EVIDENCE_DIR", evidence_dir.to_string_lossy().to_string());
    if let Some(dir) = repo_backend_dir {
        cmd.current_dir(dir);
    }

    let child = cmd
        .spawn()
        .map_err(|e| format!("Failed launching local FLAW Core service: {e}"))?;
    *guard = Some(child);
    drop(guard);
    get_status(state)
}

pub fn stop_backend(state: &LocalServiceState) -> Result<ServiceStatus, String> {
    let mut guard = state
        .backend_child
        .lock()
        .map_err(|_| "Service mutex poisoned".to_string())?;

    if let Some(mut child) = guard.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    drop(guard);
    get_status(state)
}

pub fn validate_secret_key(key: &str) -> Result<(), String> {
    let valid = !key.is_empty()
        && key.len() <= 64
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    if !valid {
        return Err("Invalid secret key identifier".to_string());
    }
    Ok(())
}

pub fn read_local_vault() -> Result<HashMap<String, String>, String> {
    let path = flaw_state_dir()?.join("desktop_tokens.json");
    if !path.exists() {
        return Ok(HashMap::new());
    }
    let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
    serde_json::from_str(&raw).map_err(|e| e.to_string())
}

pub fn write_local_vault(map: &HashMap<String, String>) -> Result<(), String> {
    let path = flaw_state_dir()?.join("desktop_tokens.json");
    let raw = serde_json::to_string_pretty(map).map_err(|e| e.to_string())?;
    fs::write(&path, raw).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}
