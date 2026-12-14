mod service_manager;

use service_manager::{
    get_status, read_local_vault, start_backend, stop_backend, validate_secret_key, write_local_vault,
    LocalServiceState, ServiceStatus,
};
use tauri::State;
use tauri_plugin_notification::NotificationExt;

#[tauri::command]
fn flaw_get_service_status(state: State<'_, LocalServiceState>) -> Result<ServiceStatus, String> {
    get_status(&state)
}

#[tauri::command]
fn flaw_start_local_service(
    state: State<'_, LocalServiceState>,
    backend_dir: Option<String>,
) -> Result<ServiceStatus, String> {
    start_backend(&state, backend_dir)
}

#[tauri::command]
fn flaw_stop_local_service(state: State<'_, LocalServiceState>) -> Result<ServiceStatus, String> {
    stop_backend(&state)
}

#[tauri::command]
fn flaw_store_desktop_secret(key: String, value: String) -> Result<(), String> {
    validate_secret_key(&key)?;
    let mut map = read_local_vault()?;
    map.insert(key, value);
    write_local_vault(&map)
}

#[tauri::command]
fn flaw_read_desktop_secret(key: String) -> Result<Option<String>, String> {
    validate_secret_key(&key)?;
    let map = read_local_vault()?;
    Ok(map.get(&key).cloned())
}

#[tauri::command]
fn flaw_send_desktop_notification(
    app: tauri::AppHandle,
    title: String,
    body: String,
) -> Result<(), String> {
    app.notification()
        .builder()
        .title(title)
        .body(body)
        .show()
        .map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(LocalServiceState::default())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .invoke_handler(tauri::generate_handler![
            flaw_get_service_status,
            flaw_start_local_service,
            flaw_stop_local_service,
            flaw_store_desktop_secret,
            flaw_read_desktop_secret,
            flaw_send_desktop_notification,
        ])
        .run(tauri::generate_context!())
        .expect("error while running FLAW desktop application");
}
