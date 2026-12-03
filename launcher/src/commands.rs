use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use pixel_legacy_update::client::{self, Client, Progress};
use pixel_legacy_update::hashing::hash_file;
use pixel_legacy_update::news::News;
use pixel_legacy_update::paths;
use pixel_legacy_update::store::Store;
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_opener::OpenerExt;

use crate::state::{
    ART_PACKAGE, AppState, Channel, GAME_PACKAGE, LAUNCHER_BUILD, LAUNCHER_PACKAGE, Settings,
};

const MAX_ART_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Serialize)]
pub struct Installed {
    version: u64,
    label: String,
}

#[derive(Serialize)]
pub struct Status {
    channel: Channel,
    auto_update: bool,
    installed: Option<Installed>,
    ready: bool,
    keys_configured: bool,
    running: bool,
    launcher_version: String,
    tester: bool,
}

#[derive(Serialize)]
pub struct Remote {
    version: u64,
    label: String,
    size: u64,
    needs_update: bool,
}

fn text(error: impl ToString) -> String {
    error.to_string()
}

fn build_status(state: &AppState) -> Result<Status, String> {
    let settings = state.settings();
    let store = state.store(GAME_PACKAGE)?;
    let installed = store.current().map_err(text)?;
    let ready = installed.is_some() && store.quick_check().map_err(text)?;
    Ok(Status {
        channel: settings.channel,
        auto_update: settings.auto_update,
        installed: installed.map(|m| Installed {
            version: m.version,
            label: m.label,
        }),
        ready,
        keys_configured: !state.keys.is_empty(),
        running: state.running.load(Ordering::SeqCst),
        launcher_version: format!("{} (build {LAUNCHER_BUILD})", env!("CARGO_PKG_VERSION")),
        tester: state.tester(),
    })
}

#[tauri::command]
pub async fn status(state: State<'_, AppState>) -> Result<Status, String> {
    build_status(&state)
}

#[tauri::command]
pub async fn check(state: State<'_, AppState>) -> Result<Remote, String> {
    let channel = state.settings().channel;
    let release = state
        .client()?
        .release(&state.keys, channel.name(), GAME_PACKAGE)
        .await
        .map_err(text)?;
    let store = state.store(GAME_PACKAGE)?;
    store.accept_version(&release.manifest).map_err(text)?;
    let current = store.state().map_err(text)?.current;
    Ok(Remote {
        version: release.manifest.version,
        label: release.manifest.label.clone(),
        size: release.manifest.total_size(),
        needs_update: current != Some(release.manifest.version),
    })
}

#[tauri::command]
pub async fn update(
    app: AppHandle,
    state: State<'_, AppState>,
    repair: bool,
) -> Result<Status, String> {
    let _guard = state.begin()?;
    let channel = state.settings().channel;
    let client = state.client()?;
    let release = client
        .release(&state.keys, channel.name(), GAME_PACKAGE)
        .await
        .map_err(text)?;
    let store = Arc::new(state.store(GAME_PACKAGE)?);
    let emitter = app.clone();
    client::install(
        &client,
        store,
        release,
        repair,
        move |progress: Progress| {
            let _ = emitter.emit("progress", progress);
        },
    )
    .await
    .map_err(text)?;
    build_status(&state)
}

#[tauri::command]
pub async fn news(state: State<'_, AppState>) -> Result<News, String> {
    let channel = state.settings().channel;
    state
        .client()?
        .news(&state.keys, channel.name())
        .await
        .map_err(text)
}

fn mime(path: &str) -> Option<&'static str> {
    let lower = path.to_ascii_lowercase();
    let ext = lower.rsplit('.').next()?;
    Some(match ext {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "woff2" => "font/woff2",
        _ => return None,
    })
}

#[tauri::command]
pub async fn art(state: State<'_, AppState>) -> Result<BTreeMap<String, String>, String> {
    let store = state.store(ART_PACKAGE)?;
    let mut out = BTreeMap::new();
    let Some(manifest) = store.current().map_err(text)? else {
        return Ok(out);
    };
    let root = store.version_dir(manifest.version);
    for file in &manifest.files {
        let Some(kind) = mime(&file.path) else {
            continue;
        };
        if file.size > MAX_ART_BYTES || file.path.contains('/') {
            continue;
        }
        let path = paths::join(&root, &file.path).map_err(text)?;
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if pixel_legacy_update::hashing::sha256_hex(&bytes) != file.sha256 {
            continue;
        }
        out.insert(
            file.path.clone(),
            format!("data:{kind};base64,{}", STANDARD.encode(bytes)),
        );
    }
    Ok(out)
}

#[tauri::command]
pub async fn refresh_art(state: State<'_, AppState>) -> Result<bool, String> {
    let channel = state.settings().channel;
    let client = state.client()?;
    let release = client
        .release(&state.keys, channel.name(), ART_PACKAGE)
        .await
        .map_err(text)?;
    let store = Arc::new(state.store(ART_PACKAGE)?);
    if store.state().map_err(text)?.current == Some(release.manifest.version) {
        return Ok(false);
    }
    client::install(&client, store, release, false, |_| {})
        .await
        .map_err(text)?;
    Ok(true)
}

#[tauri::command]
pub async fn play(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let guard = state.begin()?;
    let store = state.store(GAME_PACKAGE)?;
    if !store.quick_check().map_err(text)? {
        return Err("Some game files are missing. Use Repair in Settings.".into());
    }
    let (exe, dir) = store.launch_path().map_err(text)?;
    let mut child = Command::new(&exe)
        .current_dir(&dir)
        .spawn()
        .map_err(|e| format!("Could not start the game: {e}"))?;
    let running = state.running.clone();
    running.store(true, Ordering::SeqCst);
    drop(guard);
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.minimize();
    }
    std::thread::spawn(move || {
        let code = child.wait().ok().and_then(|s| s.code());
        running.store(false, Ordering::SeqCst);
        let _ = app.emit("game-exit", code);
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.unminimize();
        }
    });
    Ok(())
}

#[tauri::command]
pub async fn save_settings(
    state: State<'_, AppState>,
    channel: Channel,
    auto_update: bool,
) -> Result<Status, String> {
    let _guard = state.begin()?;
    if channel == Channel::Staging && !state.tester() {
        return Err("Staging is only for testers.".into());
    }
    state.save_settings(Settings {
        channel,
        auto_update,
    })?;
    build_status(&state)
}

#[tauri::command]
pub async fn open_folder(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let store = state.store(GAME_PACKAGE)?;
    let dir = match store.current().map_err(text)? {
        Some(manifest) => store.version_dir(manifest.version),
        None => state.root.clone(),
    };
    app.opener()
        .open_path(dir.to_string_lossy(), None::<&str>)
        .map_err(text)
}

pub fn spawn_self_update(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        if let Ok(true) = self_update(&app, &state).await {
            app.exit(0);
        }
    });
}

pub fn remove_replaced_launcher() {
    if let Ok(current) = std::env::current_exe() {
        let _ = std::fs::remove_file(current.with_extension("old"));
    }
}

async fn self_update(app: &AppHandle, state: &AppState) -> Result<bool, String> {
    let channel = Channel::Production;
    let client = Client::new(
        channel.url(),
        concat!("PixelLegacyLauncher/", env!("CARGO_PKG_VERSION")),
    )
    .map_err(text)?;
    let release = client
        .release(&state.keys, channel.name(), LAUNCHER_PACKAGE)
        .await
        .map_err(text)?;
    let version = release.manifest.version;
    if version <= LAUNCHER_BUILD {
        return Ok(false);
    }
    let current = std::env::current_exe().map_err(text)?;
    let guard = state.begin()?;
    let store = Arc::new(Store::new(&state.root, channel.name(), LAUNCHER_PACKAGE).map_err(text)?);
    if store.state().map_err(text)?.current != Some(version) {
        let _ = app.emit("launcher-update", version);
        client::install(&client, store.clone(), release, false, |_| {})
            .await
            .map_err(text)?;
    }
    let (fresh, _) = store.launch_path().map_err(text)?;
    if hash_file(&current).map_err(text)? == hash_file(&fresh).map_err(text)? {
        return Ok(false);
    }
    let _ = app.emit("launcher-update", version);
    let old = current.with_extension("old");
    let _ = std::fs::remove_file(&old);
    std::fs::rename(&current, &old).map_err(text)?;
    if let Err(error) = std::fs::copy(&fresh, &current) {
        let _ = std::fs::rename(&old, &current);
        return Err(text(error));
    }
    drop(guard);
    Command::new(&current)
        .arg("--after-update")
        .spawn()
        .map_err(text)?;
    Ok(true)
}
