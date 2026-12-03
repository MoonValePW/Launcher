#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

mod commands;
mod state;

use tauri::Manager;

use crate::state::AppState;

fn main() {
    if std::env::args().any(|arg| arg == "--after-update") {
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    commands::remove_replaced_launcher();
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.set_focus();
            }
        }))
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let root = app.path().app_local_data_dir()?;
            app.manage(AppState::load(root)?);
            commands::spawn_self_update(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::status,
            commands::check,
            commands::update,
            commands::news,
            commands::art,
            commands::refresh_art,
            commands::play,
            commands::save_settings,
            commands::open_folder,
        ])
        .build(tauri::generate_context!());
    match app {
        Ok(app) => app.run(|_, _| {}),
        Err(error) => eprintln!("Pixel Legacy launcher failed to start: {error}"),
    }
}
