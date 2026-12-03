use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use pixel_legacy_update::client::Client;
use pixel_legacy_update::signing::TrustedKeys;
use pixel_legacy_update::store::{Store, write_atomic};
use serde::{Deserialize, Serialize};

pub const ART_PACKAGE: &str = "launcher-art";
pub const LAUNCHER_BUILD: u64 = 4;

#[cfg(target_os = "windows")]
pub const LAUNCHER_PACKAGE: &str = "launcher-windows";
#[cfg(not(target_os = "windows"))]
pub const LAUNCHER_PACKAGE: &str = "launcher-linux";

#[cfg(target_os = "windows")]
pub const GAME_PACKAGE: &str = "windows";
#[cfg(not(target_os = "windows"))]
pub const GAME_PACKAGE: &str = "linux";

const PRODUCTION_URL: &str = match option_env!("PIXEL_LEGACY_PRODUCTION_URL") {
    Some(url) => url,
    None => "https://57.129.198.122/updates/",
};
const STAGING_URL: &str = match option_env!("PIXEL_LEGACY_STAGING_URL") {
    Some(url) => url,
    None => "https://57.129.198.122:8443/updates/",
};
const UPDATE_KEYS: &str = include_str!("../update-keys.txt");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    Production,
    Staging,
}

impl Channel {
    pub fn name(self) -> &'static str {
        match self {
            Channel::Production => "production",
            Channel::Staging => "staging",
        }
    }

    pub fn url(self) -> &'static str {
        match self {
            Channel::Production => PRODUCTION_URL,
            Channel::Staging => STAGING_URL,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub channel: Channel,
    pub auto_update: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            channel: Channel::Production,
            auto_update: true,
        }
    }
}

pub struct AppState {
    pub root: PathBuf,
    pub keys: TrustedKeys,
    pub settings: Mutex<Settings>,
    pub busy: AtomicBool,
    pub running: Arc<AtomicBool>,
}

pub struct BusyGuard<'a>(&'a AtomicBool);

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl AppState {
    pub fn load(root: PathBuf) -> Result<Self, Box<dyn std::error::Error>> {
        std::fs::create_dir_all(&root)?;
        let settings = std::fs::read(root.join("settings.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let keys = TrustedKeys::parse(UPDATE_KEYS)?;
        Ok(AppState {
            root,
            keys,
            settings: Mutex::new(settings),
            busy: AtomicBool::new(false),
            running: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn tester(&self) -> bool {
        self.root.join("tester").is_file()
    }

    pub fn settings(&self) -> Settings {
        let mut settings = self.settings.lock().map(|s| s.clone()).unwrap_or_default();
        if !self.tester() {
            settings.channel = Channel::Production;
        }
        settings
    }

    pub fn save_settings(&self, settings: Settings) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(&settings).map_err(|e| e.to_string())?;
        write_atomic(&self.root.join("settings.json"), &bytes).map_err(|e| e.to_string())?;
        if let Ok(mut current) = self.settings.lock() {
            *current = settings;
        }
        Ok(())
    }

    pub fn store(&self, package: &str) -> Result<Store, String> {
        Store::new(&self.root, self.settings().channel.name(), package).map_err(|e| e.to_string())
    }

    pub fn client(&self) -> Result<Client, String> {
        Client::new(
            self.settings().channel.url(),
            concat!("PixelLegacyLauncher/", env!("CARGO_PKG_VERSION")),
        )
        .map_err(|e| e.to_string())
    }

    pub fn begin(&self) -> Result<BusyGuard<'_>, String> {
        if self.running.load(Ordering::SeqCst) {
            return Err("Close the game first.".into());
        }
        if self
            .busy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err("The launcher is already working on something.".into());
        }
        Ok(BusyGuard(&self.busy))
    }
}
