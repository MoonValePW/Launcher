use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, IoContext, Result};
use crate::hashing::file_matches;
use crate::manifest::{FileEntry, Manifest};
use crate::paths;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub current: Option<u64>,
    pub previous: Option<u64>,
    pub highest: u64,
}

pub struct Store {
    dir: PathBuf,
    channel: String,
    package: String,
}

pub struct StoreLock {
    _file: File,
}

#[derive(Debug, Default)]
pub struct Plan {
    pub version: u64,
    pub ready: Vec<FileEntry>,
    pub reuse: Vec<(FileEntry, PathBuf)>,
    pub download: Vec<FileEntry>,
}

impl Plan {
    pub fn download_bytes(&self) -> u64 {
        self.download.iter().map(|f| f.size).sum()
    }
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::UnsafePath(path.display().to_string()))?;
    fs::create_dir_all(parent).ctx(|| format!("create {}", parent.display()))?;
    let tmp = path.with_extension("tmp");
    {
        let mut file = File::create(&tmp).ctx(|| format!("create {}", tmp.display()))?;
        file.write_all(bytes)
            .ctx(|| format!("write {}", tmp.display()))?;
        file.sync_all().ctx(|| format!("sync {}", tmp.display()))?;
    }
    fs::rename(&tmp, path).ctx(|| format!("replace {}", path.display()))
}

fn link_or_copy(from: &Path, to: &Path) -> Result<()> {
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent).ctx(|| format!("create {}", parent.display()))?;
    }
    let _ = fs::remove_file(to);
    if fs::hard_link(from, to).is_ok() {
        return Ok(());
    }
    fs::copy(from, to)
        .map(|_| ())
        .ctx(|| format!("copy {} to {}", from.display(), to.display()))
}

#[cfg(unix)]
pub fn apply_mode(path: &Path, exec: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if exec { 0o755 } else { 0o644 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .ctx(|| format!("set permissions on {}", path.display()))
}

#[cfg(not(unix))]
pub fn apply_mode(_path: &Path, _exec: bool) -> Result<()> {
    Ok(())
}

impl Store {
    pub fn new(root: &Path, channel: &str, package: &str) -> Result<Self> {
        for part in [channel, package] {
            if part.is_empty()
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(Error::UnsafePath(part.to_owned()));
            }
        }
        Ok(Store {
            dir: root.join(format!("{channel}-{package}")),
            channel: channel.to_owned(),
            package: package.to_owned(),
        })
    }

    pub fn channel(&self) -> &str {
        &self.channel
    }

    pub fn package(&self) -> &str {
        &self.package
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    fn versions(&self) -> PathBuf {
        self.dir.join("versions")
    }

    fn manifests(&self) -> PathBuf {
        self.dir.join("manifests")
    }

    fn staging(&self) -> PathBuf {
        self.dir.join("staging")
    }

    pub fn version_dir(&self, version: u64) -> PathBuf {
        self.versions().join(version.to_string())
    }

    pub fn staging_dir(&self, version: u64) -> PathBuf {
        self.staging().join(version.to_string())
    }

    pub fn lock(&self) -> Result<StoreLock> {
        fs::create_dir_all(&self.dir).ctx(|| format!("create {}", self.dir.display()))?;
        let path = self.dir.join("lock");
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .ctx(|| format!("open {}", path.display()))?;
        match file.try_lock() {
            Ok(()) => Ok(StoreLock { _file: file }),
            Err(_) => Err(Error::Busy(self.dir.clone())),
        }
    }

    pub fn state(&self) -> Result<State> {
        let path = self.state_path();
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| Error::invalid("state.json", e.to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
            Err(e) => Err(Error::Io {
                context: format!("read {}", path.display()),
                source: e,
            }),
        }
    }

    fn save_state(&self, state: &State) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(state)
            .map_err(|e| Error::invalid("state.json", e.to_string()))?;
        write_atomic(&self.state_path(), &bytes)
    }

    pub fn installed_manifest(&self, version: u64) -> Result<Manifest> {
        let path = self.manifests().join(format!("{version}.json"));
        let bytes = fs::read(&path).ctx(|| format!("read {}", path.display()))?;
        let manifest: Manifest = serde_json::from_slice(&bytes)
            .map_err(|e| Error::invalid(&path.display().to_string(), e.to_string()))?;
        manifest.validate(&self.channel, &self.package)?;
        if manifest.version != version {
            return Err(Error::invalid(
                &path.display().to_string(),
                "version does not match",
            ));
        }
        Ok(manifest)
    }

    pub fn current(&self) -> Result<Option<Manifest>> {
        match self.state()?.current {
            Some(version) => self.installed_manifest(version).map(Some),
            None => Ok(None),
        }
    }

    pub fn accept_version(&self, manifest: &Manifest) -> Result<()> {
        let state = self.state()?;
        if manifest.version < state.highest {
            return Err(Error::Downgrade {
                offered: manifest.version,
                seen: state.highest,
            });
        }
        Ok(())
    }

    pub fn quick_check(&self) -> Result<bool> {
        let Some(manifest) = self.current()? else {
            return Ok(false);
        };
        let root = self.version_dir(manifest.version);
        for file in &manifest.files {
            let path = paths::join(&root, &file.path)?;
            match fs::symlink_metadata(&path) {
                Ok(meta) if meta.is_file() && meta.len() == file.size => {}
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    pub fn plan(&self, manifest: &Manifest, verify_existing: bool) -> Result<Plan> {
        let mut sources: HashMap<String, PathBuf> = HashMap::new();
        let state = self.state()?;
        for version in [state.current, state.previous].into_iter().flatten() {
            if version == manifest.version && verify_existing {
                continue;
            }
            if let Ok(old) = self.installed_manifest(version) {
                let root = self.version_dir(version);
                for file in old.files {
                    if let Ok(path) = paths::join(&root, &file.path) {
                        sources.entry(file.sha256).or_insert(path);
                    }
                }
            }
        }
        if let Some(current) = state.current
            && current == manifest.version
            && verify_existing
            && let Ok(old) = self.installed_manifest(current)
        {
            let root = self.version_dir(current);
            for file in old.files {
                if let Ok(path) = paths::join(&root, &file.path) {
                    sources.entry(file.sha256).or_insert(path);
                }
            }
        }
        let staging = self.staging_dir(manifest.version);
        let mut plan = Plan {
            version: manifest.version,
            ..Plan::default()
        };
        for file in &manifest.files {
            let target = paths::join(&staging, &file.path)?;
            if file_matches(&target, file.size, &file.sha256) {
                plan.ready.push(file.clone());
            } else if let Some(source) = sources.get(&file.sha256) {
                plan.reuse.push((file.clone(), source.clone()));
            } else {
                plan.download.push(file.clone());
            }
        }
        Ok(plan)
    }

    pub fn stage_reuse(&self, version: u64, file: &FileEntry, source: &Path) -> Result<bool> {
        if !file_matches(source, file.size, &file.sha256) {
            return Ok(false);
        }
        let target = paths::join(&self.staging_dir(version), &file.path)?;
        link_or_copy(source, &target)?;
        apply_mode(&target, file.exec)?;
        Ok(true)
    }

    pub fn staging_target(&self, version: u64, file: &FileEntry) -> Result<PathBuf> {
        paths::join(&self.staging_dir(version), &file.path)
    }

    pub fn commit(&self, manifest: &Manifest, document: &[u8], signature: &str) -> Result<()> {
        let version = manifest.version;
        let staging = self.staging_dir(version);
        for file in &manifest.files {
            let path = paths::join(&staging, &file.path)?;
            let meta = fs::symlink_metadata(&path).ctx(|| format!("check {}", path.display()))?;
            if !meta.is_file() || meta.len() != file.size {
                return Err(Error::HashMismatch {
                    path: file.path.clone(),
                });
            }
            apply_mode(&path, file.exec)?;
        }
        let manifests = self.manifests();
        write_atomic(&manifests.join(format!("{version}.json")), document)?;
        write_atomic(
            &manifests.join(format!("{version}.json.sig")),
            signature.as_bytes(),
        )?;
        let target = self.version_dir(version);
        fs::create_dir_all(self.versions()).ctx(|| "create versions folder".into())?;
        let mut retired = None;
        if target.exists() {
            let aside = self.versions().join(format!("{version}.replaced"));
            let _ = fs::remove_dir_all(&aside);
            fs::rename(&target, &aside).ctx(|| format!("move aside {}", target.display()))?;
            retired = Some(aside);
        }
        fs::rename(&staging, &target).ctx(|| format!("install {}", target.display()))?;
        let mut state = self.state()?;
        if state.current != Some(version) {
            state.previous = state.current;
        }
        state.current = Some(version);
        state.highest = state.highest.max(version);
        self.save_state(&state)?;
        if let Some(aside) = retired {
            let _ = fs::remove_dir_all(aside);
        }
        self.prune(&state);
        Ok(())
    }

    fn prune(&self, state: &State) {
        let keep: Vec<String> = [state.current, state.previous]
            .into_iter()
            .flatten()
            .map(|v| v.to_string())
            .collect();
        if let Ok(entries) = fs::read_dir(self.versions()) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !keep.contains(&name) {
                    let _ = fs::remove_dir_all(entry.path());
                }
            }
        }
        if let Ok(entries) = fs::read_dir(self.manifests()) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let version = name.split('.').next().unwrap_or_default().to_owned();
                if !keep.contains(&version) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        let _ = fs::remove_dir_all(self.staging());
    }

    pub fn launch_path(&self) -> Result<(PathBuf, PathBuf)> {
        let manifest = self.current()?.ok_or(Error::NotInstalled)?;
        let launch = manifest.launch.as_deref().ok_or(Error::NotInstalled)?;
        let root = self.version_dir(manifest.version);
        let exe = paths::join(&root, launch)?;
        Ok((exe, root))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FORMAT;
    use crate::hashing::sha256_hex;

    fn manifest(version: u64, files: &[(&str, &[u8])]) -> Manifest {
        Manifest {
            format: FORMAT,
            channel: "production".into(),
            package: "linux".into(),
            version,
            label: format!("Build {version}"),
            published: 0,
            launch: Some(files[0].0.into()),
            files: files
                .iter()
                .map(|(path, bytes)| FileEntry {
                    path: (*path).into(),
                    size: bytes.len() as u64,
                    sha256: sha256_hex(bytes),
                    exec: false,
                })
                .collect(),
        }
    }

    fn install(store: &Store, m: &Manifest, contents: &HashMap<&str, &[u8]>) -> Plan {
        let plan = store.plan(m, false).unwrap();
        for (file, source) in &plan.reuse {
            assert!(store.stage_reuse(m.version, file, source).unwrap());
        }
        for file in &plan.download {
            let target = store.staging_target(m.version, file).unwrap();
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::write(&target, contents[file.path.as_str()]).unwrap();
        }
        let doc = serde_json::to_vec(m).unwrap();
        store.commit(m, &doc, "sig").unwrap();
        plan
    }

    #[test]
    fn install_update_reuses_unchanged_and_prunes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path(), "production", "linux").unwrap();
        let _lock = store.lock().unwrap();
        let v1 = manifest(1, &[("game", b"one"), ("data/a.bin", b"aaa")]);
        let contents: HashMap<&str, &[u8]> =
            [("game", b"one" as &[u8]), ("data/a.bin", b"aaa")].into();
        let plan = install(&store, &v1, &contents);
        assert_eq!(plan.download.len(), 2);
        assert!(store.quick_check().unwrap());

        let v2 = manifest(2, &[("game", b"two"), ("data/a.bin", b"aaa")]);
        let contents: HashMap<&str, &[u8]> = [("game", b"two" as &[u8])].into();
        let plan = install(&store, &v2, &contents);
        assert_eq!(plan.download.len(), 1);
        assert_eq!(plan.reuse.len(), 1);
        let state = store.state().unwrap();
        assert_eq!(state.current, Some(2));
        assert_eq!(state.previous, Some(1));

        let v3 = manifest(3, &[("game", b"three")]);
        let contents: HashMap<&str, &[u8]> = [("game", b"three" as &[u8])].into();
        install(&store, &v3, &contents);
        assert!(!store.version_dir(1).exists());
        assert!(store.version_dir(2).exists());
        assert_eq!(
            fs::read(store.launch_path().unwrap().0).unwrap(),
            b"three".to_vec()
        );
    }

    #[test]
    fn downgrade_refused_and_tamper_detected() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path(), "production", "linux").unwrap();
        let v5 = manifest(5, &[("game", b"five")]);
        let contents: HashMap<&str, &[u8]> = [("game", b"five" as &[u8])].into();
        install(&store, &v5, &contents);
        let v4 = manifest(4, &[("game", b"four")]);
        assert!(matches!(
            store.accept_version(&v4),
            Err(Error::Downgrade { .. })
        ));

        let exe = store.launch_path().unwrap().0;
        fs::write(&exe, b"evil").unwrap();
        let plan = store.plan(&v5, true).unwrap();
        assert_eq!(plan.reuse.len(), 1);
        assert!(
            !store
                .stage_reuse(5, &plan.reuse[0].0, &plan.reuse[0].1)
                .unwrap()
        );
    }

    #[test]
    fn second_lock_is_busy_and_names_validated() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path(), "production", "linux").unwrap();
        let _held = store.lock().unwrap();
        assert!(matches!(store.lock(), Err(Error::Busy(_))));
        assert!(Store::new(dir.path(), "../x", "linux").is_err());
    }
}
