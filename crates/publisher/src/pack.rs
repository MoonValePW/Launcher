use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use pixel_legacy_update::hashing::{file_matches, hash_file};
use pixel_legacy_update::manifest::{self, FileEntry, Manifest};
use pixel_legacy_update::news::{self, News, NewsItem};
use pixel_legacy_update::signing::{TrustedKeys, sign};
use pixel_legacy_update::store::write_atomic;
use pixel_legacy_update::{FORMAT, document_name, object_path, paths, signature_name};
use serde::Deserialize;
use walkdir::WalkDir;

use crate::fail::{Fail, Outcome};

pub const PACKAGES: [&str; 5] = [
    "windows",
    "linux",
    "launcher-art",
    "launcher-windows",
    "launcher-linux",
];
pub const CHANNELS: [&str; 2] = ["production", "staging"];

const SKIPPED_SUFFIXES: [&str; 3] = [
    "_BackUpThisFolder_ButDontShipItWithYourGame",
    "_BurstDebugInformation_DoNotShip",
    "_DoNotShip",
];

pub struct PackOptions<'a> {
    pub source: &'a Path,
    pub out: &'a Path,
    pub channel: &'a str,
    pub package: &'a str,
    pub version: u64,
    pub label: &'a str,
    pub launch: Option<&'a str>,
    pub exec: &'a [String],
}

pub fn channel_dir(out: &Path, channel: &str) -> Outcome<PathBuf> {
    if !CHANNELS.contains(&channel) {
        return Err(Fail::msg(format!("channel must be one of {CHANNELS:?}")));
    }
    Ok(out.join(channel))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

fn skipped(relative: &str) -> bool {
    relative
        .split('/')
        .any(|part| SKIPPED_SUFFIXES.iter().any(|s| part.ends_with(s)))
}

fn collect(source: &Path) -> Outcome<Vec<(String, PathBuf)>> {
    let mut files = Vec::new();
    for entry in WalkDir::new(source).follow_links(false).sort_by_file_name() {
        let entry = entry.map_err(|e| Fail::msg(e.to_string()))?;
        let relative = entry
            .path()
            .strip_prefix(source)
            .map_err(|e| Fail::msg(e.to_string()))?;
        let relative = relative
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        if relative.is_empty() || skipped(&relative) {
            continue;
        }
        let kind = entry.file_type();
        if kind.is_symlink() {
            return Err(Fail::msg(format!(
                "{relative} is a link; links are not shipped"
            )));
        }
        if kind.is_file() {
            files.push((relative, entry.path().to_path_buf()));
        }
    }
    if files.is_empty() {
        return Err(Fail::msg(format!("{} has no files", source.display())));
    }
    Ok(files)
}

fn store_object(channel_dir: &Path, path: &Path, sha256: &str, size: u64) -> Outcome<()> {
    let target = channel_dir.join(object_path(sha256));
    if file_matches(&target, size, sha256) {
        return Ok(());
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| Fail::io(parent, e))?;
    }
    let part = target.with_extension("part");
    fs::copy(path, &part).map_err(|e| Fail::io(path, e))?;
    if !file_matches(&part, size, sha256) {
        let _ = fs::remove_file(&part);
        return Err(Fail::msg(format!(
            "{} changed while it was being packed",
            path.display()
        )));
    }
    fs::rename(&part, &target).map_err(|e| Fail::io(&target, e))
}

fn published_version(dir: &Path, package: &str) -> Option<u64> {
    let bytes = fs::read(dir.join(document_name(package))).ok()?;
    serde_json::from_slice::<Manifest>(&bytes)
        .ok()
        .map(|m| m.version)
}

fn write_signed(dir: &Path, key: &SigningKey, package: &str, document: &[u8]) -> Outcome<()> {
    let name = document_name(package);
    let signature = sign(key, &name, document);
    let keys = TrustedKeys::from_keys(vec![key.verifying_key()]);
    keys.verify(&name, document, &signature)?;
    write_atomic(&dir.join(&name), document)?;
    write_atomic(&dir.join(signature_name(package)), signature.as_bytes())?;
    Ok(())
}

pub fn pack(key: &SigningKey, options: &PackOptions<'_>) -> Outcome<Manifest> {
    if !PACKAGES.contains(&options.package) {
        return Err(Fail::msg(format!("package must be one of {PACKAGES:?}")));
    }
    let dir = channel_dir(options.out, options.channel)?;
    if let Some(previous) = published_version(&dir, options.package)
        && options.version <= previous
    {
        return Err(Fail::msg(format!(
            "version {} must be higher than the published {previous}; launchers refuse older builds",
            options.version
        )));
    }
    let launch = match (options.package, options.launch) {
        ("launcher-art", _) => None,
        (_, Some(launch)) => Some(launch.replace('\\', "/")),
        (_, None) => return Err(Fail::msg("--launch is required for game packages")),
    };
    let exec: Vec<String> = options.exec.iter().map(|e| e.replace('\\', "/")).collect();
    let mut files = Vec::new();
    for (relative, path) in collect(options.source)? {
        paths::validate(&relative)?;
        let (sha256, size) = hash_file(&path)?;
        store_object(&dir, &path, &sha256, size)?;
        let is_exec = options.package == "linux"
            && (launch.as_deref() == Some(relative.as_str()) || exec.contains(&relative));
        files.push(FileEntry {
            path: relative,
            size,
            sha256,
            exec: is_exec,
        });
        eprint!("\rpacked {} files", files.len());
    }
    eprintln!();
    let manifest = Manifest {
        format: FORMAT,
        channel: options.channel.to_owned(),
        package: options.package.to_owned(),
        version: options.version,
        label: options.label.to_owned(),
        published: now(),
        launch,
        files,
    };
    manifest.validate(options.channel, options.package)?;
    let document = serde_json::to_vec_pretty(&manifest).map_err(|e| Fail::msg(e.to_string()))?;
    write_signed(&dir, key, options.package, &document)?;
    Ok(manifest)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewsInput {
    #[serde(default)]
    headline: String,
    items: Vec<NewsItem>,
}

pub fn news(key: &SigningKey, input: &Path, out: &Path, channel: &str) -> Outcome<News> {
    let dir = channel_dir(out, channel)?;
    let text = fs::read_to_string(input).map_err(|e| Fail::io(input, e))?;
    let input: NewsInput =
        serde_json::from_str(&text).map_err(|e| Fail::msg(format!("news file: {e}")))?;
    let news = News {
        format: FORMAT,
        channel: channel.to_owned(),
        published: now(),
        headline: input.headline,
        items: input.items,
    };
    news.validate(channel)?;
    let document = serde_json::to_vec_pretty(&news).map_err(|e| Fail::msg(e.to_string()))?;
    write_signed(&dir, key, news::NEWS_PACKAGE, &document)?;
    Ok(news)
}

pub fn promote(
    key: &SigningKey,
    out: &Path,
    package: &str,
    from: &str,
    to: &str,
) -> Outcome<Manifest> {
    if !PACKAGES.contains(&package) {
        return Err(Fail::msg(format!("package must be one of {PACKAGES:?}")));
    }
    if from == to {
        return Err(Fail::msg("--from and --to must be different channels"));
    }
    let source = channel_dir(out, from)?;
    let target = channel_dir(out, to)?;
    let document_path = source.join(document_name(package));
    let document = fs::read(&document_path).map_err(|e| Fail::io(&document_path, e))?;
    let signature_path = source.join(signature_name(package));
    let signature =
        fs::read_to_string(&signature_path).map_err(|e| Fail::io(&signature_path, e))?;
    let keys = TrustedKeys::from_keys(vec![key.verifying_key()]);
    let mut manifest = manifest::open_verified(&keys, from, package, &document, &signature)?;
    if let Some(live) = published_version(&target, package)
        && manifest.version <= live
    {
        return Err(Fail::msg(format!(
            "{package} {} is not newer than {to}'s {live}",
            manifest.version
        )));
    }
    for file in &manifest.files {
        let name = object_path(&file.sha256);
        let wanted = target.join(&name);
        if file_matches(&wanted, file.size, &file.sha256) {
            continue;
        }
        let existing = source.join(&name);
        if !file_matches(&existing, file.size, &file.sha256) {
            return Err(Fail::msg(format!(
                "{package}: object for {} is missing or damaged in {from}",
                file.path
            )));
        }
        if let Some(parent) = wanted.parent() {
            fs::create_dir_all(parent).map_err(|e| Fail::io(parent, e))?;
        }
        let _ = fs::remove_file(&wanted);
        if fs::hard_link(&existing, &wanted).is_err() {
            fs::copy(&existing, &wanted).map_err(|e| Fail::io(&wanted, e))?;
        }
    }
    manifest.channel = to.to_owned();
    manifest.published = now();
    manifest.validate(to, package)?;
    let document = serde_json::to_vec_pretty(&manifest).map_err(|e| Fail::msg(e.to_string()))?;
    fs::create_dir_all(&target).map_err(|e| Fail::io(&target, e))?;
    write_signed(&target, key, package, &document)?;
    Ok(manifest)
}

pub struct Checked {
    pub documents: Vec<String>,
    pub objects: Vec<String>,
}

pub fn verify(keys: &TrustedKeys, out: &Path, channel: &str) -> Outcome<Checked> {
    let dir = channel_dir(out, channel)?;
    let mut checked = Checked {
        documents: Vec::new(),
        objects: Vec::new(),
    };
    for package in PACKAGES {
        let document_path = dir.join(document_name(package));
        let Ok(document) = fs::read(&document_path) else {
            continue;
        };
        let signature_path = dir.join(signature_name(package));
        let signature =
            fs::read_to_string(&signature_path).map_err(|e| Fail::io(&signature_path, e))?;
        let manifest = manifest::open_verified(keys, channel, package, &document, &signature)?;
        for file in &manifest.files {
            let object = dir.join(object_path(&file.sha256));
            if !file_matches(&object, file.size, &file.sha256) {
                return Err(Fail::msg(format!(
                    "{package}: object for {} is missing or damaged",
                    file.path
                )));
            }
            checked.objects.push(file.sha256.clone());
        }
        checked.documents.push(document_name(package));
        checked.documents.push(signature_name(package));
    }
    let news_path = dir.join(document_name(news::NEWS_PACKAGE));
    if let Ok(document) = fs::read(&news_path) {
        let signature_path = dir.join(signature_name(news::NEWS_PACKAGE));
        let signature =
            fs::read_to_string(&signature_path).map_err(|e| Fail::io(&signature_path, e))?;
        news::open_verified(keys, channel, &document, &signature)?;
        checked.documents.push(document_name(news::NEWS_PACKAGE));
        checked.documents.push(signature_name(news::NEWS_PACKAGE));
    }
    if checked.documents.is_empty() {
        return Err(Fail::msg(format!(
            "nothing has been packed for {channel} yet"
        )));
    }
    checked.objects.sort();
    checked.objects.dedup();
    Ok(checked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_then_verify() {
        let src = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();
        fs::write(src.path().join("Game.x86_64"), b"elf").unwrap();
        fs::create_dir_all(src.path().join("Game_Data/Managed")).unwrap();
        fs::write(src.path().join("Game_Data/Managed/a.dll"), b"dll").unwrap();
        fs::create_dir_all(src.path().join("Game_BurstDebugInformation_DoNotShip")).unwrap();
        fs::write(
            src.path().join("Game_BurstDebugInformation_DoNotShip/x"),
            b"no",
        )
        .unwrap();
        let key = SigningKey::from_bytes(&[5; 32]);
        let options = PackOptions {
            source: src.path(),
            out: out.path(),
            channel: "staging",
            package: "linux",
            version: 7,
            label: "Test",
            launch: Some("Game.x86_64"),
            exec: &[],
        };
        let manifest = pack(&key, &options).unwrap();
        assert_eq!(manifest.files.len(), 2);
        assert!(manifest.find("Game.x86_64").unwrap().exec);
        let keys = TrustedKeys::from_keys(vec![key.verifying_key()]);
        let checked = verify(&keys, out.path(), "staging").unwrap();
        assert_eq!(checked.objects.len(), 2);
        assert!(pack(&key, &options).is_err());

        let promoted = promote(&key, out.path(), "linux", "staging", "production").unwrap();
        assert_eq!(promoted.channel, "production");
        assert_eq!(promoted.version, 7);
        assert_eq!(promoted.files, manifest.files);
        let live = verify(&keys, out.path(), "production").unwrap();
        assert_eq!(live.objects, checked.objects);
        assert!(promote(&key, out.path(), "linux", "staging", "production").is_err());
        assert!(promote(&key, out.path(), "linux", "staging", "staging").is_err());
        let stranger = SigningKey::from_bytes(&[6; 32]);
        assert!(promote(&stranger, out.path(), "linux", "production", "staging").is_err());

        let object = out
            .path()
            .join("staging")
            .join(object_path(&manifest.files[0].sha256));
        fs::write(object, b"tampered").unwrap();
        assert!(verify(&keys, out.path(), "staging").is_err());
    }
}
