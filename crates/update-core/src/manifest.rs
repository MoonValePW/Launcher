use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::hashing::is_sha256_hex;
use crate::signing::TrustedKeys;
use crate::{FORMAT, MAX_DOCUMENT_BYTES, MAX_FILE_BYTES, MAX_FILES, document_name, paths};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exec: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: u32,
    pub channel: String,
    pub package: String,
    pub version: u64,
    pub label: String,
    pub published: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch: Option<String>,
    pub files: Vec<FileEntry>,
}

impl Manifest {
    pub fn total_size(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }

    pub fn find(&self, path: &str) -> Option<&FileEntry> {
        self.files.iter().find(|f| f.path == path)
    }

    pub fn validate(&self, channel: &str, package: &str) -> Result<()> {
        let name = document_name(package);
        if self.format != FORMAT {
            return Err(Error::invalid(&name, "unsupported format"));
        }
        if self.channel != channel {
            return Err(Error::invalid(&name, "published for a different channel"));
        }
        if self.package != package {
            return Err(Error::invalid(&name, "describes a different package"));
        }
        if self.version == 0 {
            return Err(Error::invalid(&name, "version must be above zero"));
        }
        if self.label.chars().count() > 120 || self.label.chars().any(char::is_control) {
            return Err(Error::invalid(&name, "label is not allowed"));
        }
        if self.files.is_empty() || self.files.len() > MAX_FILES {
            return Err(Error::invalid(&name, "file count out of range"));
        }
        let mut total = 0u64;
        for file in &self.files {
            if !is_sha256_hex(&file.sha256) {
                return Err(Error::invalid(&name, format!("bad hash for {}", file.path)));
            }
            if file.size > MAX_FILE_BYTES {
                return Err(Error::TooLarge {
                    what: file.path.clone(),
                });
            }
            total = total.saturating_add(file.size);
        }
        if total > MAX_FILE_BYTES * 4 {
            return Err(Error::TooLarge { what: name.clone() });
        }
        paths::validate_unique(self.files.iter().map(|f| f.path.as_str()))?;
        if let Some(launch) = &self.launch
            && self.find(launch).is_none()
        {
            return Err(Error::invalid(&name, "launch file is not in the package"));
        }
        Ok(())
    }
}

pub fn open_verified(
    keys: &TrustedKeys,
    channel: &str,
    package: &str,
    document: &[u8],
    signature: &str,
) -> Result<Manifest> {
    let name = document_name(package);
    if document.len() > MAX_DOCUMENT_BYTES {
        return Err(Error::TooLarge { what: name });
    }
    keys.verify(&name, document, signature)?;
    let manifest: Manifest =
        serde_json::from_slice(document).map_err(|e| Error::invalid(&name, e.to_string()))?;
    manifest.validate(channel, package)?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::sign;
    use ed25519_dalek::SigningKey;

    fn sample() -> Manifest {
        Manifest {
            format: FORMAT,
            channel: "production".into(),
            package: "windows".into(),
            version: 43,
            label: "Winter Update".into(),
            published: 1,
            launch: Some("Pixel Legacy.exe".into()),
            files: vec![FileEntry {
                path: "Pixel Legacy.exe".into(),
                size: 3,
                sha256: "a".repeat(64),
                exec: true,
            }],
        }
    }

    #[test]
    fn verified_manifest_opens() {
        let key = SigningKey::from_bytes(&[3; 32]);
        let keys = TrustedKeys::from_keys(vec![key.verifying_key()]);
        let bytes = serde_json::to_vec(&sample()).unwrap_or_default();
        let sig = sign(&key, "windows.json", &bytes);
        let opened = open_verified(&keys, "production", "windows", &bytes, &sig);
        assert!(matches!(opened, Ok(m) if m.version == 43));
    }

    #[test]
    fn wrong_channel_or_package_rejected() {
        let key = SigningKey::from_bytes(&[3; 32]);
        let keys = TrustedKeys::from_keys(vec![key.verifying_key()]);
        let bytes = serde_json::to_vec(&sample()).unwrap_or_default();
        let sig = sign(&key, "windows.json", &bytes);
        assert!(open_verified(&keys, "staging", "windows", &bytes, &sig).is_err());
        let sig = sign(&key, "linux.json", &bytes);
        assert!(open_verified(&keys, "production", "linux", &bytes, &sig).is_err());
    }

    #[test]
    fn unknown_fields_and_bad_entries_rejected() {
        let mut m = sample();
        m.files[0].path = "../evil.exe".into();
        assert!(m.validate("production", "windows").is_err());
        let mut m = sample();
        m.files[0].sha256 = "A".repeat(64);
        assert!(m.validate("production", "windows").is_err());
        let mut m = sample();
        m.launch = Some("other.exe".into());
        assert!(m.validate("production", "windows").is_err());
        let text = r#"{"format":1,"channel":"production","package":"windows","version":1,"label":"","published":0,"files":[],"extra":1}"#;
        assert!(serde_json::from_str::<Manifest>(text).is_err());
    }
}
