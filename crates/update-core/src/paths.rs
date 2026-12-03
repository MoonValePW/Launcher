use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

const RESERVED: [&str; 22] = [
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

const MAX_PATH_BYTES: usize = 240;
const MAX_DEPTH: usize = 32;

pub fn validate(path: &str) -> Result<()> {
    let bad = || Error::UnsafePath(path.to_owned());
    if path.is_empty() || path.len() > MAX_PATH_BYTES {
        return Err(bad());
    }
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() > MAX_DEPTH {
        return Err(bad());
    }
    for part in parts {
        if part.is_empty() || part == "." || part == ".." {
            return Err(bad());
        }
        if part.ends_with('.') || part.ends_with(' ') || part.starts_with(' ') {
            return Err(bad());
        }
        if part
            .chars()
            .any(|c| c.is_control() || matches!(c, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        {
            return Err(bad());
        }
        let stem = part.split('.').next().unwrap_or(part).to_ascii_lowercase();
        if RESERVED.contains(&stem.as_str()) {
            return Err(bad());
        }
    }
    Ok(())
}

pub fn validate_unique<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<()> {
    let mut seen = HashSet::new();
    let mut dirs = HashSet::new();
    let mut files = Vec::new();
    for path in paths {
        validate(path)?;
        if !seen.insert(path.to_lowercase()) {
            return Err(Error::UnsafePath(format!("{path} (duplicate)")));
        }
        let lower = path.to_lowercase();
        let mut rest = lower.as_str();
        while let Some((parent, _)) = rest.rsplit_once('/') {
            dirs.insert(parent.to_owned());
            rest = parent;
        }
        files.push(lower);
    }
    for file in files {
        if dirs.contains(&file) {
            return Err(Error::UnsafePath(format!("{file} (file and folder)")));
        }
    }
    Ok(())
}

pub fn join(root: &Path, relative: &str) -> Result<PathBuf> {
    validate(relative)?;
    let mut out = root.to_path_buf();
    for part in relative.split('/') {
        out.push(part);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_normal_paths() {
        for ok in [
            "Pixel Legacy.exe",
            "Pixel Legacy_Data/Managed/Assembly-CSharp.dll",
            "UnityPlayer.so",
            "a/b/c.txt",
        ] {
            assert!(validate(ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn rejects_escapes_and_tricks() {
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "a/../../x",
            "a//b",
            "./a",
            "C:/Windows/x.dll",
            "a\\b",
            "con.txt",
            "dir/NUL",
            "trailing.",
            "trailing ",
            "a/\u{0}b",
            "x:stream",
        ] {
            assert!(validate(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn rejects_case_duplicates_and_file_folder_clash() {
        assert!(validate_unique(["A.dll", "a.dll"]).is_err());
        assert!(validate_unique(["data", "data/file"]).is_err());
        assert!(validate_unique(["data/a", "data/b"]).is_ok());
    }
}
