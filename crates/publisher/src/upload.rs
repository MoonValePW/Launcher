use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use flate2::Compression;
use flate2::write::GzEncoder;
use pixel_legacy_update::hashing::is_sha256_hex;
use pixel_legacy_update::object_path;
use pixel_legacy_update::signing::TrustedKeys;

use crate::fail::{Fail, Outcome};
use crate::pack::{channel_dir, verify};

pub struct Target<'a> {
    pub host: &'a str,
    pub port: u16,
    pub identity: Option<&'a Path>,
}

fn ssh(target: &Target<'_>, verb: &str, channel: &str) -> Command {
    let mut command = Command::new("ssh");
    command
        .arg("-p")
        .arg(target.port.to_string())
        .arg("-o")
        .arg("StrictHostKeyChecking=yes")
        .arg("-o")
        .arg("IdentitiesOnly=yes")
        .arg("-o")
        .arg("PreferredAuthentications=publickey")
        .arg("-o")
        .arg("PasswordAuthentication=no")
        .arg("-o")
        .arg("KbdInteractiveAuthentication=no");
    if let Some(identity) = target.identity {
        command.arg("-i").arg(identity);
    }
    command.arg(target.host).arg("--").arg(verb).arg(channel);
    command
}

fn remote_objects(target: &Target<'_>, channel: &str) -> Outcome<HashSet<String>> {
    let output = ssh(target, "objects", channel)
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| Fail::msg(format!("could not run ssh: {e}")))?;
    if !output.status.success() {
        return Err(Fail::msg("listing the server's files failed"));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| is_sha256_hex(line))
        .map(str::to_owned)
        .collect())
}

fn send(input: &mut impl Read, output: &mut impl Write, total: u64) -> io::Result<()> {
    let mut buffer = vec![0u8; 1 << 16];
    let mut sent = 0u64;
    let mut shown = u64::MAX;
    loop {
        let read = input.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        output.write_all(&buffer[..read])?;
        sent += read as u64;
        let percent = (sent * 100).checked_div(total).unwrap_or(100);
        if percent != shown {
            shown = percent;
            eprint!(
                "\rsent {:.1} of {:.1} MB ({percent}%)",
                sent as f64 / 1_048_576.0,
                total as f64 / 1_048_576.0
            );
        }
    }
    output.flush()?;
    eprintln!();
    Ok(())
}

pub fn upload(keys: &TrustedKeys, out: &Path, channel: &str, target: &Target<'_>) -> Outcome<()> {
    if target.host.starts_with('-') {
        return Err(Fail::msg("host must not start with -"));
    }
    let dir = channel_dir(out, channel)?;
    let checked = verify(keys, out, channel)?;
    let existing = remote_objects(target, channel)?;
    let missing: Vec<&String> = checked
        .objects
        .iter()
        .filter(|sha| !existing.contains(*sha))
        .collect();

    let bundle_path = out.join(format!(".upload-{channel}.tar.gz"));
    {
        let file = File::create(&bundle_path).map_err(|e| Fail::io(&bundle_path, e))?;
        let encoder = GzEncoder::new(BufWriter::new(file), Compression::fast());
        let mut tar = tar::Builder::new(encoder);
        tar.mode(tar::HeaderMode::Deterministic);
        for sha in &missing {
            let name = object_path(sha);
            let path = dir.join(&name);
            tar.append_path_with_name(&path, &name)
                .map_err(|e| Fail::io(&path, e))?;
        }
        for name in &checked.documents {
            let path = dir.join(name);
            tar.append_path_with_name(&path, name)
                .map_err(|e| Fail::io(&path, e))?;
        }
        let encoder = tar.into_inner().map_err(|e| Fail::io(&bundle_path, e))?;
        let writer = encoder.finish().map_err(|e| Fail::io(&bundle_path, e))?;
        writer
            .into_inner()
            .map_err(|e| Fail::msg(e.to_string()))?
            .sync_all()
            .map_err(|e| Fail::io(&bundle_path, e))?;
    }
    let size = fs::metadata(&bundle_path)
        .map(|m| m.len())
        .unwrap_or_default();
    eprintln!(
        "uploading {} new files and {} signed documents ({:.1} MB)",
        missing.len(),
        checked.documents.len(),
        size as f64 / 1_048_576.0
    );
    let result = (|| {
        let mut child = ssh(target, "install", channel)
            .stdin(Stdio::piped())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| Fail::msg(format!("could not run ssh: {e}")))?;
        {
            let mut stdin = child
                .stdin
                .take()
                .ok_or_else(|| Fail::msg("ssh closed its input"))?;
            let mut bundle = File::open(&bundle_path).map_err(|e| Fail::io(&bundle_path, e))?;
            send(&mut bundle, &mut stdin, size).map_err(|e| Fail::io(&bundle_path, e))?;
        }
        let status = child.wait().map_err(|e| Fail::msg(e.to_string()))?;
        if !status.success() {
            return Err(Fail::msg(
                "the server refused the upload; nothing was changed",
            ));
        }
        Ok(())
    })();
    let _ = fs::remove_file(&bundle_path);
    result
}
