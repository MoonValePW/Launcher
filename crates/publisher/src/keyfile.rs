use std::fs;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::fail::{Fail, Outcome};

const AAD: &[u8] = b"pixel-legacy-signing-key/v1";
const MEMORY_KIB: u32 = 256 * 1024;
const PASSES: u32 = 4;
const LANES: u32 = 1;
pub const MIN_PASSPHRASE: usize = 12;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    format: u32,
    kdf: String,
    memory_kib: u32,
    passes: u32,
    lanes: u32,
    salt: String,
    nonce: String,
    secret: String,
    public_key: String,
}

fn derive(
    passphrase: &str,
    salt: &[u8],
    memory: u32,
    passes: u32,
    lanes: u32,
) -> Outcome<Zeroizing<[u8; 32]>> {
    let params =
        Params::new(memory, passes, lanes, Some(32)).map_err(|e| Fail::msg(e.to_string()))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
        .map_err(|e| Fail::msg(e.to_string()))?;
    Ok(out)
}

fn random<const N: usize>() -> Outcome<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| Fail::msg(e.to_string()))?;
    Ok(out)
}

pub fn generate(path: &Path, passphrase: &str) -> Outcome<SigningKey> {
    let seed = Zeroizing::new(random::<32>()?);
    let key = SigningKey::from_bytes(&seed);
    let salt = random::<16>()?;
    let nonce = random::<24>()?;
    let wrapping = derive(passphrase, &salt, MEMORY_KIB, PASSES, LANES)?;
    let cipher = XChaCha20Poly1305::new_from_slice(wrapping.as_ref())
        .map_err(|e| Fail::msg(e.to_string()))?;
    let nonce_value = XNonce::try_from(&nonce[..]).map_err(|_| Fail::msg("bad nonce length"))?;
    let secret = cipher
        .encrypt(
            &nonce_value,
            Payload {
                msg: seed.as_ref(),
                aad: AAD,
            },
        )
        .map_err(|_| Fail::msg("could not encrypt the key"))?;
    let file = KeyFile {
        format: 1,
        kdf: "argon2id".into(),
        memory_kib: MEMORY_KIB,
        passes: PASSES,
        lanes: LANES,
        salt: STANDARD.encode(salt),
        nonce: STANDARD.encode(nonce),
        secret: STANDARD.encode(secret),
        public_key: STANDARD.encode(key.verifying_key().to_bytes()),
    };
    let text = serde_json::to_string_pretty(&file).map_err(|e| Fail::msg(e.to_string()))?;
    write_private(path, text.as_bytes())?;
    Ok(key)
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> Outcome<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| Fail::io(path, e))?;
    file.write_all(bytes).map_err(|e| Fail::io(path, e))
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> Outcome<()> {
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| Fail::io(path, e))?;
    file.write_all(bytes).map_err(|e| Fail::io(path, e))
}

fn read(path: &Path) -> Outcome<KeyFile> {
    let text = fs::read_to_string(path).map_err(|e| Fail::io(path, e))?;
    let file: KeyFile =
        serde_json::from_str(&text).map_err(|e| Fail::msg(format!("{}: {e}", path.display())))?;
    if file.format != 1 || file.kdf != "argon2id" {
        return Err(Fail::msg("unsupported key file"));
    }
    Ok(file)
}

pub fn public_key(path: &Path) -> Outcome<String> {
    Ok(read(path)?.public_key)
}

pub fn unlock(path: &Path, passphrase: &str) -> Outcome<SigningKey> {
    let file = read(path)?;
    let decode = |value: &str| {
        STANDARD
            .decode(value)
            .map_err(|_| Fail::msg("corrupt key file"))
    };
    let salt = decode(&file.salt)?;
    let nonce = decode(&file.nonce)?;
    let secret = decode(&file.secret)?;
    let wrapping = derive(passphrase, &salt, file.memory_kib, file.passes, file.lanes)?;
    let cipher = XChaCha20Poly1305::new_from_slice(wrapping.as_ref())
        .map_err(|e| Fail::msg(e.to_string()))?;
    let nonce_value = XNonce::try_from(&nonce[..]).map_err(|_| Fail::msg("corrupt key file"))?;
    let seed = Zeroizing::new(
        cipher
            .decrypt(
                &nonce_value,
                Payload {
                    msg: &secret,
                    aad: AAD,
                },
            )
            .map_err(|_| Fail::msg("wrong passphrase or damaged key file"))?,
    );
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
        seed.as_slice()
            .try_into()
            .map_err(|_| Fail::msg("corrupt key file"))?,
    );
    let key = SigningKey::from_bytes(&seed);
    if STANDARD.encode(key.verifying_key().to_bytes()) != file.public_key {
        return Err(Fail::msg("key file public key does not match its secret"));
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_unlock_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.json");
        let key = generate(&path, "correct horse battery").unwrap();
        let again = unlock(&path, "correct horse battery").unwrap();
        assert_eq!(key.to_bytes(), again.to_bytes());
        assert!(unlock(&path, "wrong passphrase!").is_err());
        assert!(generate(&path, "correct horse battery").is_err());
    }
}
