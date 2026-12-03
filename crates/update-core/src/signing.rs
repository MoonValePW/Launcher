use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::error::{Error, Result};

const CONTEXT: &[u8] = b"pixel-legacy-update/v1\n";

pub fn message(name: &str, document: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(CONTEXT.len() + name.len() + 1 + document.len());
    out.extend_from_slice(CONTEXT);
    out.extend_from_slice(name.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(document);
    out
}

#[derive(Clone)]
pub struct TrustedKeys(Vec<VerifyingKey>);

impl TrustedKeys {
    pub fn parse(text: &str) -> Result<Self> {
        let mut keys = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            keys.push(parse_public_key(line)?);
        }
        Ok(TrustedKeys(keys))
    }

    pub fn from_keys(keys: Vec<VerifyingKey>) -> Self {
        TrustedKeys(keys)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn verify(&self, name: &str, document: &[u8], signature_text: &str) -> Result<()> {
        if self.0.is_empty() {
            return Err(Error::NoTrustedKeys);
        }
        let raw = STANDARD
            .decode(signature_text.trim())
            .map_err(|_| Error::BadSignature(name.to_owned()))?;
        let bytes: [u8; 64] = raw
            .try_into()
            .map_err(|_| Error::BadSignature(name.to_owned()))?;
        let signature = Signature::from_bytes(&bytes);
        let message = message(name, document);
        if self
            .0
            .iter()
            .any(|key| key.verify_strict(&message, &signature).is_ok())
        {
            Ok(())
        } else {
            Err(Error::BadSignature(name.to_owned()))
        }
    }
}

pub fn parse_public_key(text: &str) -> Result<VerifyingKey> {
    let raw = STANDARD
        .decode(text.trim())
        .map_err(|_| Error::InvalidKey(text.to_owned()))?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| Error::InvalidKey(text.to_owned()))?;
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| Error::InvalidKey(text.to_owned()))?;
    if key.is_weak() {
        return Err(Error::InvalidKey(text.to_owned()));
    }
    Ok(key)
}

pub fn encode_public_key(key: &VerifyingKey) -> String {
    STANDARD.encode(key.to_bytes())
}

pub fn public_key_pem(key: &VerifyingKey) -> String {
    let mut der = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    der.extend_from_slice(&key.to_bytes());
    format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        STANDARD.encode(der)
    )
}

pub fn sign(key: &SigningKey, name: &str, document: &[u8]) -> String {
    let signature = key.sign(&message(name, document));
    STANDARD.encode(signature.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn round_trip() {
        let signer = key(7);
        let keys = TrustedKeys::from_keys(vec![signer.verifying_key()]);
        let sig = sign(&signer, "windows.json", b"{}");
        assert!(keys.verify("windows.json", b"{}", &sig).is_ok());
    }

    #[test]
    fn signature_is_bound_to_name_and_bytes() {
        let signer = key(7);
        let keys = TrustedKeys::from_keys(vec![signer.verifying_key()]);
        let sig = sign(&signer, "windows.json", b"{}");
        assert!(keys.verify("linux.json", b"{}", &sig).is_err());
        assert!(keys.verify("windows.json", b"{ }", &sig).is_err());
    }

    #[test]
    fn untrusted_key_rejected() {
        let keys = TrustedKeys::from_keys(vec![key(1).verifying_key()]);
        let sig = sign(&key(2), "news.json", b"x");
        assert!(keys.verify("news.json", b"x", &sig).is_err());
        assert!(matches!(
            TrustedKeys::from_keys(vec![]).verify("news.json", b"x", &sig),
            Err(Error::NoTrustedKeys)
        ));
    }

    #[test]
    fn key_text_round_trip() {
        let k = key(9).verifying_key();
        let parsed = TrustedKeys::parse(&format!("# comment\n\n{}\n", encode_public_key(&k)));
        assert!(matches!(parsed, Ok(keys) if !keys.is_empty()));
    }
}
