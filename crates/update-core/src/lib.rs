#![forbid(unsafe_code)]

pub mod error;
pub mod hashing;
pub mod manifest;
pub mod news;
pub mod paths;
pub mod signing;
pub mod store;

#[cfg(feature = "client")]
pub mod client;

pub use error::{Error, Result};

pub const FORMAT: u32 = 1;
pub const MAX_DOCUMENT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024 * 1024;
pub const MAX_FILES: usize = 200_000;

pub fn object_path(sha256: &str) -> String {
    format!("objects/{}/{}", &sha256[..2], sha256)
}

pub fn document_name(package: &str) -> String {
    format!("{package}.json")
}

pub fn signature_name(package: &str) -> String {
    format!("{package}.json.sig")
}
