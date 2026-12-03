use std::path::PathBuf;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("no trusted update keys are configured")]
    NoTrustedKeys,
    #[error("invalid public key: {0}")]
    InvalidKey(String),
    #[error("signature check failed for {0}")]
    BadSignature(String),
    #[error("invalid document {name}: {reason}")]
    InvalidDocument { name: String, reason: String },
    #[error("unsafe path in manifest: {0}")]
    UnsafePath(String),
    #[error("update {offered} is older than build {seen} already installed on this channel")]
    Downgrade { offered: u64, seen: u64 },
    #[error("{path} failed its integrity check")]
    HashMismatch { path: String },
    #[error("{what} is larger than allowed")]
    TooLarge { what: String },
    #[error("download failed: {0}")]
    Network(String),
    #[error("the game is not installed")]
    NotInstalled,
    #[error("{0} is busy, try again in a moment")]
    Busy(PathBuf),
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
}

pub trait IoContext<T> {
    fn ctx(self, context: impl FnOnce() -> String) -> Result<T>;
}

impl<T> IoContext<T> for std::io::Result<T> {
    fn ctx(self, context: impl FnOnce() -> String) -> Result<T> {
        self.map_err(|source| Error::Io {
            context: context(),
            source,
        })
    }
}

impl Error {
    pub fn invalid(name: &str, reason: impl Into<String>) -> Self {
        Error::InvalidDocument {
            name: name.to_owned(),
            reason: reason.into(),
        }
    }
}
