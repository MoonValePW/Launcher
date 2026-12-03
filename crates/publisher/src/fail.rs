use std::fmt;
use std::path::Path;

pub type Outcome<T> = Result<T, Fail>;

#[derive(Debug)]
pub struct Fail(String);

impl Fail {
    pub fn msg(text: impl Into<String>) -> Self {
        Fail(text.into())
    }

    pub fn io(path: &Path, error: std::io::Error) -> Self {
        Fail(format!("{}: {error}", path.display()))
    }
}

impl fmt::Display for Fail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<pixel_legacy_update::Error> for Fail {
    fn from(error: pixel_legacy_update::Error) -> Self {
        Fail(error.to_string())
    }
}
