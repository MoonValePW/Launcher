use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::signing::TrustedKeys;
use crate::{FORMAT, MAX_DOCUMENT_BYTES};

pub const NEWS_PACKAGE: &str = "news";
const MAX_ITEMS: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewsItem {
    pub tag: String,
    pub title: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct News {
    pub format: u32,
    pub channel: String,
    pub published: u64,
    #[serde(default)]
    pub headline: String,
    pub items: Vec<NewsItem>,
}

fn clean(value: &str, max: usize) -> bool {
    value.chars().count() <= max && !value.chars().any(char::is_control)
}

impl News {
    pub fn validate(&self, channel: &str) -> Result<()> {
        let name = "news.json";
        if self.format != FORMAT {
            return Err(Error::invalid(name, "unsupported format"));
        }
        if self.channel != channel {
            return Err(Error::invalid(name, "published for a different channel"));
        }
        if self.items.len() > MAX_ITEMS || !clean(&self.headline, 80) {
            return Err(Error::invalid(name, "too much content"));
        }
        for item in &self.items {
            if !clean(&item.tag, 12) || !clean(&item.title, 80) || !clean(&item.body, 400) {
                return Err(Error::invalid(name, "item text is not allowed"));
            }
        }
        Ok(())
    }
}

pub fn open_verified(
    keys: &TrustedKeys,
    channel: &str,
    document: &[u8],
    signature: &str,
) -> Result<News> {
    let name = "news.json";
    if document.len() > MAX_DOCUMENT_BYTES {
        return Err(Error::TooLarge { what: name.into() });
    }
    keys.verify(name, document, signature)?;
    let news: News =
        serde_json::from_slice(document).map_err(|e| Error::invalid(name, e.to_string()))?;
    news.validate(channel)?;
    Ok(news)
}
