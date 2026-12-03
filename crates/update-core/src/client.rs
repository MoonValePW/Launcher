use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::{StreamExt, TryStreamExt, stream};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use crate::error::{Error, IoContext, Result};
use crate::manifest::{self, FileEntry, Manifest};
use crate::news::{self, News};
use crate::signing::TrustedKeys;
use crate::store::{Store, apply_mode};
use crate::{MAX_DOCUMENT_BYTES, document_name, object_path, signature_name};

const PARALLEL_DOWNLOADS: usize = 4;
const ATTEMPTS: usize = 3;

#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    base: String,
}

pub struct Release {
    pub manifest: Manifest,
    pub document: Vec<u8>,
    pub signature: String,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Checking,
    Downloading,
    Installing,
    Done,
}

#[derive(Debug, Clone, Serialize)]
pub struct Progress {
    pub phase: Phase,
    pub version: u64,
    pub done_bytes: u64,
    pub total_bytes: u64,
    pub files_done: usize,
    pub files_total: usize,
}

fn net(error: impl std::error::Error) -> Error {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(inner) = source {
        text.push_str(": ");
        text.push_str(&inner.to_string());
        source = inner.source();
    }
    Error::Network(text)
}

impl Client {
    pub fn new(base: &str, user_agent: &str) -> Result<Self> {
        if !base.starts_with("https://") || !base.ends_with('/') {
            return Err(Error::Network(format!(
                "update address must be https and end with /: {base}"
            )));
        }
        let http = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(Duration::from_secs(60))
            .user_agent(user_agent)
            .build()
            .map_err(net)?;
        Ok(Client {
            http,
            base: base.to_owned(),
        })
    }

    fn url(&self, name: &str) -> String {
        format!("{}{}", self.base, name)
    }

    async fn get_bytes(&self, name: &str, limit: usize) -> Result<Vec<u8>> {
        let response = self
            .http
            .get(self.url(name))
            .header(reqwest::header::CACHE_CONTROL, "no-cache")
            .send()
            .await
            .map_err(net)?;
        if !response.status().is_success() {
            return Err(Error::Network(format!(
                "{name}: HTTP {}",
                response.status()
            )));
        }
        if response.content_length().unwrap_or(0) > limit as u64 {
            return Err(Error::TooLarge { what: name.into() });
        }
        let mut body = Vec::new();
        let mut chunks = response.bytes_stream();
        while let Some(chunk) = chunks.next().await {
            let chunk = chunk.map_err(net)?;
            if body.len() + chunk.len() > limit {
                return Err(Error::TooLarge { what: name.into() });
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    async fn signed(&self, package: &str) -> Result<(Vec<u8>, String)> {
        let document = self
            .get_bytes(&document_name(package), MAX_DOCUMENT_BYTES)
            .await?;
        let signature = self.get_bytes(&signature_name(package), 1024).await?;
        let signature = String::from_utf8(signature)
            .map_err(|_| Error::BadSignature(document_name(package)))?;
        Ok((document, signature))
    }

    pub async fn release(
        &self,
        keys: &TrustedKeys,
        channel: &str,
        package: &str,
    ) -> Result<Release> {
        let (document, signature) = self.signed(package).await?;
        let manifest = manifest::open_verified(keys, channel, package, &document, &signature)?;
        Ok(Release {
            manifest,
            document,
            signature,
        })
    }

    pub async fn news(&self, keys: &TrustedKeys, channel: &str) -> Result<News> {
        let (document, signature) = self.signed(news::NEWS_PACKAGE).await?;
        news::open_verified(keys, channel, &document, &signature)
    }

    async fn download_once(
        &self,
        file: &FileEntry,
        target: &Path,
        counter: &AtomicU64,
    ) -> Result<()> {
        let name = object_path(&file.sha256);
        let response = self.http.get(self.url(&name)).send().await.map_err(net)?;
        if !response.status().is_success() {
            return Err(Error::Network(format!(
                "{}: HTTP {}",
                file.path,
                response.status()
            )));
        }
        if let Some(parent) = target.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .ctx(|| format!("create {}", parent.display()))?;
        }
        let part = target.with_extension("part");
        let mut out = tokio::fs::File::create(&part)
            .await
            .ctx(|| format!("create {}", part.display()))?;
        let mut hasher = Sha256::new();
        let mut written = 0u64;
        let mut chunks = response.bytes_stream();
        let result: Result<()> = async {
            while let Some(chunk) = chunks.next().await {
                let chunk = chunk.map_err(net)?;
                written += chunk.len() as u64;
                if written > file.size {
                    return Err(Error::TooLarge {
                        what: file.path.clone(),
                    });
                }
                hasher.update(&chunk);
                out.write_all(&chunk)
                    .await
                    .ctx(|| format!("write {}", part.display()))?;
                counter.fetch_add(chunk.len() as u64, Ordering::Relaxed);
            }
            out.sync_all()
                .await
                .ctx(|| format!("sync {}", part.display()))?;
            if written != file.size || hex::encode(hasher.finalize()) != file.sha256 {
                return Err(Error::HashMismatch {
                    path: file.path.clone(),
                });
            }
            Ok(())
        }
        .await;
        drop(out);
        if let Err(error) = result {
            counter.fetch_sub(written.min(file.size), Ordering::Relaxed);
            let _ = tokio::fs::remove_file(&part).await;
            return Err(error);
        }
        tokio::fs::rename(&part, target)
            .await
            .ctx(|| format!("install {}", target.display()))?;
        apply_mode(target, file.exec)
    }

    async fn download(&self, file: &FileEntry, target: &Path, counter: &AtomicU64) -> Result<()> {
        let mut last = None;
        for attempt in 0..ATTEMPTS {
            match self.download_once(file, target, counter).await {
                Ok(()) => return Ok(()),
                Err(error @ (Error::Io { .. } | Error::TooLarge { .. })) => return Err(error),
                Err(error) => last = Some(error),
            }
            tokio::time::sleep(Duration::from_millis(500 * (attempt as u64 + 1))).await;
        }
        Err(last.unwrap_or_else(|| Error::Network(file.path.clone())))
    }
}

pub async fn install(
    client: &Client,
    store: Arc<Store>,
    release: Release,
    verify_existing: bool,
    report: impl Fn(Progress) + Send + Sync + 'static,
) -> Result<()> {
    let report = Arc::new(report);
    let Release {
        manifest,
        document,
        signature,
    } = release;
    let manifest = Arc::new(manifest);
    let version = manifest.version;
    let files_total = manifest.files.len();
    let total_bytes = manifest.total_size();

    let lock_store = store.clone();
    let lock = tokio::task::spawn_blocking(move || lock_store.lock())
        .await
        .map_err(net)??;
    store.accept_version(&manifest)?;

    report(Progress {
        phase: Phase::Checking,
        version,
        done_bytes: 0,
        total_bytes,
        files_done: 0,
        files_total,
    });

    let plan_store = store.clone();
    let plan_manifest = manifest.clone();
    let reporter = report.clone();
    let downloads: Vec<FileEntry> =
        tokio::task::spawn_blocking(move || -> Result<Vec<FileEntry>> {
            let plan = plan_store.plan(&plan_manifest, verify_existing)?;
            let mut done_bytes: u64 = plan.ready.iter().map(|f| f.size).sum();
            let mut files_done = plan.ready.len();
            let mut downloads = plan.download;
            for (file, source) in plan.reuse {
                if plan_store.stage_reuse(version, &file, &source)? {
                    done_bytes += file.size;
                    files_done += 1;
                    reporter(Progress {
                        phase: Phase::Checking,
                        version,
                        done_bytes,
                        total_bytes,
                        files_done,
                        files_total,
                    });
                } else {
                    downloads.push(file);
                }
            }
            Ok(downloads)
        })
        .await
        .map_err(net)??;

    let already: u64 = total_bytes - downloads.iter().map(|f| f.size).sum::<u64>();
    let counter = Arc::new(AtomicU64::new(already));
    let files_done = Arc::new(AtomicU64::new((files_total - downloads.len()) as u64));
    let targets: Vec<(FileEntry, PathBuf)> = downloads
        .into_iter()
        .map(|file| store.staging_target(version, &file).map(|t| (file, t)))
        .collect::<Result<_>>()?;

    let ticker = {
        let counter = counter.clone();
        let files_done = files_done.clone();
        let report = report.clone();
        tokio::spawn(async move {
            loop {
                report(Progress {
                    phase: Phase::Downloading,
                    version,
                    done_bytes: counter.load(Ordering::Relaxed),
                    total_bytes,
                    files_done: files_done.load(Ordering::Relaxed) as usize,
                    files_total,
                });
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        })
    };

    let result = stream::iter(targets.into_iter().map(Ok))
        .try_for_each_concurrent(PARALLEL_DOWNLOADS, |(file, target)| {
            let counter = counter.clone();
            let files_done = files_done.clone();
            async move {
                client.download(&file, &target, &counter).await?;
                files_done.fetch_add(1, Ordering::Relaxed);
                Ok::<(), Error>(())
            }
        })
        .await;
    ticker.abort();
    result?;

    report(Progress {
        phase: Phase::Installing,
        version,
        done_bytes: total_bytes,
        total_bytes,
        files_done: files_total,
        files_total,
    });
    let commit_store = store.clone();
    tokio::task::spawn_blocking(move || {
        let outcome = commit_store.commit(&manifest, &document, &signature);
        drop(lock);
        outcome
    })
    .await
    .map_err(net)??;
    report(Progress {
        phase: Phase::Done,
        version,
        done_bytes: total_bytes,
        total_bytes,
        files_done: files_total,
        files_total,
    });
    Ok(())
}
