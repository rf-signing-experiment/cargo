//! Client for a registry's TUF repository, which distributes the keys that
//! sign `config.json`.
//!
//! The repository is served below the registry URL, at `tuf/metadata/` and
//! `tuf/targets/`. Its `config-keys.json` target lists the keys trusted to
//! sign `config.json`, in TUF's key format:
//!
//! ```json
//! {
//!   "keys": {
//!     "online-2026-10": {
//!       "keytype": "ed25519",
//!       "scheme": "ed25519",
//!       "keyval": { "public": "16fda965..." }
//!     }
//!   },
//!   "threshold": 1
//! }
//! ```
//!
//! Local state lives in one directory per registry:
//! - `metadata/`: the trusted TUF metadata.
//! - `config-keys.json`: the key file, as last verified through TUF.

use std::collections::BTreeMap;
use std::path::Path;
use std::path::PathBuf;

use anyhow::Context as _;
use anyhow::bail;
use bytes::Bytes;
use futures::StreamExt as _;
use cargo_util_schemas::index::EnvelopeSignature;
use serde::Deserialize;
use serde::Serialize;
use tuffet::Updater;
use tuffet::UpdaterConfig;
use tuffet::crypto;
use tuffet::metadata::Key;
use tuffet::metadata::KeyId;
use tuffet::pouf::Json;
use tuffet::pouf::Pouf as _;
use tuffet::store::FilesystemStore;
use tuffet::store::MetadataStore as _;
use tuffet::transport::ByteStream;
use tuffet::transport::Transport;
use tuffet::transport::TransportError;
use url::Url;

use crate::util::errors::CargoResult;
use crate::util::network::http_async;

/// The target holding the [`TrustedKeys`].
const KEYS_TARGET: &str = "config-keys.json";

/// Keys trusted to sign `config.json`.
#[derive(Deserialize)]
pub struct TrustedKeys {
    keys: BTreeMap<KeyId, Key>,
    threshold: usize,
}

impl TrustedKeys {
    /// Checks that a threshold of trusted keys signed the canonical JSON of
    /// `payload`.
    pub fn verify(
        &self,
        signatures: &[EnvelopeSignature],
        payload: &impl Serialize,
    ) -> CargoResult<()> {
        let canonical = Json::canonicalize(payload)?;
        // Key IDs are only labels: count each distinct trusted key once.
        let mut verified: Vec<&Key> = Vec::new();
        for sig in signatures {
            if let Some(key) = self.keys.get(&KeyId::new(sig.keyid.as_str()))
                && !verified.contains(&key)
                && let Ok(sig) = hex::decode(&sig.sig)
                && crypto::verify_signature(key, &canonical, &sig).is_ok()
            {
                verified.push(key);
            }
        }
        if verified.len() < self.threshold.max(1) {
            bail!(
                "{} of the required {} signatures are valid",
                verified.len(),
                self.threshold
            );
        }
        Ok(())
    }
}

/// The TUF client state of one registry, stored in a directory.
pub struct TufDir {
    dir: PathBuf,
}

impl TufDir {
    pub fn new(dir: PathBuf) -> TufDir {
        TufDir { dir }
    }

    fn metadata_dir(&self) -> PathBuf {
        self.dir.join("metadata")
    }

    fn keys_path(&self) -> PathBuf {
        self.dir.join(KEYS_TARGET)
    }

    /// Path of a file for other state that belongs with the TUF metadata.
    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Whether the registry has used TUF before. From then on, its
    /// `config.json` must be signed.
    pub fn is_pinned(&self) -> bool {
        self.metadata_dir().join(Json::file_name("root")).exists()
    }

    /// The keys verified by the last [`TufDir::update_keys`].
    pub fn cached_keys(&self) -> CargoResult<TrustedKeys> {
        read_keys(&self.keys_path())
    }

    /// Refreshes the TUF metadata from the repository below `registry_url`,
    /// and downloads the key file if it changed.
    ///
    /// On first use the repository's `1.root.json` is trusted as is, and
    /// later root versions must chain from it.
    pub async fn update_keys(
        &self,
        client: &http_async::Client,
        registry_url: &Url,
        authorization: Option<String>,
        now: jiff::Timestamp,
    ) -> CargoResult<TrustedKeys> {
        let transport = HttpTransport {
            client,
            registry_url: registry_url.clone(),
            authorization,
        };
        let store = FilesystemStore::new(self.metadata_dir())?;
        let initial_root = if store.load(&Json::file_name("root"))?.is_none() {
            tracing::info!("trusting TUF root of {registry_url} on first use");
            let url = transport.metadata_url(&format!("1.{}", Json::file_name("root")))?;
            let max_length = UpdaterConfig::default().root_max_length;
            Some(transport.get(url, max_length).await?)
        } else {
            None
        };
        let mut builder = Updater::builder(transport, store);
        if let Some(root) = initial_root {
            builder = builder.initial_root(root);
        }
        let mut updater = builder.build()?;
        // tuffet uses a different major version of jiff than cargo.
        let now = tuffet::jiff::Timestamp::from_nanosecond(now.as_nanosecond())?;
        updater.refresh_at(now).await?;
        let target = updater
            .get_target_info(KEYS_TARGET)
            .await?
            .with_context(|| format!("TUF repository has no `{KEYS_TARGET}` target"))?;
        let keys_path = self.keys_path();
        if !target.matches_file(&keys_path)? {
            updater.download_target_to(&target, &keys_path).await?;
        }
        read_keys(&keys_path)
    }
}

fn read_keys(path: &Path) -> CargoResult<TrustedKeys> {
    let data = cargo_util::paths::read_bytes(path)?;
    let keys = serde_json::from_slice(&data)
        .with_context(|| format!("invalid key file `{}`", path.display()))?;
    Ok(keys)
}

/// Fetches TUF files with Cargo's HTTP client.
struct HttpTransport<'a> {
    client: &'a http_async::Client,
    /// The registry URL, ending with a `/`.
    registry_url: Url,
    authorization: Option<String>,
}

impl HttpTransport<'_> {
    /// `name` is a single path component that is already percent-encoded.
    fn metadata_url(&self, name: &str) -> Result<Url, TransportError> {
        self.registry_url
            .join(&format!("tuf/metadata/{name}"))
            .map_err(TransportError::other)
    }

    fn target_url(&self, path: &str) -> Result<Url, TransportError> {
        let mut url = self.registry_url.clone();
        url.path_segments_mut()
            .map_err(|()| TransportError::other("registry URL cannot be a base"))?
            .pop_if_empty()
            .extend(["tuf", "targets"])
            .extend(path.split('/'));
        Ok(url)
    }

    async fn get(&self, url: Url, max_length: u64) -> Result<Vec<u8>, TransportError> {
        let mut request = http::Request::get(url.as_str());
        if let Some(authorization) = &self.authorization {
            request = request.header(http::header::AUTHORIZATION, authorization.as_str());
        }
        let request = request.body(Vec::new()).map_err(TransportError::other)?;
        let response = self
            .client
            .request(request)
            .await
            .map_err(TransportError::other)?;
        tracing::debug!(%url, status = %response.status(), "fetched TUF file");
        match response.status() {
            http::StatusCode::OK => {}
            http::StatusCode::NOT_FOUND | http::StatusCode::FORBIDDEN => {
                return Err(TransportError::NotFound);
            }
            status => {
                return Err(TransportError::other(format!(
                    "failed to fetch `{url}`: HTTP {status}"
                )));
            }
        }
        let body = response.into_body();
        if body.len() as u64 > max_length {
            return Err(TransportError::TooLarge);
        }
        Ok(body)
    }
}

impl Transport for HttpTransport<'_> {
    async fn fetch_metadata(
        &self,
        name: &str,
        max_length: u64,
    ) -> Result<ByteStream, TransportError> {
        let body = self.get(self.metadata_url(name)?, max_length).await?;
        Ok(futures::stream::once(async { Ok(Bytes::from(body)) }).boxed())
    }

    async fn fetch_target(&self, path: &str, max_length: u64) -> Result<ByteStream, TransportError> {
        let body = self.get(self.target_url(path)?, max_length).await?;
        Ok(futures::stream::once(async { Ok(Bytes::from(body)) }).boxed())
    }
}
