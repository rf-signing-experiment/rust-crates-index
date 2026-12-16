mod verify;

use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use futures::executor::block_on;
use futures::{FutureExt as _, TryStreamExt as _};
use merkle_store::fsstore::FsStore;
use merkle_store::{ContentHash, MerkleStore, TreeParameters, TreeReader, TreeWriter};

use crate::dedupe::DedupeContext;
use crate::error::MerkleError;
use crate::{Crate, Error, IndexConfig, MerkleIndex};

pub use merkle_store;
pub use merkle_store::SizedHash;

pub const URL: &str = "https://storage.googleapis.com/cratesio/";

pub type FetchError = Box<dyn std::error::Error + Send + Sync>;

type Fetch = Box<dyn Fn(http::Request<()>) -> Result<http::Response<Vec<u8>>, FetchError> + Send + Sync>;

#[derive(Debug, Clone)]
pub enum Change {
    Added(Crate),
    Modified(Crate),
    Removed(String),
}

impl Change {
    #[inline]
    #[must_use]
    pub fn crate_name(&self) -> &str {
        match self {
            Change::Added(krate) | Change::Modified(krate) => krate.name(),
            Change::Removed(name) => name,
        }
    }
}

#[derive(Debug, Clone)]
pub enum Verification {
    Tuf {
        trusted_root: Option<Vec<u8>>,
        min_version: u64,
    },
    Skip,
}

impl Default for Verification {
    fn default() -> Self {
        Verification::Tuf {
            trusted_root: None,
            min_version: 0,
        }
    }
}

enum Source {
    Remote { url: String, fetch: Fetch },
    Local { path: PathBuf, store: Option<FsStore> },
}

impl Source {
    fn location(&self, path: &str) -> String {
        match self {
            Source::Remote { url, .. } => format!("{url}{path}"),
            Source::Local { path: root, .. } => root.join(path).display().to_string(),
        }
    }

    fn read_file(&self, path: &str) -> Result<Option<Vec<u8>>, MerkleError> {
        let location = self.location(path);
        let result = match self {
            Source::Remote { fetch, .. } => http::Request::get(&location)
                .version(http::Version::HTTP_2)
                .body(())
                .map_err(FetchError::from)
                .and_then(fetch)
                .and_then(|response| match response.status() {
                    http::StatusCode::OK => Ok(Some(response.into_body())),
                    http::StatusCode::NOT_FOUND
                    | http::StatusCode::FORBIDDEN
                    | http::StatusCode::GONE
                    | http::StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS => Ok(None),
                    status => Err(format!("unexpected HTTP status {status}").into()),
                }),
            Source::Local { .. } => match std::fs::read(&location) {
                Ok(data) => Ok(Some(data)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e.into()),
            },
        };
        result.map_err(|source| MerkleError::Io { location, source })
    }

    fn require_file(&self, path: &str) -> Result<Vec<u8>, MerkleError> {
        self.read_file(path)?
            .ok_or_else(|| MerkleError::NotFound(self.location(path)))
    }

    fn read_object(&self, hash: &ContentHash, is_data: bool) -> Result<Option<Vec<u8>>, MerkleError> {
        match self {
            Source::Local {
                path,
                store: Some(store),
            } => ready(store.read(hash, usize::MAX, is_data), path),
            _ => self.read_file(&format!("merkle/{}/{hash}", if is_data { "data" } else { "tree" })),
        }
    }

    fn write_object(&self, hash: &ContentHash, data: &[u8], is_data: bool) -> Result<(), MerkleError> {
        match self {
            Source::Local {
                path,
                store: Some(store),
            } => ready(store.write(hash, data.to_vec(), is_data), path),
            _ => Err(MerkleError::NotWritable(self.location(""))),
        }
    }
}

fn ready<T>(future: impl Future<Output = io::Result<T>>, path: &Path) -> Result<T, MerkleError> {
    future
        .now_or_never()
        .unwrap_or_else(|| Err(io::ErrorKind::WouldBlock.into()))
        .map_err(|e| MerkleError::Io {
            location: path.display().to_string(),
            source: e.into(),
        })
}

#[derive(Clone)]
pub(crate) struct Reader {
    primary: Arc<Source>,
    fallback: Option<Arc<Source>>,
    write_through: bool,
}

impl Reader {
    fn read_sync(&self, hash: &ContentHash, is_data: bool) -> Result<Option<Vec<u8>>, MerkleError> {
        let data = self.primary.read_object(hash, is_data)?;
        let Some(fallback) = &self.fallback else {
            return Ok(data);
        };
        if data.as_deref().is_some_and(|data| ContentHash::of(data) == *hash) {
            return Ok(data);
        }
        let data = fallback.read_object(hash, is_data)?;
        if let Some(data) = data
            .as_deref()
            .filter(|data| self.write_through && ContentHash::of(data) == *hash)
        {
            self.primary.write_object(hash, data, is_data)?;
        }
        Ok(data)
    }
}

impl TreeReader for Reader {
    type Error = FetchError;

    async fn read(&self, hash: &ContentHash, _size_limit: usize, is_data: bool) -> Result<Option<Vec<u8>>, FetchError> {
        #[cfg(feature = "parallel")]
        if rayon::current_thread_index().is_none() {
            let (reader, hash) = (self.clone(), *hash);
            let (tx, rx) = futures::channel::oneshot::channel();
            rayon::spawn(move || drop(tx.send(reader.read_sync(&hash, is_data))));
            return Ok(rx.await.map_err(|_| "read was cancelled")??);
        }
        Ok(self.read_sync(hash, is_data)?)
    }
}

fn store(primary: Arc<Source>, fallback: Option<Arc<Source>>, write_through: bool) -> MerkleStore<Reader> {
    let reader = Reader {
        primary,
        fallback,
        write_through,
    };
    MerkleStore::new(reader, 1, TreeParameters { depth: 0, breadth: 0 })
}

impl MerkleIndex {
    #[inline]
    pub fn from_url<F>(url: &str, fetch: F) -> Result<Self, Error>
    where
        F: Fn(http::Request<()>) -> Result<http::Response<Vec<u8>>, FetchError> + Send + Sync + 'static,
    {
        Self::from_url_with_verification(url, fetch, &Verification::default())
    }

    pub fn from_url_with_verification<F>(url: &str, fetch: F, verification: &Verification) -> Result<Self, Error>
    where
        F: Fn(http::Request<()>) -> Result<http::Response<Vec<u8>>, FetchError> + Send + Sync + 'static,
    {
        if !(url.starts_with("https://") || url.starts_with("http://")) || url.parse::<http::Uri>().is_err() {
            return Err(Error::Url(url.to_owned()));
        }
        let mut url = url.to_owned();
        if !url.ends_with('/') {
            url.push('/');
        }
        let fetch = Box::new(fetch);
        Self::load(Source::Remote { url, fetch }, verification)
    }

    pub fn at_path(path: impl Into<PathBuf>, root: Option<SizedHash>) -> Result<Self, Error> {
        Ok(Self::new(Self::local(path.into(), true)?, root))
    }

    pub fn at_path_with_verification(path: impl Into<PathBuf>, verification: &Verification) -> Result<Self, Error> {
        Self::load(Self::local(path.into(), false)?, verification)
    }

    fn local(path: PathBuf, writable: bool) -> Result<Source, Error> {
        if !path.is_dir() {
            let message = format!("`{}` is not a directory", path.display());
            return Err(io::Error::new(io::ErrorKind::NotFound, message).into());
        }
        let store = if writable { Some(FsStore::new(&path)?) } else { None };
        Ok(Source::Local { path, store })
    }

    fn load(source: Source, verification: &Verification) -> Result<Self, Error> {
        let (config, root, version) = verify::load(&source, verification)?;
        Ok(Self {
            config: Some(config),
            version,
            verified: matches!(verification, Verification::Tuf { .. }),
            ..Self::new(source, Some(root))
        })
    }

    fn new(source: Source, root: Option<SizedHash>) -> Self {
        let store = store(Arc::new(source), None, false);
        if let Some(root) = root {
            block_on(store.set_root(root));
        }
        Self {
            store,
            config: None,
            version: None,
            verified: false,
        }
    }

    fn source(&self) -> &Arc<Source> {
        &self.store.backend().primary
    }

    pub fn index_config(&self) -> Result<IndexConfig, Error> {
        let location = || MerkleError::NotFound(self.source().location("config.json"));
        Ok(self.config.clone().ok_or_else(location)?)
    }

    #[inline]
    #[must_use]
    pub fn root(&self) -> Option<SizedHash> {
        self.store.root()
    }

    #[inline]
    #[must_use]
    pub fn version(&self) -> Option<u64> {
        self.version
    }

    #[inline]
    #[must_use]
    pub fn is_verified(&self) -> bool {
        self.verified
    }

    pub fn crate_(&self, name: &str) -> Result<Option<Crate>, Error> {
        let data = block_on(self.store.get_file(&name.to_ascii_lowercase()))?;
        Ok(data.map(|data| Crate::from_slice(&data)).transpose()?)
    }

    pub fn crate_names(&self) -> Result<Vec<String>, Error> {
        Ok(self.entries()?.into_iter().map(|(name, _)| name).collect())
    }

    pub fn crates(&self) -> Result<impl ExactSizeIterator<Item = Result<Crate, Error>> + '_, Error> {
        let mut dedupe = DedupeContext::new();
        Ok(self
            .entries()?
            .into_iter()
            .map(move |(_, hash)| self.crate_by_hash(&hash, &mut dedupe)))
    }

    #[cfg(feature = "parallel")]
    pub fn crates_parallel(
        &self,
    ) -> Result<impl rayon::iter::ParallelIterator<Item = Result<Crate, Error>> + '_, Error> {
        use rayon::iter::{IntoParallelIterator, ParallelIterator};
        Ok(self
            .entries()?
            .into_par_iter()
            .map_init(DedupeContext::new, move |dedupe, (_, hash)| {
                self.crate_by_hash(&hash, dedupe)
            }))
    }

    pub fn diff(&self, old: &MerkleIndex) -> Result<impl ExactSizeIterator<Item = Result<Change, Error>> + '_, Error> {
        self.changes_since(old, false)
    }

    pub fn update_from<'a>(
        &mut self,
        live: &'a MerkleIndex,
    ) -> Result<impl ExactSizeIterator<Item = Result<Change, Error>> + 'a, Error> {
        if !matches!(&**self.source(), Source::Local { store: Some(_), .. }) {
            return Err(MerkleError::NotWritable(self.source().location("")).into());
        }
        let changes = live.changes_since(self, true)?;
        if let Some(root) = live.root() {
            block_on(self.store.set_root(root));
        }
        Ok(changes)
    }

    fn changes_since(
        &self,
        old: &MerkleIndex,
        write_through: bool,
    ) -> Result<impl ExactSizeIterator<Item = Result<Change, Error>> + '_, Error> {
        use merkle_store::Change as Raw;
        let store = store(Arc::clone(old.source()), Some(Arc::clone(self.source())), write_through);
        let changes: Vec<Raw> = block_on(store.diff(old.root(), self.root()).try_collect())?;
        let mut dedupe = DedupeContext::new();
        Ok(changes.into_iter().map(move |change| {
            Ok(match change {
                Raw::Added { hash, .. } => Change::Added(self.crate_by_hash(&hash, &mut dedupe)?),
                Raw::Modified { new, .. } => Change::Modified(self.crate_by_hash(&new, &mut dedupe)?),
                Raw::Removed { name, .. } => Change::Removed(name),
            })
        }))
    }

    fn entries(&self) -> Result<Vec<(String, SizedHash)>, Error> {
        Ok(block_on(self.store.enumerate())?)
    }

    fn crate_by_hash(&self, hash: &SizedHash, dedupe: &mut DedupeContext) -> Result<Crate, Error> {
        let data = block_on(self.store.get_file_by_hash(hash))?;
        Ok(Crate::from_slice_with_context(&data, dedupe)?)
    }
}
