pub use serde_json::Error as SerdeJsonError;
use std::io;
use std::path::PathBuf;
pub use toml::de::Error as TomlDeError;

/// The catch-all error for the entire crate.
#[derive(Debug, thiserror::Error)]
#[allow(missing_docs)]
pub enum Error {
    #[error("\"gix\" crate failed. If problems persist, consider deleting `~/.cargo/registry/index/github.com-1ecc6299db9ec823/`")]
    #[cfg(feature = "git")]
    Git(#[from] GixError),
    #[error("{0}")]
    Url(String),
    #[error("Could not obtain the most recent head commit in repo at {}. Tried {}, had {} available", repo_path.display(), refs_tried.join(", "), refs_available.join(", "))]
    MissingHead {
        /// The references we tried to get commits for.
        refs_tried: &'static [&'static str],
        /// The references that were actually present in the repository.
        refs_available: Vec<String>,
        /// The path of the repository we tried
        repo_path: PathBuf,
    },
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("If this happens, the registry is seriously corrupted. Consider deleting `~/.cargo/registry/index/`")]
    Json(#[from] SerdeJsonError),
    #[error(transparent)]
    Toml(#[from] TomlDeError),
    #[error(transparent)]
    #[cfg(feature = "merkle")]
    Merkle(#[from] MerkleError),
}

#[derive(Debug, thiserror::Error)]
#[allow(missing_docs)]
#[cfg(feature = "merkle")]
pub enum MerkleError {
    #[error("failed to read `{location}`: {source}")]
    Io {
        location: String,
        source: crate::merkle::FetchError,
    },
    #[error("`{0}` was not found")]
    NotFound(String),
    #[error("{0}")]
    Store(merkle_store::Error<crate::merkle::FetchError>),
    #[error("TUF update failed: {0}")]
    Tuf(#[from] tuffet::Error),
    #[error("config.json failed verification: {0}")]
    Verification(String),
    #[error("`{0}` is not a writable merkle store")]
    NotWritable(String),
}

#[cfg(feature = "merkle")]
impl From<merkle_store::Error<crate::merkle::FetchError>> for Error {
    fn from(err: merkle_store::Error<crate::merkle::FetchError>) -> Self {
        Error::Merkle(match err {
            merkle_store::Error::Backend(backend) => match backend.downcast::<MerkleError>() {
                Ok(inner) => *inner,
                Err(backend) => MerkleError::Store(merkle_store::Error::Backend(backend)),
            },
            err => MerkleError::Store(err),
        })
    }
}

/// Any error produced by `gix` or the `gix-*` family of crates.
#[derive(Debug, thiserror::Error)]
#[allow(missing_docs)]
#[cfg(feature = "git")]
pub enum GixError {
    #[error(transparent)]
    Gix(#[from] gix::Error),
    #[error("The '{}' file is missing at the root of the tree of the crates index", path.display())]
    PathMissing { path: std::path::PathBuf },
}

/// Unknown error from [`crate::GitIndex::crates_parallel`]
#[cfg(feature = "parallel")]
#[derive(Debug, thiserror::Error)]
#[error("error while iterating git repository")]
pub struct CratesIterError;
