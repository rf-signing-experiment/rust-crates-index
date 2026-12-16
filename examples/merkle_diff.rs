//! Prints the crates that changed in the merkle index since the last run.
//!
//! command to run:<br>
//! cargo run --example merkle_diff -F merkle,parallel -- <state-dir>
//!
//! The first run only records the current root in `<state-dir>/root`.
//! Run the same command again after the index has published a new root to see the
//! crates that were added, modified or removed in between. If the root has not moved,
//! the second run prints `0 changes`. Delete `<state-dir>` to start over.
//!
use std::path::PathBuf;
use std::sync::OnceLock;

use crates_index::http;
use crates_index::merkle::{Change, FetchError, SizedHash, Verification, URL};
use crates_index::MerkleIndex;

const LIMIT: usize = 10;

fn fetch(mut request: http::Request<()>) -> Result<http::Response<Vec<u8>>, FetchError> {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    let agent = AGENT.get_or_init(|| ureq::Agent::config_builder().http_status_as_error(false).build().into());
    *request.version_mut() = http::Version::HTTP_11;
    let (parts, mut body) = agent.run(request)?.into_parts();
    Ok(http::Response::from_parts(parts, body.read_to_vec()?))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let state = PathBuf::from(std::env::args_os().nth(1).ok_or("usage: merkle_diff <state-dir>")?);
    let tree = state.join("tree");
    let root_file = state.join("root");
    std::fs::create_dir_all(&tree)?;
    let old_root: Option<SizedHash> = std::fs::read_to_string(&root_file)
        .ok()
        .map(|r| r.trim().parse())
        .transpose()?;

    let live = MerkleIndex::from_url_with_verification(URL, fetch, &Verification::Skip)?;
    let live_root = live.root().ok_or("live index has no root")?;
    if old_root.is_none() {
        std::fs::write(&root_file, live_root.to_string())?;
        println!("recorded the current index as the baseline; run again later to see changes");
        return Ok(());
    }

    let changes = MerkleIndex::at_path(&tree, old_root)?.update_from(&live)?;
    std::fs::write(&root_file, live_root.to_string())?;
    println!("{} crates changed since the last run", changes.len());

    for change in changes.take(LIMIT) {
        match change? {
            Change::Added(krate) => println!(
                "added    {}: latest {}",
                krate.name(),
                krate.most_recent_version().version()
            ),
            Change::Modified(krate) => println!(
                "modified {}: latest {}",
                krate.name(),
                krate.most_recent_version().version()
            ),
            Change::Removed(name) => println!("removed  {name}"),
        }
    }
    Ok(())
}
