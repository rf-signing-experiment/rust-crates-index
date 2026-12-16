use std::path::Path;

use crates_index::merkle::merkle_store::fsstore::FsStore;
use crates_index::merkle::merkle_store::{MerkleStore, SizedHash, TreeParameters};
use crates_index::merkle::{Change, Verification};
use crates_index::MerkleIndex;

const BASE: &str = "https://example.test/index/";

fn commit(dir: &Path, crates: &[(&str, &[&str])]) -> SizedHash {
    let store = MerkleStore::new(FsStore::new(dir).unwrap(), 4, TreeParameters { depth: 2, breadth: 4 });
    futures::executor::block_on(async {
        for (name, versions) in crates {
            let line = |v: &&str| {
                format!(
                    r#"{{"name":"{name}","vers":"{v}","deps":[],"cksum":"{:064}","features":{{}}}}"#,
                    0
                )
            };
            let data = versions.iter().map(line).collect::<Vec<_>>().join("\n");
            store.put_object(name, data.into_bytes()).await.unwrap();
        }
        store.commit().await.unwrap();
    });
    store.root().unwrap()
}

#[test]
fn reads_remote_tree() {
    let dir = tempfile::tempdir().unwrap();
    let root = commit(dir.path(), &[("serde", &["1.0.0", "1.0.1"]), ("rand", &["0.8.5"])]);
    let config = format!(r#"{{"dl":"https://dl.test","merkle":{{"sha256":"{root}"}}}}"#);
    let files = dir.path().to_owned();
    let fetch = move |request: http::Request<()>| {
        let path = request.uri().to_string();
        let body = match path.strip_prefix(BASE).unwrap().split('/').collect::<Vec<_>>()[..] {
            ["config.json"] => Some(config.clone().into_bytes()),
            ["merkle", "tree", hash] => std::fs::read(files.join("tree").join(hash)).ok(),
            ["merkle", "data", hash] => std::fs::read(files.join("data").join(&hash[..2]).join(&hash[2..])).ok(),
            _ => None,
        };
        Ok(match body {
            Some(body) => http::Response::new(body),
            None => http::Response::builder().status(404).body(Vec::new())?,
        })
    };

    assert!(MerkleIndex::from_url(BASE, fetch.clone()).is_err());
    let index = MerkleIndex::from_url_with_verification(BASE, fetch, &Verification::Skip).unwrap();
    assert_eq!(index.index_config().unwrap().dl, "https://dl.test");
    let mut names: Vec<String> = index.crates().unwrap().map(|c| c.unwrap().name().to_owned()).collect();
    names.sort();
    assert_eq!(names, ["rand", "serde"]);
    assert_eq!(index.crate_("serde").unwrap().unwrap().versions().len(), 2);
    assert!(index.crate_("missing").unwrap().is_none());
}

#[test]
fn update_from_reports_changes() {
    let (old, new) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let old_root = commit(old.path(), &[("serde", &["1.0.0"]), ("rand", &["0.8.5"])]);
    let new_root = commit(new.path(), &[("serde", &["1.0.0", "1.0.1"]), ("tokio", &["1.0.0"])]);
    let mut local = MerkleIndex::at_path(old.path(), Some(old_root)).unwrap();
    let live = MerkleIndex::at_path(new.path(), Some(new_root)).unwrap();

    let mut changes: Vec<String> = local
        .update_from(&live)
        .unwrap()
        .map(|change| match change.unwrap() {
            Change::Added(krate) => format!("added {}", krate.name()),
            Change::Modified(krate) => format!("modified {} {}", krate.name(), krate.versions().len()),
            Change::Removed(name) => format!("removed {name}"),
        })
        .collect();
    changes.sort();
    assert_eq!(changes, ["added tokio", "modified serde 2", "removed rand"]);
    assert_eq!(local.root(), live.root());
    assert_eq!(local.update_from(&live).unwrap().len(), 0);
}
