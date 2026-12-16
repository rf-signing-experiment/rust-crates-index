use std::sync::OnceLock;

use crates_index::http;
use crates_index::merkle::{FetchError, Verification, URL};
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
    let index = MerkleIndex::from_url_with_verification(URL, fetch, &Verification::Skip)?;
    println!(
        "root {:?} version {:?} verified {}",
        index.root(),
        index.version(),
        index.is_verified()
    );

    let crates = index.crates()?;
    println!("{} crates in the tree", crates.len());
    for krate in crates.take(LIMIT) {
        let krate = krate?;
        println!(
            "{}: {} versions, latest {}",
            krate.name(),
            krate.versions().len(),
            krate.most_recent_version().version()
        );
    }
    Ok(())
}
