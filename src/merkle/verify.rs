use std::collections::BTreeMap;

use bytes::Bytes;
use futures::executor::block_on;
use merkle_store::SizedHash;
use serde_derive::Deserialize;
use serde_json::Value;
use tuffet::jiff::Timestamp;
use tuffet::metadata::{Key, KeyId};
use tuffet::pouf::{Json, Pouf as _};
use tuffet::store::MemoryStore;
use tuffet::transport::{ByteStream, Transport, TransportError};
use tuffet::{crypto, Updater};

use super::{Source, Verification};
use crate::error::MerkleError;
use crate::{Error, IndexConfig};

const KEYS_TARGET: &str = "crates/trusted-keys.json";

#[derive(Deserialize)]
struct Envelope {
    #[serde(default)]
    signatures: Vec<Signature>,
    signed: Option<Value>,
    #[serde(flatten)]
    unsigned: Value,
}

#[derive(Deserialize)]
struct Signature {
    keyid: KeyId,
    sig: String,
}

#[derive(Deserialize)]
struct Signed {
    #[serde(rename = "_type")]
    type_: String,
    version: u64,
    expires: String,
    data: Data,
}

#[derive(Deserialize)]
struct Data {
    dl: String,
    api: Option<String>,
    merkle: Option<Root>,
}

#[derive(Deserialize)]
struct Root {
    sha256: String,
}

#[derive(Deserialize)]
struct TrustedKeys {
    keys: BTreeMap<KeyId, Key>,
    threshold: usize,
}

fn fail(message: impl Into<String>) -> Error {
    MerkleError::Verification(message.into()).into()
}

pub(super) fn load(
    source: &Source,
    verification: &Verification,
) -> Result<(IndexConfig, SizedHash, Option<u64>), Error> {
    let envelope: Envelope = serde_json::from_slice(&source.require_file("config.json")?)?;
    let (data, version) = match verification {
        Verification::Skip => match envelope
            .signed
            .and_then(|signed| serde_json::from_value::<Signed>(signed).ok())
        {
            Some(signed) => (signed.data, Some(signed.version)),
            None => (serde_json::from_value(envelope.unsigned)?, None),
        },
        Verification::Tuf {
            trusted_root,
            min_version,
        } => {
            let signed = envelope.signed.ok_or_else(|| fail("config.json is not signed"))?;
            let keys = trusted_keys(source, trusted_root.clone())?;
            let signed = verify(&keys, &envelope.signatures, signed, Timestamp::now(), *min_version)?;
            (signed.data, Some(signed.version))
        }
    };
    let sha256 = data
        .merkle
        .ok_or_else(|| fail("config.json has no merkle root"))?
        .sha256;
    let root = sha256
        .parse()
        .map_err(|_| fail(format!("invalid merkle root `{sha256}`")))?;
    Ok((
        IndexConfig {
            dl: data.dl,
            api: data.api,
        },
        root,
        version,
    ))
}

fn verify(
    keys: &TrustedKeys,
    signatures: &[Signature],
    signed: Value,
    now: Timestamp,
    min_version: u64,
) -> Result<Signed, Error> {
    let canonical = Json::canonicalize(&signed).map_err(MerkleError::from)?;
    let mut valid: Vec<&Key> = Vec::new();
    for signature in signatures {
        let Some(key) = keys.keys.get(&signature.keyid) else {
            continue;
        };
        let verified =
            hex::decode(&signature.sig).is_ok_and(|sig| crypto::verify_signature(key, &canonical, &sig).is_ok());
        if verified && !valid.contains(&key) {
            valid.push(key);
        }
    }
    let required = keys.threshold.max(1);
    if valid.len() < required {
        return Err(fail(format!(
            "{} of the required {required} signatures are valid",
            valid.len()
        )));
    }
    let signed: Signed = serde_json::from_value(signed)?;
    if signed.type_ != "cargo-registry" {
        return Err(fail(format!("unexpected `_type` `{}`", signed.type_)));
    }
    if signed.version < min_version {
        return Err(fail(format!("version {} is older than {min_version}", signed.version)));
    }
    let expires: Timestamp = signed
        .expires
        .parse()
        .map_err(|_| fail(format!("invalid expiry `{}`", signed.expires)))?;
    if expires <= now {
        return Err(fail(format!("expired at {expires}")));
    }
    Ok(signed)
}

struct SourceTransport<'a>(&'a Source);

impl SourceTransport<'_> {
    fn get(&self, path: String) -> Result<ByteStream, TransportError> {
        let body = self
            .0
            .read_file(&path)
            .map_err(TransportError::other)?
            .ok_or(TransportError::NotFound)?;
        Ok(Box::pin(futures::stream::iter([Ok(Bytes::from(body))])))
    }
}

impl Transport for SourceTransport<'_> {
    async fn fetch_metadata(&self, name: &str, _max_length: u64) -> Result<ByteStream, TransportError> {
        self.get(format!("tuf/metadata/{name}"))
    }

    async fn fetch_target(&self, path: &str, _max_length: u64) -> Result<ByteStream, TransportError> {
        self.get(format!("tuf/targets/{path}"))
    }
}

fn trusted_keys(source: &Source, trusted_root: Option<Vec<u8>>) -> Result<TrustedKeys, Error> {
    let root = match trusted_root {
        Some(root) => root,
        None => source.require_file("tuf/metadata/1.root.json")?,
    };
    let data = block_on(async {
        let mut updater = Updater::builder(SourceTransport(source), MemoryStore::new())
            .initial_root(root)
            .build()?;
        updater.refresh().await?;
        let target = updater.get_target_info(KEYS_TARGET).await?;
        let missing = || MerkleError::Verification(format!("TUF repository has no `{KEYS_TARGET}` target"));
        Ok::<_, MerkleError>(updater.download_target(&target.ok_or_else(missing)?).await?)
    })?;
    Ok(serde_json::from_slice(&data)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tuffet::crypto::{PrivateKey, Signer as _};
    use tuffet::metadata::SignatureScheme;

    #[test]
    fn verifies_signed_config() {
        let key = PrivateKey::generate(&SignatureScheme::Ed25519).unwrap();
        let keys = TrustedKeys {
            keys: BTreeMap::from([(KeyId::new("a"), key.public_key().clone())]),
            threshold: 1,
        };
        let signed = serde_json::json!({
            "_type": "cargo-registry",
            "version": 5,
            "expires": "2027-01-01T00:00:00Z",
            "data": { "dl": "https://dl.test", "merkle": { "sha256": "00".repeat(33) } }
        });
        let signatures = [Signature {
            keyid: KeyId::new("a"),
            sig: hex::encode(key.sign(&Json::canonicalize(&signed).unwrap()).unwrap()),
        }];
        let now: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();

        assert_eq!(verify(&keys, &signatures, signed.clone(), now, 0).unwrap().version, 5);
        assert!(verify(&keys, &signatures, signed.clone(), now, 6).is_err());
        let mut tampered = signed;
        tampered["data"]["dl"] = "https://evil.test".into();
        assert!(verify(&keys, &signatures, tampered, now, 0).is_err());
    }
}
