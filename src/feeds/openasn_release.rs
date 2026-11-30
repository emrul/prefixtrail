use prefixtrail::openasn::DOWNLOAD_URL;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::error::Error;

const MANIFEST_URL: &str =
    "https://github.com/openasn/openasn/releases/download/latest/manifest.json";
const MAX_ASSET_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Deserialize)]
struct Manifest {
    files: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    bytes: u64,
    sha256: String,
    export: Option<Export>,
}

#[derive(Deserialize)]
struct Export {
    format: String,
    content_encoding: String,
    schema_version: u32,
    classification_profile: String,
    lookup_policy_version: u32,
    scope: String,
    tier_b_included: bool,
}

pub(super) fn download(agent: &ureq::Agent) -> Result<Vec<u8>, Box<dyn Error>> {
    // The rolling tag can change between requests. Pin the expected bytes to
    // the manifest read first so the two releases cannot be mixed.
    let manifest = super::download(agent, MANIFEST_URL, 1024 * 1024)?;
    let asset = asset(&manifest)?;
    let body = super::download(agent, DOWNLOAD_URL, asset.bytes)?;
    verify(&asset, &body)?;
    Ok(body)
}

fn asset(manifest: &[u8]) -> Result<Asset, Box<dyn Error>> {
    let manifest: Manifest = serde_json::from_slice(manifest)?;
    let mut assets = manifest
        .files
        .into_iter()
        .filter(|file| file.name == "openasn.mmdb");
    let asset = assets.next().ok_or("OpenASN release has no MMDB asset")?;
    if assets.next().is_some() {
        return Err("OpenASN release lists the MMDB asset more than once".into());
    }
    let export = asset
        .export
        .as_ref()
        .ok_or("OpenASN MMDB export metadata is missing")?;
    if export.format != "mmdb"
        || export.content_encoding != "identity"
        || export.schema_version != 1
        || export.classification_profile != "core-v1"
        || export.lookup_policy_version != 1
        || export.scope != "tier_a"
        || export.tier_b_included
    {
        return Err("unsupported OpenASN MMDB export metadata".into());
    }
    if !(1..=MAX_ASSET_BYTES).contains(&asset.bytes)
        || asset.sha256.len() != 64
        || !asset
            .sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("OpenASN release has an invalid MMDB size or SHA-256 digest".into());
    }
    Ok(asset)
}

fn verify(asset: &Asset, body: &[u8]) -> Result<(), Box<dyn Error>> {
    if body.len() as u64 != asset.bytes || format!("{:x}", Sha256::digest(body)) != asset.sha256 {
        return Err("OpenASN MMDB does not match its release manifest".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_bytes_from_the_read_manifest() -> Result<(), Box<dyn Error>> {
        let manifest = br#"{"files":[{"name":"openasn.mmdb","bytes":3,
            "sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "export":{"format":"mmdb","content_encoding":"identity","schema_version":1,
            "classification_profile":"core-v1","lookup_policy_version":1,"scope":"tier_a",
            "tier_b_included":false}}]}"#;
        let asset = asset(manifest)?;
        verify(&asset, b"abc")?;
        assert!(verify(&asset, b"abd").is_err());
        assert!(verify(&asset, b"ab").is_err());
        Ok(())
    }
}
