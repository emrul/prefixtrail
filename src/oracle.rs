//! Parser for Oracle Cloud Infrastructure's published IP range feed.
//!
//! Schema: <https://docs.oracle.com/en-us/iaas/Content/General/Concepts/addressranges.htm>.

use crate::{IpNet, PublishedRange};
use serde::Deserialize;
use std::io::Read;

/// Canonical download URL for Oracle Cloud IP ranges.
pub const URL: &str = "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json";

/// An error reading or validating the Oracle Cloud feed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ParseError {
    /// The feed could not be read or did not match the expected JSON schema.
    #[error("could not read Oracle Cloud IP ranges: {0}")]
    Json(#[from] serde_json::Error),
    /// The feed did not contain any usable prefixes.
    #[error("Oracle Cloud IP range feed contains no ranges")]
    Empty,
}

#[derive(Deserialize)]
struct Feed {
    regions: Vec<Region>,
}

#[derive(Deserialize)]
struct Region {
    region: String,
    cidrs: Vec<Cidr>,
}

#[derive(Deserialize)]
struct Cidr {
    cidr: IpNet,
    #[serde(default)]
    tags: Vec<String>,
}

/// Returns one record per published tag, or a region-only record for an untagged prefix.
///
/// # Errors
/// Returns an error for unreadable input, malformed JSON or range records,
/// or a feed containing zero ranges.
pub fn parse(reader: impl Read) -> Result<Vec<PublishedRange>, ParseError> {
    let feed: Feed = serde_json::from_reader(reader)?;
    let mut ranges = Vec::new();
    for Region { region, cidrs } in feed.regions {
        for Cidr { cidr, tags } in cidrs {
            let mut range = PublishedRange::new(cidr, "Oracle Cloud", URL);
            range.region = Some(region.clone());
            if tags.is_empty() {
                ranges.push(range);
                continue;
            }
            for tag in tags {
                let mut tagged = range.clone();
                tagged.service = Some(tag);
                ranges.push(tagged);
            }
        }
    }
    if ranges.is_empty() {
        return Err(ParseError::Empty);
    }
    Ok(ranges)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn preserves_regions_and_each_tag() {
        let input = r#"{
            "last_updated_timestamp": "2026-01-01T00:00:00",
            "regions": [
                {
                    "region": "us-phoenix-1",
                    "cidrs": [
                        {"cidr": "192.0.2.1/24", "tags": ["OSN", "OBJECT_STORAGE"]},
                        {"cidr": "2001:db8::/32", "tags": ["OCI"]}
                    ]
                },
                {
                    "region": "us-ashburn-1",
                    "cidrs": [
                        {"cidr": "192.0.2.0/24", "tags": []},
                        {"cidr": "198.51.100.0/24"}
                    ]
                }
            ]
        }"#;
        let ranges = parse(input.as_bytes()).unwrap();

        assert_eq!(ranges.len(), 5);
        for (range, (prefix, region, service)) in ranges.iter().zip([
            ("192.0.2.0/24", "us-phoenix-1", Some("OSN")),
            ("192.0.2.0/24", "us-phoenix-1", Some("OBJECT_STORAGE")),
            ("2001:db8::/32", "us-phoenix-1", Some("OCI")),
            ("192.0.2.0/24", "us-ashburn-1", None),
            ("198.51.100.0/24", "us-ashburn-1", None),
        ]) {
            assert_eq!(range.prefix, prefix.parse::<IpNet>().unwrap());
            assert_eq!(range.region.as_deref(), Some(region));
            assert_eq!(range.service.as_deref(), service);
            assert_eq!(range.provider, "Oracle Cloud");
            assert_eq!(range.source_url, URL);
        }
    }

    #[test]
    fn rejects_feeds_without_ranges() {
        for input in [
            r#"{"regions":[]}"#,
            r#"{"regions":[{"region":"us-phoenix-1","cidrs":[]}]}"#,
        ] {
            assert!(matches!(parse(input.as_bytes()), Err(ParseError::Empty)));
        }
    }

    #[test]
    fn rejects_malformed_ranges() {
        for input in [
            r#"{"regions":[{"region":"us-phoenix-1","cidrs":[{"cidr":"192.0.2.0/33","tags":[]}]}]}"#,
            r#"{"regions":[{"region":"us-phoenix-1","cidrs":[{"cidr":"192.0.2.0/24","tags":"OCI"}]}]}"#,
            r#"{"regions":[{"cidrs":[{"cidr":"192.0.2.0/24"}]}]}"#,
        ] {
            assert!(matches!(parse(input.as_bytes()), Err(ParseError::Json(_))));
        }
    }
}
