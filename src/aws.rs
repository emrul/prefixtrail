//! Parser for AWS's published IP range feed.
//!
//! Schema: <https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-syntax.html>.

use crate::PublishedRange;
use ipnet::{Ipv4Net, Ipv6Net};
use serde::Deserialize;
use std::io::Read;

/// Canonical download URL for AWS IP ranges.
pub const URL: &str = "https://ip-ranges.amazonaws.com/ip-ranges.json";

/// An error reading or validating the AWS feed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ParseError {
    /// The feed could not be read or did not match the expected JSON schema.
    #[error("could not read AWS IP ranges: {0}")]
    Json(#[from] serde_json::Error),
    /// The feed did not contain any usable prefixes.
    #[error("AWS IP range feed contains no ranges")]
    Empty,
}

#[derive(Deserialize)]
struct Feed {
    prefixes: Vec<Ipv4Prefix>,
    ipv6_prefixes: Vec<Ipv6Prefix>,
}

#[derive(Deserialize)]
struct Ipv4Prefix {
    ip_prefix: Ipv4Net,
    #[serde(flatten)]
    metadata: Metadata,
}

#[derive(Deserialize)]
struct Ipv6Prefix {
    ipv6_prefix: Ipv6Net,
    #[serde(flatten)]
    metadata: Metadata,
}

#[derive(Deserialize)]
struct Metadata {
    region: String,
    service: String,
}

/// Reads both address families and preserves every AWS service record.
///
/// # Errors
///
/// Returns an error for unreadable input, a feed that does not match the
/// published schema, or a feed containing zero ranges.
pub fn parse(reader: impl Read) -> Result<Vec<PublishedRange>, ParseError> {
    let feed: Feed = serde_json::from_reader(reader)?;
    if feed.prefixes.is_empty() && feed.ipv6_prefixes.is_empty() {
        return Err(ParseError::Empty);
    }

    Ok(feed
        .prefixes
        .into_iter()
        .map(|record| record.metadata.into_range(record.ip_prefix.into()))
        .chain(
            feed.ipv6_prefixes
                .into_iter()
                .map(|record| record.metadata.into_range(record.ipv6_prefix.into())),
        )
        .collect())
}

impl Metadata {
    fn into_range(self, prefix: crate::IpNet) -> PublishedRange {
        let mut range = PublishedRange::new(prefix, "AWS", URL);
        range.region = Some(self.region);
        range.service = Some(self.service);
        range
    }
}
