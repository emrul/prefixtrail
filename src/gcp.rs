//! Parser for Google Cloud's customer-usable external IP ranges.
//!
//! Feed documentation: <https://docs.cloud.google.com/compute/docs/faq>.

use crate::PublishedRange;
use ipnet::{Ipv4Net, Ipv6Net};
use serde::Deserialize;
use std::io::Read;

/// Canonical download URL for Google Cloud external IP ranges.
pub const URL: &str = "https://www.gstatic.com/ipranges/cloud.json";

/// An error reading or validating the Google Cloud feed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ParseError {
    /// The feed could not be read or did not match the expected JSON schema.
    #[error("could not read Google Cloud IP ranges: {0}")]
    Json(#[from] serde_json::Error),
    /// The feed did not contain any usable prefixes.
    #[error("Google Cloud IP range feed contains no ranges")]
    Empty,
    /// A record had both IPv4 and IPv6 prefixes or neither.
    #[error("Google Cloud prefix record {index} must specify exactly one IP prefix")]
    InvalidPrefix {
        /// Zero-based index into the feed's prefix array.
        index: usize,
    },
}

#[derive(Deserialize)]
struct Feed {
    prefixes: Vec<Prefix>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Prefix {
    ipv4_prefix: Option<Ipv4Net>,
    ipv6_prefix: Option<Ipv6Net>,
    scope: String,
    service: String,
}

/// Reads IPv4 and IPv6 records, preserving their service and published scope.
/// The scope is stored in the range's `region` field, including `global`.
///
/// # Errors
/// Returns an error for unreadable input, an invalid prefix record, or an
/// empty range list.
pub fn parse(reader: impl Read) -> Result<Vec<PublishedRange>, ParseError> {
    let feed: Feed = serde_json::from_reader(reader)?;
    if feed.prefixes.is_empty() {
        return Err(ParseError::Empty);
    }

    feed.prefixes
        .into_iter()
        .enumerate()
        .map(|(index, record)| {
            let prefix = match (record.ipv4_prefix, record.ipv6_prefix) {
                (Some(prefix), None) => prefix.into(),
                (None, Some(prefix)) => prefix.into(),
                _ => return Err(ParseError::InvalidPrefix { index }),
            };
            let mut range = PublishedRange::new(prefix, "Google Cloud", URL);
            range.region = Some(record.scope);
            range.service = Some(record.service);
            Ok(range)
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_families_and_preserves_scope_and_service() {
        let fixture = br#"{
            "syncToken": "0",
            "creationTime": "2026-01-01T00:00:00.000000",
            "prefixes": [
                {"ipv4Prefix": "192.0.2.0/24", "service": "Google Cloud", "scope": "us-central1"},
                {"ipv6Prefix": "2001:db8::/32", "service": "Google Cloud", "scope": "global"}
            ]
        }"#;

        let ranges = parse(fixture.as_slice()).unwrap();
        assert_eq!(ranges.len(), 2);
        for (range, (prefix, scope)) in ranges
            .iter()
            .zip([("192.0.2.0/24", "us-central1"), ("2001:db8::/32", "global")])
        {
            assert_eq!(range.prefix, prefix.parse::<crate::IpNet>().unwrap());
            assert_eq!(range.provider, "Google Cloud");
            assert_eq!(range.source_url, URL);
            assert_eq!(range.region.as_deref(), Some(scope));
            assert_eq!(range.service.as_deref(), Some("Google Cloud"));
        }
    }

    #[test]
    fn rejects_empty_feed() {
        assert!(matches!(
            parse(br#"{"prefixes": []}"#.as_slice()),
            Err(ParseError::Empty)
        ));
    }

    #[test]
    fn rejects_records_without_exactly_one_prefix() {
        for prefix_fields in [
            "",
            r#", "ipv4Prefix": "192.0.2.0/24", "ipv6Prefix": "2001:db8::/32""#,
        ] {
            let fixture = format!(
                r#"{{"prefixes": [{{"service": "Google Cloud", "scope": "global"{prefix_fields}}}]}}"#
            );
            assert!(matches!(
                parse(fixture.as_bytes()),
                Err(ParseError::InvalidPrefix { index: 0 })
            ));
        }
    }

    #[test]
    fn rejects_prefix_in_wrong_address_family() {
        let fixture = br#"{"prefixes": [
            {"ipv4Prefix": "2001:db8::/32", "service": "Google Cloud", "scope": "global"}
        ]}"#;
        assert!(matches!(
            parse(fixture.as_slice()),
            Err(ParseError::Json(_))
        ));
    }
}
