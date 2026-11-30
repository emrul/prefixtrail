//! Parser for Microsoft's downloadable Azure IP Ranges and Service Tags.
//!
//! Publication guide: <https://learn.microsoft.com/en-us/azure/virtual-network/service-tags-overview#discover-service-tags-by-using-downloadable-json-files>.

use crate::{IpNet, PublishedRange};
use serde::Deserialize;
use std::io::Read;

/// An error reading or validating an Azure Service Tags feed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ParseError {
    /// The feed could not be read or did not match the expected JSON schema.
    #[error("could not read Azure Service Tags: {0}")]
    Json(#[from] serde_json::Error),
    /// The feed did not contain any usable prefixes.
    #[error("Azure Service Tags feed contains no ranges")]
    Empty,
    /// The feed identified a different Azure cloud.
    #[error("expected Azure cloud {expected:?}, found {actual:?}")]
    WrongCloud {
        /// Cloud the caller requested.
        expected: Cloud,
        /// Cloud identified in the feed.
        actual: Cloud,
    },
}

#[derive(Deserialize)]
struct Feed {
    cloud: Cloud,
    values: Vec<ServiceTag>,
}

/// The Azure cloud that publishes a Service Tags feed.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub enum Cloud {
    /// The Azure public cloud.
    Public,
    /// The Azure US Government cloud.
    #[serde(rename = "AzureGovernment")]
    Government,
    /// Azure operated by 21Vianet.
    China,
}

impl Cloud {
    /// Microsoft's stable Download Center page for this cloud's feed.
    pub const fn url(self) -> &'static str {
        match self {
            Self::Public => "https://www.microsoft.com/en-us/download/details.aspx?id=56519",
            Self::Government => "https://www.microsoft.com/en-us/download/details.aspx?id=57063",
            Self::China => "https://www.microsoft.com/en-us/download/details.aspx?id=57062",
        }
    }

    fn provider(&self) -> &'static str {
        match self {
            Self::Public => "Azure",
            Self::Government => "Azure Government",
            Self::China => "Azure China",
        }
    }
}

#[derive(Deserialize)]
struct ServiceTag {
    name: String,
    properties: Properties,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Properties {
    region: String,
    address_prefixes: Vec<IpNet>,
}

/// Reads IPv4 and IPv6 ranges for Azure Public, US Government, or China.
///
/// Each service tag yields a record for each of its prefixes, even when other
/// tags list the same prefix. The source URL is derived from the feed cloud.
///
/// # Errors
/// Returns an error for unreadable input, an unsupported cloud, invalid feed
/// data, or a feed containing zero ranges.
pub fn parse(reader: impl Read) -> Result<Vec<PublishedRange>, ParseError> {
    into_ranges(serde_json::from_reader(reader)?)
}

/// Reads Azure service tags and checks that the feed came from the expected cloud.
///
/// # Errors
/// Returns a parsing error or an error if the feed names a different cloud.
pub fn parse_for_cloud(
    reader: impl Read,
    expected: Cloud,
) -> Result<Vec<PublishedRange>, ParseError> {
    let feed: Feed = serde_json::from_reader(reader)?;
    if feed.cloud != expected {
        return Err(ParseError::WrongCloud {
            expected,
            actual: feed.cloud,
        });
    }
    into_ranges(feed)
}

fn into_ranges(feed: Feed) -> Result<Vec<PublishedRange>, ParseError> {
    let provider = feed.cloud.provider();
    let source_url = feed.cloud.url();
    let mut ranges = Vec::new();

    for tag in feed.values {
        let Properties {
            region,
            address_prefixes,
        } = tag.properties;
        let region = (!region.is_empty()).then_some(region);
        ranges.extend(address_prefixes.into_iter().map(|prefix| {
            let mut range = PublishedRange::new(prefix, provider, source_url);
            range.region.clone_from(&region);
            range.service = Some(tag.name.clone());
            range
        }));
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
    fn preserves_ipv4_ipv6_and_overlapping_service_tags() {
        let feed = r#"{
            "changeNumber": 428,
            "cloud": "Public",
            "values": [
                {"name": "Storage", "properties": {
                    "region": "", "systemService": "AzureStorage",
                    "addressPrefixes": ["192.0.2.0/24", "2001:db8::/48"]
                }},
                {"name": "Storage.WestUS", "properties": {
                    "region": "westus", "systemService": "AzureStorage",
                    "addressPrefixes": ["192.0.2.0/24"]
                }}
            ]
        }"#;

        let ranges = parse(feed.as_bytes()).unwrap();
        assert_eq!(ranges.len(), 3);
        assert_eq!(ranges[0].prefix, "192.0.2.0/24".parse::<IpNet>().unwrap());
        assert_eq!(ranges[1].prefix, "2001:db8::/48".parse::<IpNet>().unwrap());
        assert_eq!(ranges[2].prefix, ranges[0].prefix);
        assert_eq!(ranges[0].service.as_deref(), Some("Storage"));
        assert_eq!(ranges[1].service.as_deref(), Some("Storage"));
        assert_eq!(ranges[0].region, None);
        assert_eq!(ranges[2].service.as_deref(), Some("Storage.WestUS"));
        assert_eq!(ranges[2].region.as_deref(), Some("westus"));
        assert!(ranges.iter().all(|range| range.provider == "Azure"));
        assert!(
            ranges
                .iter()
                .all(|range| range.source_url == Cloud::Public.url())
        );
    }

    #[test]
    fn identifies_the_sovereign_cloud_from_feed_metadata() {
        for (cloud, provider, expected) in [
            ("AzureGovernment", "Azure Government", Cloud::Government),
            ("China", "Azure China", Cloud::China),
        ] {
            let feed = serde_json::json!({
                "cloud": cloud,
                "values": [{"name": "AzureCloud", "properties": {
                    "region": "", "addressPrefixes": ["192.0.2.0/24"]
                }}],
            });
            let ranges = parse_for_cloud(feed.to_string().as_bytes(), expected).unwrap();
            assert_eq!(ranges[0].provider, provider);
            assert_eq!(ranges[0].source_url, expected.url());
        }
    }

    #[test]
    fn rejects_empty_feeds() {
        let feed = br#"{"cloud":"Public","values":[]}"#;
        assert!(matches!(parse(&feed[..]), Err(ParseError::Empty)));
    }

    #[test]
    fn rejects_invalid_prefixes_and_unknown_clouds() {
        for feed in [
            r#"{"cloud":"Public","values":[{"name":"Storage","properties":{"region":"","addressPrefixes":["192.0.2.0/24","192.0.2.0/40"]}}]}"#,
            r#"{"cloud":"Unknown","values":[]}"#,
        ] {
            assert!(matches!(parse(feed.as_bytes()), Err(ParseError::Json(_))));
        }
    }
}
