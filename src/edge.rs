//! Parsers for public service address lists from Cloudflare, Fastly, Apple,
//! and the Tor Project. The module includes parsers and source URLs only.
//! The publishers' data is fetched separately and retains its upstream terms.

use crate::{IpNet, PublishedRange, geofeed};
use ipnet::{Ipv4Net, Ipv6Net};
use serde::Deserialize;
use std::{
    io::{self, BufRead, BufReader, Read},
    net::IpAddr,
};

/// Cloudflare's [published proxy ranges](https://developers.cloudflare.com/api/resources/ips/methods/list/).
pub const CLOUDFLARE_URL: &str = "https://api.cloudflare.com/client/v4/ips";
/// Fastly's [published public IP ranges](https://www.fastly.com/documentation/reference/api/utils/public-ip-list/).
pub const FASTLY_URL: &str = "https://api.fastly.com/public-ip-list";
/// Apple's [published iCloud Private Relay egress geofeed](https://developer.apple.com/icloud/prepare-your-network-for-icloud-private-relay/).
pub const APPLE_PRIVATE_RELAY_URL: &str = "https://mask-api.icloud.com/egress-ip-ranges.csv";
/// The Tor Project's [published list of observed exit addresses](https://blog.torproject.org/changes-tor-exit-list-service/).
pub const TOR_EXIT_URL: &str = "https://check.torproject.org/torbulkexitlist";

/// An error reading or validating a published service address list.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ParseError {
    /// Could not read the text feed.
    #[error("could not read address list: {0}")]
    Read(#[from] io::Error),
    /// Could not read or decode the JSON feed.
    #[error("could not read address list JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// The relay geofeed could not be parsed.
    #[error("could not read Apple's Private Relay egress list: {0}")]
    Geofeed(#[from] geofeed::ParseError),
    /// A text feed contained an invalid address.
    #[error("address list line {line} contains an invalid address or prefix: {value:?}")]
    InvalidAddress {
        /// One-based line number.
        line: usize,
        /// Address text that failed validation.
        value: String,
    },
    /// Cloudflare reported failure or omitted its result.
    #[error("Cloudflare's response indicates failure")]
    CloudflareFailure,
    /// The response contained no published addresses.
    #[error("address list contains no ranges")]
    Empty,
}

/// Reads Cloudflare's IPv4 and IPv6 CDN and reverse proxy network prefixes.
///
/// # Errors
/// Returns an error for unreadable input, invalid JSON or prefixes, a failed
/// API response, or an empty list.
pub fn parse_cloudflare(reader: impl Read) -> Result<Vec<PublishedRange>, ParseError> {
    #[derive(Deserialize)]
    struct Response {
        success: bool,
        result: Option<Cidrs>,
    }

    #[derive(Deserialize)]
    struct Cidrs {
        ipv4_cidrs: Vec<Ipv4Net>,
        ipv6_cidrs: Vec<Ipv6Net>,
    }

    let response: Response = serde_json::from_reader(reader)?;
    if !response.success {
        return Err(ParseError::CloudflareFailure);
    }
    let cidrs = response.result.ok_or(ParseError::Empty)?;
    dual_stack_ranges(
        cidrs.ipv4_cidrs,
        cidrs.ipv6_cidrs,
        "Cloudflare",
        "CDN",
        CLOUDFLARE_URL,
    )
}

/// Reads the public IPv4 and IPv6 ranges Fastly publishes for its network.
///
/// # Errors
/// Returns an error for unreadable input, invalid JSON or prefixes, or an empty list.
pub fn parse_fastly(reader: impl Read) -> Result<Vec<PublishedRange>, ParseError> {
    #[derive(Deserialize)]
    struct Feed {
        addresses: Vec<Ipv4Net>,
        ipv6_addresses: Vec<Ipv6Net>,
    }

    let feed: Feed = serde_json::from_reader(reader)?;
    dual_stack_ranges(
        feed.addresses,
        feed.ipv6_addresses,
        "Fastly",
        "Public IP network",
        FASTLY_URL,
    )
}

fn dual_stack_ranges(
    ipv4: Vec<Ipv4Net>,
    ipv6: Vec<Ipv6Net>,
    provider: &str,
    service: &str,
    url: &str,
) -> Result<Vec<PublishedRange>, ParseError> {
    if ipv4.is_empty() && ipv6.is_empty() {
        return Err(ParseError::Empty);
    }
    Ok(ipv4
        .into_iter()
        .map(IpNet::from)
        .chain(ipv6.into_iter().map(IpNet::from))
        .map(|prefix| service_range(prefix, provider, service, url))
        .collect())
}

/// Reads the prefixes Apple publishes for iCloud Private Relay egress.
/// The CSV's geography fields describe relay geolocation.
///
/// # Errors
/// Returns an error for unreadable input, an invalid prefix, or an empty feed.
pub fn parse_apple_private_relay(reader: impl Read) -> Result<Vec<PublishedRange>, ParseError> {
    let mut ranges = geofeed::parse_ranges(reader, "Apple", APPLE_PRIVATE_RELAY_URL)?;
    for range in &mut ranges {
        range.service = Some("iCloud Private Relay".to_owned());
    }
    Ok(ranges)
}

/// Reads the addresses the Tor Project has observed in use by exit relays.
/// Each address becomes a single-host prefix. The provider label identifies
/// the Tor relay network and the source URL identifies the list's publisher.
///
/// # Errors
/// Returns an error for unreadable input, an invalid IP address, or an empty list.
pub fn parse_tor_exits(reader: impl Read) -> Result<Vec<PublishedRange>, ParseError> {
    let mut ranges = Vec::new();
    for (index, line) in BufReader::new(reader).lines().enumerate() {
        let line = line?;
        let value = line.trim();
        if value.is_empty() || value.starts_with('#') {
            continue;
        }
        let address = value
            .parse::<IpAddr>()
            .map_err(|_| ParseError::InvalidAddress {
                line: index + 1,
                value: value.to_owned(),
            })?;
        ranges.push(service_range(
            address.into(),
            "Tor",
            "Exit relay",
            TOR_EXIT_URL,
        ));
    }
    if ranges.is_empty() {
        return Err(ParseError::Empty);
    }
    Ok(ranges)
}

fn service_range(prefix: IpNet, provider: &str, service: &str, source_url: &str) -> PublishedRange {
    let mut range = PublishedRange::new(prefix, provider, source_url);
    range.service = Some(service.to_owned());
    range
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn assert_range(
        range: &PublishedRange,
        prefix: &str,
        provider: &str,
        service: &str,
        url: &str,
    ) {
        assert_eq!(range.prefix, prefix.parse::<IpNet>().unwrap());
        assert_eq!(range.provider, provider);
        assert_eq!(range.service.as_deref(), Some(service));
        assert_eq!(range.source_url, url);
        assert!(range.region.is_none());
    }

    #[test]
    fn cloudflare_reads_both_address_families_from_a_successful_response() {
        let fixture = br#"{"success":true,"result":{"ipv4_cidrs":["192.0.2.10/24"],"ipv6_cidrs":["2001:db8::/32"],"etag":"example"}}"#;
        let ranges = parse_cloudflare(fixture.as_slice()).unwrap();
        assert_eq!(ranges.len(), 2);
        for (range, prefix) in ranges.iter().zip(["192.0.2.0/24", "2001:db8::/32"]) {
            assert_range(range, prefix, "Cloudflare", "CDN", CLOUDFLARE_URL);
        }
        assert!(matches!(
            parse_cloudflare(br#"{"success":false,"result":null}"#.as_slice()),
            Err(ParseError::CloudflareFailure)
        ));
        assert!(matches!(
            parse_cloudflare(
                br#"{"success":true,"result":{"ipv4_cidrs":[],"ipv6_cidrs":[]}}"#.as_slice()
            ),
            Err(ParseError::Empty)
        ));
    }

    #[test]
    fn fastly_reads_both_public_range_arrays() {
        let fixture = br#"{"addresses":["192.0.2.0/24"],"ipv6_addresses":["2001:db8::/32"]}"#;
        let ranges = parse_fastly(fixture.as_slice()).unwrap();
        assert_eq!(ranges.len(), 2);
        for (range, prefix) in ranges.iter().zip(["192.0.2.0/24", "2001:db8::/32"]) {
            assert_range(range, prefix, "Fastly", "Public IP network", FASTLY_URL);
        }
        assert!(matches!(
            parse_fastly(br#"{"addresses":[],"ipv6_addresses":[]}"#.as_slice()),
            Err(ParseError::Empty)
        ));
        assert!(matches!(
            parse_fastly(br#"{"addresses":["2001:db8::/32"],"ipv6_addresses":[]}"#.as_slice()),
            Err(ParseError::Json(_))
        ));
    }

    #[test]
    fn apple_reads_geofeed_prefixes_and_assigns_the_relay_service() {
        let fixture = b"192.0.2.0/27,GB,GB-EN,London,\n2001:db8::/48,US,US-NY,\"City, Area\",\n";
        let ranges = parse_apple_private_relay(fixture.as_slice()).unwrap();
        assert_eq!(ranges.len(), 2);
        for (range, prefix) in ranges.iter().zip(["192.0.2.0/27", "2001:db8::/48"]) {
            assert_range(
                range,
                prefix,
                "Apple",
                "iCloud Private Relay",
                APPLE_PRIVATE_RELAY_URL,
            );
        }
        assert!(matches!(
            parse_apple_private_relay(b"not-an-address,GB,GB-EN,London,\n".as_slice()),
            Err(ParseError::Geofeed(
                geofeed::ParseError::InvalidPrefix { .. }
            ))
        ));
    }

    #[test]
    fn tor_exits_are_host_prefixes() {
        let ranges = parse_tor_exits(b"192.0.2.12\r\n2001:db8::2".as_slice()).unwrap();
        assert_eq!(ranges.len(), 2);
        for (range, prefix) in ranges.iter().zip(["192.0.2.12/32", "2001:db8::2/128"]) {
            assert_range(range, prefix, "Tor", "Exit relay", TOR_EXIT_URL);
        }
        assert!(matches!(
            parse_tor_exits(b"192.0.2.0/24".as_slice()),
            Err(ParseError::InvalidAddress { line: 1, .. })
        ));
    }
}
