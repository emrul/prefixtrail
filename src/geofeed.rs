//! Parsers for the IP prefix columns of provider-published [RFC 8805] geofeeds.
//!
//! [RFC 8805]: https://www.rfc-editor.org/rfc/rfc8805.html

use crate::{IpNet, PublishedRange};
use std::{io::Read, net::IpAddr};

/// The operator publishing a geofeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Provider {
    /// DigitalOcean's published address geofeed.
    DigitalOcean,
    /// Akamai Cloud's Linode geofeed.
    Linode,
    /// Vultr's published IP space.
    Vultr,
    /// Hetzner's published address geofeed.
    Hetzner,
    /// Fly.io's published address geofeed.
    FlyIo,
    /// Civo's published address geofeed.
    Civo,
    /// Starlink's satellite access geofeed.
    Starlink,
}

impl Provider {
    /// Canonical download URL for the provider's geofeed.
    pub const fn url(self) -> &'static str {
        match self {
            Self::DigitalOcean => "https://www.digitalocean.com/geo/google.csv",
            Self::Linode => "https://ipgeo.akamai.com/linode-geofeed.csv",
            Self::Vultr => "https://geofeed.constant.com/",
            Self::Hetzner => "https://www.hetzner.com/geofeed.csv",
            Self::FlyIo => "https://geofeed.flyio.net/geofeed.csv",
            Self::Civo => "https://raw.githubusercontent.com/civo/geofeed/master/civo-geofeed.csv",
            Self::Starlink => "https://geoip.starlinkisp.net/feed.csv",
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::DigitalOcean => "DigitalOcean",
            Self::Linode => "Akamai Cloud (Linode)",
            Self::Vultr => "Vultr",
            Self::Hetzner => "Hetzner",
            Self::FlyIo => "Fly.io",
            Self::Civo => "Civo",
            Self::Starlink => "Starlink",
        }
    }
}

/// An error reading or validating a provider geofeed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ParseError {
    /// Could not read or decode a CSV record.
    #[error("could not read geofeed: {0}")]
    Csv(#[from] csv::Error),
    /// A record's first field was not a valid IP prefix or address.
    #[error("geofeed record {record} contains an invalid IP prefix: {value:?}")]
    InvalidPrefix {
        /// One-based CSV record number, excluding skipped comments.
        record: usize,
        /// The invalid prefix field.
        value: String,
    },
    /// The feed contained no prefixes.
    #[error("geofeed contains no ranges")]
    Empty,
}

/// Reads the published IPv4 and IPv6 prefixes, including single addresses.
/// Region and service are left unset because the supplemental fields describe
/// geography only.
///
/// # Errors
/// Returns an error for unreadable input, an invalid prefix, or an empty feed.
pub fn parse(reader: impl Read, provider: Provider) -> Result<Vec<PublishedRange>, ParseError> {
    parse_ranges(reader, provider.name(), provider.url())
}

pub(crate) fn parse_ranges(
    reader: impl Read,
    provider: &str,
    source_url: &str,
) -> Result<Vec<PublishedRange>, ParseError> {
    let mut csv = csv::ReaderBuilder::new()
        .has_headers(false)
        .comment(Some(b'#'))
        .flexible(true)
        .from_reader(reader);
    let mut ranges = Vec::new();
    for (index, record) in csv.records().enumerate() {
        let record = record?;
        let first_field = record.get(0).unwrap_or_default();
        let prefix = first_field
            .split_once('#')
            .map_or(first_field, |(prefix, _)| prefix)
            .trim();
        if record.len() == 1 && prefix.is_empty() {
            continue;
        }
        let prefix = prefix
            .parse::<IpNet>()
            .or_else(|_| prefix.parse::<IpAddr>().map(IpNet::from))
            .map_err(|_| ParseError::InvalidPrefix {
                record: index + 1,
                value: prefix.to_owned(),
            })?;
        ranges.push(PublishedRange::new(prefix, provider, source_url));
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
    fn reads_provider_prefixes_ignoring_geography() {
        let fixture = b"# ip_prefix,country,region,city,postal_code\r\n\
            192.0.2.13/24,US,US-NJ,\"Example City, North\",01111\r\n\
            2001:db8::/32,ZZ\n\
            \n\
            198.51.100.4 # IPv4 address\n\
            2001:db8::1,,,,,future-field\n\
            # trailing comment";
        for (provider, name) in [
            (Provider::DigitalOcean, "DigitalOcean"),
            (Provider::Linode, "Akamai Cloud (Linode)"),
            (Provider::Vultr, "Vultr"),
            (Provider::Hetzner, "Hetzner"),
            (Provider::FlyIo, "Fly.io"),
            (Provider::Civo, "Civo"),
            (Provider::Starlink, "Starlink"),
        ] {
            let ranges = parse(fixture.as_slice(), provider).unwrap();
            assert_eq!(ranges.len(), 4);
            for (range, prefix) in ranges.iter().zip([
                "192.0.2.0/24",
                "2001:db8::/32",
                "198.51.100.4/32",
                "2001:db8::1/128",
            ]) {
                assert_eq!(range.prefix, prefix.parse::<IpNet>().unwrap());
                assert_eq!(range.provider, name);
                assert_eq!(range.source_url, provider.url());
                assert!(range.region.is_none());
                assert!(range.service.is_none());
            }
        }
    }

    #[test]
    fn rejects_invalid_prefix_even_after_a_valid_record() {
        let fixture = b"192.0.2.0/24,US\n2001:db8::/129,US\n";
        assert!(matches!(
            parse(fixture.as_slice(), Provider::Linode),
            Err(ParseError::InvalidPrefix { record: 2, .. })
        ));
    }

    #[test]
    fn rejects_empty_feed() {
        let fixture = b"# geofeed metadata\r\n\n";
        assert!(matches!(
            parse(fixture.as_slice(), Provider::Vultr),
            Err(ParseError::Empty)
        ));
    }
}
