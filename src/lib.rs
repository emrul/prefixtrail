//! Offline IP network attribution backed by provider feeds and OpenASN.
//!
//! Construct a [Lookup] from local records, then reuse it for each address.
//! Loading a feed into the library takes a reader and performs no HTTP requests.

#![warn(missing_docs)]

pub mod aws;
pub mod azure;
pub mod edge;
pub mod gcp;
pub mod geofeed;
pub mod openasn;
pub mod oracle;
pub mod provider_asn;

pub use ipnet::IpNet;

use serde::Serialize;
use std::{collections::HashMap, net::IpAddr, ops::Range};

/// One provider-published claim about an IP prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct PublishedRange {
    /// The address prefix in the provider's publication.
    pub prefix: IpNet,
    /// Name of the provider that published the range.
    pub provider: String,
    /// The feed or publication page from which the record came.
    pub source_url: String,
    /// The provider's published deployment region, when available.
    pub region: Option<String>,
    /// The service or service tag in the original publication, when available.
    pub service: Option<String>,
}

impl PublishedRange {
    /// Creates a range with its source and a canonical network address.
    pub fn new(prefix: IpNet, provider: impl Into<String>, source_url: impl Into<String>) -> Self {
        Self {
            prefix: prefix.trunc(),
            provider: provider.into(),
            source_url: source_url.into(),
            region: None,
            service: None,
        }
    }
}

/// Evidence for an IP address from independently maintained datasets.
#[derive(Debug, Default, Serialize)]
#[non_exhaustive]
pub struct Attribution<'a> {
    /// Every matching provider record, most specific prefix first.
    pub published_ranges: Vec<&'a PublishedRange>,
    /// OpenASN's network classification, when its database has a record.
    pub network: Option<openasn::Match>,
    /// Provider inferred from the origin ASN, with a citation identifying the network.
    pub inferred_provider: Option<provider_asn::ProviderInference>,
}

impl Attribution<'_> {
    /// Whether the lookup found any evidence about this address.
    pub fn is_empty(&self) -> bool {
        self.published_ranges.is_empty()
            && self.network.is_none()
            && self.inferred_provider.is_none()
    }
}

/// A reusable index for offline IPv4 and IPv6 lookups.
#[derive(Debug, Default)]
pub struct Lookup {
    ranges: Vec<PublishedRange>,
    by_prefix: HashMap<IpNet, Range<usize>>,
    ipv4_lengths: Vec<u8>,
    ipv6_lengths: Vec<u8>,
    openasn: Option<openasn::OpenAsn>,
}

impl Lookup {
    /// Indexes ranges, retaining all records that share a prefix.
    pub fn new(ranges: impl IntoIterator<Item = PublishedRange>) -> Self {
        let mut ranges: Vec<_> = ranges
            .into_iter()
            .map(|mut range| {
                range.prefix = range.prefix.trunc();
                range
            })
            .collect();
        // A stable sort keeps caller order within each prefix and lets each
        // map entry point into the same allocation.
        ranges.sort_by_key(|range| range.prefix);

        let mut by_prefix = HashMap::new();
        let mut ipv4_lengths = [false; 33];
        let mut ipv6_lengths = [false; 129];
        let mut start = 0;
        for group in ranges.chunk_by(|a, b| a.prefix == b.prefix) {
            let prefix = group[0].prefix;
            let end = start + group.len();
            by_prefix.insert(prefix, start..end);
            start = end;

            let seen: &mut [bool] = match prefix {
                IpNet::V4(_) => &mut ipv4_lengths,
                IpNet::V6(_) => &mut ipv6_lengths,
            };
            seen[usize::from(prefix.prefix_len())] = true;
        }

        Self {
            ranges,
            by_prefix,
            ipv4_lengths: matching_lengths(&ipv4_lengths),
            ipv6_lengths: matching_lengths(&ipv6_lengths),
            openasn: None,
        }
    }

    /// Attaches an OpenASN database to supply network classifications.
    #[must_use]
    pub fn with_openasn(mut self, database: openasn::OpenAsn) -> Self {
        self.openasn = Some(database);
        self
    }

    /// Returns published ranges, OpenASN network evidence, and any provider inference.
    ///
    /// # Errors
    ///
    /// Returns an error if an attached OpenASN database cannot read the record.
    pub fn attribute(&self, address: IpAddr) -> Result<Attribution<'_>, openasn::Error> {
        let network = match &self.openasn {
            Some(database) => database.lookup(address)?,
            None => None,
        };
        let inferred_provider = network
            .as_ref()
            .and_then(|record| record.asn)
            .and_then(provider_asn::lookup);
        Ok(Attribution {
            published_ranges: self.lookup(address).collect(),
            network,
            inferred_provider,
        })
    }

    /// Returns every matching record, most specific prefix first.
    ///
    /// Records with the same prefix are returned in insertion order. IPv4-mapped
    /// IPv6 addresses are treated as IPv4.
    pub fn lookup(&self, address: IpAddr) -> impl Iterator<Item = &PublishedRange> {
        let address = address.to_canonical();
        let lengths = if address.is_ipv4() {
            &self.ipv4_lengths
        } else {
            &self.ipv6_lengths
        };

        lengths
            .iter()
            .filter_map(move |&length| {
                let network = IpNet::new(address, length).ok()?.trunc();
                let indices = self.by_prefix.get(&network)?;
                self.ranges.get(indices.clone())
            })
            .flatten()
    }
}

fn matching_lengths(seen: &[bool]) -> Vec<u8> {
    (0..=u8::MAX)
        .zip(seen)
        .rev()
        .filter_map(|(length, &present)| present.then_some(length))
        .collect()
}
