//! Offline OpenASN Tier A classification and BGP origin evidence.
//!
//! Export contract: <https://github.com/openasn/openasn/blob/main/EXPORT_FORMATS.md>.
//! Data and source notices: <https://github.com/openasn/openasn/blob/main/ATTRIBUTION.md>.

use crate::IpNet;
use maxminddb::{MaxMindDbError, Reader};
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, path::Path};

/// Canonical rolling download for the uncompressed OpenASN database.
pub const DOWNLOAD_URL: &str =
    "https://github.com/openasn/openasn/releases/download/latest/openasn.mmdb";

const DATABASE_TYPE: &str = "OpenASN-Core-v1";

/// An error opening or querying an OpenASN database.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The reader could not open or decode the database.
    #[error("could not read OpenASN MMDB: {0}")]
    Database(#[from] MaxMindDbError),
    /// The database is not an OpenASN Core v1 export.
    #[error("expected OpenASN database type {DATABASE_TYPE}, found {found:?}")]
    UnsupportedDatabase {
        /// Database type in the MMDB metadata.
        found: String,
    },
    /// The database cannot represent both address families.
    #[error("expected an IPv6-capable OpenASN database, found IP version {found}")]
    UnsupportedIpVersion {
        /// IP version in the MMDB metadata.
        found: u16,
    },
    /// The matched MMDB network had an invalid prefix length.
    #[error("invalid network prefix in OpenASN MMDB: {0}")]
    InvalidPrefix(#[from] ipnet::PrefixLenError),
}

/// OpenASN evidence for an address in the local database.
///
/// The organization and classification are drawn from OpenASN's data and
/// do not constitute a provider-published assignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Match {
    /// CIDR leaf matched in the MMDB tree. An upstream interval may span
    /// several leaves, so this may be narrower than that interval.
    pub prefix: IpNet,
    /// Origin ASN from the routing data, if present. An overlay-only record
    /// can match without an ASN.
    pub asn: Option<u32>,
    /// Organization name associated with the ASN.
    pub as_org: Option<String>,
    /// OpenASN's upstream ASN category.
    pub category: Option<String>,
    /// OpenASN's upstream routing role.
    pub network_role: Option<String>,
    /// Classification computed by OpenASN's Tier A core profile.
    pub core_verdict: String,
    /// Ordered source tokens backing the core verdict.
    pub core_sources: Vec<String>,
    /// ASN and address range signals carried in the matched record.
    pub signals: Signals,
    /// Canonical download URL for the OpenASN MMDB.
    pub source_url: &'static str,
}

/// OpenASN flags attached to the matched network and its origin ASN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Signals {
    /// ASN appears on OpenASN's curated hosting, cloud, or colocation list.
    pub bad_asn: bool,
    /// ASN belongs to a VPN provider.
    pub vpn_provider: bool,
    /// ASN belongs to a dedicated mobile carrier.
    pub mobile_carrier: bool,
    /// ASN belongs to a secure web gateway or SASE vendor.
    pub enterprise_gw: bool,
    /// ASN belongs to a content delivery network.
    pub cdn: bool,
    /// OpenASN marks additional curated hosting coverage.
    pub hosting_extra: bool,
    /// OpenASN's VPN range overlay covers the matched network.
    pub vpn_range: bool,
    /// OpenASN's data center range overlay covers the matched network.
    pub datacenter_range: bool,
}

#[derive(Deserialize)]
struct Record {
    asn: Option<u32>,
    as_org: Option<String>,
    category: Option<String>,
    network_role: Option<String>,
    core_verdict: String,
    core_sources: Vec<String>,
    bad_asn: bool,
    vpn_provider: bool,
    mobile_carrier: bool,
    enterprise_gw: bool,
    cdn: bool,
    hosting_extra: bool,
    vpn_range: bool,
    datacenter_range: bool,
}

/// A reusable OpenASN database loaded into memory for offline queries.
#[derive(Debug)]
pub struct OpenAsn {
    reader: Reader<Vec<u8>>,
}

impl OpenAsn {
    /// Reads an uncompressed OpenASN MMDB from a local file.
    ///
    /// # Errors
    /// Returns an error if the file is unreadable, invalid, or unsupported.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        Self::from_reader(Reader::open_readfile(path)?)
    }

    /// Opens an OpenASN MMDB from owned, uncompressed bytes.
    ///
    /// # Errors
    /// Returns an error if the database is invalid or unsupported.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, Error> {
        Self::from_reader(Reader::from_source(bytes)?)
    }

    fn from_reader(reader: Reader<Vec<u8>>) -> Result<Self, Error> {
        let metadata = reader.metadata();
        if metadata.database_type != DATABASE_TYPE {
            return Err(Error::UnsupportedDatabase {
                found: metadata.database_type.clone(),
            });
        }
        if metadata.ip_version != 6 {
            return Err(Error::UnsupportedIpVersion {
                found: metadata.ip_version,
            });
        }
        Ok(Self { reader })
    }

    /// Returns the matched database evidence, if any.
    ///
    /// IPv4-mapped addresses are queried as IPv4. OpenASN's lookup policy
    /// suppresses database evidence for its special ranges (including private
    /// addresses and carrier-grade NAT) and excludes native IPv6 in `::/96`.
    /// Those addresses and gaps in coverage return `None`.
    ///
    /// # Errors
    /// Returns an error if the database search tree or matched record is invalid.
    pub fn lookup(&self, address: IpAddr) -> Result<Option<Match>, Error> {
        let address = address.to_canonical();
        if suppress_database_lookup(address) {
            return Ok(None);
        }

        let result = self.reader.lookup(address)?;
        let Some(record) = result.decode::<Record>()? else {
            return Ok(None);
        };
        let network = result.network()?;
        let prefix = IpNet::new(network.network(), network.prefix())?;

        Ok(Some(Match {
            prefix,
            asn: record.asn,
            as_org: record.as_org,
            category: record.category,
            network_role: record.network_role,
            core_verdict: record.core_verdict,
            core_sources: record.core_sources,
            signals: Signals {
                bad_asn: record.bad_asn,
                vpn_provider: record.vpn_provider,
                mobile_carrier: record.mobile_carrier,
                enterprise_gw: record.enterprise_gw,
                cdn: record.cdn,
                hosting_extra: record.hosting_extra,
                vpn_range: record.vpn_range,
                datacenter_range: record.datacenter_range,
            },
            source_url: DOWNLOAD_URL,
        }))
    }
}

// OpenASN export contract sections 6.4 and 7.2. Keep the fixed policy's
// ranges explicit, including the IPv4 subtree that a generic reader can see.
fn suppress_database_lookup(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => matches!(
            ip.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 168, ..]
        ),
        IpAddr::V6(ip) => matches!(
            ip.segments(),
            [0, 0, 0, 0, 0, 0, ..] | [0xfc00..=0xfdff | 0xfe80..=0xfebf, ..]
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_mmdb_input() {
        assert!(matches!(
            OpenAsn::from_bytes(b"not a database".to_vec()),
            Err(Error::Database(_))
        ));
    }

    #[test]
    fn export_policy_boundaries_suppress_database_evidence() {
        for (address, suppressed) in [
            ("100.63.255.255", false),
            ("100.64.0.0", true),
            ("100.127.255.255", true),
            ("100.128.0.0", false),
            ("::ffff:10.0.0.1", true),
            ("::ffff:8.8.8.8", false),
            ("::808:808", true),
            ("::1:0:0", false),
            ("fe7f:ffff::", false),
            ("fe80::", true),
            ("febf:ffff::", true),
            ("fec0::", false),
            ("192.0.2.1", false),
            ("2001:db8::1", false),
            ("2001::808:808", false),
            ("2002:808:808::", false),
        ] {
            let ip: IpAddr = address.parse().unwrap();
            assert_eq!(
                suppress_database_lookup(ip.to_canonical()),
                suppressed,
                "{address}"
            );
        }
    }
}
