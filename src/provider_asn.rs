//! Curated provider attribution based on the observed origin ASN.

use serde::Serialize;

/// A provider inferred from the reported origin ASN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct ProviderInference {
    /// Provider associated with the origin ASN.
    pub provider: &'static str,
    /// Numeric origin autonomous system number.
    pub asn: u32,
    /// Evidence type identifier, currently `asn`.
    pub basis: &'static str,
    /// Registry record or provider documentation for the association.
    pub source_url: &'static str,
}

/// Match curated cloud networks by ASN. An origin ASN establishes the network
/// association. The specific product, geographic region, and tenant are unknown.
pub fn lookup(asn: u32) -> Option<ProviderInference> {
    let (provider, source_url) = match asn {
        12876 => ("Scaleway", "https://www.scaleway.com/en/peering/"),
        13884 => (
            "IBM Cloud",
            "https://cloud.ibm.com/classic-direct-link/connect/provision",
        ),
        16276 => ("OVHcloud", "https://peering.ovh.net/"),
        36351 => ("IBM Cloud", "https://rdap.arin.net/registry/autnum/36351"),
        45090 => ("Tencent Cloud", "https://rdap.apnic.net/autnum/45090"),
        132203 => ("Tencent Cloud", "https://rdap.apnic.net/autnum/132203"),
        _ => return None,
    };

    Some(ProviderInference {
        provider,
        asn,
        basis: "asn",
        source_url,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::lookup;

    #[test]
    fn matches_curated_cloud_networks_with_evidence() {
        for (asn, expected_provider) in [
            (12876, "Scaleway"),
            (13884, "IBM Cloud"),
            (16276, "OVHcloud"),
            (36351, "IBM Cloud"),
            (45090, "Tencent Cloud"),
            (132203, "Tencent Cloud"),
        ] {
            let inference = lookup(asn).unwrap();
            assert_eq!(inference.asn, asn);
            assert_eq!(inference.provider, expected_provider);
            assert_eq!(inference.basis, "asn");
            assert!(inference.source_url.starts_with("https://"));
        }
    }

    #[test]
    fn excludes_affiliated_access_networks_and_unknown_asns() {
        assert!(lookup(29447).is_none()); // Iliad Italia access network
        assert!(lookup(35540).is_none()); // OVH Telecom
        assert!(lookup(64512).is_none()); // Private use
    }
}
