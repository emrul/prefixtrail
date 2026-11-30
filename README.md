# PrefixTrail

Find the network behind an IP address, with evidence from public datasets. Useful for log enrichment, fraud detection and network engineers trying to figure out where their IPs are actually hosted.

| Evidence | Sources |
| --- | --- |
| Cloud and hosting feeds | AWS, Google Cloud, Azure Public, Azure US Government, Azure China, Oracle Cloud, DigitalOcean, Akamai Cloud (Linode), Vultr, Hetzner, Fly.io, and Civo |
| Satellite access | Starlink geofeed |
| CDN and relay feeds | Cloudflare, Fastly, Apple iCloud Private Relay, and Tor exits |
| Network evidence | OpenASN's origin ASN, matched prefix, and network classification |
| Provider inference | OVHcloud, Scaleway, Tencent Cloud, and IBM Cloud, based on curated origin ASNs |

PrefixTrail handles IPv4 and IPv6 and preserves overlapping source records. Published matches include their prefix, source URL, region, and service when available. Geofeeds supply prefixes without implying a deployment region. An OpenASN classification describes the network behind the public IP. A mobile result can also cover services such as 5G home broadband.

## CLI

Install with `cargo install prefixtrail --locked`. To build a source checkout instead, run `cargo install --path . --locked` from its root.

```sh
prefixtrail refresh
prefixtrail lookup 52.95.110.1
prefixtrail enrich connections.csv > enriched.csv
```

A lookup for `52.95.110.1` with the AWS and OpenASN datasets returned two AWS service tags alongside an OpenASN hosting classification.

```json
{
  "published_ranges": [
    {
      "prefix": "52.95.110.0/24",
      "provider": "AWS",
      "source_url": "https://ip-ranges.amazonaws.com/ip-ranges.json",
      "region": "GLOBAL",
      "service": "AMAZON"
    },
    {
      "prefix": "52.95.110.0/24",
      "provider": "AWS",
      "source_url": "https://ip-ranges.amazonaws.com/ip-ranges.json",
      "region": "GLOBAL",
      "service": "ROUTE53"
    }
  ],
  "network": {
    "prefix": "52.95.104.0/21",
    "asn": 16509,
    "as_org": "Amazon",
    "category": "hosting",
    "network_role": "major_transit",
    "core_verdict": "hosting",
    "core_sources": ["x4b_dc"],
    "signals": {
      "bad_asn": true,
      "vpn_provider": false,
      "mobile_carrier": false,
      "enterprise_gw": false,
      "cdn": false,
      "hosting_extra": false,
      "vpn_range": false,
      "datacenter_range": true
    },
    "source_url": "https://github.com/openasn/openasn/releases/download/latest/openasn.mmdb"
  },
  "inferred_provider": null
}
```

`bad_asn` is OpenASN's name for an ASN on its hosting, cloud, and colocation list. It does not mark a network as malicious.

The CLI caches feeds under `.prefixtrail/` in the working directory. Set `--data-dir` to use a different directory. Refresh downloads each dataset directly from its publisher and validates it before replacing its local copy. For OpenASN, refresh also checks the file against the release manifest's size and SHA-256 digest. A failed feed retains its previous copy, and the command still attempts the other selected feeds before exiting with an error. Lookup and enrichment run offline against the available local data.

Lookup returns a JSON object with `published_ranges`, `network`, and `inferred_provider`. A provider inference includes the origin ASN and a link to the evidence identifying its operator. Both the network record and the inference can be `null`.

Enrichment reads the `ip` column by default. Pass `--ip-column "external ip"` for exports that use that header. The output adds `prefixtrail_status` and `prefixtrail_published_ranges` (a JSON array of published ranges), `prefixtrail_network` (a network evidence object or `null`), and `prefixtrail_inferred_provider` (a provider inference object or `null`). The status is `published_match` when a published range matched, `network_only` when only OpenASN supplied evidence, `unmatched` when neither did, and `invalid_address` when the IP could not be parsed. Invalid addresses keep their rows.

## Rust library

Add `prefixtrail` with `default-features = false` to omit the CLI and HTTP client. The library reads feeds from caller-provided readers and accepts custom published ranges through `Lookup::new`. Use `Lookup::lookup` when you only need published ranges, or attach OpenASN and use `Lookup::attribute` for the combined evidence.

```rust
use std::{fs::File, io::BufReader};
use prefixtrail::{Lookup, aws, openasn::OpenAsn};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let feed = BufReader::new(File::open(".prefixtrail/aws-ip-ranges.json")?);
    let lookup = Lookup::new(aws::parse(feed)?)
        .with_openasn(OpenAsn::open(".prefixtrail/openasn.mmdb")?);

    let evidence = lookup.attribute("52.95.110.1".parse()?)?;
    for range in evidence.published_ranges {
        println!("{} {} {}", range.prefix, range.provider, range.source_url);
    }
    Ok(())
}
```

Published ranges are ordered by prefix specificity. An empty attribution means none of the loaded datasets supplied evidence.

## License

Copyright 2026 Emrul Islam. PrefixTrail code is licensed under [Apache-2.0](LICENSE). Downloaded datasets are stored locally and governed by their publishers' terms.

## Data sources

Azure results cite the Download Center page for the applicable cloud.

OpenASN publishes its core export under [CC0 1.0](https://github.com/openasn/openasn/blob/main/LICENSE-DATA), with [attribution for upstream sources](https://github.com/openasn/openasn/blob/main/ATTRIBUTION.md), including RouteViews (CC BY 4.0).

- [AWS IP ranges](https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-ranges.html)
- [Google Cloud external IP ranges](https://docs.cloud.google.com/compute/docs/faq#where_can_i_find_product_name_short_ip_ranges)
- [Azure service tags](https://learn.microsoft.com/en-us/azure/virtual-network/service-tags-overview#discover-service-tags-by-using-downloadable-json-files)
- [Oracle Cloud public IP ranges](https://docs.oracle.com/en-us/iaas/Content/General/Concepts/addressranges.htm)
- [DigitalOcean platform and IP ranges](https://docs.digitalocean.com/platform/)
- [Akamai Cloud Linode geofeed](https://ipgeo.akamai.com/linode-geofeed.csv)
- [Vultr IP space](https://docs.vultr.com/vultr-ip-space)
- [OpenASN releases](https://github.com/openasn/openasn/releases/tag/latest)
- [Hetzner geofeed](https://www.hetzner.com/geofeed.csv)
- [Fly.io geofeed registration](https://whois.arin.net/rest/net/NET-137-66-0-0-1.html)
- [Civo geofeed](https://github.com/civo/geofeed)
- [Starlink geofeed](https://geoip.starlinkisp.net/feed.csv)
- [Cloudflare IP ranges](https://www.cloudflare.com/ips/)
- [Fastly public IP list](https://www.fastly.com/documentation/reference/api/utils/public-ip-list/)
- [Apple iCloud Private Relay](https://developer.apple.com/icloud/prepare-your-network-for-icloud-private-relay/)
- [Tor exit data](https://blog.torproject.org/changes-tor-exit-list-service/)