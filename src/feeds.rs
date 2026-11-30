mod openasn_release;

use clap::ValueEnum;
use prefixtrail::{Lookup, PublishedRange, aws, azure, edge, gcp, geofeed, openasn, oracle};
use std::{
    error::Error,
    fs::{self, File},
    io::{self, BufReader, Read, Write},
    path::Path,
    time::Duration,
};

const DOWNLOAD_LIMIT: u64 = 16 * 1024 * 1024;
const LARGE_DOWNLOAD_LIMIT: u64 = 32 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const BODY_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum Feed {
    Aws,
    Gcp,
    AzurePublic,
    AzureGovernment,
    AzureChina,
    Oracle,
    #[value(name = "digitalocean")]
    DigitalOcean,
    Linode,
    Vultr,
    Hetzner,
    #[value(name = "fly-io")]
    FlyIo,
    Civo,
    Starlink,
    Cloudflare,
    Fastly,
    ApplePrivateRelay,
    TorExits,
    #[value(name = "openasn")]
    OpenAsn,
}

impl Feed {
    fn filename(self) -> &'static str {
        match self {
            Self::Aws => "aws-ip-ranges.json",
            Self::Gcp => "gcp-cloud.json",
            Self::AzurePublic => "azure-public.json",
            Self::AzureGovernment => "azure-government.json",
            Self::AzureChina => "azure-china.json",
            Self::Oracle => "oracle-ip-ranges.json",
            Self::DigitalOcean => "digitalocean-geofeed.csv",
            Self::Linode => "linode-geofeed.csv",
            Self::Vultr => "vultr-geofeed.csv",
            Self::Hetzner => "hetzner-geofeed.csv",
            Self::FlyIo => "fly-io-geofeed.csv",
            Self::Civo => "civo-geofeed.csv",
            Self::Starlink => "starlink-geofeed.csv",
            Self::Cloudflare => "cloudflare-ips.json",
            Self::Fastly => "fastly-ips.json",
            Self::ApplePrivateRelay => "apple-private-relay.csv",
            Self::TorExits => "tor-exits.txt",
            Self::OpenAsn => "openasn.mmdb",
        }
    }

    fn download(self, agent: &ureq::Agent) -> Result<Vec<u8>, Box<dyn Error>> {
        let url = match self {
            Self::Aws => aws::URL,
            Self::Gcp => gcp::URL,
            Self::AzurePublic => {
                return download_azure(agent, azure::Cloud::Public, "ServiceTags_Public_");
            }
            Self::AzureGovernment => {
                return download_azure(
                    agent,
                    azure::Cloud::Government,
                    "ServiceTags_AzureGovernment_",
                );
            }
            Self::AzureChina => {
                return download_azure(agent, azure::Cloud::China, "ServiceTags_China_");
            }
            Self::Oracle => oracle::URL,
            Self::DigitalOcean => geofeed::Provider::DigitalOcean.url(),
            Self::Linode => geofeed::Provider::Linode.url(),
            Self::Vultr => geofeed::Provider::Vultr.url(),
            Self::Hetzner => geofeed::Provider::Hetzner.url(),
            Self::FlyIo => geofeed::Provider::FlyIo.url(),
            Self::Civo => geofeed::Provider::Civo.url(),
            Self::Starlink => geofeed::Provider::Starlink.url(),
            Self::Cloudflare => edge::CLOUDFLARE_URL,
            Self::Fastly => edge::FASTLY_URL,
            Self::ApplePrivateRelay => edge::APPLE_PRIVATE_RELAY_URL,
            Self::TorExits => edge::TOR_EXIT_URL,
            Self::OpenAsn => return openasn_release::download(agent),
        };
        download(agent, url, self.download_limit())
    }

    fn download_limit(self) -> u64 {
        match self {
            Self::ApplePrivateRelay | Self::Hetzner => LARGE_DOWNLOAD_LIMIT,
            _ => DOWNLOAD_LIMIT,
        }
    }

    fn parse(self, mut reader: impl Read) -> Result<Dataset, Box<dyn Error>> {
        let records = match self {
            Self::Aws => aws::parse(reader)?,
            Self::Gcp => gcp::parse(reader)?,
            Self::AzurePublic => azure::parse_for_cloud(reader, azure::Cloud::Public)?,
            Self::AzureGovernment => azure::parse_for_cloud(reader, azure::Cloud::Government)?,
            Self::AzureChina => azure::parse_for_cloud(reader, azure::Cloud::China)?,
            Self::Oracle => oracle::parse(reader)?,
            Self::DigitalOcean => geofeed::parse(reader, geofeed::Provider::DigitalOcean)?,
            Self::Linode => geofeed::parse(reader, geofeed::Provider::Linode)?,
            Self::Vultr => geofeed::parse(reader, geofeed::Provider::Vultr)?,
            Self::Hetzner => geofeed::parse(reader, geofeed::Provider::Hetzner)?,
            Self::FlyIo => geofeed::parse(reader, geofeed::Provider::FlyIo)?,
            Self::Civo => geofeed::parse(reader, geofeed::Provider::Civo)?,
            Self::Starlink => geofeed::parse(reader, geofeed::Provider::Starlink)?,
            Self::Cloudflare => edge::parse_cloudflare(reader)?,
            Self::Fastly => edge::parse_fastly(reader)?,
            Self::ApplePrivateRelay => edge::parse_apple_private_relay(reader)?,
            Self::TorExits => edge::parse_tor_exits(reader)?,
            Self::OpenAsn => {
                let mut bytes = Vec::new();
                reader.read_to_end(&mut bytes)?;
                return Ok(Dataset::OpenAsn(Box::new(openasn::OpenAsn::from_bytes(
                    bytes,
                )?)));
            }
        };
        Ok(Dataset::Ranges(records))
    }
}

enum Dataset {
    Ranges(Vec<PublishedRange>),
    OpenAsn(Box<openasn::OpenAsn>),
}

pub(crate) fn open_lookup(data_dir: &Path) -> Result<Lookup, Box<dyn Error>> {
    let mut ranges = Vec::new();
    let mut database = None;
    for &feed in Feed::value_variants() {
        let path = data_dir.join(feed.filename());
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(format!("could not open {}: {error}", path.display()).into()),
        };
        let dataset = feed
            .parse(BufReader::new(file))
            .map_err(|error| format!("could not load {}: {error}", path.display()))?;
        match dataset {
            Dataset::Ranges(records) => ranges.extend(records),
            Dataset::OpenAsn(openasn) => database = Some(openasn),
        }
    }
    if ranges.is_empty() && database.is_none() {
        return Err(format!(
            "no datasets in {}; run prefixtrail refresh first",
            data_dir.display()
        )
        .into());
    }
    let lookup = Lookup::new(ranges);
    Ok(match database {
        Some(database) => lookup.with_openasn(*database),
        None => lookup,
    })
}

pub(crate) fn refresh(data_dir: &Path, selected: Option<Feed>) -> Result<(), Box<dyn Error>> {
    fs::create_dir_all(data_dir)?;
    let agent = download_agent();

    let feeds = selected.as_slice();
    let feeds = if feeds.is_empty() {
        Feed::value_variants()
    } else {
        feeds
    };
    let mut failed = 0;
    for &feed in feeds {
        match refresh_feed(&agent, data_dir, feed) {
            Ok(()) => eprintln!("Updated {}", data_dir.join(feed.filename()).display()),
            Err(error) => {
                eprintln!("Could not refresh {}: {error}", feed.filename());
                failed += 1;
            }
        }
    }
    if failed > 0 {
        return Err(format!("{failed} of {} datasets failed to refresh", feeds.len()).into());
    }
    Ok(())
}

fn download_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        .timeout_resolve(Some(CONNECT_TIMEOUT))
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_recv_response(Some(CONNECT_TIMEOUT))
        .timeout_recv_body(Some(BODY_TIMEOUT))
        .build()
        .into()
}

fn refresh_feed(agent: &ureq::Agent, data_dir: &Path, feed: Feed) -> Result<(), Box<dyn Error>> {
    let body = feed.download(agent)?;
    replace(data_dir, feed, &body)
}

/// Follows a cloud's Download Center page to its current dated JSON file,
/// whose name starts with `file_prefix`.
fn download_azure(
    agent: &ureq::Agent,
    cloud: azure::Cloud,
    file_prefix: &str,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let url = cloud.url();
    let page = String::from_utf8(download(agent, url, DOWNLOAD_LIMIT)?)?;
    let asset = azure_download_url(&page, file_prefix)
        .ok_or_else(|| format!("no {file_prefix} JSON download link at {url}"))?;
    download(agent, asset, DOWNLOAD_LIMIT)
}

fn download(agent: &ureq::Agent, url: &str, limit: u64) -> Result<Vec<u8>, Box<dyn Error>> {
    agent
        .get(url)
        .header("Accept-Encoding", "identity")
        .call()
        .and_then(|mut response| response.body_mut().with_config().limit(limit).read_to_vec())
        .map_err(|error| format!("could not download {url}: {error}").into())
}

fn replace(data_dir: &Path, feed: Feed, body: &[u8]) -> Result<(), Box<dyn Error>> {
    feed.parse(body)?;
    let mut temp = tempfile::NamedTempFile::new_in(data_dir)?;
    temp.write_all(body)?;
    temp.as_file().sync_all()?;
    temp.persist(data_dir.join(feed.filename()))?;
    Ok(())
}

/// The Download Center exposes the same quoted URL in its file metadata and
/// its download link. Only consider dated JSON files on Microsoft's host.
fn azure_download_url<'a>(page: &'a str, file_prefix: &str) -> Option<&'a str> {
    page.split(['"', '\''])
        .filter_map(|url| {
            let path = url.strip_prefix("https://download.microsoft.com/download/")?;
            if !path
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/_-.".contains(&byte))
            {
                return None;
            }
            let (directory, filename) = path.rsplit_once('/')?;
            if directory
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
            {
                return None;
            }
            let date = filename.strip_prefix(file_prefix)?.strip_suffix(".json")?;
            (date.len() == 8 && date.bytes().all(|byte| byte.is_ascii_digit()))
                .then_some((date, url))
        })
        .max()
        .map(|(_, url)| url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn azure_download_discovery_uses_latest_file_for_the_requested_cloud() {
        let page = r#"
            "https://download.microsoft.com/download/guid/ServiceTags_Public_20261110.json"
            "https://download.microsoft.com/download/guid/ServiceTags_Public_20261117.json"
            "https://download.microsoft.com/download/guid/ServiceTags_China_20261124.json"
            "https://example.org/download/guid/ServiceTags_Public_20261124.json"
            "https://download.microsoft.com/download/../ServiceTags_Public_20261124.json"
        "#;
        assert_eq!(
            azure_download_url(page, "ServiceTags_Public_"),
            Some("https://download.microsoft.com/download/guid/ServiceTags_Public_20261117.json")
        );
        assert_eq!(
            azure_download_url(page, "ServiceTags_AzureGovernment_"),
            None
        );
    }

    #[test]
    fn feed_download_agent_rejects_cleartext() {
        assert!(matches!(
            download_agent().get("http://example.invalid").call(),
            Err(ureq::Error::RequireHttpsOnly(_))
        ));
    }

    #[test]
    fn feed_download_agent_allows_a_separate_body_budget() {
        let timeouts = download_agent().config().timeouts();
        assert_eq!(timeouts.global, None);
        assert_eq!(timeouts.connect, Some(Duration::from_secs(30)));
        assert_eq!(timeouts.recv_body, Some(Duration::from_secs(300)));
    }

    #[test]
    fn invalid_refresh_preserves_previous_file() -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join(Feed::Aws.filename());
        let previous = br#"{"prefixes":[{"ip_prefix":"192.0.2.0/24","region":"us-east-1","service":"EC2"}],"ipv6_prefixes":[]}"#;
        replace(directory.path(), Feed::Aws, previous)?;
        assert!(replace(directory.path(), Feed::Aws, b"{}").is_err());
        assert_eq!(fs::read(path)?, previous);
        Ok(())
    }
}
