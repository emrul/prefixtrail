use prefixtrail::{Lookup, aws};

const AWS: &str = r#"{
  "prefixes": [
    {"ip_prefix": "0.0.0.0/0", "region": "GLOBAL", "service": "AMAZON"},
    {"ip_prefix": "192.0.2.0/24", "region": "us-east-1", "service": "EC2"},
    {"ip_prefix": "192.0.2.0/24", "region": "us-east-1", "service": "S3"}
  ],
  "ipv6_prefixes": [
    {"ipv6_prefix": "2001:db8::/32", "region": "us-west-2", "service": "EC2"}
  ]
}"#;

#[test]
fn most_specific_prefix_first_and_same_prefix_services_retained()
-> Result<(), Box<dyn std::error::Error>> {
    let lookup = Lookup::new(aws::parse(AWS.as_bytes())?);
    let records: Vec<_> = lookup.lookup("::ffff:192.0.2.9".parse()?).collect();
    let services: Vec<_> = records
        .iter()
        .map(|range| range.service.as_deref())
        .collect();
    assert_eq!(services, [Some("EC2"), Some("S3"), Some("AMAZON")]);
    assert!(records.iter().all(|range| range.source_url == aws::URL));
    assert_eq!(lookup.lookup("2001:db8::1".parse()?).count(), 1);
    assert_eq!(lookup.lookup("2001:db9::1".parse()?).count(), 0);
    Ok(())
}

#[test]
fn rejects_empty_incomplete_and_invalid_feeds() {
    for payload in [
        r#"{"prefixes":[],"ipv6_prefixes":[]}"#,
        r#"{"prefixes":[]}"#,
        r#"{"prefixes":[{"ip_prefix":"192.0.2.0/33","region":"x","service":"S3"}],"ipv6_prefixes":[]}"#,
    ] {
        assert!(aws::parse(payload.as_bytes()).is_err(), "{payload}");
    }
}

#[cfg(feature = "cli")]
#[test]
fn cli_preserves_invalid_csv_rows() -> Result<(), Box<dyn std::error::Error>> {
    use std::{fs, process::Command};
    let data = tempfile::tempdir()?;
    fs::write(data.path().join("aws-ip-ranges.json"), AWS)?;
    let input = data.path().join("sample.csv");
    fs::write(
        &input,
        "ip,label\n192.0.2.9,good\nbad,keep me\n2001:db9::1,unknown\n",
    )?;
    let result = Command::new(env!("CARGO_BIN_EXE_prefixtrail"))
        .arg("--data-dir")
        .arg(data.path())
        .arg("enrich")
        .arg(input)
        .output()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );

    let mut output = csv::Reader::from_reader(result.stdout.as_slice());
    assert_eq!(
        output.headers()?.iter().collect::<Vec<_>>(),
        [
            "ip",
            "label",
            "prefixtrail_status",
            "prefixtrail_published_ranges",
            "prefixtrail_network",
            "prefixtrail_inferred_provider",
        ]
    );
    let rows = output.records().collect::<Result<Vec<_>, _>>()?;
    let statuses: Vec<_> = rows.iter().filter_map(|row| row.get(2)).collect();
    assert_eq!(
        statuses,
        ["published_match", "invalid_address", "unmatched"]
    );
    assert_eq!(rows[1].get(1), Some("keep me"));
    Ok(())
}

#[cfg(feature = "cli")]
fn cli_lookup(data_dir: &std::path::Path, address: &str) -> std::io::Result<std::process::Output> {
    std::process::Command::new(env!("CARGO_BIN_EXE_prefixtrail"))
        .arg("--data-dir")
        .arg(data_dir)
        .args(["lookup", address])
        .output()
}

#[cfg(feature = "cli")]
#[test]
fn cli_matches_across_cached_providers() -> Result<(), Box<dyn std::error::Error>> {
    use std::fs;
    let data = tempfile::tempdir()?;
    fs::write(data.path().join("aws-ip-ranges.json"), AWS)?;
    fs::write(
        data.path().join("gcp-cloud.json"),
        r#"{"prefixes":[{"ipv4Prefix":"192.0.2.0/24","scope":"global","service":"Google Cloud"}]}"#,
    )?;
    fs::write(
        data.path().join("azure-public.json"),
        r#"{"cloud":"Public","values":[{"name":"Storage","properties":{"region":"","addressPrefixes":["192.0.2.0/24"]}}]}"#,
    )?;
    fs::write(
        data.path().join("oracle-ip-ranges.json"),
        r#"{"regions":[{"region":"us-ashburn-1","cidrs":[{"cidr":"192.0.2.0/24","tags":["OCI"]}]}]}"#,
    )?;
    for filename in [
        "digitalocean-geofeed.csv",
        "linode-geofeed.csv",
        "vultr-geofeed.csv",
        "hetzner-geofeed.csv",
        "fly-io-geofeed.csv",
        "civo-geofeed.csv",
        "starlink-geofeed.csv",
        "apple-private-relay.csv",
    ] {
        fs::write(
            data.path().join(filename),
            "192.0.2.0/24,US,US-CA,Los Angeles,\n",
        )?;
    }
    fs::write(
        data.path().join("cloudflare-ips.json"),
        r#"{"success":true,"result":{"ipv4_cidrs":["192.0.2.0/24"],"ipv6_cidrs":["2001:db8::/32"]}}"#,
    )?;
    fs::write(
        data.path().join("fastly-ips.json"),
        r#"{"addresses":["192.0.2.0/24"],"ipv6_addresses":["2001:db8::/32"]}"#,
    )?;
    fs::write(data.path().join("tor-exits.txt"), "192.0.2.9\n")?;
    let result = cli_lookup(data.path(), "192.0.2.9")?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let evidence: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(evidence.get("network"), Some(&serde_json::Value::Null));
    assert_eq!(
        evidence.get("inferred_provider"),
        Some(&serde_json::Value::Null)
    );
    let providers: Vec<_> = evidence["published_ranges"]
        .as_array()
        .ok_or("published_ranges is not an array")?
        .iter()
        .filter_map(|row| row["provider"].as_str())
        .collect();
    assert_eq!(
        providers,
        [
            "Tor",
            "AWS",
            "AWS",
            "Google Cloud",
            "Azure",
            "Oracle Cloud",
            "DigitalOcean",
            "Akamai Cloud (Linode)",
            "Vultr",
            "Hetzner",
            "Fly.io",
            "Civo",
            "Starlink",
            "Cloudflare",
            "Fastly",
            "Apple",
            "AWS",
        ]
    );
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn cli_rejects_a_feed_from_another_azure_cloud() -> Result<(), Box<dyn std::error::Error>> {
    let data = tempfile::tempdir()?;
    std::fs::write(
        data.path().join("azure-public.json"),
        r#"{"cloud":"China","values":[{"name":"Storage","properties":{"region":"","addressPrefixes":["192.0.2.0/24"]}}]}"#,
    )?;
    let result = cli_lookup(data.path(), "192.0.2.9")?;
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&result.stderr)
            .contains("expected Azure cloud Public, found China")
    );
    Ok(())
}

const OPENASN: &[u8] = include_bytes!("../fixtures/openasn.mmdb");

#[test]
fn attributes_openasn_matches_and_infers_only_curated_providers()
-> Result<(), Box<dyn std::error::Error>> {
    let lookup =
        Lookup::new([]).with_openasn(prefixtrail::openasn::OpenAsn::from_bytes(OPENASN.to_vec())?);

    let hosting = lookup.attribute("::ffff:192.0.2.9".parse()?)?;
    let network = hosting.network.ok_or("missing IPv4 fixture record")?;
    assert_eq!(network.prefix, "192.0.2.0/24".parse()?);
    assert_eq!(network.asn, Some(16276));
    assert_eq!(network.core_verdict, "hosting");
    let inference = hosting
        .inferred_provider
        .ok_or("missing provider inference")?;
    assert_eq!((inference.provider, inference.asn), ("OVHcloud", 16276));

    let mobile = lookup.attribute("2001:db8::9".parse()?)?;
    let network = mobile.network.ok_or("missing IPv6 fixture record")?;
    assert_eq!(network.prefix, "2001:db8::/32".parse()?);
    assert_eq!(network.core_verdict, "mobile");
    assert!(network.signals.mobile_carrier);
    assert!(mobile.inferred_provider.is_none());
    assert!(lookup.attribute("203.0.113.9".parse()?)?.is_empty());
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn cli_reports_network_only_rows_and_provider_inference() -> Result<(), Box<dyn std::error::Error>>
{
    use std::{fs, process::Command};

    let data = tempfile::tempdir()?;
    fs::write(data.path().join("openasn.mmdb"), OPENASN)?;
    let input = data.path().join("sample.csv");
    fs::write(&input, "external ip\n192.0.2.9\n2001:db8::9\n203.0.113.9\n")?;

    let result = Command::new(env!("CARGO_BIN_EXE_prefixtrail"))
        .arg("--data-dir")
        .arg(data.path())
        .args(["enrich", "--ip-column", "external ip"])
        .arg(&input)
        .output()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );

    let mut output = csv::Reader::from_reader(result.stdout.as_slice());
    let rows = output.records().collect::<Result<Vec<_>, _>>()?;
    let statuses: Vec<_> = rows.iter().filter_map(|row| row.get(1)).collect();
    assert_eq!(statuses, ["network_only", "network_only", "unmatched"]);
    assert_eq!(rows[0].get(2), Some("[]"));
    let network: serde_json::Value = serde_json::from_str(&rows[0][3])?;
    let inference: serde_json::Value = serde_json::from_str(&rows[0][4])?;
    assert_eq!(network["prefix"], "192.0.2.0/24");
    assert_eq!(inference["provider"], "OVHcloud");
    assert_eq!(inference["asn"], 16276);
    assert_eq!(rows[1].get(4), Some("null"));
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn cli_exits_cleanly_when_its_reader_closes_early() -> Result<(), Box<dyn std::error::Error>> {
    use std::{
        fs,
        process::{Command, Stdio},
    };

    let data = tempfile::tempdir()?;
    fs::write(data.path().join("aws-ip-ranges.json"), AWS)?;
    let input = data.path().join("sample.csv");
    // Far more output than a pipe buffers, so the writer is still running
    // when its reader goes away.
    fs::write(&input, format!("ip\n{}", "192.0.2.9\n".repeat(20_000)))?;

    let mut child = Command::new(env!("CARGO_BIN_EXE_prefixtrail"))
        .arg("--data-dir")
        .arg(data.path())
        .arg("enrich")
        .arg(&input)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    drop(child.stdout.take());
    let result = child.wait_with_output()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(result.stderr.is_empty());
    Ok(())
}
