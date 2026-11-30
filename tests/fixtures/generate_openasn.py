"""Regenerate with uv run --no-project --with mmdb-writer==0.2.7 python tests/fixtures/generate_openasn.py."""

from pathlib import Path
from unittest.mock import patch

from mmdb_writer import MMDBWriter, MmdbU32
from netaddr import IPSet


def main():
    writer = MMDBWriter(
        ip_version=6,
        database_type="OpenASN-Core-v1",
        ipv4_compatible=True,
        description="PrefixTrail synthetic test data",
    )
    signals = dict.fromkeys(
        (
            "bad_asn", "vpn_provider", "mobile_carrier", "enterprise_gw",
            "cdn", "hosting_extra", "vpn_range", "datacenter_range",
        ),
        False,
    )
    writer.insert_network(
        IPSet(["192.0.2.0/24"]),
        {
            **signals,
            "asn": MmdbU32(16276),
            "as_org": "Example Hosting",
            "category": "hosting",
            "network_role": "stub",
            "core_verdict": "hosting",
            "core_sources": ["asn_category"],
        },
    )
    writer.insert_network(
        IPSet(["2001:db8::/32"]),
        {
            **signals,
            "asn": MmdbU32(64496),
            "category": "isp",
            "network_role": "stub",
            "mobile_carrier": True,
            "core_verdict": "mobile",
            "core_sources": ["asn_mobile_carrier"],
        },
    )
    with patch("mmdb_writer.time.time", return_value=1_767_225_600):
        writer.to_db_file(str(Path(__file__).with_name("openasn.mmdb")))


if __name__ == "__main__":
    main()
