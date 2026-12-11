import pytest

from myclash_loon_rules.errors import BuildError
from myclash_loon_rules.loon import (
    convert_domain_export,
    convert_ip_export,
    domain_matches,
    render_lsr,
    validate_lsr,
)
from myclash_loon_rules.model import Provider


def test_domain_export_mapping():
    export = "\n".join(
        [
            "+.example.com",
            "exact.example.net",
            ".sub.example.org",
            "full:full.example",
            "keyword:needle",
            "regexp:^a,b\\.com$",
            "*.wild.example",
            "a.*.example",
        ]
    )

    assert convert_domain_export(export) == [
        "DOMAIN-SUFFIX,example.com",
        "DOMAIN,exact.example.net",
        "DOMAIN-WILDCARD,*.sub.example.org",
        "DOMAIN,full.example",
        "DOMAIN-KEYWORD,needle",
        "DOMAIN-REGEX,^a,b\\.com$",
        "DOMAIN-WILDCARD,*.wild.example",
        "DOMAIN-WILDCARD,a.*.example",
    ]


def test_domain_export_rejects_prefixed_wildcard():
    with pytest.raises(BuildError):
        convert_domain_export("+.*.example.com")


def test_ip_export_mapping_and_no_resolve():
    export = "192.0.2.1/24\n2001:db8::1/32\n"

    assert convert_ip_export(export, no_resolve=False) == [
        "IP-CIDR,192.0.2.0/24",
        "IP-CIDR6,2001:db8::/32",
    ]
    assert convert_ip_export(export, no_resolve=True) == [
        "IP-CIDR,192.0.2.0/24,no-resolve",
        "IP-CIDR6,2001:db8::/32,no-resolve",
    ]


def test_ip_export_rejects_invalid_cidr():
    with pytest.raises(BuildError):
        convert_ip_export("not-a-network", no_resolve=False)


def test_render_validate_and_match_suffix(tmp_path):
    provider = Provider(
        "global", "domain", "mrs", "https://fastly.jsdelivr.net/example/global.mrs"
    )
    rules = convert_domain_export("+.do\n+.v2ex.com\nregexp:^a,b\\.com$")
    path = tmp_path / "global.lsr"
    path.write_text(render_lsr(provider, "abc", rules), encoding="utf-8")

    assert validate_lsr(path, "domain") == 3
    assert domain_matches(rules, "linux.do")
    assert domain_matches(rules, "www.v2ex.com")
    assert domain_matches(rules, "a,b.com")
    assert not domain_matches(rules, "notdo")


def test_validate_rejects_raw_mrs_text(tmp_path):
    path = tmp_path / "raw.lsr"
    path.write_text("+.example.com\n", encoding="utf-8")

    with pytest.raises(BuildError):
        validate_lsr(path, "domain")


def test_validate_rejects_wildcard_in_exact_domain(tmp_path):
    path = tmp_path / "exact.lsr"
    path.write_text("DOMAIN,*.example.com\n", encoding="utf-8")

    with pytest.raises(BuildError):
        validate_lsr(path, "domain")


def test_validate_rejects_wrong_ip_family(tmp_path):
    path = tmp_path / "ip.lsr"
    path.write_text("IP-CIDR6,192.0.2.0/24\n", encoding="utf-8")

    with pytest.raises(BuildError):
        validate_lsr(path, "ipcidr")
