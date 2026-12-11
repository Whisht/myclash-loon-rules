import pytest

from myclash_loon_rules.errors import BuildError
from myclash_loon_rules.upstream import parse_upstream

SOURCE = """
rule-providers:
  domain: &domain
    behavior: domain
    format: mrs
    url: https://fastly.jsdelivr.net/example/domain.mrs
  private_ip:
    behavior: ipcidr
    format: mrs
    url: https://fastly.jsdelivr.net/example/private.mrs
  dns_only:
    <<: *domain
    url: https://fastly.jsdelivr.net/example/dns.mrs
rules:
  - RULE-SET,domain,默认代理
  - DOMAIN,example.com,直连
  - RULE-SET,private_ip,DIRECT,no-resolve
  - RULE-SET,domain,默认代理
  - MATCH,漏网之鱼
  - NETWORK,UDP,REJECT
"""


def test_parse_upstream_tracks_unreachable_route_without_calling_it_dns_only():
    source = """
rule-providers:
  routed:
    behavior: domain
    format: mrs
    url: https://fastly.jsdelivr.net/example/routed.mrs
  after_match:
    behavior: domain
    format: mrs
    url: https://fastly.jsdelivr.net/example/after.mrs
rules:
  - RULE-SET,routed,DIRECT
  - MATCH,Final
  - RULE-SET,after_match,DIRECT
"""

    upstream = parse_upstream(source.encode(), "https://raw.githubusercontent.com/a/b.yaml")

    assert upstream.dns_only == ()
    assert [route.provider for route in upstream.unreachable_routes] == ["after_match"]


def test_parse_upstream_rejects_duplicate_yaml_keys():
    source = """
rule-providers:
  domain:
    behavior: domain
    format: mrs
    url: https://fastly.jsdelivr.net/example/domain.mrs
rules:
  - MATCH,First
rules:
  - MATCH,Second
"""

    with pytest.raises(BuildError, match="重复键"):
        parse_upstream(source.encode(), "https://raw.githubusercontent.com/a/b.yaml")


def test_parse_upstream_rejects_url_line_injection():
    source = """
rule-providers:
  domain:
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/a/b.mrs\\nDOMAIN,evil.example"
rules:
  - MATCH,Final
"""

    with pytest.raises(BuildError, match="控制字符"):
        parse_upstream(source.encode(), "https://raw.githubusercontent.com/a/b.yaml")


def test_parse_upstream_rejects_non_string_provider_name():
    source = """
rule-providers:
  on:
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/a/b.mrs
rules:
  - MATCH,Final
"""

    with pytest.raises(BuildError, match="provider 名称"):
        parse_upstream(source.encode(), "https://raw.githubusercontent.com/a/b.yaml")


def test_parse_upstream_tracks_routes_and_dns_only():
    upstream = parse_upstream(SOURCE.encode(), "https://raw.githubusercontent.com/a/b/config.yaml")

    assert list(upstream.providers) == ["domain", "private_ip", "dns_only"]
    assert [route.provider for route in upstream.routes] == ["domain", "private_ip", "domain"]
    assert upstream.routes[1].no_resolve is True
    assert upstream.dns_only == ("dns_only",)
    assert [rule.rule for rule in upstream.explicit_rules] == [
        "DOMAIN,example.com,直连",
        "MATCH,漏网之鱼",
    ]
    assert [rule.rule for rule in upstream.unreachable_rules] == ["NETWORK,UDP,REJECT"]
    assert len(upstream.sha256) == 64


@pytest.mark.parametrize(
    "rules",
    [
        "- RULE-SET,missing,DIRECT",
        "- AND,((RULE-SET,domain,DIRECT)),DIRECT",
        "- UNKNOWN,value,DIRECT",
    ],
)
def test_parse_upstream_fails_instead_of_dropping_rules(rules):
    source = SOURCE.replace("  - MATCH,漏网之鱼", f"  {rules}\n  - MATCH,漏网之鱼")

    with pytest.raises(BuildError):
        parse_upstream(source.encode(), "https://raw.githubusercontent.com/a/b/config.yaml")


@pytest.mark.parametrize(
    "provider",
    [
        "bad/name:\n    behavior: domain\n    format: mrs\n    url: https://x/a.mrs",
        "bad:\n    behavior: classical\n    format: mrs\n    url: https://x/a.mrs",
        "bad:\n    behavior: domain\n    format: yaml\n    url: https://x/a.yaml",
        "bad:\n    behavior: domain\n    format: mrs\n    url: http://x/a.mrs",
    ],
)
def test_parse_upstream_rejects_unsafe_or_unsupported_provider(provider):
    source = f"rule-providers:\n  {provider}\nrules:\n  - MATCH,Final\n"

    with pytest.raises(BuildError):
        parse_upstream(source.encode(), "https://raw.githubusercontent.com/a/b/config.yaml")
