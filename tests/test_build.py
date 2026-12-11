import json
from pathlib import Path

import pytest

from myclash_loon_rules.build import (
    _base_url,
    _remote_rules,
    _replace,
    _safe_output_path,
    _same_output,
    make_variants,
    preserve_manual_config,
)
from myclash_loon_rules.errors import BuildError
from myclash_loon_rules.upstream import parse_upstream

SOURCE = """
rule-providers:
  shared:
    behavior: ipcidr
    format: mrs
    url: https://fastly.jsdelivr.net/example/shared.mrs
  domain:
    behavior: domain
    format: mrs
    url: https://fastly.jsdelivr.net/example/domain.mrs
rules:
  - RULE-SET,shared,DIRECT,no-resolve
  - RULE-SET,domain,默认代理
  - RULE-SET,shared,DIRECT,no-resolve
  - RULE-SET,shared,默认代理
  - MATCH,Final
  - NETWORK,UDP,REJECT
"""
POLICIES = {"直连": "DIRECT", "DIRECT": "DIRECT", "默认代理": "默认代理"}


def test_make_variants_deduplicates_and_preserves_first_order():
    upstream = parse_upstream(SOURCE.encode(), "https://raw.githubusercontent.com/a/b.yaml")

    variants = make_variants(upstream, POLICIES)

    assert [(variant.provider, variant.policy, variant.no_resolve) for variant in variants] == [
        ("shared", "DIRECT", True),
        ("domain", "默认代理", False),
        ("shared", "默认代理", False),
    ]
    assert variants[0].references == (0, 2)
    assert variants[0].filename != variants[2].filename
    assert variants[0].filename.startswith("shared--")


def test_make_variants_rejects_unknown_policy_and_domain_no_resolve():
    upstream = parse_upstream(SOURCE.encode(), "https://raw.githubusercontent.com/a/b.yaml")
    with pytest.raises(BuildError):
        make_variants(upstream, {"DIRECT": "DIRECT"})

    source = SOURCE.replace("RULE-SET,domain,默认代理", "RULE-SET,domain,默认代理,no-resolve")
    upstream = parse_upstream(source.encode(), "https://raw.githubusercontent.com/a/b.yaml")
    with pytest.raises(BuildError):
        make_variants(upstream, POLICIES)


def test_remote_rules_uses_route_order_and_quotes_filename():
    upstream = parse_upstream(SOURCE.encode(), "https://raw.githubusercontent.com/a/b.yaml")
    variants = make_variants(upstream, POLICIES)

    content = _remote_rules("https://raw.githubusercontent.com/o/r/main/", variants)

    lines = content.splitlines()
    assert lines[0] == "[Remote Rule]"
    assert lines[1].startswith("https://raw.githubusercontent.com/o/r/main/loon/shared--")
    assert ",policy=DIRECT," in lines[1]
    assert lines[2].endswith("loon/domain.lsr,policy=默认代理,tag=domain,enabled=true")


def test_remote_rules_emits_explicit_rules_in_lcf_format():
    source = SOURCE.replace(
        "  - RULE-SET,domain,默认代理\n",
        "  - DOMAIN,example.com,直连\n  - RULE-SET,domain,默认代理\n",
        1,
    )
    upstream = parse_upstream(source.encode(), "https://raw.githubusercontent.com/a/b.yaml")
    variants = make_variants(upstream, POLICIES)

    lines = _remote_rules(
        "https://raw.githubusercontent.com/o/r/main/dist", variants, upstream, POLICIES
    ).splitlines()

    assert lines[0] == "[Rule]"
    assert lines[1] == "DOMAIN,example.com,DIRECT"
    assert lines[2] == "FINAL,Final"
    assert lines[4] == "[Remote Rule]"
    assert lines[5].startswith("https://raw.githubusercontent.com/o/r/main/dist/loon/shared--")
    assert lines[6].endswith("loon/domain.lsr,policy=默认代理,tag=domain,enabled=true")
    assert lines[7].startswith("https://raw.githubusercontent.com/o/r/main/dist/loon/shared--")
    assert lines[8] == "# Unreachable upstream rule 6: NETWORK,UDP,REJECT"


def test_safe_output_path_only_allows_dist_or_tmp():
    assert _safe_output_path(Path("dist")).name == "dist"
    assert _safe_output_path(Path(".tmp/check")).name == "check"
    for unsafe in (Path("."), Path("src"), Path(".git/dist")):
        with pytest.raises(BuildError):
            _safe_output_path(unsafe)


def test_base_url_rejects_credentials_and_query():
    with pytest.raises(BuildError):
        _base_url("https://user@raw.githubusercontent.com/o/r/main/dist")
    with pytest.raises(BuildError):
        _base_url("https://raw.githubusercontent.com/o/r/main/dist?query=x")
    with pytest.raises(BuildError):
        _base_url("https://raw.githubusercontent.com/o/r/main/dist\nDOMAIN,evil.example")


def test_replace_swaps_generated_output_and_removes_backup(tmp_path):
    output = tmp_path / "dist"
    generated = tmp_path / "generated"
    output.mkdir()
    generated.mkdir()
    (output / "old.lsr").write_text("DOMAIN,old.example\n")
    (generated / "new.lsr").write_text("DOMAIN,new.example\n")

    _replace(output, generated)

    assert not generated.exists()
    assert [path.name for path in output.iterdir()] == ["new.lsr"]
    assert not list(tmp_path.glob(".dist.backup-*"))


def test_preserve_manual_config_keeps_sanitized_file(tmp_path):
    output = tmp_path / "dist"
    generated = tmp_path / "generated"
    output.mkdir()
    generated.mkdir()
    (output / "remote-rules.lcf").write_text("DOMAIN,example.com,DIRECT\n")

    preserve_manual_config(output, generated)

    assert (generated / "remote-rules.lcf").read_text() == "DOMAIN,example.com,DIRECT\n"


def test_same_output_ignores_only_generated_at(tmp_path):
    old = tmp_path / "old"
    new = tmp_path / "new"
    old.mkdir()
    new.mkdir()
    (old / "manifest.json").write_text(json.dumps({"generated_at": "old", "value": 1}))
    (new / "manifest.json").write_text(json.dumps({"generated_at": "new", "value": 1}))
    (old / "rules.lsr").write_text("DOMAIN,example.com\n")
    (new / "rules.lsr").write_text("DOMAIN,example.com\n")

    assert _same_output(old, new)
    (new / "rules.lsr").write_text("DOMAIN,other.example\n")
    assert not _same_output(old, new)
