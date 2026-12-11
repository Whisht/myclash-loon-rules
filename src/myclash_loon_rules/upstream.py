import hashlib
import re
from urllib.parse import urlparse

import yaml

from .errors import BuildError
from .model import ExplicitRule, Provider, RouteUse, Upstream

PROVIDER_NAME = re.compile(r"^[A-Za-z0-9_.!@+-]+$")
MERGE_TAG = "tag:yaml.org,2002:merge"


class UniqueKeyLoader(yaml.SafeLoader):
    """Reject duplicate explicit YAML keys while preserving merge keys."""

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            if key_node.tag == MERGE_TAG:
                continue
            key = self.construct_object(key_node, deep=deep)
            try:
                duplicate = key in seen
            except TypeError as error:
                raise BuildError(f"YAML 映射键不可哈希：{key!r}") from error
            if duplicate:
                raise BuildError(f"YAML 存在重复键：{key!r}")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)
KNOWN_EXPLICIT_RULES = {
    "DEST-PORT",
    "DOMAIN",
    "DOMAIN-KEYWORD",
    "DOMAIN-REGEX",
    "DOMAIN-SUFFIX",
    "DOMAIN-WILDCARD",
    "GEOIP",
    "IP-ASN",
    "IP-CIDR",
    "IP-CIDR6",
    "MATCH",
    "NETWORK",
    "PROCESS-NAME",
    "PROTOCOL",
    "SRC-PORT",
    "URL-REGEX",
    "USER-AGENT",
}
LOGICAL_RULES = {"AND", "NOT", "OR"}


def sha256_bytes(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _https_url(url: str, label: str) -> str:
    if any(ord(character) < 32 or ord(character) == 127 for character in url):
        raise BuildError(f"{label} 包含控制字符：{url!r}")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise BuildError(f"{label} 必须是 HTTPS URL：{url!r}")
    if parsed.username or parsed.password:
        raise BuildError(f"{label} 不允许包含凭据：{url!r}")
    return url


def _provider(name: object, body: object) -> Provider:
    if not isinstance(name, str) or not PROVIDER_NAME.fullmatch(name):
        raise BuildError(f"provider 名称不能安全地用作文件名：{name!r}")
    if not isinstance(body, dict):
        raise BuildError(f"provider {name!r} 必须是映射")
    behavior = body.get("behavior")
    rule_format = body.get("format")
    url = body.get("url")
    if behavior not in {"domain", "ipcidr"}:
        raise BuildError(f"provider {name!r} 使用了不支持的 behavior：{behavior!r}")
    if rule_format != "mrs":
        raise BuildError(f"provider {name!r} 使用了不支持的 format：{rule_format!r}")
    if not isinstance(url, str):
        raise BuildError(f"provider {name!r} 缺少 URL")
    return Provider(name, behavior, rule_format, _https_url(url, f"provider {name!r}"))


def _route_use(index: int, rule: str) -> RouteUse:
    parts = [part.strip() for part in rule.split(",")]
    if len(parts) not in {3, 4} or any(not part for part in parts):
        raise BuildError(f"无法解析 RULE-SET（第 {index} 条）：{rule!r}")
    no_resolve = False
    if len(parts) == 4:
        if parts[3] != "no-resolve":
            raise BuildError(f"RULE-SET 参数不受支持（第 {index} 条）：{rule!r}")
        no_resolve = True
    return RouteUse(index, parts[1], parts[2], no_resolve)


def parse_upstream(content: bytes, source_url: str) -> Upstream:
    try:
        document = yaml.load(content, Loader=UniqueKeyLoader)
    except yaml.YAMLError as error:
        raise BuildError(f"上游 YAML 解析失败：{error}") from error
    if not isinstance(document, dict):
        raise BuildError("上游配置顶层必须是映射")

    raw_providers = document.get("rule-providers")
    if not isinstance(raw_providers, dict) or not raw_providers:
        raise BuildError("上游配置缺少 rule-providers")
    providers = {name: _provider(name, body) for name, body in raw_providers.items()}

    raw_rules = document.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise BuildError("上游配置缺少 rules")

    routes: list[RouteUse] = []
    unreachable_routes: list[RouteUse] = []
    explicit: list[ExplicitRule] = []
    unreachable: list[ExplicitRule] = []
    matched = False
    for index, rule in enumerate(raw_rules):
        if not isinstance(rule, str) or not rule.strip():
            raise BuildError(f"rules 第 {index} 条不是非空字符串")
        rule = rule.strip()
        rule_type = rule.split(",", 1)[0].strip().upper()
        if rule_type == "RULE-SET":
            route = _route_use(index, rule)
            (unreachable_routes if matched else routes).append(route)
            continue
        if rule_type in LOGICAL_RULES or "RULE-SET," in rule.upper():
            raise BuildError(f"暂不支持逻辑规则中的 RULE-SET（第 {index} 条）：{rule!r}")
        if rule_type not in KNOWN_EXPLICIT_RULES:
            raise BuildError(f"未识别的规则类型（第 {index} 条）：{rule!r}")
        item = ExplicitRule(index, rule, not matched)
        (unreachable if matched else explicit).append(item)
        if rule_type == "MATCH":
            matched = True

    referenced = {route.provider for route in routes}
    referenced.update(route.provider for route in unreachable_routes)
    missing = sorted(referenced - providers.keys())
    if missing:
        raise BuildError(f"rules 引用了不存在的 provider：{', '.join(missing)}")
    dns_only = tuple(name for name in providers if name not in referenced)
    return Upstream(
        url=_https_url(source_url, "上游配置"),
        sha256=sha256_bytes(content),
        providers=providers,
        routes=tuple(routes),
        unreachable_routes=tuple(unreachable_routes),
        explicit_rules=tuple(explicit),
        unreachable_rules=tuple(unreachable),
        dns_only=dns_only,
    )
