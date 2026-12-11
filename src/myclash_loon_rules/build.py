import hashlib
import json
import os
import shutil
import tempfile
import uuid
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote, urlparse

from .download import download
from .errors import BuildError
from .loon import (
    convert_domain_export,
    convert_ip_export,
    domain_matches,
    read_rules,
    render_lsr,
    validate_lsr,
)
from .model import RouteVariant, Upstream
from .mrs import Mihomo
from .upstream import parse_upstream

SMOKE_DOMAINS = ("v2ex.com", "v2ex.co", "linux.do", "nodeseek.com")


@dataclass(frozen=True)
class BuildResult:
    changed: bool
    dry_run: bool
    providers: int
    route_providers: int
    dns_only: int
    variants: int
    rules: int
    output: Path


def load_json(path: Path, label: str) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise BuildError(f"无法读取 {label}：{path}（{error}）") from error
    if not isinstance(value, dict):
        raise BuildError(f"{label} 顶层必须是对象：{path}")
    return value


def _safe_policy(policy: str) -> str:
    if not policy or any(character in policy for character in ",\r\n"):
        raise BuildError(f"策略名不能安全地写入 Loon 配置：{policy!r}")
    return policy


def make_variants(upstream: Upstream, policy_map: dict[str, str]) -> list[RouteVariant]:
    grouped: OrderedDict[tuple[str, str, bool], list[int]] = OrderedDict()
    for route in upstream.routes:
        provider = upstream.providers[route.provider]
        if route.policy not in policy_map:
            raise BuildError(f"上游策略未映射：{route.policy!r}")
        if provider.behavior == "domain" and route.no_resolve:
            raise BuildError(f"域名 provider 不支持 no-resolve：{provider.name}")
        key = (route.provider, _safe_policy(policy_map[route.policy]), route.no_resolve)
        grouped.setdefault(key, []).append(route.index)

    variants_per_provider: dict[str, int] = {}
    for provider, _, _ in grouped:
        variants_per_provider[provider] = variants_per_provider.get(provider, 0) + 1

    variants: list[RouteVariant] = []
    for (provider, policy, no_resolve), references in grouped.items():
        if variants_per_provider[provider] == 1:
            filename = f"{provider}.lsr"
            tag = provider
        else:
            digest = hashlib.sha256(
                f"{provider}\0{policy}\0{no_resolve}".encode()
            ).hexdigest()[:8]
            filename = f"{provider}--{digest}.lsr"
            tag = f"{provider}-{digest}"
        variants.append(
            RouteVariant(
                provider=provider,
                policy=policy,
                no_resolve=no_resolve,
                first_index=references[0],
                references=tuple(references),
                filename=filename,
                tag=_safe_policy(tag),
            )
        )
    return sorted(variants, key=lambda variant: variant.first_index)


def _base_url(value: str) -> str:
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise BuildError(f"生成订阅基础 URL 包含控制字符：{value!r}")
    parsed = urlparse(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.query
        or parsed.fragment
        or parsed.username
        or parsed.password
    ):
        raise BuildError(f"生成订阅基础 URL 无效：{value!r}")
    return value.rstrip("/")


def _safe_output_path(output: Path) -> Path:
    resolved = output.resolve()
    working_directory = Path.cwd().resolve()
    scratch = (working_directory / ".tmp").resolve()
    if resolved == Path("/") or resolved == working_directory:
        raise BuildError(f"输出路径不能是文件系统根目录或仓库根目录：{resolved}")
    if working_directory.is_relative_to(resolved):
        raise BuildError(f"输出路径不能包含当前仓库：{resolved}")
    if ".git" in resolved.parts:
        raise BuildError(f"输出路径不能位于 Git 元数据目录：{resolved}")
    if resolved.name != "dist" and not resolved.is_relative_to(scratch):
        raise BuildError(f"输出目录必须名为 dist 或位于 .tmp/ 下：{resolved}")
    return resolved


def _one_line(value: str) -> str:
    return value.replace("\r", "\\r").replace("\n", "\\n")


def _explicit_rule(rule: str, policy_map: dict[str, str]) -> str:
    parts = [part.strip() for part in rule.split(",")]
    if parts[0].upper() == "MATCH":
        return f"FINAL,{parts[1]}"
    if len(parts) < 3:
        raise BuildError(f"无法转换显式规则：{rule!r}")
    if parts[2] not in policy_map:
        raise BuildError(f"显式规则的策略未映射：{parts[2]!r}")
    return ",".join([parts[0], parts[1], policy_map[parts[2]], *parts[3:]])


def _remote_rules(
    base_url: str,
    variants: list[RouteVariant],
    upstream: Upstream | None = None,
    policy_map: dict[str, str] | None = None,
) -> str:
    base_url = base_url.rstrip("/")
    route_lines = []
    for variant in sorted(variants, key=lambda variant: variant.first_index):
        url = f"{base_url}/{quote(variant.output)}"
        route_lines.append(
            f"{url},policy={variant.policy},tag={variant.tag},enabled=true"
        )
    if upstream is None:
        return "\n".join(["[Remote Rule]", *route_lines]) + "\n"
    if policy_map is None:
        raise BuildError("输出显式规则时缺少策略映射")

    lines = ["[Rule]"]
    for rule in upstream.explicit_rules:
        lines.append(_explicit_rule(rule.rule, policy_map))
    lines.extend(["", "[Remote Rule]", *route_lines])
    for route in upstream.unreachable_routes:
        suffix = ",no-resolve" if route.no_resolve else ""
        lines.append(
            f"# Unreachable upstream rule {route.index}: "
            f"RULE-SET,{route.provider},{route.policy}{suffix}"
        )
    for rule in upstream.unreachable_rules:
        lines.append(
            f"# Unreachable upstream rule {rule.index}: {_one_line(rule.rule)}"
        )
    return "\n".join(lines) + "\n"


def _manifest(
    *,
    upstream: Upstream,
    variants: list[RouteVariant],
    source_hashes: dict[str, str],
    rule_counts: dict[str, int],
    build_config: dict,
    generated_at: str,
) -> dict:
    variants_by_provider: dict[str, list[RouteVariant]] = {}
    for variant in variants:
        variants_by_provider.setdefault(variant.provider, []).append(variant)

    unreachable_providers = {route.provider for route in upstream.unreachable_routes}
    providers = {}
    for name, provider in upstream.providers.items():
        outputs = [
            {
                "path": variant.output,
                "policy": variant.policy,
                "no_resolve": variant.no_resolve,
                "rule_count": rule_counts[variant.output],
            }
            for variant in variants_by_provider.get(name, [])
        ]
        providers[name] = {
            "behavior": provider.behavior,
            "format": provider.format,
            "source": provider.url,
            "source_sha256": source_hashes.get(name),
            "routing": bool(outputs),
            "status": (
                "routing"
                if outputs
                else "unreachable"
                if name in unreachable_providers
                else "dns-only"
            ),
            "outputs": outputs,
        }

    return {
        "schema_version": 1,
        "generated_at": generated_at,
        "upstream": {"url": upstream.url, "sha256": upstream.sha256},
        "mihomo": {
            "version": build_config["mihomo"]["version"],
            "sha256": build_config["mihomo"]["sha256"],
        },
        "providers": providers,
        "routes": [
            {
                "provider": variant.provider,
                "policy": variant.policy,
                "no_resolve": variant.no_resolve,
                "first_index": variant.first_index,
                "references": list(variant.references),
                "output": variant.output,
                "tag": variant.tag,
            }
            for variant in variants
        ],
        "dns_only": list(upstream.dns_only),
        "explicit_rules": [
            {"index": rule.index, "rule": rule.rule, "emitted": True}
            for rule in upstream.explicit_rules
        ],
        "unreachable_routes": [
            {
                "index": route.index,
                "provider": route.provider,
                "policy": route.policy,
                "no_resolve": route.no_resolve,
            }
            for route in upstream.unreachable_routes
        ],
        "unreachable_providers": sorted(unreachable_providers),
        "unreachable_rules": [
            {"index": rule.index, "rule": rule.rule}
            for rule in upstream.unreachable_rules
        ],
    }


def _files(directory: Path) -> dict[str, bytes]:
    return {
        path.relative_to(directory).as_posix(): path.read_bytes()
        for path in directory.rglob("*")
        if path.is_file()
    }


def _same_output(existing: Path, generated: Path) -> bool:
    try:
        old_files = _files(existing)
        new_files = _files(generated)
    except OSError:
        return False
    if set(old_files) != set(new_files):
        return False
    for name, old_content in old_files.items():
        new_content = new_files[name]
        if name != "manifest.json":
            if old_content != new_content:
                return False
            continue
        try:
            old_manifest = json.loads(old_content)
            new_manifest = json.loads(new_content)
        except json.JSONDecodeError:
            return False
        old_manifest.pop("generated_at", None)
        new_manifest.pop("generated_at", None)
        if old_manifest != new_manifest:
            return False
    return True


def preserve_manual_config(output: Path, generated: Path) -> None:
    """Keep the manually sanitized config across generated dist replacements."""
    manual = output / "remote-rules.lcf"
    if manual.is_file():
        shutil.copy2(manual, generated / "remote-rules.lcf")


def _replace(output: Path, generated: Path) -> None:
    if output.exists() and not output.is_dir():
        raise BuildError(f"输出路径不是目录：{output}")
    backup = output.with_name(f".{output.name}.backup-{uuid.uuid4().hex}")
    output.parent.mkdir(parents=True, exist_ok=True)
    try:
        if output.exists():
            output.rename(backup)
        generated.rename(output)
    except Exception:
        if backup.exists() and not output.exists():
            backup.rename(output)
        raise
    if backup.exists():
        shutil.rmtree(backup)


def _validate_output(
    directory: Path,
    manifest: dict,
    variants: list[RouteVariant],
    upstream: Upstream,
    base_url: str,
) -> None:
    expected = {"manifest.json", "generated-rules.lcf"}
    if (directory / "remote-rules.lcf").exists():
        expected.add("remote-rules.lcf")
    expected.update(variant.output for variant in variants)
    actual = set(_files(directory))
    if actual != expected:
        raise BuildError(f"生成文件集合不一致：缺少 {sorted(expected - actual)}，多余 {sorted(actual - expected)}")

    for variant in variants:
        provider = upstream.providers[variant.provider]
        path = directory / variant.output
        count = validate_lsr(path, provider.behavior)
        recorded = next(
            output
            for output in manifest["providers"][variant.provider]["outputs"]
            if output["path"] == variant.output
        )
        if count != recorded["rule_count"]:
            raise BuildError(f"规则数量与 manifest 不一致：{variant.output}")

    lines = (directory / "generated-rules.lcf").read_text(encoding="utf-8").splitlines()
    if not lines or lines[0] != "[Rule]" or "[Remote Rule]" not in lines:
        raise BuildError("generated-rules.lcf 结构无效")
    remote_start = lines.index("[Remote Rule]")
    local_rules = [line for line in lines[1:remote_start] if line and not line.startswith("#")]
    if len(local_rules) != len(upstream.explicit_rules):
        raise BuildError("generated-rules.lcf 本地显式规则数量不一致")
    if any(rule.rule.startswith("MATCH,") for rule in upstream.explicit_rules):
        if not local_rules[-1].startswith("FINAL,"):
            raise BuildError("上游 MATCH 没有转换为 FINAL")
    route_lines = [line for line in lines[remote_start + 1 :] if line and not line.startswith("#")]
    if len(route_lines) != len(variants):
        raise BuildError("generated-rules.lcf 路由行数量无效")
    for line, variant in zip(route_lines, variants, strict=True):
        expected_url = f"{base_url}/{quote(variant.output)}"
        if not line.startswith(f"{expected_url},") or f",policy={variant.policy}," not in line:
            raise BuildError(f"generated-rules.lcf 顺序或策略无效：{line}")

    dns_outputs = {
        output["path"]
        for name in upstream.dns_only
        for output in manifest["providers"][name]["outputs"]
    }
    if dns_outputs:
        raise BuildError(f"DNS-only provider 生成了路由规则：{sorted(dns_outputs)}")

    by_provider = {variant.provider: variant for variant in variants}
    for required in ("private", "cn_ip", "ai", "geolocation-!cn"):
        if required not in by_provider:
            raise BuildError(
                f"冒烟测试所需 provider 不存在：{required}（可能是上游已改名，请人工确认）"
            )
    if upstream.providers["cn_ip"].behavior != "ipcidr":
        raise BuildError("cn_ip behavior 不是 ipcidr")
    if upstream.providers["ai"].behavior != "domain":
        raise BuildError("ai behavior 不是 domain")
    global_rules = read_rules(directory / by_provider["geolocation-!cn"].output)
    missing = [host for host in SMOKE_DOMAINS if not domain_matches(global_rules, host)]
    if missing:
        raise BuildError(f"geolocation-!cn 未覆盖冒烟测试域名：{', '.join(missing)}")


def build(
    *,
    output: Path,
    base_url: str,
    config_path: Path,
    policy_map_path: Path,
    mihomo_binary: str,
    dry_run: bool = False,
    workers: int = 8,
) -> BuildResult:
    build_config = load_json(config_path, "构建配置")
    policy_map = load_json(policy_map_path, "策略映射")
    try:
        allowed_hosts = set(build_config["allowed_hosts"])
        max_bytes = int(build_config["max_download_bytes"])
        timeout = int(build_config["download_timeout_seconds"])
        retries = int(build_config["download_retries"])
        upstream_url = build_config["upstream_url"]
        mihomo_version = build_config["mihomo"]["version"]
    except (KeyError, TypeError, ValueError) as error:
        raise BuildError(f"构建配置不完整：{error}") from error
    if not all(isinstance(policy, str) for policy in policy_map.values()):
        raise BuildError("策略映射的值必须是字符串")
    base_url = _base_url(base_url)
    output = _safe_output_path(output)
    scratch = output.parent / ".tmp"
    scratch.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="build-", dir=scratch) as temporary:
        work = Path(temporary)
        upstream_path = work / "upstream.yaml"
        download(
            upstream_url,
            upstream_path,
            allowed_hosts=allowed_hosts,
            timeout=timeout,
            retries=retries,
            max_bytes=max_bytes,
        )
        upstream = parse_upstream(upstream_path.read_bytes(), upstream_url)
        variants = make_variants(upstream, policy_map)
        route_providers = sorted({variant.provider for variant in variants})

        urls = sorted({upstream.providers[name].url for name in route_providers})
        source_paths: dict[str, Path] = {}
        source_hashes_by_url: dict[str, str] = {}

        def fetch(url: str) -> tuple[str, str]:
            path = work / "providers" / f"{hashlib.sha256(url.encode()).hexdigest()}.mrs"
            digest = download(
                url,
                path,
                allowed_hosts=allowed_hosts,
                timeout=timeout,
                retries=retries,
                max_bytes=max_bytes,
            )
            return url, digest

        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            for url, digest in pool.map(fetch, urls):
                source_hashes_by_url[url] = digest
        for name in route_providers:
            url = upstream.providers[name].url
            source_paths[name] = (
                work / "providers" / f"{hashlib.sha256(url.encode()).hexdigest()}.mrs"
            )
        source_hashes = {
            name: source_hashes_by_url[upstream.providers[name].url]
            for name in route_providers
        }

        mihomo = Mihomo(mihomo_binary, mihomo_version)
        mihomo.verify()
        exports: dict[str, str] = {}
        for name in route_providers:
            provider = upstream.providers[name]
            exports[name] = mihomo.export(
                provider,
                source_paths[name],
                work / "exports" / f"{name}.txt",
            )

        generated = work / "output"
        (generated / "loon").mkdir(parents=True)
        rule_counts: dict[str, int] = {}
        for variant in variants:
            provider = upstream.providers[variant.provider]
            if provider.behavior == "domain":
                rules = convert_domain_export(exports[variant.provider])
            else:
                rules = convert_ip_export(
                    exports[variant.provider], no_resolve=variant.no_resolve
                )
            path = generated / variant.output
            path.write_text(
                render_lsr(provider, source_hashes[variant.provider], rules),
                encoding="utf-8",
            )
            rule_counts[variant.output] = validate_lsr(path, provider.behavior)

        manifest = _manifest(
            upstream=upstream,
            variants=variants,
            source_hashes=source_hashes,
            rule_counts=rule_counts,
            build_config=build_config,
            generated_at=datetime.now(UTC).replace(microsecond=0).isoformat(),
        )
        (generated / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        (generated / "generated-rules.lcf").write_text(
            _remote_rules(base_url, variants, upstream, policy_map), encoding="utf-8"
        )
        preserve_manual_config(output, generated)
        _validate_output(generated, manifest, variants, upstream, base_url)

        total_rules = sum(rule_counts.values())
        result = BuildResult(
            changed=False,
            dry_run=dry_run,
            providers=len(upstream.providers),
            route_providers=len(route_providers),
            dns_only=len(upstream.dns_only),
            variants=len(variants),
            rules=total_rules,
            output=output,
        )
        if dry_run:
            return result
        if output.is_dir() and _same_output(output, generated):
            return result
        _replace(output, generated)
        return BuildResult(**{**result.__dict__, "changed": True})
