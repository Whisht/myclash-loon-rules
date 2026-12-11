import argparse
import os
import sys
from pathlib import Path

from .build import build
from .errors import BuildError


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="myclash-loon-rules",
        description="把 MyClash 的 Mihomo 规则集转换为 Loon .lsr",
    )
    parser.add_argument("--config", type=Path, default=Path("config/build.json"))
    parser.add_argument("--policy-map", type=Path, default=Path("config/policy-map.json"))
    parser.add_argument("--output", type=Path, default=Path("dist"))
    parser.add_argument(
        "--base-url",
        default=os.environ.get("LOON_RULES_BASE_URL"),
        help="生成文件发布目录的基础 URL，例如 https://raw.githubusercontent.com/o/r/main/dist",
    )
    parser.add_argument("--mihomo-bin", default=os.environ.get("MIHOMO_BIN", "mihomo"))
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--dry-run", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if not args.base_url:
        print("错误：必须通过 --base-url 或 LOON_RULES_BASE_URL 指定生成文件发布目录 URL", file=sys.stderr)
        return 2
    try:
        result = build(
            output=args.output,
            base_url=args.base_url,
            config_path=args.config,
            policy_map_path=args.policy_map,
            mihomo_binary=args.mihomo_bin,
            dry_run=args.dry_run,
            workers=args.workers,
        )
    except BuildError as error:
        print(f"构建失败：{error}", file=sys.stderr)
        return 1
    state = "dry-run" if result.dry_run else "updated" if result.changed else "unchanged"
    print(
        f"{state}: providers={result.providers} route={result.route_providers} "
        f"dns_only={result.dns_only} variants={result.variants} rules={result.rules} "
        f"output={result.output}"
    )
    return 0
