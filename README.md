# myclash-loon-rules

跟踪 [AIsouler/MyClash](https://github.com/AIsouler/MyClash) 的 `mihomoConfig.yaml`，把其中用于路由的 Mihomo `.mrs` 规则集转换为 Loon 可订阅的纯文本 `.lsr`。

## 本地构建

需要 Python 3.12、`uv` 和与 `config/build.json` 版本一致的 Mihomo。

```bash
uv sync --locked --all-groups
uv run pytest
uv run myclash-loon-rules \
  --base-url https://raw.githubusercontent.com/<owner>/<repo>/main/dist \
  --mihomo-bin /path/to/mihomo
```

生成结果：

```text
dist/
├── manifest.json
├── generated-rules.lcf
├── remote-rules.lcf
└── loon/*.lsr
```

`generated-rules.lcf` 包含两部分：`[Rule]` 中按上游转换显式规则，以及 `[Remote Rule]` 中按原顺序排列的远程规则订阅。可将对应内容分别合并到 Loon 配置。

`remote-rules.lcf` 是手工维护的脱敏配置，不属于生成器输出；构建时会原样保留，避免每日同步覆盖。构建会先在 `.tmp/` 中下载、转换并校验，全部成功后才替换 `dist/`。

## 显式规则

上游 `rules` 中可识别的显式规则会转换并写入 `[Rule]`：

- `直连`、`默认代理` 等策略按 `config/policy-map.json` 映射。
- `MATCH` 转换为 `FINAL`。
- `explicit_rules` 在 manifest 中记录为 `emitted: true`。
- 位于 `MATCH` 之后的不可达规则只写入 manifest 和注释，不作为有效规则输出。

Loon 的本地规则始终优先于远程订阅规则，因此将它们写入 `[Rule]` 会改变与远程规则的相对优先级；这不是逐条的 Mihomo 匹配顺序模拟。仅用于 Mihomo DNS、没有参与路由的 provider 记录在 `manifest.json` 的 `dns_only` 中，不会生成 `.lsr`。

## 自动同步

`.github/workflows/sync-loon-rules.yml` 每日运行，也支持手动触发。它固定 Mihomo 版本并校验 SHA256，只在生成内容变化时提交 `dist/`。
