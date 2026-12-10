# agh-rules

AdGuard Home 广告过滤规则**自动合并去重**仓库。

规则源取自 Magisk 模块「AdGuard Home For Android」（20260829 版）内置的 15 个远程订阅（14 个拦截列表 + 1 个白名单），外加模块自定义 `user_rules`。GitHub Actions **每天自动拉取最新规则、跨源去重合并**，产出单一订阅文件。

## 订阅地址

| 文件 | 用途 | Raw 订阅链接 |
| --- | --- | --- |
| `rules.txt` | 合并去重后的全部规则（AdGuard 语法，DNS 级） | `https://raw.githubusercontent.com/yuedaochangmendian/agh-rules/main/rules.txt` |
| `hosts_rewrites.txt` | 非黑洞 hosts 条目（GitHub/Google 推送等连通性修正，**按需**使用） | `https://raw.githubusercontent.com/yuedaochangmendian/agh-rules/main/hosts_rewrites.txt` |
| `stats.txt` | 每次合并的统计（各源规则数、去重数、冲突数） | — |

在 AdGuard Home「过滤器 → DNS 封锁清单」添加 `rules.txt` 的 Raw 链接即可；`hosts_rewrites.txt` 是 hosts 格式，建议放入「DNS 重写」或系统 hosts，不要与拦截清单混用。

## 合并策略

- **域名拦截规则**（`||domain^`、裸域名、hosts 黑洞条目 `0.0.0.0 domain`）统一规范化为 `||domain^`，跨全部源全局去重。
- **白名单规则**（`@@||domain^`）单独去重，与拦截规则**分区存放**；同域名冲突时两者都保留，由 AdGuard 优先级裁决（`$important` > 普通例外 > 普通拦截）。
- **修饰符全量保留**：`$important` 决定优先级不能丢；`$third-party`、`$script`、`$domain=...` 等作用域修饰符也不能剥（剥掉会把限定规则放大成全局规则，造成误拦截/误放行）。
- **通配符 / URL 路径 / 正则规则**按原文保留、精确去重；其中 `@@` 例外与拦截规则分两个区段。
- **cosmetic 规则**（`##`、`#@#` 等元素隐藏）在 DNS 层无效，直接丢弃。
- 模块 `user_rules`（转转/天猫校园/可可影视/喜马拉雅/咪咕/QQ/百度等 App 专项规则）原样置顶保留。
- 任一源拉取失败时回退到上次缓存；无缓存可用则**整轮中止**（fail-closed），不会发布残缺规则。
- 产出小于 10 万行时 CI 拒绝提交（防上游异常清空）。

## 规则源（sources.yaml）

GOODBYEADS · URLHaus Malicious URL Blocklist · CHN: AdRules DNS List · CHN: anti-AD · DD-AD · SMADHosts · jiekouAD · ADgk · gandiaohs · AWAvenue-Ads-Rule（秋风）· 10007 · 217heidai · 1Hosts Lite · AdGuard DNS filter (optimized) · GOODBYEADS allow（白名单）

模块中默认禁用的 `10007-adb` 未纳入（见 sources.yaml 注释）。

## 自动化

- `.github/workflows/merge.yml`：每天 UTC 20:30（北京时间 04:30）定时运行；`sources.yaml` / `user_rules.txt` / 脚本变更推送时也会触发；支持手动 `workflow_dispatch`。
- 仅当规则内容变化时才提交（`chore(rules): daily merge …`）。
- 源缓存通过 `actions/cache` 跨运行保留，用于失败回退。

## 本地运行

```bash
python scripts/merge_remote.py --out-dir . --cache-dir cache
```

纯 Python 标准库，无第三方依赖（Python ≥ 3.9）。

## 免责声明

规则均来自各上游公开订阅，本仓库只做聚合去重，不保证上游规则的准确性；误拦截请通过白名单（`@@||domain^`）自行放行，或向上游反馈。