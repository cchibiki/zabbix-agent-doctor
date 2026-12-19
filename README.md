# zabbix-agent-doctor

离线解析 `zabbix_agent2.conf` 与 agent 日志，对照期望的主机名和服务端地址，定位 Zabbix 主动/被动检查静默失效根因并输出 Markdown 或 JSON 诊断报告。

> **安全与边界说明**：本工具**纯离线、只读文件、零网络连接、不会修改任何配置文件**；在工单、群聊或 Issue 中贴出诊断结果前，可加上 `--redact` 自动将 IPv4 地址替换为 `ip-1`、`ip-2`…、将主机名替换为 `host-1` 完成脱敏。
>
> 姊妹项目：如果你还需要分析 Zabbix 服务端告警抖动与噪音分布，可配合使用 [zabbix-flap-report](../zabbix-flap-report)（服务端告警抖动分析）。

## 安装步骤

仅依赖 Python 3.10+ 标准库（运行时零第三方依赖）：

```bash
pip install -e .
```

安装完成后即可直接使用 `zabbix-agent-doctor` 命令（或通过 `python -m zabbix_agent_doctor.cli` 运行）。

## 一条命令跑 Demo（安装后）

仓库内置了完全虚构的演示样例（`examples/demo_case.json`，使用 RFC 5737 文档网段 `192.0.2.10`），零配置即可体验完整诊断：

```bash
zabbix-agent-doctor --demo
```

也可与 `--format json`、`--redact`、`--fail-on-error` 组合：

```bash
zabbix-agent-doctor --demo --format json
zabbix-agent-doctor --demo --redact
zabbix-agent-doctor --demo --fail-on-error
```

## 用法与 `--expect-*` 说明

```bash
zabbix-agent-doctor CONFIG \
  [--log LOG] \
  [--expect-hostname NAME] \
  [--expect-server HOST[:PORT]] \
  [--format markdown|json] \
  [--redact] \
  [--fail-on-error]
```

| 参数 | 说明 |
| --- | --- |
| `CONFIG` | `zabbix_agent2.conf` 配置文件路径（只读） |
| `--log LOG` | 可选，Zabbix Agent 2 日志文件路径，用于匹配常见报错签名 |
| `--expect-hostname NAME` | 可选，期望在 Zabbix 前端配置的 **Host name**（严格区分大小写） |
| `--expect-server HOST[:PORT]` | 可选，期望连接的 Zabbix Server/Proxy 地址（比对是否与 `Server`/`ServerActive` 填反时忽略端口） |
| `--format markdown\|json` | 输出格式，默认 `markdown` |
| `--redact` | 脱敏整份报告中的 IPv4 地址（`ip-1`、`ip-2`…）以及 `Hostname` / `--expect-hostname`（`host-1`） |
| `--fail-on-error` | 存在 `error` 级别问题时返回退出码 `2`，便于接入巡检脚本或 CI |
| `--demo` | 直接读取 `examples/demo_case.json` 运行内置样例 |

> 不提供 `--expect-hostname` / `--expect-server` 时，工具**不会猜测服务端配置**，只对本地配置和日志做自洽性检查。

## 诊断规则表

| 规则代码 | 级别 | 检查范围 | 触发条件与说明 |
| --- | --- | --- | --- |
| `hostname-missing` | `error` | 配置 | 已设置 `ServerActive`，但 `Hostname` 与 `HostnameItem` 均未设置 |
| `hostname-mismatch` | `error` | 配置 + 期望值 | 指定了 `--expect-hostname` 且与 `Hostname` 不一致（区分大小写；仅大小写不同时会明确点出） |
| `tls-psk-incomplete` | `error` | 配置 | `TLSConnect` 或 `TLSAccept` 包含 `psk`，但缺少 `TLSPSKIdentity` 或 `TLSPSKFile` |
| `serveractive-missing` | `warning` | 配置 | 未设置 `ServerActive`，主动检查处于禁用状态 |
| `server-missing` | `warning` | 配置 | 未设置 `Server`，被动检查处于禁用状态且不监听端口 |
| `server-serveractive-swapped` | `warning` | 配置 + 期望值 | 指定了 `--expect-server`，但它仅出现在 `Server` 或仅出现在 `ServerActive` 中（忽略端口），提示可能填反 |
| `serveractive-port` | `warning` | 配置 | `ServerActive` 显式端口不是默认 `10051` |
| `listenport-unusual` | `warning` | 配置 | `ListenPort` 不是默认 `10050` |
| `duplicate-key` | `warning` | 配置 | 关注的同一配置键（除 `Include` 外）在文件中重复出现，后者覆盖前者 |
| `unparsable-line` | `warning` | 配置 | 非空、非注释行无法按 `key=value` 解析，跳过且不崩溃 |
| `include-present` | `info` | 配置 | 存在 `Include` 指令；工具不展开被引入文件，提醒人工复核 |
| `log-host-not-found` | `error` | 日志 | 命中 `host not found` / `cannot send list of active checks` 类字样 |
| `log-connect-failed` | `error` | 日志 | 命中 `cannot connect` / `connection refused` / `timed out` 类字样 |
| `log-tls-error` | `error` | 日志 | 同行命中 TLS/PSK/certificate 与 error/failed/invalid 类报错字样 |
| `log-active-ok` | `info` | 日志 | 命中 `active checks ... are active again` 或 `is working again` 类恢复字样 |

## 退出码表

| 退出码 | 含义 |
| --- | --- |
| `0` | 诊断正常完成（未启用 `--fail-on-error`，或启用后未发现 `error` 级问题） |
| `1` | 参数错误、配置文件/日志文件不存在或无法读取 |
| `2` | 启用了 `--fail-on-error` 且诊断结果中包含至少 1 条 `error` 级问题 |

## 示例输出片段

运行 `zabbix-agent-doctor --demo` 的 Markdown 输出示例：

```markdown
# Zabbix Agent 诊断报告

汇总：error 3 条 | warning 1 条 | info 0 条

| 级别 | 代码 | 问题 | 证据 | 建议 |
| --- | --- | --- | --- | --- |
| error | hostname-mismatch | Hostname 与期望值仅大小写不同（配置为 Web-01，期望为 web-01），Zabbix Hostname 严格区分大小写。 | line 4: Hostname=Web-01 | 将 Hostname 改为 web-01 或在 Zabbix 前端调整 Host name 使两端完全一致。 |
| error | log-connect-failed | agent 连接 Zabbix Server/Proxy 失败。 | log line 2: 2026/01/15 10:01:02.654321 active check configuration update from [192.0.2.10:10052] started to fail (cannot connect to [[192.0.2.10]:10052]: dial tcp 192.0.2.10:10052: connect: connection refused) | 检查 ServerActive 地址、端口（默认 10051）、服务端监听状态及防火墙策略。 |
| error | log-host-not-found | 服务端无法识别 agent 上报的主机名，主动检查列表获取失败。 | log line 1: 2026/01/15 10:00:01.123456 cannot send list of active checks to [192.0.2.10]: host [Web-01] not found | 核对配置中的 Hostname 与 Zabbix 前端 Host name 是否完全一致（区分大小写）。 |
| warning | serveractive-port | ServerActive 显式指定了非默认端口（192.0.2.10:10052），Zabbix 服务端 trapper 默认端口为 10051。 | line 3: ServerActive=192.0.2.10:10052 | 确认 Zabbix Server/Proxy 的 ListenPort 确已修改为该端口，否则改为 10051 或省略端口。 |
```

## 参考文档

本工具核对的配置键名、默认值与协议语义均以 Zabbix 7.0 官方文档为准：

1. [Zabbix 7.0 Manual — Zabbix agent 2 (UNIX) configuration](https://www.zabbix.com/documentation/7.0/en/manual/appendix/config/zabbix_agent2)
   - 核实 `ListenPort` 默认值为 `10050`（范围 `1024-32767`）；`DebugLevel` 默认值为 `3`（范围 `0-5`）；`LogFile` 默认 `/tmp/zabbix_agent2.log`。
   - 核实 `Server` 为被动检查允许的 Zabbix Server/Proxy 列表，未设置时禁用被动检查且 agent 不监听任何 TCP 端口。
   - 核实 `ServerActive` 为主动检查目标（支持逗号分隔多服务端、分号分隔集群节点及可选 `:port`），省略端口时使用默认端口，未设置时禁用主动检查。
   - 核实 `Hostname` 区分大小写且需与服务端配置的主机名一致；未定义时回退至 `HostnameItem`（默认 `system.hostname`）。
   - 核实 `TLSConnect`（主动检查，默认 `unencrypted`）、`TLSAccept`（被动检查，默认 `unencrypted`，可逗号多选）、`TLSPSKIdentity`、`TLSPSKFile` 与可多次出现的 `Include` 语义。
2. [Zabbix 7.0 Manual — Zabbix server configuration](https://www.zabbix.com/documentation/7.0/en/manual/appendix/config/zabbix_server)
   - 核实 Zabbix Server trapper 监听端口 `ListenPort` 默认值为 `10051`（范围 `1024-32767`），即 `ServerActive` 的默认目标端口。
3. [Zabbix 7.0 Manual — Passive and active agent checks](https://www.zabbix.com/documentation/7.0/en/manual/appendix/items/activepassive)
   - 核实被动检查由服务端连接 agent（受 `Server` 与 `ListenPort` 控制），主动检查由 agent 主动连接 `ServerActive` 拉取检查列表并按 `Hostname` 匹配主机。
4. [Zabbix 7.0 Manual — Using pre-shared keys (PSK)](https://www.zabbix.com/documentation/7.0/en/manual/encryption/using_pre_shared_keys)
   - 核实启用 `TLSConnect=psk` 或 `TLSAccept=psk` 时，需同时配置 `TLSPSKIdentity` 与 `TLSPSKFile`。
