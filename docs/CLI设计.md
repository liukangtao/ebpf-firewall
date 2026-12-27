# ebpf-firewall CLI 设计（`efctl`）

> [!NOTE]
> **文档状态**：V1 IPv4 命令树、退出码、**IPv6 双栈解析、协议通配（`--proto any` / `ANY_FLAGS`）与帮助提示规范均已入库实现**（通过单测与构建校验；真实 `efctl` + `efd` 二进制全命令链路 E2E 待宿主机复跑）<br>
> 本文档明确命令行客户端 `efctl`（源码目录 `cmd/cli/`）的架构边界、网卡名屏蔽 `ifindex` 的双向转换规则、`spf13/cobra` 树形子命令及 Flag 清单、纯文本防刷屏展示规范与 `0 ~ 5` 退出码体系。

---

## 1. 定位与架构边界（已确认）

| 维度 | 确定结论 | 设计约束与说明 |
| :--- | :--- | :--- |
| **二进制与技术栈** | **`efctl`（Go 1.26+ · `spf13/cobra`）** | 静态编译（`CGO_ENABLED=0`），通过 `-ldflags` 注入版本号、Git Commit 与构建时间 |
| **与内核及守护进程关系** | **纯 UDS + gRPC 前端客户端** | 复用 `internal/` 封装的 gRPC 客户端对接 `efd`，**严禁直接操作**任何内核态 eBPF 对象或 Netlink Filter |
| **校验职责划分** | **仅做命令行语法与本地格式校验** | 负责检查 Flag 完整性、CIDR/端口格式、本地网卡名到 `ifindex` 映射；业务冲突、容量上限与事务协调统一由守护进程兜底 |
| **交互风格** | **按业务对象分组 · 显式命名 Flag** | 不做高危二次确认；第一版规则交互仅支持单条命令（后续按需扩展文件批量同步） |
| **输出格式** | **仅输出命令行友好纯文本** | 暂不引入 `--json` 等机器格式；严格遵循 `0 ~ 5` 精细化退出码 |

---

## 2. 全局参数与本地数据转换约定

### 2.1 全局 Flag 与环境变量

| 参数名 | 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `--socket <path>` | `EFCTL_SOCKET` | `/run/ebpf-firewall/daemon.sock` | 覆盖守护进程 Unix Domain Socket 地址（命令行 Flag 优先于环境变量） |
| `--timeout <duration>` | — | `10s` | 单次控制面请求超时；流式实时订阅 `log watch` 与全量拉取场景不设短总超时限制 |

### 2.2 用户视角屏蔽 `ifindex`（双向转换规则）

- **输入侧（网卡名 → `ifindex`）**：CLI 所有涉及网卡的参数统一使用 **`--nic <网卡名>`**（如 `--nic eth0`），不向用户暴露 `ifindex`。CLI 在发起 gRPC 请求前于本机解析网卡名对应的 `ifindex`；若本地不存在该网卡，直接报错拦截（退出码 `2`），不触发后端调用。
- **输出侧（`ifindex` → 网卡名）**：后端状态、规则、阻断日志与调试接口统一返回 `ifindex`，CLI 在渲染输出前本机反查并展示对应**网卡名**。若极特殊情况下该虚拟网卡已被宿主机销毁导致本机反查失败，降级显示可辨识占位符（如 `<unknown>`）而不崩溃退出。

### 2.3 IPv4 / IPv6 与端口格式解析约定

- **IPv4 / IPv6 CIDR 自动识别**：
  - 支持标准 IPv4 / CIDR（如 `10.0.0.0/24`、`10.0.0.1`；省略掩码默认 `/32`），转为 `fixed32` 大端数值下发。
  - **IPv6 支持**：`--cidr` 自动识别 IPv4 与 IPv6（如 `2001:db8::/32`、`::/0`；省略掩码默认 `/128`；**不支持带网卡区域标识的 IPv6 地址**，如 `fe80::1%eth0` 会报语法错），不新增命令层级；IPv6 地址转为 16B 大端网络序 `bytes` 下发；展示时自动按地址族还原为 `IP/Masklen` 文本。
  - **IPv4 映射地址规则**：输入合法的 IPv4 映射 IPv6 地址（`::ffff:...`）时——单地址或前 96 位匹配 `::ffff:0:0/96` 且掩码 **`≥ /96`**（如 `::ffff:192.0.2.1` → `192.0.2.1/32`、`::ffff:192.0.2.0/120` → `192.0.2.0/24`、`::ffff:0:0/96` → `0.0.0.0/0`）无损转为 **IPv4**（后续 `efctl rule list` 将展示为 IPv4）；掩码 **`< /96`**（如 `::ffff:0:0/64`，已覆盖非映射 IPv6 地址）**保留为 IPv6** 并按 CIDR 规则清零主机位（规范化为 `::/64`）。
- **目的端口 / ICMP Type/Code 解析**：`--dport` 支持单端口（如 `80`）、闭区间（如 `1000-2000`）或全端口通配关键字（`0-65535` / `any`）。带端口协议（`tcp`/`udp`/`sctp`/`dccp`/`udplite`）必填 `--dport`；`icmp`/`icmpv6` 可选 `--icmp-type <0-255>` 与 `--icmp-code <0-255>`（传 `--icmp-code` 须同时传 `--icmp-type`，且不可与 `--dport` 同传，如白名单放行 NDP `133~136` 及 `PTB=2`）；其他无端口协议（`gre`、`47` 等）可省略 `--dport`。
- **协议号与展示翻译**：控制面 Proto 仅传递标准 IANA 协议号（`1~255`）及显式 `any_protocol` 开关，由 CLI 负责双向转换：输入 `--proto` 支持 **`any`**（全协议通配，不可与 `--dport` 或 `--icmp-type/--icmp-code` 同传）、常见协议名（`tcp`/`udp`/`icmp`/`icmpv6`/`sctp`/`dccp`/`udplite`/`gre`/`esp`/`ah`/`igmp`/`egp`/`ospf`/`vrrp`/`ipip`）或数字协议号（`1~255`）；输出展示时，`any_protocol=true` 显示为 `any`（匹配列显示 `-`），已知协议翻译为名称，未命名协议号直接显示数字（如 `200`）。
- **⚠ CLI 帮助信息强提示**：已在 `efctl nic attach`、`efctl nic mode`、`efctl rule set` 的帮助说明（`Long` / Flag 说明）中醒目提示：**IPv6 与 IPv4 严格对称管控，白名单模式下 `ICMPv6(58)` 不会自动放行，可通过 `--icmp-type` 精确放行 NDP（`133~136`）及 `PTB(2)` 避免断网（NDP `133~137` 强制校验 `Hop Limit == 255`）。**

---

## 3. 子命令树与参数清单

```mermaid
flowchart LR
    Root["efctl"] --> Ver["version<br/>(本地版本信息)"]
    Root --> Status["status<br/>(守护进程与Map概览)"]
    Root --> Nic["nic<br/>(网卡管理)"]
    Root --> Rule["rule<br/>(原始规则管理)"]
    Root --> Log["log<br/>(测试阻断日志)"]
    Root --> Debug["debug<br/>(内核Map调试)"]

    Nic --> NicList["list"]
    Nic --> NicAttach["attach"]
    Nic --> NicDetach["detach"]
    Nic --> NicMode["mode"]

    Rule --> RuleSet["set (增/同ID覆盖)"]
    Rule --> RuleDel["del"]
    Rule --> RuleList["list"]

    Log --> LogWatch["watch"]
    Debug --> DebugKernel["kernel-rules"]
    Debug --> DebugCT["conntrack"]
```

### 3.1 子命令明细表

| 命令 | 对应 gRPC 接口 | 必填 Flag | 可选 Flag | 业务说明 |
| :--- | :--- | :--- | :--- | :--- |
| **`efctl version`** | 本地执行（不连 `efd`） | 无 | 无 | 输出构建注入的版本号、Git Commit 与构建时间 |
| **`efctl status`** | `GetStatus` | 无 | 无 | 展示守护进程就绪态、版本、运行时长、6 张核心数据 Map 容量使用率（含 `addr6_id` / `conntrack6`）及已挂载网卡摘要（含 `DIR_VIEW`：`normal` / `swapped`） |
| **`efctl nic list`** | `GetStatus` | 无 | 无 | 列出所有已挂载网卡的网卡名、当前运行模式、方向视角（`DIR_VIEW`）、守护进程持有的黑/白名单原始规则数 |
| **`efctl nic attach`** | `AttachNic` | `--nic <name>` | `--mode <mode>`<br>`--swap-direction` | 挂载指定网卡，未指定 `--mode` 时默认设为建设模式 `setup`；`--mode` 可选值：`setup`、`blacklist-test`、`whitelist-test`、`blacklist`、`whitelist`（双栈共用）；`--swap-direction`（默认 `false`）用于显式互换 `ingress`/`egress` 入口，解决宿主机挂载容器 `veth` 时收发与规则对端 IP 相反的问题；帮助信息提示白名单模式需显式放行 `ICMPv6(58)` |
| **`efctl nic detach`** | `DetachNic` | `--nic <name>` | 无 | 卸载指定网卡，摘除本程序 `clsact` 挂载并清理该网卡内存与内核全部规则 |
| **`efctl nic mode`** | `SetNicMode` | `--nic <name>`<br>`--mode <mode>` | 无 | 在 5 种运行模式间切换（切入 `setup` 仅清内核 Map 规则、内存保留；切出 `setup` 自动将内存规则事务写入内核 Map）；帮助信息提示切入 `whitelist` 需显式放行 `ICMPv6(58)` 防 NDP 断网 |
| **`efctl rule set`** | `BatchApplyRules` | `--nic <name>`<br>`--id <uint64>`<br>`--list <black\|white>`<br>`--dir <ingress\|egress>`<br>`--cidr <ip[/len]>`<br>`--proto <any\|name\|1-255>` | `--dport <port\|start-end\|any>`<br>`--icmp-type <0-255>`<br>`--icmp-code <0-255>` | **单条新增或同 ID 覆盖**：在指定网卡上写入单条原始规则（`--proto any` 表示全协议通配，不可与 `--dport` 或 `--icmp-type/--icmp-code` 同传；带端口协议必填 `--dport` 且支持 `any`；`icmp`/`icmpv6` 支持可选 `--icmp-type` 及 `--icmp-code`，不可与 `--dport` 同传；`--cidr` 自动识别 v4/v6 及映射地址规则，帮助信息提示白名单按需放行 NDP `133~136` 及 `PTB(2)`）。通过单帧流式提交（`commit=true`）发送，同网卡同 `Rule ID` 全局唯一（不区分 v4/v6） |
| **`efctl rule del`** | `BatchApplyRules` | `--nic <name>`<br>`--id <uint64>` | 无 | 按 `Rule ID` 删除指定网卡的单条规则 |
| **`efctl rule list`** | `ListRules` | `--nic <name>` | `--list <black\|white>`<br>`--dir <ingress\|egress>`<br>`--limit <N>`（默认 `100`）<br>`--all` | 查看守护进程持有的**原始下发规则**（含建设模式暂存规则；`PROTO` 列展示 `any` 或协议名/号，`DPORT/ICMP` 列展示端口、`type=T` / `type=T,code=C` 或 `-`；暂不支持 `--family` 过滤）；默认最多显示 100 条防刷屏 |
| **`efctl log watch`** | `SubscribeBlockLogs` | 无 | `--nic <name>` | 实时流式输出测试模式双栈阻断日志（时间戳、网卡名、方向、模式、原因、协议、源/目的端点，不含 `Rule ID` 与独立地址族字段；IPv6 端点显示为 `[IPv6]:port`，无端口协议仍打印 `:0`；暂不支持 `--family` 过滤）；不指定 `--nic` 时订阅全部已挂载网卡，`Ctrl+C` 优雅退出 |
| **`efctl debug kernel-rules`** | `DebugListKernelRules` | 无 | `--nic <name>`<br>`--limit <N>`（默认 `100`）<br>`--all` | **调试专用**：直读内核 eBPF Map，先展示对应网卡内核状态——**IPv4 为十六进制 `MASK_BITMAP`，`IPV6_MASKS` 列展示已启用掩码列表（如 `/48,/64,/128`，为空时显示 `-`），`ANY_FLAGS` 列展示已启用的协议通配开关（如 `v4-black,v6-white`，为空时显示 `-`）**——再列举拆编后的实际内核条目（IP 掩码、`AddrID`、`PROTO` 显示 `any` 或协议名/号、端口或 `any/0` / `type=T/8` / `type=T,code=C/16` 前缀及内核 `hit_count`；暂不支持 `--family` 过滤） |
| **`efctl debug conntrack`** | `DebugListConntrack` | 无 | `--nic <name>`<br>`--proto <name\|1-255>`<br>`--family <v4\|v6>`<br>`--limit <N>`（默认 `100`）<br>`--all` | **调试专用**：直读内核 `conntrack_map` / `conntrack6_map`（未指定 `--family` 时先扫 v4、未满 `limit` 再扫 v6；⚠ IPv4 连接达到 `limit` 时不会展示 IPv6，查 IPv6 请显式加 `--family v6`），展示归一化双向连接端点（带端口 IPv6 显示为 `[IPv6]:port`，无端口协议仅显示 IP）、协议、状态（`active`/`closing`）、空闲时长与剩余 TTL；默认 `--limit 100` 由服务端提前停扫防大容量表全量读出 |

---

## 4. 大列表防刷屏与纯文本输出规范

1. **流式提前截断（防刷屏 + 降传输开销）**：
   - `efctl rule list`、`efctl debug kernel-rules` 与 `efctl debug conntrack` 面对单网卡最高 20 万级规则或双栈默认合计约 `78.6 万`（IPv4 `524,288` + IPv6 `262,144`）连接条目，默认限制 **`--limit 100`**（其中 `debug conntrack` 同时将 `limit` 传至服务端提前停扫）。
   - 当 CLI 从服务端流中累计读取到达到 `--limit` 指定的条数且探测到仍有后续数据时，**主动取消 gRPC 上下文并关闭流**（避免继续拉取剩余十几万条无效流量），并在表格末尾打印截断提示（如：`已展示前 100 条（结果已截断），查看全部请加 --all 或调整 --limit <N>`）。
   - 当用户显式传入 `--all`（与 `--limit` 互斥）或 `--limit 0` 时，完整拉取并输出全部条目。
2. **表格列与可读性约束**：
   - 列信息紧凑对齐，字段枚举统一转换为清晰易懂的纯文本标签（如 `blacklist` / `whitelist`、`ingress` / `egress`、`setup`）。
   - `efctl log watch` 采用单行流式实时打印（即时 Flush 标准输出），方便配合 `grep`、`tee` 或重定向排查测试期阻断事件。

---

## 5. 精细化退出码规范（`0 ~ 5`）

| 退出码 | 错误类别 | 本地 / gRPC 对应触发场景 |
| :--- | :--- | :--- |
| **`0`** | 执行成功 | 所有命令正常完成；以及 `efctl log watch` 收到 `SIGINT` / `SIGTERM`（`Ctrl+C`）优雅关闭流退出 |
| **`1`** | 内部 / 未分类错误 | 守护进程内部系统调用、Netlink 挂载/清理或 BPF Map 更新失败（gRPC `INTERNAL`）及其他未归类运行时异常 |
| **`2`** | 命令行语法与本地格式错误 | Cobra 命令拼写错误、缺少必填 Flag、互斥参数同传（如 `--all` 与 `--limit`）、`Rule ID = 0`、非法 CIDR/端口范围格式，以及本地 `--nic` 网卡不存在 |
| **`3`** | 守护进程通信与超时异常 | UDS 文件不存在、权限不足无法连接 Socket、守护进程未启动、连接断开或请求超时（gRPC `UNAVAILABLE` / `DEADLINE_EXCEEDED`） |
| **`4`** | 业务状态与前置条件冲突 | 重复挂载同一网卡（`ALREADY_EXISTS`）、目标网卡未在防火墙挂载（`NOT_FOUND`）、守护进程内核尚未加载就绪（`FAILED_PRECONDITION`）、服务端校验业务参数非法（`INVALID_ARGUMENT`） |
| **`5`** | 资源与容量超限 | 超过挂载网卡上限（默认 256）或规则预编译后超出内核 `addr_id_map` / `addr6_id_map` / `rule_lpm_map` 剩余容量（`RESOURCE_EXHAUSTED`） |

---

## 6. 后续可扩展边界

- **文件批量导入**：第一版 `efctl` 规则交互仅保留单条命令（`rule set` / `rule del`）；后续如需支持 CLI 批量下发或整卡文件同步，可直接新增 `efctl rule apply -f <file>` / `efctl rule sync -f <file>` 子命令，复用通信协议已预留的 `BatchApplyRules` / `SyncRules` 客户端流式接口，无需改动守护进程与协议契约。
