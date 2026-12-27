**中文** | [English](./README_EN.md)

# ebpf-firewall

基于 eBPF（TC `clsact`）与 Go 构建的高性能主机防火墙项目，采用 **CLI（`efctl`）**、**守护进程（`efd`）** 与 **eBPF 内核态程序** 分离架构，支持单网卡黑白名单 10 万级 **IPv4/IPv6 双栈规则**、全协议号（`1~255`，Proto 直传 IANA 协议号并由外围展示层翻译；`ICMP(1)`/`ICMPv6(58)` 支持可选 `Type/Code` 细粒度匹配并跳过连接表防串味，NDP `133~137` 强制校验 `Hop Limit == 255`，无自动放行特判）、五种运行模式（含建设模式暂存与测试模式不丢包 `56B` 双栈日志订阅）、最多 2 层 VLAN 穿透（超限可配 `--drop-excess-vlan`）、IPv6 快慢分离最多 6 层扩展头解析、双栈独立有状态连接表及 `clsact` 防误伤挂载清理（支持 `--swap-direction` 对端视角）。

## 核心组成

| 模块 | 职责 | 对应目录 |
| :--- | :--- | :--- |
| **接口契约** | 存放对外交付的 `firewall.v1` gRPC `.proto` 定义文件 | `api/firewall/v1/` |
| **CLI（`efctl`）** | 命令行运维与排障工具，屏蔽 `ifindex` 细节并通过 UDS gRPC 对接守护进程 | `cmd/cli/` |
| **守护进程（`efd`）** | 唯一内核控制面：管理生命周期、原始规则内存持有、预编译/引用计数与事务回滚 | `cmd/daemon/` |
| **用户态共享包** | 沉淀 `pb`、`bpf`、`tc`、`engine`、`server`、`model`、`config`、`version` 内部模块 | `internal/` |
| **eBPF 程序** | 零宿主机头文件与 BTF 依赖的 TC 数据面 C 源码与精简 UAPI 头文件 | `bpf/`、`bpf/include/` |
| **测试** | 隔离 `netns` 特权 E2E 套件（`e2e` 标签）与 20 万级规则压测套件（`scale` 标签） | `test/` |
| **文档** | 架构、eBPF、通信协议、CLI、守护进程与构建测试规范文档 | `docs/` |

## 目录结构

```text
ebpf-firewall/
├── api/
│   └── firewall/v1/    # gRPC .proto 契约文件
├── cmd/
│   ├── cli/            # CLI 命令行入口（efctl）
│   └── daemon/         # 守护进程入口（efd）
├── internal/           # 用户态 Go 内部共享包（含入库生成代码 pb/ 与 bpf/）
├── bpf/
│   └── include/        # eBPF 内核态源码与最小自包含精简 UAPI 头文件
├── test/               # 隔离 netns E2E 与大容量压测套件（Go 单元测试随包放置）
├── docs/               # 核心设计与规范文档
├── prototypes/         # 前期独立原型验证（不随主项目同步更新）
├── go.mod / go.sum     # 根模块依赖定义
├── Makefile            # 构建、代码生成与测试编排入口（产物输出至 bin/）
├── AGENTS.md           # 项目级 AI Agent 开发约束
├── README.md           # 项目说明文档（中文）
└── README_EN.md        # 项目说明文档（English）
```

## 快速构建与测试

> 仓库已提交 `internal/pb/` 与 `internal/bpf/` 生成产物，纯 Go 环境（Go `1.26+`）可直接编译运行；仅在修改 `.proto` 或 `bpf/*.c` 时需执行 `make generate`（需 `protoc`、`clang`、`llvm-strip`）。

```bash
# 1. 静态检查与非特权单元测试（含 -race）
make check
make test

# 2. 编译静态二进制至 bin/efd 与 bin/efctl（另支持 make build-arm64）
make build

# 3. 运行隔离 netns 特权 E2E 测试（需 Linux 5.2+ 内核与 root 权限）
sudo env "PATH=$PATH" "GOMODCACHE=$(go env GOMODCACHE)" make test-e2e

# 4. 运行 20 万规则、增量延迟、资源与日志抗压等规模性能测试
sudo env "PATH=$PATH" "GOMODCACHE=$(go env GOMODCACHE)" make test-scale
```

## 快速上手示例

```bash
# 启动守护进程（默认监听 /run/ebpf-firewall/daemon.sock，日志写 /var/log/ebpf-firewall/daemon.log；可选 --drop-excess-vlan）
sudo ./bin/efd --log-file stdout

# 挂载网卡（默认进入建设模式 setup；宿主机挂容器 veth 可加 --swap-direction）
sudo ./bin/efctl nic attach --nic eth0

# 写入单条规则（同网卡内 Rule ID 全局唯一不区分 v4/v6，重复下发自动覆盖；--cidr 自动识别双栈，单地址或 ≥/96 的 ::ffff: 映射网段转为 IPv4、</96 保留为 IPv6；--proto 支持 any、常用名称或 IANA 协议号 1-255，--proto any 不可与 --dport/--icmp-type/--icmp-code 同传，端口支持 any）
sudo ./bin/efctl rule set --nic eth0 --id 1 --list black --dir ingress --cidr 10.0.0.0/24 --proto tcp --dport 80-443
sudo ./bin/efctl rule set --nic eth0 --id 2 --list black --dir ingress --cidr 2001:db8::/32 --proto tcp --dport 443
sudo ./bin/efctl rule set --nic eth0 --id 3 --list black --dir ingress --cidr 10.0.0.0/24 --proto gre
sudo ./bin/efctl rule set --nic eth0 --id 7 --list black --dir ingress --cidr 192.0.2.0/24 --proto any
# 注意：白名单模式下 ICMPv6(58) 不会自动放行，可通过 --icmp-type 精确放行 NDP（133~136）及 PTB（2）避免断网（NDP 133~137 强校 Hop Limit == 255）：
# sudo ./bin/efctl rule set --nic eth0 --id 4 --list white --dir ingress --cidr ::/0 --proto icmpv6 --icmp-type 135
# sudo ./bin/efctl rule set --nic eth0 --id 5 --list white --dir ingress --cidr ::/0 --proto icmpv6 --icmp-type 136
# sudo ./bin/efctl rule set --nic eth0 --id 6 --list white --dir ingress --cidr ::/0 --proto icmpv6 --icmp-type 2

# 切换为黑名单模式（自动将内存规则预编译下发内核生效）
sudo ./bin/efctl nic mode --nic eth0 --mode blacklist

# 查看状态、原始规则、内核拆编调试视图与归一化双栈连接表
# 注意：debug conntrack 省略 --family 时先扫 IPv4、未满 --limit(默认 100) 再扫 IPv6；查 IPv6 请显式加 --family v6
sudo ./bin/efctl status
sudo ./bin/efctl rule list --nic eth0
sudo ./bin/efctl debug kernel-rules --nic eth0
sudo ./bin/efctl debug conntrack --nic eth0 --family v6 --limit 100

# 实时订阅测试模式阻断日志
sudo ./bin/efctl log watch --nic eth0
```

## 设计与规范文档

- [总体架构设计](./docs/总体架构设计.md)
- [eBPF 程序设计](./docs/eBPF程序设计.md)
- [通信协议设计](./docs/通信协议设计.md)
- [守护进程设计](./docs/守护进程设计.md)
- [CLI 设计](./docs/CLI设计.md)
- [构建与测试规范](./docs/构建与测试规范.md)
- [性能对比测试报告](./docs/性能对比测试报告.md)
- [当前能力边界与后续计划](./docs/当前能力边界与后续计划.md)

## 开源许可

- 用户态 Go 代码与仓库文档采用 [Apache License 2.0](./LICENSE)。
- `bpf/` 下的 eBPF 内核态程序与内置精简 Linux UAPI 头文件（`bpf/include/`）遵循 **GPL-2.0**（详见各文件 SPDX 许可头及 `SEC("license") = "GPL"` 声明）。

## 当前状态

核心架构、**IPv4/IPv6 双栈扩展** 与 **协议通配（`any`）** 已实现并入库，在 `x86_64`（Linux 内核 `7.3.0`）环境完成了 `CGO_ENABLED=0` 静态构建、全套 `-race` 单元测试、隔离容器内核 E2E 验收以及双栈 20 万规则规模压测。**2026-12-25 完成当时 7 项 `scale` 套件回归（`7/7`，`75.118s`，详见[性能对比测试报告](./docs/性能对比测试报告.md)）；2026-12-27 完成 17 项非 `go build` 内核 E2E 验收**：

- **20 万规则压测（`Linux 7.3.0`，2026-12-25 报告）**：IPv6（同进程隔离 `veth`，`IFA_F_NODAD`）简单 `/128` 同步 `1,256.5 ms`、流式 `ListRules` `90.5 ms`、1,000 条增量改删 `169.7 ms`、混合规则同步 `885.1 ms`（IPv4 独立 `efd` 进程简单同步 `1,258.8 ms`、查询 `84.5 ms`、混合 `855.6 ms`、RSS 高水位 `190.4 MiB`、`56B` 阻断日志 2 万条突发 `81.6~82.2 ms`）。
- **IPv6 持续吞吐（2026-12-25，临时三 netns + 双 veth，零丢包）**：无防火墙 `1.928 Mpps`、建设模式 `1.798 Mpps`（93.3%）、1024 条端口规则新连接 `1.541 Mpps`（79.9%）、已建立连接 `1.723 Mpps`（89.4%）、10 万无关规则新连接 `1.470 Mpps`（76.2%）、1/6 层扩展头 `1.441/1.331 Mpps`、ICMPv6 Type/Code `1.671 Mpps`。
- **连接表预分配内存实测（`vmalloc`）**：`conntrack_map`（默认 `524,288`）约 **`52.001 MiB`**，`conntrack6_map`（默认 `262,144`）约 **`32.001 MiB`**，双栈默认合计 **`84.002 MiB`**（可通过 `--ct-map-size` / `--ct6-map-size` 调整）。
- **已知策略与未验证边界**：已支持**协议通配（`--proto any` / `any_protocol=true`）**（复用 `nic_state_val` 原空闲 1B 存 4 个按族/名单开关及 `rule_lpm_map` 内部 `proto=0` 键，IPv4 `protocol=0` 报文判畸形；**未配置通配规则时零额外查表**，启用后同族地址命中但具体协议未命中时多查 1 次规则树，单包基准 IPv4 `+19.6 ns/pkt`、IPv6 `+30.4 ns/pkt`；2026-12-27 在无外网隔离特权容器 Linux `7.3.0` 通过共 **17 项**非 `go build` 内核 E2E（含 `TestAnyProtocolDataPlaneE2E` `2.94s`（覆盖双栈黑/白 `any`、`egress`、`0.0.0.0/0` 与 `::/0`）、`TestAnyProtocolLookupOverheadE2E` `3.05s`、`TestIPv6WhitelistRealVethNDPAndPMTUE2E` `7.45s` 与 `TestIPv6ExtHeaderRandomizedFuzzE2E` `3.15s`）；2 个需容器内 `go build` 的 CLI 生命周期 E2E 待宿主机 `sudo make test-e2e` 复跑）。`ICMP(1)`/`ICMPv6(58)` 已支持 `Type/Code` 细粒度匹配（复用规则表 16 位前缀、跳过连接表、NDP `133~137` 强制校验 `Hop Limit == 255`）；合入协议通配后 `firewall_bpfel.o` 为 `113,064 B`，Linux `7.3.0` 纯 `bpf.Load` 实测 **`2.929s`**（双栈初版 7 个 `__noinline` 优化时为 `1.44s`）。IPv6 慢路径已覆盖 RFC 7045 标准扩展头（`0`/`43`/`51`/`60`/`135`/`139`/`140` 穿透、`253`/`254` 实验头失败关闭，`200` 等自定义上层协议保持正常；`Mobility(135)` 若 `Payload Proto=59` 会按 `59` 裁决）；IPv6 分片（`44`，含原子分片）一律走分片策略；`linux/arm64` 仅完成纯静态交叉编译（`make build-arm64`），暂未在 ARM64 实机运行；**Linux `5.2`/`5.4` 旧内核 Verifier** 尚未实机复测；`addr6_id_map` 溢出零残留回滚已在 `TestIPv6DataPlaneAndExtHeadersE2E` 内核直调路径验证。`efctl debug conntrack --family` 已通过单测与编译校验，`conntrack6_map` 内核查询已通过 E2E 实测。

`make test-scale` 已纳入 IPv4/IPv6 20 万规则、全量查询、增量延迟、daemon 用户态内存、`--ct6-map-size` 预分配内存、阻断日志突发和 IPv6 持续吞吐测试，并统一输出 `PERF_METRIC`；吞吐用例可通过 `sudo make test-ipv6-throughput` 单独运行。特权测试与压测仅在真实执行后计为通过，单纯编译不替代实测。

## 联系方式

如有问题反馈、合作交流或建议，欢迎联系：[liukangtao.dev@foxmail.com](mailto:liukangtao.dev@foxmail.com)。
