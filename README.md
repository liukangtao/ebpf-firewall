**中文** | [English](./README_EN.md)

# ebpf-firewall

基于 eBPF（TC `clsact`）与 Go 构建的高性能主机防火墙项目，采用 **CLI（`efctl`）**、**守护进程（`efd`）** 与 **eBPF 内核态程序** 分离架构，支持单网卡黑白名单 10 万级 IPv4 规则、IPv4 全协议（`1~255`，Proto 直传协议号并由外围展示层翻译）、五种运行模式（含建设模式暂存与测试模式不丢包日志订阅）、最多 2 层 VLAN 穿透（超限可配 `--drop-excess-vlan`）、有状态连接表及 `clsact` 防误伤挂载清理（支持 `--swap-direction` 对端视角）。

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

# 写入单条规则（同网卡内 Rule ID 唯一，重复下发自动覆盖；--proto 支持常用名称或 IANA 协议号 1-255，端口支持 any）
sudo ./bin/efctl rule set --nic eth0 --id 1 --list black --dir ingress --cidr 10.0.0.0/24 --proto tcp --dport 80-443
sudo ./bin/efctl rule set --nic eth0 --id 2 --list black --dir ingress --cidr 10.0.0.0/24 --proto gre

# 切换为黑名单模式（自动将内存规则预编译下发内核生效）
sudo ./bin/efctl nic mode --nic eth0 --mode blacklist

# 查看状态、原始规则、内核拆编调试视图与归一化连接表
sudo ./bin/efctl status
sudo ./bin/efctl rule list --nic eth0
sudo ./bin/efctl debug kernel-rules --nic eth0
sudo ./bin/efctl debug conntrack --nic eth0 --limit 100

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

核心架构与五大组件已实现并入库，在 `x86_64`（Linux 内核 `7.3.0`）环境完成了 `CGO_ENABLED=0` 静态构建、全套 `-race` 单元测试及隔离 `netns` 全链路 E2E 验收（含 `swap_direction`、`--drop-excess-vlan` 及 IPv4 全协议用例，共 13/13 通过）；`linux/arm64` 已完成纯静态交叉编译校验（复用统一 `bpfel` 字节码，暂未在 ARM64 实机运行）。本轮新增的 `efctl debug conntrack` 已通过单测与编译校验，尚待重启新 `efd` 后实机复测。

`make test-scale` 已纳入简单/混合 20 万规则、全量查询、增量延迟、daemon 用户态内存与阻断日志突发测试，并统一输出 `PERF_METRIC`；特权测试与压测仅在真实执行后计为通过，单纯编译不替代实测。

## 联系方式

如有问题反馈、合作交流或建议，欢迎联系：[liukangtao.dev@foxmail.com](mailto:liukangtao.dev@foxmail.com)。
