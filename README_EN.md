[中文](./README.md) | **English**

# ebpf-firewall

A high-performance Linux firewall built with eBPF (TC `clsact`) and Go, following a clean separation between **CLI (`efctl`)**, **Daemon (`efd`)**, and **eBPF kernel-space programs**. It supports 100k-scale per-NIC IPv4 blacklist/whitelist rules across all IPv4 protocols (`1~255`, passing raw IANA protocol numbers in Proto with client-side name translation), five operation modes (including setup staging and non-dropping test logging), up to 2 VLAN layers (configurable `--drop-excess-vlan`), stateful connection tracking, and safe `clsact` attachment/cleanup (with `--swap-direction` for peer-view container `veth` attachment).

## Core Components

| Component | Responsibility | Directory |
| :--- | :--- | :--- |
| **API Contract** | Stores `firewall.v1` gRPC `.proto` contract definitions | `api/firewall/v1/` |
| **CLI (`efctl`)** | Command-line operations and diagnostics; maps interface names to `ifindex` and talks to `efd` over UDS gRPC | `cmd/cli/` |
| **Daemon (`efd`)** | Sole kernel control plane managing lifecycle, in-memory raw rules, rule precompilation/refcounting, and transactional rollback | `cmd/daemon/` |
| **Internal Packages** | Shared Go modules (`pb`, `bpf`, `tc`, `engine`, `server`, `model`, `config`, `version`) | `internal/` |
| **eBPF Programs** | Zero-host-header, zero-BTF TC data-plane C sources and minimal bundled UAPI headers | `bpf/`, `bpf/include/` |
| **Tests** | Isolated `netns` privileged E2E suite (`e2e` tag) and 200k-rule scale suite (`scale` tag) | `test/` |
| **Docs** | Architecture, eBPF, protocol, daemon, CLI, and build/test specifications | `docs/` |

## Directory Structure

```text
ebpf-firewall/
├── api/
│   └── firewall/v1/    # gRPC .proto contract files
├── cmd/
│   ├── cli/            # CLI entrypoint (efctl)
│   └── daemon/         # Daemon entrypoint (efd)
├── internal/           # Shared internal Go packages (incl. generated pb/ and bpf/)
├── bpf/
│   └── include/        # eBPF kernel sources and minimal self-contained UAPI headers
├── test/               # Isolated netns E2E and scale tests (unit tests live beside packages)
├── docs/               # Design and specification documents
├── prototypes/         # Early standalone prototypes (not synced with main)
├── go.mod / go.sum     # Root Go module dependencies
├── Makefile            # Build, codegen, and test entrypoint (outputs to bin/)
├── AGENTS.md           # Repository-level AI Agent development guidelines
├── README.md           # Project documentation (Chinese)
└── README_EN.md        # Project documentation (English)
```

## Build and Test

> Generated bindings in `internal/pb/` and `internal/bpf/` are committed to the repository, so a pure Go environment (Go `1.26+`) can build and run unit tests directly. Run `make generate` (requires `protoc`, `clang`, `llvm-strip`) only when modifying `.proto` or `bpf/*.c`.

```bash
# 1. Run formatting, go vet, and unprivileged unit tests (-race)
make check
make test

# 2. Build static binaries bin/efd and bin/efctl (also supports make build-arm64)
make build

# 3. Run privileged E2E suite inside isolated network namespaces (Linux 5.2+ & root)
sudo env "PATH=$PATH" "GOMODCACHE=$(go env GOMODCACHE)" make test-e2e

# 4. Run 200k-rule, incremental-latency, resource, and block-log burst performance tests
sudo env "PATH=$PATH" "GOMODCACHE=$(go env GOMODCACHE)" make test-scale
```

## Quick Start

```bash
# Start daemon (defaults: UDS /run/ebpf-firewall/daemon.sock, log /var/log/ebpf-firewall/daemon.log; optional --drop-excess-vlan)
sudo ./bin/efd --log-file stdout

# Attach an interface (defaults to setup mode; add --swap-direction for host-side container veth peer view)
sudo ./bin/efctl nic attach --nic eth0

# Upsert a rule (Rule ID is unique per interface; --proto accepts common names or IANA numbers 1-255; --dport supports any)
sudo ./bin/efctl rule set --nic eth0 --id 1 --list black --dir ingress --cidr 10.0.0.0/24 --proto tcp --dport 80-443
sudo ./bin/efctl rule set --nic eth0 --id 2 --list black --dir ingress --cidr 10.0.0.0/24 --proto gre

# Switch to blacklist mode (compiles staged rules into kernel eBPF Maps atomically)
sudo ./bin/efctl nic mode --nic eth0 --mode blacklist

# Inspect status, raw control-plane rules, compiled kernel Map view, and normalized conntrack entries
sudo ./bin/efctl status
sudo ./bin/efctl rule list --nic eth0
sudo ./bin/efctl debug kernel-rules --nic eth0
sudo ./bin/efctl debug conntrack --nic eth0 --limit 100

# Watch real-time test-mode block logs
sudo ./bin/efctl log watch --nic eth0
```

## Documentation

- [Overall Architecture](./docs/总体架构设计.md)
- [eBPF Program Design](./docs/eBPF程序设计.md)
- [Communication Protocol](./docs/通信协议设计.md)
- [Daemon Design](./docs/守护进程设计.md)
- [CLI Design](./docs/CLI设计.md)
- [Build & Test Specification (中文)](./docs/构建与测试规范.md)
- [Performance Comparison Report (中文)](./docs/性能对比测试报告.md)
- [Current Capabilities & Roadmap (中文)](./docs/当前能力边界与后续计划.md)

## License

- Userspace Go code and documentation are licensed under the [Apache License 2.0](./LICENSE).
- Kernel-space eBPF programs under `bpf/` and bundled minimal Linux UAPI headers under `bpf/include/` are licensed under **GPL-2.0** (see SPDX headers and `SEC("license") = "GPL"`).

## Current Status

Core architecture and all five components are implemented and verified on `x86_64` (Linux `7.3.0`): static `CGO_ENABLED=0` builds, full `-race` unit tests, and isolated `netns` end-to-end validation (13/13 tests passing, including `swap_direction`, `--drop-excess-vlan`, and all-IPv4-protocol coverage). Static cross-compilation for `linux/arm64` (`make build-arm64`) is verified, while ARM64 hardware execution remains untested. The newly added `efctl debug conntrack` command has passed unit tests and build checks, pending live verification against a restarted `efd`.

`make test-scale` now covers simple and mixed 200k-rule workloads, full listing, incremental latency, daemon userspace RSS, and block-log bursts, emitting uniform `PERF_METRIC` output. Privileged tests count as passed only after an actual run; compilation alone is not a performance result.

## Contact

For questions, feedback, or collaboration, feel free to reach out: [liukangtao.dev@foxmail.com](mailto:liukangtao.dev@foxmail.com).
