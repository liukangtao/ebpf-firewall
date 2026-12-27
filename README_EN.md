[中文](./README.md) | **English**

# ebpf-firewall

A high-performance Linux firewall built with eBPF (TC `clsact`) and Go, following a clean separation between **CLI (`efctl`)**, **Daemon (`efd`)**, and **eBPF kernel-space programs**. It supports 100k-scale per-NIC **IPv4/IPv6 dual-stack** blacklist/whitelist rules across all IANA protocols (`1~255`, passing raw numbers in Proto with client-side name translation; `ICMP(1)`/`ICMPv6(58)` support optional `Type/Code` matching and bypass conntrack to avoid cross-type leakage, while NDP `133~137` enforce `Hop Limit == 255` with no auto-allow shortcut), five operation modes (including setup staging and non-dropping `56B` dual-stack test logging), up to 2 VLAN layers (configurable `--drop-excess-vlan`), fast/slow-path IPv6 extension-header parsing (up to 6 layers), separate IPv4/IPv6 stateful conntrack maps, and safe `clsact` attachment/cleanup (with `--swap-direction` for peer-view container `veth` attachment).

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

# Upsert a rule (Rule ID is unique per interface across v4/v6; --cidr auto-detects dual-stack, converting single or >=/96 ::ffff: mapped prefixes to IPv4 and keeping </96 as IPv6; --proto accepts any, common names, or IANA numbers 1-255; --proto any cannot be combined with --dport/--icmp-type/--icmp-code; --dport supports any)
sudo ./bin/efctl rule set --nic eth0 --id 1 --list black --dir ingress --cidr 10.0.0.0/24 --proto tcp --dport 80-443
sudo ./bin/efctl rule set --nic eth0 --id 2 --list black --dir ingress --cidr 2001:db8::/32 --proto tcp --dport 443
sudo ./bin/efctl rule set --nic eth0 --id 3 --list black --dir ingress --cidr 10.0.0.0/24 --proto gre
sudo ./bin/efctl rule set --nic eth0 --id 7 --list black --dir ingress --cidr 192.0.2.0/24 --proto any
# Note: whitelist mode does NOT auto-allow ICMPv6(58); use --icmp-type to allow NDP (133~136) and PTB (2) precisely (NDP 133~137 enforce Hop Limit == 255):
# sudo ./bin/efctl rule set --nic eth0 --id 4 --list white --dir ingress --cidr ::/0 --proto icmpv6 --icmp-type 135
# sudo ./bin/efctl rule set --nic eth0 --id 5 --list white --dir ingress --cidr ::/0 --proto icmpv6 --icmp-type 136
# sudo ./bin/efctl rule set --nic eth0 --id 6 --list white --dir ingress --cidr ::/0 --proto icmpv6 --icmp-type 2

# Switch to blacklist mode (compiles staged rules into kernel eBPF Maps atomically)
sudo ./bin/efctl nic mode --nic eth0 --mode blacklist

# Inspect status, raw control-plane rules, compiled kernel Map view, and normalized dual-stack conntrack entries
# Note: omitting --family scans IPv4 first and only scans IPv6 if under --limit (default 100); pass --family v6 to inspect IPv6 directly
sudo ./bin/efctl status
sudo ./bin/efctl rule list --nic eth0
sudo ./bin/efctl debug kernel-rules --nic eth0
sudo ./bin/efctl debug conntrack --nic eth0 --family v6 --limit 100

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

Core architecture, **IPv4/IPv6 dual-stack support**, and **protocol wildcard (`any`)** are implemented and verified on `x86_64` (Linux `7.3.0`): static `CGO_ENABLED=0` builds, full `-race` unit tests, isolated-container kernel E2E validation, and dual-stack 200k-rule scale tests. **The 2026-12-25 run passed all 7 `scale` tests (`7/7`, `75.118s`, see [Performance Report](./docs/性能对比测试报告.md)); the 2026-12-27 run passed all 17 non-`go build` kernel E2E tests**:

- **200k-rule benchmarks (`Linux 7.3.0`, 2026-12-25 report)**: IPv6 (in-process isolated `veth`, `IFA_F_NODAD`) simple `/128` full sync `1,256.5 ms`, `ListRules` `90.5 ms`, 1k incremental upsert/delete `169.7 ms`, mixed-workload sync `885.1 ms` (IPv4 daemon simple sync `1,258.8 ms`, listing `84.5 ms`, mixed `855.6 ms`, RSS HWM `190.4 MiB`, `56B` 20k block-log burst `81.6~82.2 ms`).
- **Sustained IPv6 throughput (2026-12-25, three temporary netns + two veth pairs, zero loss)**: no firewall `1.928 Mpps`; setup mode `1.798 Mpps` (93.3%); new flows with 1024 port rules `1.541 Mpps` (79.9%); established flows `1.723 Mpps` (89.4%); new flows with 100k unrelated rules `1.470 Mpps` (76.2%); 1/6 extension headers `1.441/1.331 Mpps`; ICMPv6 Type/Code `1.671 Mpps`.
- **Conntrack preallocation (`vmalloc`)**: `conntrack_map` (default `524,288`) uses ~**`52.001 MiB`** and `conntrack6_map` (default `262,144`) uses ~**`32.001 MiB`**, totaling **`84.002 MiB`** by default (tunable via `--ct-map-size` / `--ct6-map-size`).
- **Known policy & unverified boundaries**: **Protocol wildcard (`--proto any` / `any_protocol=true`)** is supported (reusing 1 spare byte of `nic_state_val` for 4 per-family/per-list flags and internal `proto=0` keys in `rule_lpm_map`, while malformed IPv4 `protocol=0` packets are rejected; **zero extra lookups when no wildcard rule is configured** — once enabled for a family/list, misses after an address hit do 1 extra `rule_lpm_map` lookup, measured via `BPF_PROG_TEST_RUN` as IPv4 `+19.6 ns/pkt` and IPv6 `+30.4 ns/pkt`; on 2026-12-27 an isolated privileged Linux `7.3.0` container passed all **17** non-`go build` kernel E2E tests (including `TestAnyProtocolDataPlaneE2E` `2.94s` covering dual-stack black/white `any`, `egress`, `0.0.0.0/0` and `::/0`, `TestAnyProtocolLookupOverheadE2E` `3.05s`, `TestIPv6WhitelistRealVethNDPAndPMTUE2E` `7.45s`, and `TestIPv6ExtHeaderRandomizedFuzzE2E` `3.15s`); the 2 CLI lifecycle E2E tests that invoke `go build` remain for `sudo make test-e2e`). `ICMP(1)`/`ICMPv6(58)` support `Type/Code` matching (reusing the 16-bit rule-map prefix, bypassing conntrack, and enforcing `Hop Limit == 255` on NDP `133~137`); with protocol wildcard added, `firewall_bpfel.o` is `113,064 B` and pure `bpf.Load` on Linux `7.3.0` measures **`2.929s`** (down from `5.07s` to `1.44s` before protocol wildcard). IPv6 slow-path parsing covers RFC 7045 standard extension headers (`0`/`43`/`51`/`60`/`135`/`139`/`140` skipped, experimental `253`/`254` fail closed as `malformed`, while custom upper-layer protocols like `200` remain supported; `Mobility(135)` with `Payload Proto=59` evaluates as `59`); all IPv6 fragments (`44`, including atomic fragments) follow the fragment policy; static cross-compilation for `linux/arm64` (`make build-arm64`) is verified without real ARM64 hardware execution; **Linux `5.2`/`5.4` old-kernel Verifier** verification is pending; `addr6_id_map` overflow zero-residue rollback is already verified against the real kernel in `TestIPv6DataPlaneAndExtHeadersE2E`. `efctl debug conntrack --family` passes unit and build checks, and `conntrack6_map` kernel lookup is verified by E2E.

`make test-scale` now covers IPv4/IPv6 200k-rule workloads, full listing, incremental latency, daemon userspace RSS, `--ct6-map-size` preallocation memory, block-log bursts, and sustained IPv6 throughput, emitting uniform `PERF_METRIC` output. The throughput case can also be run alone with `sudo make test-ipv6-throughput`. Privileged tests count as passed only after an actual run; compilation alone is not a performance result.

## Contact

For questions, feedback, or collaboration, feel free to reach out: [liukangtao.dev@foxmail.com](mailto:liukangtao.dev@foxmail.com).
