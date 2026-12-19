# 全链路 eBPF 数据面原型与 Verifier 验证

本示例完整验证 [eBPF程序设计.md](../../docs/eBPF程序设计.md) 锁定的核心数据面设计：
- 5 张 BPF Map 精确字节布局与默认容量（含 `.rodata` 超时常量）；
- 32 轮 `__noinline` 子函数 + `#pragma unroll` 掩码位图查表能否通过内核 Verifier 校验；
- 隔离双网络命名空间中实测：白名单端口前缀匹配 + 连接表回程放行、短掩码黑名单覆盖且不误记白名单数、白名单兜底丢包、黑名单测试模式 Perf 日志捕获、TCP `FIN` 触发连接短超时标志。

## 构建与运行

```bash
cd prototypes/firewall-proto
go generate ./...
go build -o firewall-proto .
sudo ./firewall-proto
```
