# Prototypes（早期原型验证归档）

本目录存放项目正式编码前用于技术预研的**独立验证原型**，各自使用独立 `go.mod`，不引用主项目代码，也不纳入根 `Makefile` 与 CI 构建范围。

> [!NOTE]
> 这些原型**不会随主分支演进同步更新**（例如 IPv4 全协议、`swap_direction`、`--drop-excess-vlan`、`debug conntrack` 等后续特性仅存在于主实现中）。如需查看或接入正式防火墙能力，请返回根目录使用 `efd`、`efctl` 与 `api/firewall/v1/firewall.proto`。

| 目录 | 验证目标 |
| :--- | :--- |
| [tc-ifindex](./tc-ifindex/) | 隔离 `netns` 下验证 TC `clsact` 入/出挂载点获取 `skb->ifindex` |
| [firewall-proto](./firewall-proto/) | 早期验证 5 张 BPF Map 字节布局、32 轮掩码查表与内核 Verifier 通过性 |
