# TC 挂载点 Ingress / Egress 获取 `ifindex` 验证

本示例在**完全隔离的两个匿名网络命名空间**（`nsA` 与 `nsB` + `veth-a` / `veth-b`）中执行，不会修改宿主机任何物理/默认网卡配置，并在退出时自动清理所有资源。

## 构建与运行

```bash
cd prototypes/tc-ifindex
go generate ./...
go build -o tc-ifindex .
sudo ./tc-ifindex
```
