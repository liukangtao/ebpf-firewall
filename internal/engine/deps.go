package engine

import (
	"context"

	"ebpf-firewall/internal/bpf"
)

// MapStore 抽象内核 5 张 BPF Map 读写操作，便于实机加载与故障注入单测。
type MapStore interface {
	PutNicState(ifindex uint32, val bpf.NicStateVal) error
	DelNicState(ifindex uint32) error
	IterNicStates(fn func(ifindex uint32, val bpf.NicStateVal) bool) error

	PutAddrID(key bpf.AddrIdKey, addrID uint32) error
	DelAddrID(key bpf.AddrIdKey) error
	IterAddrIDs(fn func(key bpf.AddrIdKey, addrID uint32) bool) error

	PutRule(key bpf.RuleLpmKey, val bpf.RuleLpmVal) error
	DelRule(key bpf.RuleLpmKey) error
	IterRules(fn func(key bpf.RuleLpmKey, val bpf.RuleLpmVal) bool) error

	IterConntrack(fn func(key bpf.ConntrackKey, val bpf.ConntrackVal) bool) error
	DelConntrack(key bpf.ConntrackKey) error
	CountConntrack() (uint64, error)
}

// RuleLookupStore 为可选扩展接口：在删除规则前读取当前值，便于事务回滚时保留内部 hit_count。
type RuleLookupStore interface {
	LookupRule(key bpf.RuleLpmKey) (bpf.RuleLpmVal, bool, error)
}

// TCController 抽象 Netlink TC 挂载与清理操作。
type TCController interface {
	Attach(ifindex uint32, ingressFD, egressFD int) error
	Detach(ifindex uint32) error
	LinkExists(ifindex uint32) (bool, error)
	WatchLinkDelete(ctx context.Context) (<-chan uint32, <-chan error)
}

// PerfEventSource 抽象 Perf Buffer 原始阻断日志读取流。
type PerfEventSource interface {
	ReadSample() ([]byte, error)
	Close() error
}
