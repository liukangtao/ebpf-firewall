package bpf

import (
	"fmt"
	"time"

	"github.com/cilium/ebpf"
)

// 默认 Map 容量与 .rodata 连接超时基线。
const (
	DefaultNicMapSize   uint32 = 256
	DefaultCTMapSize    uint32 = 524288
	DefaultCT6MapSize   uint32 = 262144
	DefaultAddrMapSize  uint32 = 1048576
	DefaultAddr6MapSize uint32 = 1048576
	DefaultRuleMapSize  uint32 = 4194304

	DefaultTCPTimeout      = 1800 * time.Second
	DefaultTCPCloseTimeout = 10 * time.Second
	DefaultUDPTimeout      = 60 * time.Second
	DefaultICMPTimeout     = 15 * time.Second
)

// Options 定义加载共享 eBPF 对象时可覆写的 Map 容量上限与连接超时常量。
// 未设置的零值字段自动沿用设计基线默认值。
type Options struct {
	NicMapSize   uint32
	CTMapSize    uint32
	CT6MapSize   uint32
	AddrMapSize  uint32
	Addr6MapSize uint32
	RuleMapSize  uint32

	TCPTimeout      time.Duration
	TCPCloseTimeout time.Duration
	UDPTimeout      time.Duration
	ICMPTimeout     time.Duration

	// DropExcessVlan 控制剥离 2 层 VLAN 后仍为 VLAN 标签（3 层及以上）时的动作：false=放行，true=按畸形包处理。
	DropExcessVlan bool
	// EnableWlHitCount 控制是否启用白名单命中二次查表补记 hit_count：false=关闭（默认，消除二次 LPM 查找），true=开启（调试/测试用）。
	EnableWlHitCount bool
}

// Objects 封装已加载到内核的共享 eBPF 程序与 7 张 BPF Map（6 张核心数据 Map + 1 张 Perf 事件表）。
type Objects struct {
	inner firewallObjects

	IngressProg    *ebpf.Program
	EgressProg     *ebpf.Program
	NicStateMap    *ebpf.Map
	ConntrackMap   *ebpf.Map
	Conntrack6Map  *ebpf.Map
	AddrIdMap      *ebpf.Map
	Addr6IdMap     *ebpf.Map
	RuleLpmMap     *ebpf.Map
	BlockLogEvents *ebpf.Map
}

// Close 释放所有已加载的内核 eBPF 程序与 Map 句柄。
func (o *Objects) Close() error {
	if o == nil {
		return nil
	}
	return o.inner.Close()
}

// Load 解析内嵌 eBPF 字节码、应用容量与超时覆写后加载至内核。
func Load(opts Options) (*Objects, error) {
	spec, err := loadFirewall()
	if err != nil {
		return nil, fmt.Errorf("load embedded eBPF spec: %w", err)
	}

	if err := applyOptions(spec, opts); err != nil {
		return nil, err
	}

	var objs Objects
	if err := spec.LoadAndAssign(&objs.inner, nil); err != nil {
		return nil, fmt.Errorf("load eBPF objects into kernel: %w", err)
	}

	objs.IngressProg = objs.inner.TcFwIngress
	objs.EgressProg = objs.inner.TcFwEgress
	objs.NicStateMap = objs.inner.NicStateMap
	objs.ConntrackMap = objs.inner.ConntrackMap
	objs.Conntrack6Map = objs.inner.Conntrack6Map
	objs.AddrIdMap = objs.inner.AddrIdMap
	objs.Addr6IdMap = objs.inner.Addr6IdMap
	objs.RuleLpmMap = objs.inner.RuleLpmMap
	objs.BlockLogEvents = objs.inner.BlockLogEvents
	return &objs, nil
}

func applyOptions(spec *ebpf.CollectionSpec, opts Options) error {
	var specs firewallSpecs
	if err := spec.Assign(&specs); err != nil {
		return fmt.Errorf("assign eBPF collection specs: %w", err)
	}

	if opts.NicMapSize > 0 {
		specs.NicStateMap.MaxEntries = opts.NicMapSize
	}
	if opts.CTMapSize > 0 {
		specs.ConntrackMap.MaxEntries = opts.CTMapSize
	}
	if opts.CT6MapSize > 0 {
		specs.Conntrack6Map.MaxEntries = opts.CT6MapSize
	}
	if opts.AddrMapSize > 0 {
		specs.AddrIdMap.MaxEntries = opts.AddrMapSize
	}
	if opts.Addr6MapSize > 0 {
		specs.Addr6IdMap.MaxEntries = opts.Addr6MapSize
	}
	if opts.RuleMapSize > 0 {
		specs.RuleLpmMap.MaxEntries = opts.RuleMapSize
	}

	timeouts := []struct {
		name string
		v    *ebpf.VariableSpec
		d    time.Duration
	}{
		{firewallVarCfgTcpTimeoutNs, specs.CfgTcpTimeoutNs, opts.TCPTimeout},
		{firewallVarCfgTcpCloseTimeoutNs, specs.CfgTcpCloseTimeoutNs, opts.TCPCloseTimeout},
		{firewallVarCfgUdpTimeoutNs, specs.CfgUdpTimeoutNs, opts.UDPTimeout},
		{firewallVarCfgIcmpTimeoutNs, specs.CfgIcmpTimeoutNs, opts.ICMPTimeout},
	}
	for _, t := range timeouts {
		if t.d <= 0 {
			continue
		}
		if err := t.v.Set(uint64(t.d.Nanoseconds())); err != nil {
			return fmt.Errorf("set rodata %s: %w", t.name, err)
		}
	}
	dropExcess := uint32(0)
	if opts.DropExcessVlan {
		dropExcess = 1
	}
	if err := specs.CfgDropExcessVlan.Set(dropExcess); err != nil {
		return fmt.Errorf("set rodata %s: %w", firewallVarCfgDropExcessVlan, err)
	}
	enableWlHitCount := uint32(0)
	if opts.EnableWlHitCount {
		enableWlHitCount = 1
	}
	if err := specs.CfgEnableWlHitCount.Set(enableWlHitCount); err != nil {
		return fmt.Errorf("set rodata %s: %w", firewallVarCfgEnableWlHitCount, err)
	}
	return nil
}
