package bpf

import (
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
)

func TestEmbeddedSpecAndStructLayouts(t *testing.T) {
	spec, err := loadFirewall()
	if err != nil {
		t.Fatalf("loadFirewall failed: %v", err)
	}

	var specs firewallSpecs
	if err := spec.Assign(&specs); err != nil {
		t.Fatalf("spec.Assign failed: %v", err)
	}

	if specs.TcFwIngress == nil || specs.TcFwEgress == nil {
		t.Fatal("missing ingress or egress program spec")
	}

	wantMaps := []struct {
		name    string
		m       *ebpf.MapSpec
		typ     ebpf.MapType
		keySize uint32
		valSize uint32
		maxEnt  uint32
	}{
		{"nic_state_map", specs.NicStateMap, ebpf.Hash, 4, 24, DefaultNicMapSize},
		{"conntrack_map", specs.ConntrackMap, ebpf.LRUHash, 20, 16, DefaultCTMapSize},
		{"conntrack6_map", specs.Conntrack6Map, ebpf.LRUHash, 44, 16, DefaultCT6MapSize},
		{"addr_id_map", specs.AddrIdMap, ebpf.Hash, 8, 4, DefaultAddrMapSize},
		{"addr6_id_map", specs.Addr6IdMap, ebpf.Hash, 20, 4, DefaultAddr6MapSize},
		{"rule_lpm_map", specs.RuleLpmMap, ebpf.LPMTrie, 16, 8, DefaultRuleMapSize},
		{"block_log_events", specs.BlockLogEvents, ebpf.PerfEventArray, 4, 4, 0},
	}
	for _, wm := range wantMaps {
		if wm.m == nil {
			t.Fatalf("missing map spec %s", wm.name)
		}
		if wm.m.Type != wm.typ {
			t.Fatalf("map %s type = %v, want %v", wm.name, wm.m.Type, wm.typ)
		}
		if wm.m.KeySize != wm.keySize || wm.m.ValueSize != wm.valSize {
			t.Fatalf("map %s key/val size = (%d,%d), want (%d,%d)",
				wm.name, wm.m.KeySize, wm.m.ValueSize, wm.keySize, wm.valSize)
		}
		if wm.maxEnt > 0 && wm.m.MaxEntries != wm.maxEnt {
			t.Fatalf("map %s MaxEntries = %d, want %d", wm.name, wm.m.MaxEntries, wm.maxEnt)
		}
	}

	if unsafe.Sizeof(NicStateVal{}) != 24 {
		t.Fatalf("NicStateVal size = %d, want 24", unsafe.Sizeof(NicStateVal{}))
	}
	if unsafe.Sizeof(ConntrackKey{}) != 20 {
		t.Fatalf("ConntrackKey size = %d, want 20", unsafe.Sizeof(ConntrackKey{}))
	}
	if unsafe.Sizeof(Conntrack6Key{}) != 44 {
		t.Fatalf("Conntrack6Key size = %d, want 44", unsafe.Sizeof(Conntrack6Key{}))
	}
	if unsafe.Sizeof(ConntrackVal{}) != 16 {
		t.Fatalf("ConntrackVal size = %d, want 16", unsafe.Sizeof(ConntrackVal{}))
	}
	if unsafe.Sizeof(AddrIdKey{}) != 8 {
		t.Fatalf("AddrIdKey size = %d, want 8", unsafe.Sizeof(AddrIdKey{}))
	}
	if unsafe.Sizeof(Addr6IdKey{}) != 20 {
		t.Fatalf("Addr6IdKey size = %d, want 20", unsafe.Sizeof(Addr6IdKey{}))
	}
	if unsafe.Sizeof(RuleLpmKey{}) != 16 {
		t.Fatalf("RuleLpmKey size = %d, want 16", unsafe.Sizeof(RuleLpmKey{}))
	}
	if unsafe.Sizeof(RuleLpmVal{}) != 8 {
		t.Fatalf("RuleLpmVal size = %d, want 8", unsafe.Sizeof(RuleLpmVal{}))
	}
	if unsafe.Sizeof(BlockLogEvent{}) != 56 {
		t.Fatalf("BlockLogEvent size = %d, want 56", unsafe.Sizeof(BlockLogEvent{}))
	}

	// 验证 BlockLogEvent 字段精确偏移与 C struct block_log_event (56B) 一致。
	var ev BlockLogEvent
	if unsafe.Offsetof(ev.TimestampNs) != 0 ||
		unsafe.Offsetof(ev.Ifindex) != 8 ||
		unsafe.Offsetof(ev.SrcPort) != 12 ||
		unsafe.Offsetof(ev.DstPort) != 14 ||
		unsafe.Offsetof(ev.SrcIP) != 16 ||
		unsafe.Offsetof(ev.DstIP) != 32 ||
		unsafe.Offsetof(ev.Proto) != 48 ||
		unsafe.Offsetof(ev.Direction) != 49 ||
		unsafe.Offsetof(ev.Mode) != 50 ||
		unsafe.Offsetof(ev.Reason) != 51 ||
		unsafe.Offsetof(ev.Family) != 52 ||
		unsafe.Offsetof(ev.Pad) != 53 {
		t.Fatal("BlockLogEvent field offsets mismatch C struct block_log_event")
	}

	var defaultWlHit uint32
	if err := specs.CfgEnableWlHitCount.Get(&defaultWlHit); err != nil {
		t.Fatalf("read default CfgEnableWlHitCount failed: %v", err)
	}
	if defaultWlHit != 0 {
		t.Fatalf("default CfgEnableWlHitCount = %d, want 0", defaultWlHit)
	}

	// 验证 Options 覆写逻辑正确修改 CollectionSpec 参数。
	if err := applyOptions(spec, Options{
		NicMapSize:       64,
		CTMapSize:        1024,
		CT6MapSize:       512,
		AddrMapSize:      2048,
		Addr6MapSize:     4096,
		RuleMapSize:      8192,
		TCPTimeout:       120 * time.Second,
		DropExcessVlan:   true,
		EnableWlHitCount: true,
	}); err != nil {
		t.Fatalf("applyOptions failed: %v", err)
	}
	if err := spec.Assign(&specs); err != nil {
		t.Fatalf("spec.Assign after applyOptions failed: %v", err)
	}
	if specs.NicStateMap.MaxEntries != 64 || specs.ConntrackMap.MaxEntries != 1024 ||
		specs.Conntrack6Map.MaxEntries != 512 || specs.AddrIdMap.MaxEntries != 2048 ||
		specs.Addr6IdMap.MaxEntries != 4096 || specs.RuleLpmMap.MaxEntries != 8192 {
		t.Fatal("map max_entries overrides did not take effect")
	}
	var tcpNs uint64
	if err := specs.CfgTcpTimeoutNs.Get(&tcpNs); err != nil {
		t.Fatalf("read overridden rodata failed: %v", err)
	}
	if tcpNs != uint64((120 * time.Second).Nanoseconds()) {
		t.Fatalf("CfgTcpTimeoutNs = %d, want %d", tcpNs, (120 * time.Second).Nanoseconds())
	}
	var dropExcess uint32
	if err := specs.CfgDropExcessVlan.Get(&dropExcess); err != nil {
		t.Fatalf("read CfgDropExcessVlan failed: %v", err)
	}
	if dropExcess != 1 {
		t.Fatalf("CfgDropExcessVlan = %d, want 1", dropExcess)
	}
	var wlHitCount uint32
	if err := specs.CfgEnableWlHitCount.Get(&wlHitCount); err != nil {
		t.Fatalf("read CfgEnableWlHitCount failed: %v", err)
	}
	if wlHitCount != 1 {
		t.Fatalf("CfgEnableWlHitCount = %d, want 1", wlHitCount)
	}
}
