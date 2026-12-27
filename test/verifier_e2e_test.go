//go:build e2e

package test

import (
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"

	"ebpf-firewall/internal/bpf"
)

func TestKernelVerifierLoadAndOverrides(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}

	start := time.Now()
	objs, err := bpf.Load(bpf.Options{
		NicMapSize:      32,
		CTMapSize:       1024,
		CT6MapSize:      512,
		AddrMapSize:     1024,
		Addr6MapSize:    1024,
		RuleMapSize:     2048,
		TCPTimeout:      900 * time.Second,
		TCPCloseTimeout: 5 * time.Second,
		UDPTimeout:      30 * time.Second,
		ICMPTimeout:     10 * time.Second,
	})
	if err != nil {
		t.Fatalf("load eBPF objects into kernel verifier: %v", err)
	}
	t.Logf("bpf.Load elapsed=%s", time.Since(start).Round(time.Millisecond))
	defer func() {
		if err := objs.Close(); err != nil {
			t.Errorf("close eBPF objects: %v", err)
		}
	}()

	if objs.IngressProg == nil || objs.EgressProg == nil {
		t.Fatal("loaded ingress or egress program is nil")
	}
	if objs.NicStateMap.MaxEntries() != 32 ||
		objs.ConntrackMap.MaxEntries() != 1024 ||
		objs.Conntrack6Map.MaxEntries() != 512 ||
		objs.AddrIdMap.MaxEntries() != 1024 ||
		objs.Addr6IdMap.MaxEntries() != 1024 ||
		objs.RuleLpmMap.MaxEntries() != 2048 {
		t.Fatal("kernel map max_entries mismatch options")
	}
}
