package engine

import (
	"fmt"

	"ebpf-firewall/internal/bpf"
	"ebpf-firewall/internal/model"
)

type addrKey struct {
	netIP   uint32
	maskLen uint8
}

type addrEntry struct {
	id       uint32
	refCount uint64
}

type addrTable struct {
	byKey  map[addrKey]addrEntry
	usedID map[uint32]struct{}
	nextID uint32
}

func newAddrTable() *addrTable {
	return &addrTable{
		byKey:  make(map[addrKey]addrEntry),
		usedID: make(map[uint32]struct{}),
		nextID: 1,
	}
}

func (t *addrTable) allocID() (uint32, error) {
	if uint64(len(t.usedID)) >= 0xFFFFFFFE {
		return 0, fmt.Errorf("%w: global addr_id space exhausted", ErrResourceExhausted)
	}
	for {
		id := t.nextID
		t.nextID++
		if t.nextID == 0 {
			t.nextID = 1
		}
		if id == 0 {
			continue
		}
		if _, exists := t.usedID[id]; !exists {
			return id, nil
		}
	}
}

func (t *addrTable) lookupID(k addrKey) (uint32, bool) {
	ent, ok := t.byKey[k]
	return ent.id, ok
}

func toBPFAddrKey(k addrKey) bpf.AddrIdKey {
	return bpf.AddrIdKey{
		Ip:      k.netIP,
		Masklen: k.maskLen,
	}
}

func toBPFRuleKey(ck model.CompiledKey, addrID uint32) (bpf.RuleLpmKey, error) {
	dir, err := ck.Direction.ToBPF()
	if err != nil {
		return bpf.RuleLpmKey{}, err
	}
	lt, err := ck.ListType.ToBPF()
	if err != nil {
		return bpf.RuleLpmKey{}, err
	}
	proto, err := ck.Protocol.ToBPF()
	if err != nil {
		return bpf.RuleLpmKey{}, err
	}
	return bpf.RuleLpmKey{
		Prefixlen: bpf.RulePrefixHeadBits + uint32(ck.Port.MaskLen),
		Ifindex:   ck.Ifindex,
		AddrId:    addrID,
		Proto:     proto,
		Meta:      (dir & 1) | ((lt & 1) << 1),
		DstPort:   ck.Port.NetPort,
	}, nil
}

func compileRulesMap(raw map[uint64]model.Rule) (map[model.CompiledKey]uint64, [33]uint64, uint32, error) {
	refs := make(map[model.CompiledKey]uint64)
	var maskCounts [33]uint64
	var bitmap uint32

	for _, r := range raw {
		expanded, err := model.ExpandRule(r)
		if err != nil {
			return nil, maskCounts, 0, err
		}
		for _, ck := range expanded {
			refs[ck]++
			if refs[ck] == 1 {
				ml := ck.CIDR.MaskLen
				maskCounts[ml]++
				bitmap |= uint32(1) << (ml - 1)
			}
		}
	}
	return refs, maskCounts, bitmap, nil
}
