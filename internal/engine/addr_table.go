package engine

import (
	"fmt"

	"ebpf-firewall/internal/bpf"
	"ebpf-firewall/internal/model"
)

type addrKey struct {
	family  model.IpFamily
	netIP   uint32
	netIP6  [16]byte
	maskLen uint8
}

func cidrAddrKey(c model.CIDRPrefix) addrKey {
	fam := c.Family
	if fam == 0 {
		fam = model.FamilyIPv4
	}
	if fam == model.FamilyIPv6 {
		return addrKey{family: model.FamilyIPv6, netIP6: c.NetIP6, maskLen: c.MaskLen}
	}
	return addrKey{family: model.FamilyIPv4, netIP: c.NetIP, maskLen: c.MaskLen}
}

type addrEntry struct {
	id       uint32
	refCount uint64
}

type addrTable struct {
	byKey   map[addrKey]addrEntry
	usedID  map[uint32]struct{}
	nextID  uint32
	v4Count uint64
	v6Count uint64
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

func (t *addrTable) countByFamily(fam model.IpFamily) uint64 {
	if fam == model.FamilyIPv6 {
		return t.v6Count
	}
	return t.v4Count
}

func (t *addrTable) incFamily(fam model.IpFamily) {
	if fam == model.FamilyIPv6 {
		t.v6Count++
	} else {
		t.v4Count++
	}
}

func (t *addrTable) decFamily(fam model.IpFamily) {
	if fam == model.FamilyIPv6 {
		if t.v6Count > 0 {
			t.v6Count--
		}
	} else {
		if t.v4Count > 0 {
			t.v4Count--
		}
	}
}

func toBPFAddrKey(k addrKey) bpf.AddrIdKey {
	return bpf.AddrIdKey{
		Ip:      k.netIP,
		Masklen: k.maskLen,
	}
}

func toBPFAddr6Key(k addrKey) bpf.Addr6IdKey {
	return bpf.Addr6IdKey{
		Ip:      k.netIP6,
		Masklen: k.maskLen,
	}
}

func putAddrID(store MapStore, k addrKey, id uint32) error {
	if k.family == model.FamilyIPv6 {
		return store.PutAddr6ID(toBPFAddr6Key(k), id)
	}
	return store.PutAddrID(toBPFAddrKey(k), id)
}

func delAddrID(store MapStore, k addrKey) error {
	if k.family == model.FamilyIPv6 {
		return store.DelAddr6ID(toBPFAddr6Key(k))
	}
	return store.DelAddrID(toBPFAddrKey(k))
}

func addrMapName(k addrKey) string {
	if k.family == model.FamilyIPv6 {
		return "addr6_id_map"
	}
	return "addr_id_map"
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
	var proto uint8
	if ck.AnyProtocol {
		proto = bpf.ProtoAnyRule
	} else {
		proto, err = ck.Protocol.ToBPF()
		if err != nil {
			return bpf.RuleLpmKey{}, err
		}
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

func anyProtocolFlagFor(ck model.CompiledKey) uint8 {
	if !ck.AnyProtocol {
		return 0
	}
	if ck.CIDR.Family == model.FamilyIPv6 {
		if ck.ListType == model.ListWhitelist {
			return bpf.NicFlagAnyV6White
		}
		return bpf.NicFlagAnyV6Black
	}
	if ck.ListType == model.ListWhitelist {
		return bpf.NicFlagAnyV4White
	}
	return bpf.NicFlagAnyV4Black
}

func compileRulesMap(raw map[uint64]model.Rule) (
	map[model.CompiledKey]uint64,
	[33]uint64,
	uint32,
	[129]uint64,
	[4]uint32,
	uint8,
	error,
) {
	refs := make(map[model.CompiledKey]uint64)
	var maskCounts [33]uint64
	var bitmap uint32
	var mask6Counts [129]uint64
	var bitmap6 [4]uint32
	var flags uint8

	for _, r := range raw {
		expanded, err := model.ExpandRule(r)
		if err != nil {
			return nil, maskCounts, 0, mask6Counts, bitmap6, 0, err
		}
		for _, ck := range expanded {
			refs[ck]++
			if refs[ck] == 1 {
				flags |= anyProtocolFlagFor(ck)
				ml := ck.CIDR.MaskLen
				if ck.CIDR.Family == model.FamilyIPv6 {
					mask6Counts[ml]++
					bitmap6[(ml-1)/32] |= uint32(1) << ((ml - 1) % 32)
				} else {
					maskCounts[ml]++
					bitmap |= uint32(1) << (ml - 1)
				}
			}
		}
	}
	return refs, maskCounts, bitmap, mask6Counts, bitmap6, flags, nil
}
