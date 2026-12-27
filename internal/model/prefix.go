package model

import (
	"fmt"
	"math/bits"
)

// CIDRPrefix 表示经过 /0 拆分后可写入 addr_id_map 或 addr6_id_map 的标准网段键。
type CIDRPrefix struct {
	Family  IpFamily // 零值按 FamilyIPv4 处理
	HostIP  uint32   // IPv4 主机序截断后 IP（用于可读与用户态哈希）
	NetIP   uint32   // IPv4 网络字节序截断后 IP（直接用于 bpf.AddrIdKey.Ip）
	NetIP6  [16]byte // IPv6 网络字节序截断后 IP（直接用于 bpf.Addr6IdKey.Ip）
	MaskLen uint8    // IPv4: 1 ~ 32，IPv6: 1 ~ 128
}

// PortPrefix 表示可写入 rule_lpm_map 尾部的 16 位二进制端口前缀。
type PortPrefix struct {
	Port    uint16 // 主机序基址端口
	NetPort uint16 // 网络字节序（直接用于 bpf.RuleLpmKey.DstPort）
	MaskLen uint8  // 0 ~ 16
}

// CompiledKey 表示与内核 rule_lpm_map 一一对应的去重引用计数逻辑键（不含 AddrID，由引擎按 CIDR 分配后填充）。
type CompiledKey struct {
	Ifindex     uint32
	ListType    ListType
	Direction   Direction
	Protocol    Protocol
	AnyProtocol bool
	CIDR        CIDRPrefix
	Port        PortPrefix
}

// SplitCIDR 将 0~32 掩码网段预编译为 /1~/32 条目；0.0.0.0/0 统一拆为 0.0.0.0/1 与 128.0.0.0/1。
func SplitCIDR(hostIP uint32, prefixLen uint8) ([]CIDRPrefix, error) {
	if prefixLen > 32 {
		return nil, fmt.Errorf("prefixlen %d out of [0, 32]", prefixLen)
	}
	if prefixLen == 0 {
		return []CIDRPrefix{
			{Family: FamilyIPv4, HostIP: 0x00000000, NetIP: HostU32ToNetU32(0x00000000), MaskLen: 1},
			{Family: FamilyIPv4, HostIP: 0x80000000, NetIP: HostU32ToNetU32(0x80000000), MaskLen: 1},
		}, nil
	}
	masked := MaskIPv4HostU32(hostIP, prefixLen)
	return []CIDRPrefix{
		{Family: FamilyIPv4, HostIP: masked, NetIP: HostU32ToNetU32(masked), MaskLen: prefixLen},
	}, nil
}

// SplitCIDR6 将 0~128 掩码 IPv6 网段预编译为 /1~/128 条目；::/0 统一拆为 ::/1 与 8000::/1。
func SplitCIDR6(ip6 [16]byte, prefixLen uint8) ([]CIDRPrefix, error) {
	if prefixLen > 128 {
		return nil, fmt.Errorf("ipv6 prefixlen %d out of [0, 128]", prefixLen)
	}
	if prefixLen == 0 {
		var hi [16]byte
		hi[0] = 0x80
		return []CIDRPrefix{
			{Family: FamilyIPv6, NetIP6: [16]byte{}, MaskLen: 1},
			{Family: FamilyIPv6, NetIP6: hi, MaskLen: 1},
		}, nil
	}
	return []CIDRPrefix{
		{Family: FamilyIPv6, NetIP6: MaskIPv6(ip6, prefixLen), MaskLen: prefixLen},
	}, nil
}

// SplitPortRange 将闭区间 [start, end] 拆分为最少的对齐 16 位二进制前缀。
func SplitPortRange(start, end uint16) ([]PortPrefix, error) {
	if start > end {
		return nil, fmt.Errorf("port range start (%d) > end (%d)", start, end)
	}
	if start == 0 && end == 65535 {
		return []PortPrefix{{Port: 0, NetPort: 0, MaskLen: 0}}, nil
	}

	var out []PortPrefix
	cur := uint32(start)
	hi := uint32(end)

	for cur <= hi {
		maxPow := 16
		if cur > 0 {
			maxPow = bits.TrailingZeros32(cur)
		}
		// 在对齐块大小允许范围内，选取不超过剩余区间上界的最大 2^k 块。
		for maxPow > 0 {
			blockSize := uint32(1) << maxPow
			if cur+blockSize-1 <= hi {
				break
			}
			maxPow--
		}

		p := uint16(cur)
		maskLen := uint8(16 - maxPow)
		out = append(out, PortPrefix{
			Port:    p,
			NetPort: Htons(p),
			MaskLen: maskLen,
		})
		cur += uint32(1) << maxPow
	}
	return out, nil
}

// ExpandRule 将单条原始规则预编译为展开后的内核逻辑前缀键集合（用于统计引用计数与增量差量）。
func ExpandRule(r Rule) ([]CompiledKey, error) {
	norm, err := r.NormalizeAndValidate()
	if err != nil {
		return nil, err
	}

	var cidrs []CIDRPrefix
	if norm.Family == FamilyIPv6 {
		cidrs, err = SplitCIDR6(norm.PeerIPv6, norm.PrefixLen)
	} else {
		cidrs, err = SplitCIDR(norm.PeerIP, norm.PrefixLen)
	}
	if err != nil {
		return nil, err
	}

	var ports []PortPrefix
	if norm.AnyProtocol || (!norm.Protocol.HasPorts() && !norm.Protocol.HasICMPTypeCode()) {
		ports = []PortPrefix{{Port: 0, NetPort: 0, MaskLen: 0}}
	} else if norm.Protocol.HasICMPTypeCode() {
		switch {
		case !norm.HasICMPType:
			ports = []PortPrefix{{Port: 0, NetPort: 0, MaskLen: 0}}
		case !norm.HasICMPCode:
			p := uint16(norm.ICMPType) << 8
			ports = []PortPrefix{{Port: p, NetPort: Htons(p), MaskLen: 8}}
		default:
			p := (uint16(norm.ICMPType) << 8) | uint16(norm.ICMPCode)
			ports = []PortPrefix{{Port: p, NetPort: Htons(p), MaskLen: 16}}
		}
	} else {
		ports, err = SplitPortRange(norm.DstPortStart, norm.DstPortEnd)
		if err != nil {
			return nil, err
		}
	}

	keys := make([]CompiledKey, 0, len(cidrs)*len(ports))
	for _, c := range cidrs {
		for _, p := range ports {
			keys = append(keys, CompiledKey{
				Ifindex:     norm.Ifindex,
				ListType:    norm.ListType,
				Direction:   norm.Direction,
				Protocol:    norm.Protocol,
				AnyProtocol: norm.AnyProtocol,
				CIDR:        c,
				Port:        p,
			})
		}
	}
	return keys, nil
}
