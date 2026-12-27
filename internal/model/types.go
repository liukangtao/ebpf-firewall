package model

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"ebpf-firewall/internal/bpf"
	firewallv1 "ebpf-firewall/internal/pb/firewall/v1"
)

// NicMode 表示网卡的五种防火墙运行模式。
type NicMode uint8

const (
	ModeSetup         NicMode = 1
	ModeBlacklistTest NicMode = 2
	ModeWhitelistTest NicMode = 3
	ModeBlacklist     NicMode = 4
	ModeWhitelist     NicMode = 5
)

// Valid 判断运行模式是否有效。
func (m NicMode) Valid() bool {
	return m >= ModeSetup && m <= ModeWhitelist
}

// String 返回 CLI 与日志可读的运行模式名称。
func (m NicMode) String() string {
	switch m {
	case ModeSetup:
		return "setup"
	case ModeBlacklistTest:
		return "blacklist-test"
	case ModeWhitelistTest:
		return "whitelist-test"
	case ModeBlacklist:
		return "blacklist"
	case ModeWhitelist:
		return "whitelist"
	default:
		return fmt.Sprintf("unknown(%d)", m)
	}
}

// ParseNicMode 解析命令行或配置中的运行模式字符串。
func ParseNicMode(s string) (NicMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "setup":
		return ModeSetup, nil
	case "blacklist-test":
		return ModeBlacklistTest, nil
	case "whitelist-test":
		return ModeWhitelistTest, nil
	case "blacklist":
		return ModeBlacklist, nil
	case "whitelist":
		return ModeWhitelist, nil
	default:
		return 0, fmt.Errorf("invalid nic mode %q: expected setup/blacklist-test/whitelist-test/blacklist/whitelist", s)
	}
}

// ToBPF 将内部 NicMode 转换为内核 eBPF 编码值。
func (m NicMode) ToBPF() (uint8, error) {
	switch m {
	case ModeSetup:
		return bpf.ModeSetup, nil
	case ModeBlacklistTest:
		return bpf.ModeBlacklistTest, nil
	case ModeWhitelistTest:
		return bpf.ModeWhitelistTest, nil
	case ModeBlacklist:
		return bpf.ModeBlacklist, nil
	case ModeWhitelist:
		return bpf.ModeWhitelist, nil
	default:
		return 0, fmt.Errorf("invalid nic mode %d", m)
	}
}

// NicModeFromBPF 从内核 eBPF 编码值还原 NicMode。
func NicModeFromBPF(v uint8) (NicMode, error) {
	switch v {
	case bpf.ModeSetup:
		return ModeSetup, nil
	case bpf.ModeBlacklistTest:
		return ModeBlacklistTest, nil
	case bpf.ModeWhitelistTest:
		return ModeWhitelistTest, nil
	case bpf.ModeBlacklist:
		return ModeBlacklist, nil
	case bpf.ModeWhitelist:
		return ModeWhitelist, nil
	default:
		return 0, fmt.Errorf("unknown bpf nic mode %d", v)
	}
}

// ToProto 将 NicMode 转换为 gRPC 枚举。
func (m NicMode) ToProto() firewallv1.NicMode {
	switch m {
	case ModeSetup:
		return firewallv1.NicMode_NIC_MODE_SETUP
	case ModeBlacklistTest:
		return firewallv1.NicMode_NIC_MODE_BLACKLIST_TEST
	case ModeWhitelistTest:
		return firewallv1.NicMode_NIC_MODE_WHITELIST_TEST
	case ModeBlacklist:
		return firewallv1.NicMode_NIC_MODE_BLACKLIST
	case ModeWhitelist:
		return firewallv1.NicMode_NIC_MODE_WHITELIST
	default:
		return firewallv1.NicMode_NIC_MODE_UNSPECIFIED
	}
}

// NicModeFromProto 从 gRPC 枚举还原 NicMode。
func NicModeFromProto(m firewallv1.NicMode) (NicMode, error) {
	switch m {
	case firewallv1.NicMode_NIC_MODE_SETUP:
		return ModeSetup, nil
	case firewallv1.NicMode_NIC_MODE_BLACKLIST_TEST:
		return ModeBlacklistTest, nil
	case firewallv1.NicMode_NIC_MODE_WHITELIST_TEST:
		return ModeWhitelistTest, nil
	case firewallv1.NicMode_NIC_MODE_BLACKLIST:
		return ModeBlacklist, nil
	case firewallv1.NicMode_NIC_MODE_WHITELIST:
		return ModeWhitelist, nil
	default:
		return 0, fmt.Errorf("unspecified or invalid nic mode %v", m)
	}
}

// ListType 表示黑/白名单类型。
type ListType uint8

const (
	ListBlacklist ListType = 1
	ListWhitelist ListType = 2
)

func (l ListType) Valid() bool {
	return l == ListBlacklist || l == ListWhitelist
}

func (l ListType) String() string {
	switch l {
	case ListBlacklist:
		return "blacklist"
	case ListWhitelist:
		return "whitelist"
	default:
		return fmt.Sprintf("unknown(%d)", l)
	}
}

func ParseListType(s string) (ListType, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "black", "blacklist":
		return ListBlacklist, nil
	case "white", "whitelist":
		return ListWhitelist, nil
	default:
		return 0, fmt.Errorf("invalid list type %q: expected black/white", s)
	}
}

func (l ListType) ToBPF() (uint8, error) {
	switch l {
	case ListBlacklist:
		return bpf.ListBlack, nil
	case ListWhitelist:
		return bpf.ListWhite, nil
	default:
		return 0, fmt.Errorf("invalid list type %d", l)
	}
}

func ListTypeFromBPF(v uint8) (ListType, error) {
	switch v {
	case bpf.ListBlack:
		return ListBlacklist, nil
	case bpf.ListWhite:
		return ListWhitelist, nil
	default:
		return 0, fmt.Errorf("unknown bpf list type %d", v)
	}
}

func (l ListType) ToProto() firewallv1.ListType {
	switch l {
	case ListBlacklist:
		return firewallv1.ListType_LIST_TYPE_BLACKLIST
	case ListWhitelist:
		return firewallv1.ListType_LIST_TYPE_WHITELIST
	default:
		return firewallv1.ListType_LIST_TYPE_UNSPECIFIED
	}
}

func ListTypeFromProto(l firewallv1.ListType) (ListType, error) {
	switch l {
	case firewallv1.ListType_LIST_TYPE_BLACKLIST:
		return ListBlacklist, nil
	case firewallv1.ListType_LIST_TYPE_WHITELIST:
		return ListWhitelist, nil
	default:
		return 0, fmt.Errorf("unspecified or invalid list type %v", l)
	}
}

// Direction 表示流量方向。
type Direction uint8

const (
	DirIngress Direction = 1
	DirEgress  Direction = 2
)

func (d Direction) Valid() bool {
	return d == DirIngress || d == DirEgress
}

func (d Direction) String() string {
	switch d {
	case DirIngress:
		return "ingress"
	case DirEgress:
		return "egress"
	default:
		return fmt.Sprintf("unknown(%d)", d)
	}
}

func ParseDirection(s string) (Direction, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "ingress", "in":
		return DirIngress, nil
	case "egress", "out":
		return DirEgress, nil
	default:
		return 0, fmt.Errorf("invalid direction %q: expected ingress/egress", s)
	}
}

func (d Direction) ToBPF() (uint8, error) {
	switch d {
	case DirIngress:
		return bpf.DirIngress, nil
	case DirEgress:
		return bpf.DirEgress, nil
	default:
		return 0, fmt.Errorf("invalid direction %d", d)
	}
}

func DirectionFromBPF(v uint8) (Direction, error) {
	switch v {
	case bpf.DirIngress:
		return DirIngress, nil
	case bpf.DirEgress:
		return DirEgress, nil
	default:
		return 0, fmt.Errorf("unknown bpf direction %d", v)
	}
}

func (d Direction) ToProto() firewallv1.Direction {
	switch d {
	case DirIngress:
		return firewallv1.Direction_DIRECTION_INGRESS
	case DirEgress:
		return firewallv1.Direction_DIRECTION_EGRESS
	default:
		return firewallv1.Direction_DIRECTION_UNSPECIFIED
	}
}

func DirectionFromProto(d firewallv1.Direction) (Direction, error) {
	switch d {
	case firewallv1.Direction_DIRECTION_INGRESS:
		return DirIngress, nil
	case firewallv1.Direction_DIRECTION_EGRESS:
		return DirEgress, nil
	default:
		return 0, fmt.Errorf("unspecified or invalid direction %v", d)
	}
}

// IpFamily 表示规则、事件与调试条目所属 IP 地址族。
type IpFamily uint8

const (
	FamilyIPv4 IpFamily = 4
	FamilyIPv6 IpFamily = 6
)

func (f IpFamily) Valid() bool {
	return f == FamilyIPv4 || f == FamilyIPv6
}

func (f IpFamily) String() string {
	switch f {
	case FamilyIPv4:
		return "ipv4"
	case FamilyIPv6:
		return "ipv6"
	default:
		return fmt.Sprintf("unknown(%d)", f)
	}
}

func ParseIpFamily(s string) (IpFamily, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "4", "v4", "ipv4":
		return FamilyIPv4, nil
	case "6", "v6", "ipv6":
		return FamilyIPv6, nil
	default:
		return 0, fmt.Errorf("invalid ip family %q: expected v4/v6", s)
	}
}

func (f IpFamily) ToProto() firewallv1.IpFamily {
	switch f {
	case FamilyIPv4:
		return firewallv1.IpFamily_IP_FAMILY_IPV4
	case FamilyIPv6:
		return firewallv1.IpFamily_IP_FAMILY_IPV6
	default:
		return firewallv1.IpFamily_IP_FAMILY_UNSPECIFIED
	}
}

func IpFamilyFromProto(f firewallv1.IpFamily) (IpFamily, error) {
	switch f {
	case firewallv1.IpFamily_IP_FAMILY_IPV4:
		return FamilyIPv4, nil
	case firewallv1.IpFamily_IP_FAMILY_IPV6:
		return FamilyIPv6, nil
	default:
		return 0, fmt.Errorf("unspecified or invalid ip family %v", f)
	}
}

func IpFamilyFromBPF(v uint8) (IpFamily, error) {
	switch v {
	case bpf.FamilyIPv4:
		return FamilyIPv4, nil
	case bpf.FamilyIPv6:
		return FamilyIPv6, nil
	default:
		return 0, fmt.Errorf("unknown bpf ip family %d", v)
	}
}

// Protocol 直接采用标准 IANA 协议号（1~255）。
// 常见协议名称由用户态展示层负责翻译，未命名协议号直接以十进制数字展示。
type Protocol uint8

const (
	ProtoICMP    Protocol = 1
	ProtoIGMP    Protocol = 2
	ProtoIPIP    Protocol = 4
	ProtoTCP     Protocol = 6
	ProtoEGP     Protocol = 8
	ProtoUDP     Protocol = 17
	ProtoDCCP    Protocol = 33
	ProtoGRE     Protocol = 47
	ProtoESP     Protocol = 50
	ProtoAH      Protocol = 51
	ProtoICMPv6  Protocol = 58
	ProtoOSPF    Protocol = 89
	ProtoVRRP    Protocol = 112
	ProtoSCTP    Protocol = 132
	ProtoUDPLite Protocol = 136
)

var knownProtoNames = map[Protocol]string{
	ProtoICMP:    "icmp",
	ProtoIGMP:    "igmp",
	ProtoIPIP:    "ipip",
	ProtoTCP:     "tcp",
	ProtoEGP:     "egp",
	ProtoUDP:     "udp",
	ProtoDCCP:    "dccp",
	ProtoGRE:     "gre",
	ProtoESP:     "esp",
	ProtoAH:      "ah",
	ProtoICMPv6:  "icmpv6",
	ProtoOSPF:    "ospf",
	ProtoVRRP:    "vrrp",
	ProtoSCTP:    "sctp",
	ProtoUDPLite: "udplite",
}

var knownProtoByName = func() map[string]Protocol {
	m := make(map[string]Protocol, len(knownProtoNames))
	for num, name := range knownProtoNames {
		m[name] = num
	}
	return m
}()

// Valid 判断协议号是否在合法 IPv4 规则范围 [1, 255] 内。
func (p Protocol) Valid() bool {
	return p >= 1
}

// HasPorts 判断协议是否携带 L4 源/目的端口（前 4 字节为端口）。
func (p Protocol) HasPorts() bool {
	return p == ProtoTCP || p == ProtoUDP || p == ProtoSCTP || p == ProtoDCCP || p == ProtoUDPLite
}

// HasICMPTypeCode 判断协议是否支持按 ICMP/ICMPv6 Type 与 Code 细粒度匹配。
func (p Protocol) HasICMPTypeCode() bool {
	return p == ProtoICMP || p == ProtoICMPv6
}

// String 返回已知协议名；未命名协议号直接返回十进制数字字符串。
func (p Protocol) String() string {
	if p == 0 {
		return "unknown(0)"
	}
	if name, ok := knownProtoNames[p]; ok {
		return name
	}
	return strconv.Itoa(int(p))
}

// ParseProtocol 支持已知协议名（大小写不敏感）或十进制 IANA 协议号（1~255）。
func ParseProtocol(s string) (Protocol, error) {
	raw := strings.ToLower(strings.TrimSpace(s))
	if raw == "" {
		return 0, fmt.Errorf("invalid protocol %q: expected known name or number [1, 255]", s)
	}
	if p, ok := knownProtoByName[raw]; ok {
		return p, nil
	}
	n, err := strconv.ParseUint(raw, 10, 8)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("invalid protocol %q: expected known name or number [1, 255]", s)
	}
	return Protocol(n), nil
}

func (p Protocol) ToBPF() (uint8, error) {
	if !p.Valid() {
		return 0, fmt.Errorf("invalid protocol %d", p)
	}
	return uint8(p), nil
}

func ProtocolFromBPF(ipProto uint8) (Protocol, error) {
	if ipProto == 0 {
		return 0, fmt.Errorf("unknown ip protocol %d", ipProto)
	}
	return Protocol(ipProto), nil
}

func (p Protocol) ToProto() uint32 {
	return uint32(p)
}

func ProtocolFromProto(p uint32) (Protocol, error) {
	if p == 0 || p > 255 {
		return 0, fmt.Errorf("unspecified or invalid protocol number %d (expected [1, 255])", p)
	}
	return Protocol(p), nil
}

// BlockReason 表示测试模式下的报文阻断原因。
type BlockReason uint8

const (
	ReasonBlacklist     BlockReason = 1
	ReasonWhitelistDrop BlockReason = 2
	ReasonFragment      BlockReason = 3
	ReasonMalformed     BlockReason = 4
)

func (r BlockReason) String() string {
	switch r {
	case ReasonBlacklist:
		return "blacklist"
	case ReasonWhitelistDrop:
		return "whitelist-drop"
	case ReasonFragment:
		return "fragment"
	case ReasonMalformed:
		return "malformed"
	default:
		return fmt.Sprintf("unknown(%d)", r)
	}
}

func BlockReasonFromBPF(v uint8) BlockReason {
	switch v {
	case bpf.ReasonBlacklist:
		return ReasonBlacklist
	case bpf.ReasonWhitelistDrop:
		return ReasonWhitelistDrop
	case bpf.ReasonFragment:
		return ReasonFragment
	case bpf.ReasonMalformed:
		return ReasonMalformed
	default:
		return 0
	}
}

func (r BlockReason) ToProto() firewallv1.BlockReason {
	switch r {
	case ReasonBlacklist:
		return firewallv1.BlockReason_BLOCK_REASON_BLACKLIST
	case ReasonWhitelistDrop:
		return firewallv1.BlockReason_BLOCK_REASON_WHITELIST_DROP
	case ReasonFragment:
		return firewallv1.BlockReason_BLOCK_REASON_FRAGMENT
	case ReasonMalformed:
		return firewallv1.BlockReason_BLOCK_REASON_MALFORMED
	default:
		return firewallv1.BlockReason_BLOCK_REASON_UNSPECIFIED
	}
}

// Rule 表示控制面与守护进程内存中保存的原始防火墙规则。
// Family 为 0 时按 IPv4 处理（兼容历史构造）；IPv4 的 PeerIP 为 32 位大端数值，
// IPv6 的 PeerIPv6 为 16 字节大端网络序字节数组。
type Rule struct {
	RuleID       uint64
	Ifindex      uint32
	ListType     ListType
	Direction    Direction
	Family       IpFamily
	PeerIP       uint32
	PeerIPv6     [16]byte
	PrefixLen    uint8
	Protocol     Protocol
	AnyProtocol  bool
	DstPortStart uint16
	DstPortEnd   uint16
	HasICMPType  bool
	ICMPType     uint8
	HasICMPCode  bool
	ICMPCode     uint8
}

// NormalizeAndValidate 校验规则合法性并返回已规范化的规则：
// - IPv4 映射网段（前 96 位为 ::ffff:0:0 且 prefixlen>=96）无损转为 IPv4（prefixlen-96）；
// - prefixlen<96 的映射网段保留为 IPv6 并按掩码清零主机位；
// - 无端口协议目的端口范围统一归零；
// - ICMP/ICMPv6 可选校验 Type/Code 匹配（指定 Code 必同时指定 Type），其他协议禁止设置。
func (r Rule) NormalizeAndValidate() (Rule, error) {
	if r.RuleID == 0 {
		return Rule{}, errors.New("rule_id must be > 0")
	}
	if r.Ifindex == 0 {
		return Rule{}, errors.New("ifindex must be > 0")
	}
	if !r.ListType.Valid() {
		return Rule{}, fmt.Errorf("rule %d: invalid list_type", r.RuleID)
	}
	if !r.Direction.Valid() {
		return Rule{}, fmt.Errorf("rule %d: invalid direction", r.RuleID)
	}
	if r.AnyProtocol {
		if r.Protocol != 0 {
			return Rule{}, fmt.Errorf("rule %d: any_protocol conflicts with non-zero protocol %d", r.RuleID, r.Protocol)
		}
		if r.DstPortStart != 0 || r.DstPortEnd != 0 {
			return Rule{}, fmt.Errorf("rule %d: any_protocol cannot set dst_port", r.RuleID)
		}
		if r.HasICMPType || r.HasICMPCode {
			return Rule{}, fmt.Errorf("rule %d: any_protocol cannot set icmp_type/icmp_code", r.RuleID)
		}
	} else if !r.Protocol.Valid() {
		return Rule{}, fmt.Errorf("rule %d: invalid protocol", r.RuleID)
	}

	out := r
	if out.Family == 0 {
		out.Family = FamilyIPv4
	}
	switch out.Family {
	case FamilyIPv4:
		if out.PeerIPv6 != ([16]byte{}) {
			return Rule{}, fmt.Errorf("rule %d: ipv4 rule must not set peer_ip_v6", r.RuleID)
		}
		if out.PrefixLen > 32 {
			return Rule{}, fmt.Errorf("rule %d: prefixlen %d out of [0, 32]", r.RuleID, r.PrefixLen)
		}
		out.PeerIP = MaskIPv4HostU32(out.PeerIP, out.PrefixLen)
	case FamilyIPv6:
		if out.PeerIP != 0 {
			return Rule{}, fmt.Errorf("rule %d: ipv6 rule must not set peer_ip", r.RuleID)
		}
		if out.PrefixLen > 128 {
			return Rule{}, fmt.Errorf("rule %d: prefixlen %d out of [0, 128]", r.RuleID, r.PrefixLen)
		}
		if isIPv4MappedPrefix(out.PeerIPv6) && out.PrefixLen >= 96 {
			v4 := binary.BigEndian.Uint32(out.PeerIPv6[12:16])
			v4Len := out.PrefixLen - 96
			out.Family = FamilyIPv4
			out.PeerIP = MaskIPv4HostU32(v4, v4Len)
			out.PeerIPv6 = [16]byte{}
			out.PrefixLen = v4Len
		} else {
			out.PeerIPv6 = MaskIPv6(out.PeerIPv6, out.PrefixLen)
		}
	default:
		return Rule{}, fmt.Errorf("rule %d: invalid ip family %d", r.RuleID, out.Family)
	}

	if out.AnyProtocol {
		out.Protocol = 0
		out.DstPortStart = 0
		out.DstPortEnd = 0
		out.HasICMPType = false
		out.ICMPType = 0
		out.HasICMPCode = false
		out.ICMPCode = 0
		return out, nil
	}
	if !out.Protocol.HasPorts() {
		out.DstPortStart = 0
		out.DstPortEnd = 0
	} else if out.DstPortStart > out.DstPortEnd {
		return Rule{}, fmt.Errorf("rule %d: dst_port_start (%d) > dst_port_end (%d)",
			r.RuleID, r.DstPortStart, r.DstPortEnd)
	}
	if !out.Protocol.HasICMPTypeCode() {
		if out.HasICMPType || out.HasICMPCode {
			return Rule{}, fmt.Errorf("rule %d: icmp_type/icmp_code only allowed for icmp(1)/icmpv6(58)", r.RuleID)
		}
		out.ICMPType = 0
		out.ICMPCode = 0
	} else {
		if out.HasICMPCode && !out.HasICMPType {
			return Rule{}, fmt.Errorf("rule %d: icmp_code requires icmp_type", r.RuleID)
		}
		if !out.HasICMPType {
			out.ICMPType = 0
			out.HasICMPCode = false
			out.ICMPCode = 0
		} else if !out.HasICMPCode {
			out.ICMPCode = 0
		}
	}
	return out, nil
}

// ToProto 将内部 Rule 转换为 gRPC 消息体。
func (r Rule) ToProto() *firewallv1.Rule {
	fam := r.Family
	if fam == 0 {
		fam = FamilyIPv4
	}
	pr := &firewallv1.Rule{
		RuleId:       r.RuleID,
		Ifindex:      r.Ifindex,
		ListType:     r.ListType.ToProto(),
		Direction:    r.Direction.ToProto(),
		Family:       fam.ToProto(),
		Prefixlen:    uint32(r.PrefixLen),
		Protocol:     r.Protocol.ToProto(),
		AnyProtocol:  r.AnyProtocol,
		DstPortStart: uint32(r.DstPortStart),
		DstPortEnd:   uint32(r.DstPortEnd),
	}
	if r.AnyProtocol {
		pr.Protocol = 0
	}
	if fam == FamilyIPv6 {
		pr.PeerIpV6 = append([]byte(nil), r.PeerIPv6[:]...)
	} else {
		pr.PeerIp = r.PeerIP
	}
	if r.HasICMPType {
		t := uint32(r.ICMPType)
		pr.IcmpType = &t
	}
	if r.HasICMPCode {
		c := uint32(r.ICMPCode)
		pr.IcmpCode = &c
	}
	return pr
}

// RuleFromProto 将 gRPC Rule 转换为内部 Rule 并执行向后兼容与冲突校验。
func RuleFromProto(pr *firewallv1.Rule, streamIfindex uint32) (Rule, error) {
	if pr == nil {
		return Rule{}, errors.New("nil rule")
	}
	ifidx := pr.Ifindex
	if ifidx == 0 {
		ifidx = streamIfindex
	} else if streamIfindex != 0 && ifidx != streamIfindex {
		return Rule{}, fmt.Errorf("rule %d ifindex (%d) mismatches stream ifindex (%d)",
			pr.RuleId, ifidx, streamIfindex)
	}

	lt, err := ListTypeFromProto(pr.ListType)
	if err != nil {
		return Rule{}, fmt.Errorf("rule %d: %w", pr.RuleId, err)
	}
	dir, err := DirectionFromProto(pr.Direction)
	if err != nil {
		return Rule{}, fmt.Errorf("rule %d: %w", pr.RuleId, err)
	}
	var proto Protocol
	if pr.AnyProtocol {
		if pr.Protocol != 0 {
			return Rule{}, fmt.Errorf("rule %d: any_protocol conflicts with non-zero protocol %d", pr.RuleId, pr.Protocol)
		}
		if pr.DstPortStart != 0 || pr.DstPortEnd != 0 {
			return Rule{}, fmt.Errorf("rule %d: any_protocol cannot set dst_port", pr.RuleId)
		}
		if pr.IcmpType != nil || pr.IcmpCode != nil {
			return Rule{}, fmt.Errorf("rule %d: any_protocol cannot set icmp_type/icmp_code", pr.RuleId)
		}
	} else {
		var err error
		proto, err = ProtocolFromProto(pr.Protocol)
		if err != nil {
			return Rule{}, fmt.Errorf("rule %d: %w", pr.RuleId, err)
		}
	}
	if pr.DstPortStart > 65535 || pr.DstPortEnd > 65535 {
		return Rule{}, fmt.Errorf("rule %d: port out of [0, 65535]", pr.RuleId)
	}

	var fam IpFamily
	var ip6 [16]byte
	switch pr.Family {
	case firewallv1.IpFamily_IP_FAMILY_UNSPECIFIED:
		switch len(pr.PeerIpV6) {
		case 0:
			fam = FamilyIPv4
		case 16:
			if pr.PeerIp != 0 {
				return Rule{}, fmt.Errorf("rule %d: peer_ip and peer_ip_v6 cannot both be set", pr.RuleId)
			}
			fam = FamilyIPv6
			copy(ip6[:], pr.PeerIpV6)
		default:
			return Rule{}, fmt.Errorf("rule %d: peer_ip_v6 must be 16 bytes, got %d", pr.RuleId, len(pr.PeerIpV6))
		}
	case firewallv1.IpFamily_IP_FAMILY_IPV4:
		if len(pr.PeerIpV6) != 0 {
			return Rule{}, fmt.Errorf("rule %d: family=ipv4 conflicts with non-empty peer_ip_v6", pr.RuleId)
		}
		fam = FamilyIPv4
	case firewallv1.IpFamily_IP_FAMILY_IPV6:
		if pr.PeerIp != 0 {
			return Rule{}, fmt.Errorf("rule %d: family=ipv6 conflicts with non-zero peer_ip", pr.RuleId)
		}
		if len(pr.PeerIpV6) != 16 {
			return Rule{}, fmt.Errorf("rule %d: family=ipv6 requires 16-byte peer_ip_v6 (got %d)", pr.RuleId, len(pr.PeerIpV6))
		}
		fam = FamilyIPv6
		copy(ip6[:], pr.PeerIpV6)
	default:
		return Rule{}, fmt.Errorf("rule %d: invalid ip family %v", pr.RuleId, pr.Family)
	}

	maxPrefix := uint32(32)
	if fam == FamilyIPv6 {
		maxPrefix = 128
	}
	if pr.Prefixlen > maxPrefix {
		return Rule{}, fmt.Errorf("rule %d: prefixlen %d out of [0, %d]", pr.RuleId, pr.Prefixlen, maxPrefix)
	}

	var hasICMPType, hasICMPCode bool
	var icmpType, icmpCode uint8
	if pr.IcmpType != nil {
		if *pr.IcmpType > 255 {
			return Rule{}, fmt.Errorf("rule %d: icmp_type %d out of [0, 255]", pr.RuleId, *pr.IcmpType)
		}
		hasICMPType = true
		icmpType = uint8(*pr.IcmpType)
	}
	if pr.IcmpCode != nil {
		if *pr.IcmpCode > 255 {
			return Rule{}, fmt.Errorf("rule %d: icmp_code %d out of [0, 255]", pr.RuleId, *pr.IcmpCode)
		}
		hasICMPCode = true
		icmpCode = uint8(*pr.IcmpCode)
	}

	r := Rule{
		RuleID:       pr.RuleId,
		Ifindex:      ifidx,
		ListType:     lt,
		Direction:    dir,
		Family:       fam,
		PeerIP:       pr.PeerIp,
		PeerIPv6:     ip6,
		PrefixLen:    uint8(pr.Prefixlen),
		Protocol:     proto,
		AnyProtocol:  pr.AnyProtocol,
		DstPortStart: uint16(pr.DstPortStart),
		DstPortEnd:   uint16(pr.DstPortEnd),
		HasICMPType:  hasICMPType,
		ICMPType:     icmpType,
		HasICMPCode:  hasICMPCode,
		ICMPCode:     icmpCode,
	}
	return r.NormalizeAndValidate()
}

func isIPv4MappedPrefix(ip [16]byte) bool {
	return ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0 &&
		ip[4] == 0 && ip[5] == 0 && ip[6] == 0 && ip[7] == 0 &&
		ip[8] == 0 && ip[9] == 0 && ip[10] == 0xff && ip[11] == 0xff
}

// MaskIPv6 按 prefixLen（0~128）将大端网络序 IPv6 地址的多余主机位清零。
func MaskIPv6(ip [16]byte, prefixLen uint8) [16]byte {
	var out [16]byte
	for i := 0; i < 4; i++ {
		w := binary.BigEndian.Uint32(ip[i*4 : i*4+4])
		lo := uint8(i * 32)
		hi := lo + 32
		if prefixLen >= hi {
			// keep
		} else if prefixLen <= lo {
			w = 0
		} else {
			bits := prefixLen - lo
			w &= uint32(0xFFFFFFFF) << (32 - bits)
		}
		binary.BigEndian.PutUint32(out[i*4:i*4+4], w)
	}
	return out
}

// ParseCIDR 自动识别 IPv4 与 IPv6 地址或 CIDR（单地址默认 /32 或 /128），
// 并对合法 IPv4 映射网段执行统一规则：前 96 位匹配 ::ffff:0:0/96 且掩码>=96 无损转为 IPv4，<96 保留为 IPv6。
func ParseCIDR(s string) (IpFamily, uint32, [16]byte, uint8, error) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return 0, 0, [16]byte{}, 0, errors.New("empty ip/cidr")
	}
	if !strings.Contains(raw, "/") {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return 0, 0, [16]byte{}, 0, fmt.Errorf("invalid IP address %q", s)
		}
		if addr.Zone() != "" {
			return 0, 0, [16]byte{}, 0, fmt.Errorf("IPv6 zone id is not supported in %q", s)
		}
		if addr.Is4() {
			b := addr.As4()
			return FamilyIPv4, binary.BigEndian.Uint32(b[:]), [16]byte{}, 32, nil
		}
		if addr.Is4In6() {
			b := addr.As4()
			return FamilyIPv4, binary.BigEndian.Uint32(b[:]), [16]byte{}, 32, nil
		}
		return FamilyIPv6, 0, addr.As16(), 128, nil
	}

	pfx, err := netip.ParsePrefix(raw)
	if err != nil {
		return 0, 0, [16]byte{}, 0, fmt.Errorf("invalid CIDR %q: %w", s, err)
	}
	addr := pfx.Addr()
	bits := pfx.Bits()
	if addr.Is4() {
		b := addr.As4()
		return FamilyIPv4, MaskIPv4HostU32(binary.BigEndian.Uint32(b[:]), uint8(bits)), [16]byte{}, uint8(bits), nil
	}
	ip16 := addr.As16()
	if isIPv4MappedPrefix(ip16) && bits >= 96 {
		v4Len := uint8(bits - 96)
		return FamilyIPv4, MaskIPv4HostU32(binary.BigEndian.Uint32(ip16[12:16]), v4Len), [16]byte{}, v4Len, nil
	}
	return FamilyIPv6, 0, MaskIPv6(ip16, uint8(bits)), uint8(bits), nil
}

// FormatIPv6 将 16 字节大端网络序 IPv6 地址格式化为标准压缩文本。
func FormatIPv6(ip [16]byte) string {
	return netip.AddrFrom16(ip).String()
}

// FormatIP 根据地址族格式化 IPv4 或 IPv6 地址文本。
func FormatIP(family IpFamily, ipv4 uint32, ipv6 [16]byte) string {
	if family == FamilyIPv6 {
		return FormatIPv6(ipv6)
	}
	return FormatIPv4HostU32(ipv4)
}

// FormatFamilyCIDR 根据地址族格式化 CIDR 文本。
func FormatFamilyCIDR(family IpFamily, ipv4 uint32, ipv6 [16]byte, prefixLen uint8) string {
	return fmt.Sprintf("%s/%d", FormatIP(family, ipv4, ipv6), prefixLen)
}

// FormatMask6Bitmap 将内核 128 位 IPv6 掩码位图格式化为已启用掩码列表（如 /48,/64,/128）。
func FormatMask6Bitmap(bm [4]uint32) string {
	var parts []string
	for w := 3; w >= 0; w-- {
		if bm[w] == 0 {
			continue
		}
		for bit := 31; bit >= 0; bit-- {
			if bm[w]&(uint32(1)<<bit) != 0 {
				parts = append(parts, fmt.Sprintf("/%d", w*32+bit+1))
			}
		}
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ",")
}

// MaskIPv4HostU32 按 prefixLen（0~32）将主机序 IPv4 数值（如 0x0A000001）的多余主机位清零。
func MaskIPv4HostU32(ip uint32, prefixLen uint8) uint32 {
	if prefixLen == 0 {
		return 0
	}
	if prefixLen >= 32 {
		return ip
	}
	mask := uint32(0xFFFFFFFF) << (32 - prefixLen)
	return ip & mask
}

// HostU32ToNetU32 将 32 位大端数值（如 10.0.0.1 -> 0x0A000001）转为本机写入 BPF Map 的网络字节序 uint32。
func HostU32ToNetU32(hostU32 uint32) uint32 {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], hostU32)
	return binary.NativeEndian.Uint32(b[:])
}

// NetU32ToHostU32 将 BPF Map / Perf 事件中的网络字节序 uint32 还原为协议层 32 位大端数值。
func NetU32ToHostU32(netU32 uint32) uint32 {
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], netU32)
	return binary.BigEndian.Uint32(b[:])
}

// Htons 将主机序端口转为本机写入 BPF 结构的大端字节序 uint16。
func Htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

// Ntohs 将 BPF 结构中的网络字节序端口还原为主机序 uint16。
func Ntohs(v uint16) uint16 {
	var b [2]byte
	binary.NativeEndian.PutUint16(b[:], v)
	return binary.BigEndian.Uint16(b[:])
}

// ParseIPv4CIDR 解析 IPv4 地址或 CIDR（省略掩码时默认 /32），返回主机位已截断的 32 位数值与掩码长度。
func ParseIPv4CIDR(s string) (uint32, uint8, error) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return 0, 0, errors.New("empty ip/cidr")
	}
	if !strings.Contains(raw, "/") {
		addr, err := netip.ParseAddr(raw)
		if err != nil || !addr.Is4() {
			return 0, 0, fmt.Errorf("invalid IPv4 address %q", s)
		}
		b := addr.As4()
		return binary.BigEndian.Uint32(b[:]), 32, nil
	}

	_, ipNet, err := net.ParseCIDR(raw)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid IPv4 CIDR %q: %w", s, err)
	}
	ip4 := ipNet.IP.To4()
	if ip4 == nil {
		return 0, 0, fmt.Errorf("non-IPv4 CIDR %q is not supported", s)
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 {
		return 0, 0, fmt.Errorf("unexpected mask bits %d for %q", bits, s)
	}
	return binary.BigEndian.Uint32(ip4), uint8(ones), nil
}

// FormatIPv4HostU32 将 32 位大端数值格式化为点分十进制 IPv4 字符串。
func FormatIPv4HostU32(ip uint32) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], ip)
	return net.IP(b[:]).String()
}

// FormatCIDR 将 32 位大端数值与掩码长度格式化为 CIDR 字符串。
func FormatCIDR(ip uint32, prefixLen uint8) string {
	return fmt.Sprintf("%s/%d", FormatIPv4HostU32(ip), prefixLen)
}

// ParsePortRange 解析单端口（"80"）、区间（"1000-2000"）或全端口关键字（"any"/"0-65535"）。
func ParsePortRange(s string) (uint16, uint16, error) {
	raw := strings.ToLower(strings.TrimSpace(s))
	if raw == "" {
		return 0, 0, errors.New("empty port specification")
	}
	if raw == "any" {
		return 0, 65535, nil
	}
	if !strings.Contains(raw, "-") {
		p, err := strconv.ParseUint(raw, 10, 16)
		if err != nil {
			return 0, 0, fmt.Errorf("invalid port %q: %w", s, err)
		}
		return uint16(p), uint16(p), nil
	}

	parts := strings.Split(raw, "-")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid port range %q", s)
	}
	lo, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 16)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid range start in %q: %w", s, err)
	}
	hi, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 16)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid range end in %q: %w", s, err)
	}
	if lo > hi {
		return 0, 0, fmt.Errorf("port range start (%d) > end (%d)", lo, hi)
	}
	return uint16(lo), uint16(hi), nil
}

// FormatNicFlags 将内核 nic_state_val.flags 格式化为可读通配开关列表，空值返回 "-"。
func FormatNicFlags(flags uint8) string {
	var parts []string
	if flags&bpf.NicFlagAnyV4Black != 0 {
		parts = append(parts, "v4-black")
	}
	if flags&bpf.NicFlagAnyV4White != 0 {
		parts = append(parts, "v4-white")
	}
	if flags&bpf.NicFlagAnyV6Black != 0 {
		parts = append(parts, "v6-black")
	}
	if flags&bpf.NicFlagAnyV6White != 0 {
		parts = append(parts, "v6-white")
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ",")
}
