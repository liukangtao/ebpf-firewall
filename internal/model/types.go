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

// Protocol 直接采用标准 IANA IPv4 协议号（1~255）。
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
// PeerIP 为标准 32 位大端无符号数值（例如 10.0.0.1 对应 0x0A000001）。
type Rule struct {
	RuleID       uint64
	Ifindex      uint32
	ListType     ListType
	Direction    Direction
	PeerIP       uint32
	PrefixLen    uint8
	Protocol     Protocol
	DstPortStart uint16
	DstPortEnd   uint16
}

// NormalizeAndValidate 校验规则合法性并返回主机位已按掩码截断、ICMP 端口已归零的规范化规则。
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
	if r.PrefixLen > 32 {
		return Rule{}, fmt.Errorf("rule %d: prefixlen %d out of [0, 32]", r.RuleID, r.PrefixLen)
	}
	if !r.Protocol.Valid() {
		return Rule{}, fmt.Errorf("rule %d: invalid protocol", r.RuleID)
	}

	out := r
	out.PeerIP = MaskIPv4HostU32(r.PeerIP, r.PrefixLen)
	if !out.Protocol.HasPorts() {
		out.DstPortStart = 0
		out.DstPortEnd = 0
	} else if out.DstPortStart > out.DstPortEnd {
		return Rule{}, fmt.Errorf("rule %d: dst_port_start (%d) > dst_port_end (%d)",
			r.RuleID, r.DstPortStart, r.DstPortEnd)
	}
	return out, nil
}

// ToProto 将内部 Rule 转换为 gRPC 消息体。
func (r Rule) ToProto() *firewallv1.Rule {
	return &firewallv1.Rule{
		RuleId:       r.RuleID,
		Ifindex:      r.Ifindex,
		ListType:     r.ListType.ToProto(),
		Direction:    r.Direction.ToProto(),
		PeerIp:       r.PeerIP,
		Prefixlen:    uint32(r.PrefixLen),
		Protocol:     r.Protocol.ToProto(),
		DstPortStart: uint32(r.DstPortStart),
		DstPortEnd:   uint32(r.DstPortEnd),
	}
}

// RuleFromProto 将 gRPC Rule 转换为内部 Rule 并执行基础字段范围校验。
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
	proto, err := ProtocolFromProto(pr.Protocol)
	if err != nil {
		return Rule{}, fmt.Errorf("rule %d: %w", pr.RuleId, err)
	}
	if pr.Prefixlen > 32 {
		return Rule{}, fmt.Errorf("rule %d: prefixlen %d out of [0, 32]", pr.RuleId, pr.Prefixlen)
	}
	if pr.DstPortStart > 65535 || pr.DstPortEnd > 65535 {
		return Rule{}, fmt.Errorf("rule %d: port out of [0, 65535]", pr.RuleId)
	}

	r := Rule{
		RuleID:       pr.RuleId,
		Ifindex:      ifidx,
		ListType:     lt,
		Direction:    dir,
		PeerIP:       pr.PeerIp,
		PrefixLen:    uint8(pr.Prefixlen),
		Protocol:     proto,
		DstPortStart: uint16(pr.DstPortStart),
		DstPortEnd:   uint16(pr.DstPortEnd),
	}
	return r.NormalizeAndValidate()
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
