package bpf

// 内核常量定义，与 bpf/firewall_common.h 严格一致。
const (
	DirIngress uint8 = 0
	DirEgress  uint8 = 1

	ModeSetup         uint8 = 0
	ModeBlacklistTest uint8 = 1
	ModeWhitelistTest uint8 = 2
	ModeBlacklist     uint8 = 3
	ModeWhitelist     uint8 = 4

	ListBlack uint8 = 0
	ListWhite uint8 = 1

	CTFlagActive  uint32 = 0
	CTFlagClosing uint32 = 1

	ReasonBlacklist     uint8 = 1
	ReasonWhitelistDrop uint8 = 2
	ReasonFragment      uint8 = 3
	ReasonMalformed     uint8 = 4

	RulePrefixHeadBits  uint32 = 80
	RuleLookupPrefixlen uint32 = 96
)

// 导出 bpf2go 生成的内核态结构别名供用户态内部包安全使用。
type (
	NicStateVal  = firewallNicStateVal
	ConntrackKey = firewallConntrackKey
	ConntrackVal = firewallConntrackVal
	AddrIdKey    = firewallAddrIdKey
	RuleLpmKey   = firewallRuleLpmKey
	RuleLpmVal   = firewallRuleLpmVal
)

// BlockLogEvent 对应内核态 bpf/firewall_common.h 中的 struct block_log_event（固定 32 字节）。
// 其中 SrcIP/DstIP/SrcPort/DstPort 与内核对齐保持网络字节序。
type BlockLogEvent struct {
	TimestampNs uint64
	Ifindex     uint32
	SrcIP       uint32
	DstIP       uint32
	SrcPort     uint16
	DstPort     uint16
	Proto       uint8
	Direction   uint8
	Mode        uint8
	Reason      uint8
	Pad         uint32
}
