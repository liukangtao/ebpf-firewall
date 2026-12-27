package model

import (
	"math/rand"
	"testing"

	"ebpf-firewall/internal/bpf"
	firewallv1 "ebpf-firewall/internal/pb/firewall/v1"
)

func TestEnumAndEndianConversions(t *testing.T) {
	for _, m := range []NicMode{ModeSetup, ModeBlacklistTest, ModeWhitelistTest, ModeBlacklist, ModeWhitelist} {
		b, err := m.ToBPF()
		if err != nil {
			t.Fatalf("mode %v ToBPF: %v", m, err)
		}
		gotB, err := NicModeFromBPF(b)
		if err != nil || gotB != m {
			t.Fatalf("NicModeFromBPF(%d) = (%v, %v), want %v", b, gotB, err, m)
		}
		gotP, err := NicModeFromProto(m.ToProto())
		if err != nil || gotP != m {
			t.Fatalf("NicModeFromProto = (%v, %v), want %v", gotP, err, m)
		}
	}

	for _, p := range []Protocol{ProtoTCP, ProtoUDP, ProtoICMP, ProtoSCTP, ProtoDCCP, ProtoUDPLite, ProtoGRE, Protocol(253)} {
		b, err := p.ToBPF()
		if err != nil {
			t.Fatalf("proto %v ToBPF: %v", p, err)
		}
		gotB, err := ProtocolFromBPF(b)
		if err != nil || gotB != p {
			t.Fatalf("ProtocolFromBPF(%d) = (%v, %v), want %v", b, gotB, err, p)
		}
		gotP, err := ProtocolFromProto(p.ToProto())
		if err != nil || gotP != p {
			t.Fatalf("ProtocolFromProto = (%v, %v), want %v", gotP, err, p)
		}
	}

	if ReasonBlacklist != BlockReasonFromBPF(bpf.ReasonBlacklist) ||
		ReasonWhitelistDrop != BlockReasonFromBPF(bpf.ReasonWhitelistDrop) ||
		ReasonFragment != BlockReasonFromBPF(bpf.ReasonFragment) ||
		ReasonMalformed != BlockReasonFromBPF(bpf.ReasonMalformed) {
		t.Fatal("BlockReason mapping mismatch")
	}

	// 验证 10.0.0.1 <-> 网络序转换往返完全一致。
	ipU32, plen, err := ParseIPv4CIDR("10.0.0.5/24")
	if err != nil {
		t.Fatalf("ParseIPv4CIDR failed: %v", err)
	}
	if ipU32 != 0x0A000000 || plen != 24 {
		t.Fatalf("got (%#x, %d), want (0x0a000000, 24)", ipU32, plen)
	}
	if got := NetU32ToHostU32(HostU32ToNetU32(0x0A000001)); got != 0x0A000001 {
		t.Fatalf("endian roundtrip got %#x, want 0x0a000001", got)
	}
	if got := FormatCIDR(ipU32, plen); got != "10.0.0.0/24" {
		t.Fatalf("FormatCIDR = %q, want 10.0.0.0/24", got)
	}
	if got := Ntohs(Htons(19002)); got != 19002 {
		t.Fatalf("port endian roundtrip got %d, want 19002", got)
	}
}

func TestSplitCIDRAndExpandRule(t *testing.T) {
	zeroSplits, err := SplitCIDR(0x0A000001, 0)
	if err != nil {
		t.Fatalf("SplitCIDR /0 failed: %v", err)
	}
	if len(zeroSplits) != 2 ||
		zeroSplits[0].HostIP != 0x00000000 || zeroSplits[0].MaskLen != 1 ||
		zeroSplits[1].HostIP != 0x80000000 || zeroSplits[1].MaskLen != 1 {
		t.Fatalf("unexpected /0 split: %+v", zeroSplits)
	}

	// ICMP 规则在 NormalizeAndValidate 与 ExpandRule 中应忽略端口并归零。
	icmpRule, err := RuleFromProto(&firewallv1.Rule{
		RuleId:       42,
		Ifindex:      3,
		ListType:     firewallv1.ListType_LIST_TYPE_BLACKLIST,
		Direction:    firewallv1.Direction_DIRECTION_INGRESS,
		PeerIp:       0xC0A8017B, // 192.168.1.123
		Prefixlen:    24,
		Protocol:     uint32(ProtoICMP),
		DstPortStart: 80,
		DstPortEnd:   443,
	}, 0)
	if err != nil {
		t.Fatalf("RuleFromProto failed: %v", err)
	}
	if icmpRule.PeerIP != 0xC0A80100 || icmpRule.DstPortStart != 0 || icmpRule.DstPortEnd != 0 {
		t.Fatalf("unexpected normalized ICMP rule: %+v", icmpRule)
	}

	expanded, err := ExpandRule(icmpRule)
	if err != nil {
		t.Fatalf("ExpandRule failed: %v", err)
	}
	if len(expanded) != 1 || expanded[0].Port.MaskLen != 0 || expanded[0].CIDR.MaskLen != 24 {
		t.Fatalf("unexpected ICMP expansion: %+v", expanded)
	}
}

func TestSplitPortRangeExactCoverage(t *testing.T) {
	assertRange := func(start, end uint16, wantCount int) {
		t.Helper()
		prefixes, err := SplitPortRange(start, end)
		if err != nil {
			t.Fatalf("SplitPortRange(%d, %d) error: %v", start, end, err)
		}
		if wantCount > 0 && len(prefixes) != wantCount {
			t.Fatalf("SplitPortRange(%d, %d) len=%d, want %d: %+v", start, end, len(prefixes), wantCount, prefixes)
		}
		if len(prefixes) > 30 {
			t.Fatalf("SplitPortRange(%d, %d) produced %d prefixes (>30)", start, end, len(prefixes))
		}

		var covered [65536]int
		for _, pf := range prefixes {
			if pf.MaskLen > 16 {
				t.Fatalf("invalid port masklen %d", pf.MaskLen)
			}
			if Ntohs(pf.NetPort) != pf.Port {
				t.Fatalf("NetPort mismatch for port %d", pf.Port)
			}
			size := 1 << (16 - pf.MaskLen)
			if int(pf.Port)%size != 0 {
				t.Fatalf("unaligned prefix %+v (size=%d)", pf, size)
			}
			for p := int(pf.Port); p < int(pf.Port)+size; p++ {
				covered[p]++
			}
		}

		for p := 0; p < 65536; p++ {
			want := 0
			if p >= int(start) && p <= int(end) {
				want = 1
			}
			if covered[p] != want {
				t.Fatalf("port %d in range [%d,%d]: covered=%d, want=%d", p, start, end, covered[p], want)
			}
		}
	}

	assertRange(0, 65535, 1)
	assertRange(0, 0, 1)
	assertRange(65535, 65535, 1)
	assertRange(80, 80, 1)
	assertRange(19000, 19003, 1)
	assertRange(1023, 1025, 2)
	assertRange(1, 65534, 30)
	assertRange(1024, 65535, 6)

	rng := rand.New(rand.NewSource(20261215))
	for i := 0; i < 200; i++ {
		a := uint16(rng.Intn(65536))
		b := uint16(rng.Intn(65536))
		if a > b {
			a, b = b, a
		}
		assertRange(a, b, 0)
	}
}

func TestParsePortRangeAndInvalidRules(t *testing.T) {
	if s, e, err := ParsePortRange("any"); err != nil || s != 0 || e != 65535 {
		t.Fatalf("ParsePortRange(any) = (%d, %d, %v)", s, e, err)
	}
	if s, e, err := ParsePortRange("8080"); err != nil || s != 8080 || e != 8080 {
		t.Fatalf("ParsePortRange(8080) = (%d, %d, %v)", s, e, err)
	}
	if s, e, err := ParsePortRange("1000-2000"); err != nil || s != 1000 || e != 2000 {
		t.Fatalf("ParsePortRange(1000-2000) = (%d, %d, %v)", s, e, err)
	}
	if _, _, err := ParsePortRange("2000-1000"); err == nil {
		t.Fatal("expected error for reversed port range")
	}
	if _, _, err := ParseIPv4CIDR("2001:db8::/32"); err == nil {
		t.Fatal("expected error for IPv6 CIDR")
	}
}

func TestModelEnumsAllConvertersAndStrings(t *testing.T) {
	// NicMode
	modeStrs := map[NicMode]string{
		ModeSetup:         "setup",
		ModeBlacklistTest: "blacklist-test",
		ModeWhitelistTest: "whitelist-test",
		ModeBlacklist:     "blacklist",
		ModeWhitelist:     "whitelist",
	}
	for m, wantStr := range modeStrs {
		if !m.Valid() {
			t.Fatalf("expected %v valid", m)
		}
		if got := m.String(); got != wantStr {
			t.Fatalf("mode.String() = %q, want %q", got, wantStr)
		}
		parsed, err := ParseNicMode("  " + wantStr + " ")
		if err != nil || parsed != m {
			t.Fatalf("ParseNicMode(%q) = (%v, %v), want %v", wantStr, parsed, err, m)
		}
	}
	if NicMode(99).Valid() {
		t.Fatal("expected NicMode(99) invalid")
	}
	if got := NicMode(99).String(); got != "unknown(99)" {
		t.Fatalf("invalid NicMode.String() = %q", got)
	}
	if _, err := ParseNicMode("invalid"); err == nil {
		t.Fatal("expected ParseNicMode error")
	}
	if _, err := NicMode(99).ToBPF(); err == nil {
		t.Fatal("expected NicMode(99).ToBPF error")
	}
	if _, err := NicModeFromBPF(250); err == nil {
		t.Fatal("expected NicModeFromBPF error")
	}
	if got := NicMode(99).ToProto(); got != firewallv1.NicMode_NIC_MODE_UNSPECIFIED {
		t.Fatalf("invalid NicMode.ToProto() = %v", got)
	}
	if _, err := NicModeFromProto(firewallv1.NicMode_NIC_MODE_UNSPECIFIED); err == nil {
		t.Fatal("expected NicModeFromProto error")
	}

	// ListType
	for _, tc := range []struct {
		lt    ListType
		alias string
		str   string
	}{
		{ListBlacklist, "black", "blacklist"},
		{ListWhitelist, "white", "whitelist"},
	} {
		if !tc.lt.Valid() || tc.lt.String() != tc.str {
			t.Fatalf("ListType %v mismatch", tc.lt)
		}
		if got, err := ParseListType(tc.alias); err != nil || got != tc.lt {
			t.Fatalf("ParseListType(%q) = (%v, %v)", tc.alias, got, err)
		}
		if got, err := ParseListType(tc.str); err != nil || got != tc.lt {
			t.Fatalf("ParseListType(%q) = (%v, %v)", tc.str, got, err)
		}
		b, err := tc.lt.ToBPF()
		if err != nil {
			t.Fatalf("ListType.ToBPF: %v", err)
		}
		if back, err := ListTypeFromBPF(b); err != nil || back != tc.lt {
			t.Fatalf("ListTypeFromBPF(%d) = (%v, %v)", b, back, err)
		}
		if back, err := ListTypeFromProto(tc.lt.ToProto()); err != nil || back != tc.lt {
			t.Fatalf("ListTypeFromProto = (%v, %v)", back, err)
		}
	}
	if ListType(9).Valid() || ListType(9).String() != "unknown(9)" {
		t.Fatal("invalid ListType check failed")
	}
	if _, err := ParseListType("other"); err == nil {
		t.Fatal("expected ParseListType error")
	}
	if _, err := ListType(9).ToBPF(); err == nil {
		t.Fatal("expected ListType.ToBPF error")
	}
	if _, err := ListTypeFromBPF(99); err == nil {
		t.Fatal("expected ListTypeFromBPF error")
	}
	if ListType(9).ToProto() != firewallv1.ListType_LIST_TYPE_UNSPECIFIED {
		t.Fatal("expected LIST_TYPE_UNSPECIFIED")
	}
	if _, err := ListTypeFromProto(firewallv1.ListType_LIST_TYPE_UNSPECIFIED); err == nil {
		t.Fatal("expected ListTypeFromProto error")
	}

	// Direction
	for _, tc := range []struct {
		dir   Direction
		alias string
		str   string
	}{
		{DirIngress, "in", "ingress"},
		{DirEgress, "out", "egress"},
	} {
		if !tc.dir.Valid() || tc.dir.String() != tc.str {
			t.Fatalf("Direction %v mismatch", tc.dir)
		}
		if got, err := ParseDirection(tc.alias); err != nil || got != tc.dir {
			t.Fatalf("ParseDirection(%q) = (%v, %v)", tc.alias, got, err)
		}
		if got, err := ParseDirection(tc.str); err != nil || got != tc.dir {
			t.Fatalf("ParseDirection(%q) = (%v, %v)", tc.str, got, err)
		}
		b, err := tc.dir.ToBPF()
		if err != nil {
			t.Fatalf("Direction.ToBPF: %v", err)
		}
		if back, err := DirectionFromBPF(b); err != nil || back != tc.dir {
			t.Fatalf("DirectionFromBPF(%d) = (%v, %v)", b, back, err)
		}
		if back, err := DirectionFromProto(tc.dir.ToProto()); err != nil || back != tc.dir {
			t.Fatalf("DirectionFromProto = (%v, %v)", back, err)
		}
	}
	if Direction(9).Valid() || Direction(9).String() != "unknown(9)" {
		t.Fatal("invalid Direction check failed")
	}
	if _, err := ParseDirection("both"); err == nil {
		t.Fatal("expected ParseDirection error")
	}
	if _, err := Direction(9).ToBPF(); err == nil {
		t.Fatal("expected Direction.ToBPF error")
	}
	if _, err := DirectionFromBPF(99); err == nil {
		t.Fatal("expected DirectionFromBPF error")
	}
	if Direction(9).ToProto() != firewallv1.Direction_DIRECTION_UNSPECIFIED {
		t.Fatal("expected DIRECTION_UNSPECIFIED")
	}
	if _, err := DirectionFromProto(firewallv1.Direction_DIRECTION_UNSPECIFIED); err == nil {
		t.Fatal("expected DirectionFromProto error")
	}

	// Protocol（IANA 协议号 1~255）
	for _, tc := range []struct {
		p   Protocol
		str string
	}{
		{ProtoICMP, "icmp"},
		{ProtoTCP, "tcp"},
		{ProtoUDP, "udp"},
		{ProtoDCCP, "dccp"},
		{ProtoGRE, "gre"},
		{ProtoESP, "esp"},
		{ProtoAH, "ah"},
		{ProtoICMPv6, "icmpv6"},
		{ProtoIGMP, "igmp"},
		{ProtoOSPF, "ospf"},
		{ProtoVRRP, "vrrp"},
		{ProtoIPIP, "ipip"},
		{ProtoSCTP, "sctp"},
		{ProtoUDPLite, "udplite"},
		{Protocol(200), "200"},
	} {
		if !tc.p.Valid() || tc.p.String() != tc.str {
			t.Fatalf("Protocol %v mismatch: str=%q want=%q", tc.p, tc.p.String(), tc.str)
		}
		if got, err := ParseProtocol(tc.str); err != nil || got != tc.p {
			t.Fatalf("ParseProtocol(%q) = (%v, %v)", tc.str, got, err)
		}
	}
	if !ProtoTCP.HasPorts() || !ProtoUDP.HasPorts() || !ProtoSCTP.HasPorts() || !ProtoDCCP.HasPorts() || !ProtoUDPLite.HasPorts() {
		t.Fatal("port-based protocols should report HasPorts()=true")
	}
	if ProtoICMP.HasPorts() || ProtoICMPv6.HasPorts() || ProtoGRE.HasPorts() || Protocol(200).HasPorts() {
		t.Fatal("non-port protocols should report HasPorts()=false")
	}
	if Protocol(0).Valid() || Protocol(0).String() != "unknown(0)" {
		t.Fatal("invalid Protocol(0) check failed")
	}
	for _, bad := range []string{"", "0", "256", "-1", "unknownproto"} {
		if _, err := ParseProtocol(bad); err == nil {
			t.Fatalf("expected ParseProtocol(%q) error", bad)
		}
	}
	if _, err := Protocol(0).ToBPF(); err == nil {
		t.Fatal("expected Protocol(0).ToBPF error")
	}
	if _, err := ProtocolFromBPF(0); err == nil {
		t.Fatal("expected ProtocolFromBPF(0) error")
	}
	if Protocol(47).ToProto() != 47 {
		t.Fatal("expected Protocol(47).ToProto() == 47")
	}
	if _, err := ProtocolFromProto(0); err == nil {
		t.Fatal("expected ProtocolFromProto(0) error")
	}
	if _, err := ProtocolFromProto(256); err == nil {
		t.Fatal("expected ProtocolFromProto(256) error")
	}

	// BlockReason
	reasons := []struct {
		r     BlockReason
		str   string
		proto firewallv1.BlockReason
	}{
		{ReasonBlacklist, "blacklist", firewallv1.BlockReason_BLOCK_REASON_BLACKLIST},
		{ReasonWhitelistDrop, "whitelist-drop", firewallv1.BlockReason_BLOCK_REASON_WHITELIST_DROP},
		{ReasonFragment, "fragment", firewallv1.BlockReason_BLOCK_REASON_FRAGMENT},
		{ReasonMalformed, "malformed", firewallv1.BlockReason_BLOCK_REASON_MALFORMED},
	}
	for _, tc := range reasons {
		if tc.r.String() != tc.str || tc.r.ToProto() != tc.proto {
			t.Fatalf("BlockReason %v mismatch: str=%q proto=%v", tc.r, tc.r.String(), tc.r.ToProto())
		}
	}
	if BlockReasonFromBPF(200) != 0 || BlockReason(99).String() != "unknown(99)" ||
		BlockReason(99).ToProto() != firewallv1.BlockReason_BLOCK_REASON_UNSPECIFIED {
		t.Fatal("unknown BlockReason mismatch")
	}
}

func TestRuleConversionsValidationsAndParsers(t *testing.T) {
	// /0 IP 掩码截断与 ToProto / RuleFromProto（利用 streamIfindex 补全 ifindex=0）。
	if got := MaskIPv4HostU32(0x12345678, 0); got != 0 {
		t.Fatalf("MaskIPv4HostU32 /0 = %#x, want 0", got)
	}
	if got := MaskIPv4HostU32(0x12345678, 32); got != 0x12345678 {
		t.Fatalf("MaskIPv4HostU32 /32 = %#x", got)
	}

	orig := Rule{
		RuleID:       99,
		Ifindex:      5,
		ListType:     ListWhitelist,
		Direction:    DirEgress,
		PeerIP:       0x0A010203,
		PrefixLen:    24,
		Protocol:     ProtoTCP,
		DstPortStart: 8000,
		DstPortEnd:   8003,
	}
	norm, err := orig.NormalizeAndValidate()
	if err != nil {
		t.Fatalf("NormalizeAndValidate: %v", err)
	}
	pr := norm.ToProto()
	if pr.RuleId != 99 || pr.Ifindex != 5 || pr.PeerIp != 0x0A010200 || pr.Prefixlen != 24 ||
		pr.DstPortStart != 8000 || pr.DstPortEnd != 8003 {
		t.Fatalf("unexpected Rule.ToProto: %+v", pr)
	}

	pr.Ifindex = 0
	back, err := RuleFromProto(pr, 5)
	if err != nil || back != norm {
		t.Fatalf("RuleFromProto with streamIfindex = (%+v, %v), want %+v", back, err, norm)
	}

	// ExpandRule on TCP range
	keys, err := ExpandRule(norm)
	if err != nil || len(keys) != 1 || keys[0].Port.Port != 8000 || keys[0].Port.MaskLen != 14 {
		t.Fatalf("unexpected TCP ExpandRule: %+v, err=%v", keys, err)
	}

	// RuleFromProto invalid cases
	badProtoCases := []struct {
		name      string
		pr        *firewallv1.Rule
		streamIdx uint32
	}{
		{name: "nil rule", pr: nil},
		{
			name: "ifindex mismatch",
			pr: &firewallv1.Rule{
				RuleId: 1, Ifindex: 2, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
				Direction: firewallv1.Direction_DIRECTION_INGRESS, Protocol: uint32(ProtoTCP),
			},
			streamIdx: 3,
		},
		{
			name: "bad list type",
			pr: &firewallv1.Rule{
				RuleId: 1, Ifindex: 2, Direction: firewallv1.Direction_DIRECTION_INGRESS, Protocol: uint32(ProtoTCP),
			},
		},
		{
			name: "bad direction",
			pr: &firewallv1.Rule{
				RuleId: 1, Ifindex: 2, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST, Protocol: uint32(ProtoTCP),
			},
		},
		{
			name: "bad protocol",
			pr: &firewallv1.Rule{
				RuleId: 1, Ifindex: 2, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST, Direction: firewallv1.Direction_DIRECTION_INGRESS,
			},
		},
		{
			name: "prefixlen > 32",
			pr: &firewallv1.Rule{
				RuleId: 1, Ifindex: 2, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
				Direction: firewallv1.Direction_DIRECTION_INGRESS, Protocol: uint32(ProtoTCP), Prefixlen: 33,
			},
		},
		{
			name: "port > 65535",
			pr: &firewallv1.Rule{
				RuleId: 1, Ifindex: 2, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
				Direction: firewallv1.Direction_DIRECTION_INGRESS, Protocol: uint32(ProtoTCP), DstPortEnd: 70000,
			},
		},
	}
	for _, tc := range badProtoCases {
		if _, err := RuleFromProto(tc.pr, tc.streamIdx); err == nil {
			t.Fatalf("RuleFromProto(%s) expected error", tc.name)
		}
	}

	// NormalizeAndValidate / ExpandRule error paths
	invalidRules := []Rule{
		{RuleID: 0, Ifindex: 1, ListType: ListBlacklist, Direction: DirIngress, Protocol: ProtoTCP},
		{RuleID: 1, Ifindex: 0, ListType: ListBlacklist, Direction: DirIngress, Protocol: ProtoTCP},
		{RuleID: 1, Ifindex: 1, ListType: 99, Direction: DirIngress, Protocol: ProtoTCP},
		{RuleID: 1, Ifindex: 1, ListType: ListBlacklist, Direction: 99, Protocol: ProtoTCP},
		{RuleID: 1, Ifindex: 1, ListType: ListBlacklist, Direction: DirIngress, PrefixLen: 33, Protocol: ProtoTCP},
		{RuleID: 1, Ifindex: 1, ListType: ListBlacklist, Direction: DirIngress, Protocol: 0},
		{RuleID: 1, Ifindex: 1, ListType: ListBlacklist, Direction: DirIngress, Protocol: ProtoUDP, DstPortStart: 500, DstPortEnd: 100},
	}
	for i, r := range invalidRules {
		if _, err := r.NormalizeAndValidate(); err == nil {
			t.Fatalf("invalidRules[%d] NormalizeAndValidate expected error", i)
		}
		if _, err := ExpandRule(r); err == nil {
			t.Fatalf("invalidRules[%d] ExpandRule expected error", i)
		}
	}

	if _, err := SplitCIDR(0, 33); err == nil {
		t.Fatal("expected SplitCIDR /33 error")
	}
	if _, err := SplitPortRange(10, 5); err == nil {
		t.Fatal("expected SplitPortRange reversed error")
	}

	// ParseIPv4CIDR single IP & errors
	if ip, plen, err := ParseIPv4CIDR("192.168.10.20"); err != nil || ip != 0xC0A80A14 || plen != 32 {
		t.Fatalf("ParseIPv4CIDR single = (%#x, %d, %v)", ip, plen, err)
	}
	for _, s := range []string{"", "999.1.1.1", "2001:db8::1", "::ffff:10.0.0.1", "10.0.0.1/33"} {
		if _, _, err := ParseIPv4CIDR(s); err == nil {
			t.Fatalf("ParseIPv4CIDR(%q) expected error", s)
		}
	}
	for _, s := range []string{"", "70000", "1-2-3", "abc-10", "10-xyz"} {
		if _, _, err := ParsePortRange(s); err == nil {
			t.Fatalf("ParsePortRange(%q) expected error", s)
		}
	}
}

func TestIPv6ParsingMappedAddressesAndProtoValidation(t *testing.T) {
	// ::/0 拆分
	c0, err := SplitCIDR6([16]byte{}, 0)
	if err != nil || len(c0) != 2 || c0[0].MaskLen != 1 || c0[1].MaskLen != 1 || c0[1].NetIP6[0] != 0x80 {
		t.Fatalf("SplitCIDR6(::/0) = (%+v, %v)", c0, err)
	}
	if _, err := SplitCIDR6([16]byte{}, 129); err == nil {
		t.Fatal("expected SplitCIDR6 /129 error")
	}

	// ParseCIDR 自动识别 v4/v6 与 ::ffff: 映射规则
	fam, ip4, _, plen, err := ParseCIDR("::ffff:192.0.2.1")
	if err != nil || fam != FamilyIPv4 || ip4 != 0xC0000201 || plen != 32 {
		t.Fatalf("mapped single = (%v, %#x, %d, %v)", fam, ip4, plen, err)
	}
	fam, ip4, _, plen, err = ParseCIDR("::ffff:192.0.2.0/120")
	if err != nil || fam != FamilyIPv4 || ip4 != 0xC0000200 || plen != 24 {
		t.Fatalf("mapped /120 = (%v, %#x, %d, %v)", fam, ip4, plen, err)
	}
	fam, ip4, _, plen, err = ParseCIDR("::ffff:0:0/96")
	if err != nil || fam != FamilyIPv4 || ip4 != 0 || plen != 0 {
		t.Fatalf("mapped /96 = (%v, %#x, %d, %v)", fam, ip4, plen, err)
	}
	fam, _, ip6, plen, err := ParseCIDR("::ffff:0:0/64")
	if err != nil || fam != FamilyIPv6 || ip6 != ([16]byte{}) || plen != 64 {
		t.Fatalf("mapped /64 should stay IPv6 normalized to ::/64, got (%v, %x, %d, %v)", fam, ip6, plen, err)
	}
	fam, _, ip6, plen, err = ParseCIDR("2001:db8::1/64")
	if err != nil || fam != FamilyIPv6 || plen != 64 || FormatIPv6(ip6) != "2001:db8::" {
		t.Fatalf("ipv6 /64 = (%v, %s, %d, %v)", fam, FormatIPv6(ip6), plen, err)
	}
	if _, _, _, _, err := ParseCIDR("fe80::1%eth0"); err == nil {
		t.Fatal("expected error for IPv6 zone id")
	}

	// Proto 兼容与冲突校验
	zero16 := make([]byte, 16)
	rV6Zero, err := RuleFromProto(&firewallv1.Rule{
		RuleId: 1, Ifindex: 2, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
		Direction: firewallv1.Direction_DIRECTION_INGRESS, Family: firewallv1.IpFamily_IP_FAMILY_IPV6,
		PeerIpV6: zero16, Prefixlen: 0, Protocol: uint32(ProtoICMPv6),
	}, 2)
	if err != nil || rV6Zero.Family != FamilyIPv6 || rV6Zero.PrefixLen != 0 {
		t.Fatalf("RuleFromProto(::/0) = (%+v, %v)", rV6Zero, err)
	}
	// IPv6 留空 peer_ip_v6 必须报错
	if _, err := RuleFromProto(&firewallv1.Rule{
		RuleId: 2, Ifindex: 2, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
		Direction: firewallv1.Direction_DIRECTION_INGRESS, Family: firewallv1.IpFamily_IP_FAMILY_IPV6,
		Prefixlen: 0, Protocol: uint32(ProtoTCP),
	}, 2); err == nil {
		t.Fatal("expected error when family=ipv6 has empty peer_ip_v6")
	}
	// 双字段冲突必须报错
	if _, err := RuleFromProto(&firewallv1.Rule{
		RuleId: 3, Ifindex: 2, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
		Direction: firewallv1.Direction_DIRECTION_INGRESS, Family: firewallv1.IpFamily_IP_FAMILY_IPV6,
		PeerIp: 0x0A000001, PeerIpV6: zero16, Prefixlen: 64, Protocol: uint32(ProtoTCP),
	}, 2); err == nil {
		t.Fatal("expected conflict error")
	}
	if _, err := RuleFromProto(&firewallv1.Rule{
		RuleId: 4, Ifindex: 2, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
		Direction: firewallv1.Direction_DIRECTION_INGRESS, Family: firewallv1.IpFamily_IP_FAMILY_IPV4,
		PeerIpV6: zero16, Prefixlen: 24, Protocol: uint32(ProtoTCP),
	}, 2); err == nil {
		t.Fatal("expected conflict error for ipv4 with peer_ip_v6")
	}
	// 映射前缀经 Proto 传入后应规范化为 IPv4 回显
	mapped := make([]byte, 16)
	mapped[10], mapped[11], mapped[12], mapped[13], mapped[14], mapped[15] = 0xff, 0xff, 192, 0, 2, 10
	rMapped, err := RuleFromProto(&firewallv1.Rule{
		RuleId: 5, Ifindex: 2, ListType: firewallv1.ListType_LIST_TYPE_WHITELIST,
		Direction: firewallv1.Direction_DIRECTION_INGRESS, Family: firewallv1.IpFamily_IP_FAMILY_IPV6,
		PeerIpV6: mapped, Prefixlen: 120, Protocol: uint32(ProtoTCP), DstPortStart: 443, DstPortEnd: 443,
	}, 2)
	if err != nil || rMapped.Family != FamilyIPv4 || rMapped.PeerIP != 0xC0000200 || rMapped.PrefixLen != 24 {
		t.Fatalf("mapped rule normalization = (%+v, %v)", rMapped, err)
	}
	if pr := rMapped.ToProto(); pr.Family != firewallv1.IpFamily_IP_FAMILY_IPV4 || len(pr.PeerIpV6) != 0 || pr.PeerIp != 0xC0000200 {
		t.Fatalf("normalized mapped ToProto = %+v", pr)
	}

	// FormatMask6Bitmap
	var bm [4]uint32
	bm[1] = (1 << 15) | (1 << 31) // /48, /64
	bm[3] = 1 << 31               // /128
	if got := FormatMask6Bitmap(bm); got != "/128,/64,/48" {
		t.Fatalf("FormatMask6Bitmap = %q, want /128,/64,/48", got)
	}
	if got := FormatMask6Bitmap([4]uint32{}); got != "-" {
		t.Fatalf("empty FormatMask6Bitmap = %q, want -", got)
	}
}

func TestICMPTypeCodeValidationAndExpand(t *testing.T) {
	// 1. ICMPv6 未指定 Type/Code -> /0
	rAll := Rule{
		RuleID: 1, Ifindex: 2, ListType: ListWhitelist, Direction: DirIngress,
		Family: FamilyIPv6, PrefixLen: 0, Protocol: ProtoICMPv6,
	}
	keys, err := ExpandRule(rAll)
	if err != nil || len(keys) != 2 || keys[0].Port.Port != 0 || keys[0].Port.MaskLen != 0 {
		t.Fatalf("expand icmpv6 all = (%+v, %v)", keys, err)
	}

	// 2. ICMPv6 仅指定 Type=135 -> /8 (135<<8)
	rType := rAll
	rType.HasICMPType, rType.ICMPType = true, 135
	keys, err = ExpandRule(rType)
	if err != nil || len(keys) != 2 || keys[0].Port.Port != (135<<8) || keys[0].Port.NetPort != Htons(135<<8) || keys[0].Port.MaskLen != 8 {
		t.Fatalf("expand icmpv6 type=135 = (%+v, %v)", keys, err)
	}

	// 3. IPv4 ICMP 指定 Type=0, Code=0（确保 0 值不与未设置混淆）-> /16
	rZero := Rule{
		RuleID: 2, Ifindex: 2, ListType: ListWhitelist, Direction: DirIngress,
		Family: FamilyIPv4, PeerIP: 0x0A000001, PrefixLen: 32, Protocol: ProtoICMP,
		HasICMPType: true, ICMPType: 0, HasICMPCode: true, ICMPCode: 0,
	}
	keys, err = ExpandRule(rZero)
	if err != nil || len(keys) != 1 || keys[0].Port.Port != 0 || keys[0].Port.MaskLen != 16 {
		t.Fatalf("expand icmp type=0,code=0 = (%+v, %v)", keys, err)
	}
	pr := rZero.ToProto()
	if pr.IcmpType == nil || *pr.IcmpType != 0 || pr.IcmpCode == nil || *pr.IcmpCode != 0 {
		t.Fatalf("ToProto lost zero icmp_type/icmp_code: %+v", pr)
	}
	roundTrip, err := RuleFromProto(pr, 2)
	if err != nil || !roundTrip.HasICMPType || roundTrip.ICMPType != 0 || !roundTrip.HasICMPCode || roundTrip.ICMPCode != 0 {
		t.Fatalf("RuleFromProto roundtrip zero icmp = (%+v, %v)", roundTrip, err)
	}

	// 4. ICMPv6 Type=3, Code=1 -> /16 ((3<<8)|1)
	rTC := rType
	rTC.ICMPType, rTC.HasICMPCode, rTC.ICMPCode = 3, true, 1
	keys, err = ExpandRule(rTC)
	want := uint16((3 << 8) | 1)
	if err != nil || len(keys) != 2 || keys[0].Port.Port != want || keys[0].Port.NetPort != Htons(want) || keys[0].Port.MaskLen != 16 {
		t.Fatalf("expand icmpv6 type=3,code=1 = (%+v, %v)", keys, err)
	}

	// 5. 非法组合均应拒绝
	t135 := uint32(135)
	c0 := uint32(0)
	bad256 := uint32(256)
	for name, bad := range map[string]*firewallv1.Rule{
		"non_icmp_with_type": {
			RuleId: 10, Ifindex: 2, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
			Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0A000001, Prefixlen: 32,
			Protocol: uint32(ProtoTCP), IcmpType: &t135,
		},
		"code_without_type": {
			RuleId: 11, Ifindex: 2, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
			Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0A000001, Prefixlen: 32,
			Protocol: uint32(ProtoICMP), IcmpCode: &c0,
		},
		"type_out_of_range": {
			RuleId: 12, Ifindex: 2, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
			Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0A000001, Prefixlen: 32,
			Protocol: uint32(ProtoICMP), IcmpType: &bad256,
		},
		"code_out_of_range": {
			RuleId: 13, Ifindex: 2, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
			Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0A000001, Prefixlen: 32,
			Protocol: uint32(ProtoICMP), IcmpType: &t135, IcmpCode: &bad256,
		},
	} {
		if _, err := RuleFromProto(bad, 2); err == nil {
			t.Fatalf("%s: expected validation error", name)
		}
	}
	if !ProtoICMP.HasICMPTypeCode() || !ProtoICMPv6.HasICMPTypeCode() || ProtoTCP.HasICMPTypeCode() || ProtoGRE.HasICMPTypeCode() {
		t.Fatal("HasICMPTypeCode mismatch")
	}
}

func TestAnyProtocolValidationRoundTripAndExpand(t *testing.T) {
	// 1. IPv4 / IPv6 any_protocol 合法往返与预编译展开（端口键固定 0/0）。
	ip6 := [16]byte{0x20, 0x01, 0x0d, 0xb8}
	for _, r := range []Rule{
		{
			RuleID: 1, Ifindex: 2, ListType: ListBlacklist, Direction: DirIngress,
			Family: FamilyIPv4, PeerIP: 0x0A000000, PrefixLen: 24, AnyProtocol: true,
		},
		{
			RuleID: 2, Ifindex: 2, ListType: ListWhitelist, Direction: DirEgress,
			Family: FamilyIPv6, PeerIPv6: ip6, PrefixLen: 48, AnyProtocol: true,
		},
		{
			RuleID: 3, Ifindex: 2, ListType: ListBlacklist, Direction: DirIngress,
			Family: FamilyIPv6, PrefixLen: 0, AnyProtocol: true,
		},
	} {
		norm, err := r.NormalizeAndValidate()
		if err != nil {
			t.Fatalf("rule %d NormalizeAndValidate failed: %v", r.RuleID, err)
		}
		pb := norm.ToProto()
		if !pb.AnyProtocol || pb.Protocol != 0 {
			t.Fatalf("rule %d ToProto mismatch: %+v", r.RuleID, pb)
		}
		got, err := RuleFromProto(pb, 2)
		if err != nil || got != norm {
			t.Fatalf("rule %d round-trip mismatch: got=(%+v, %v) want=%+v", r.RuleID, got, err, norm)
		}
		keys, err := ExpandRule(norm)
		if err != nil {
			t.Fatalf("rule %d ExpandRule failed: %v", r.RuleID, err)
		}
		wantLen := 1
		if norm.PrefixLen == 0 {
			wantLen = 2
		}
		if len(keys) != wantLen {
			t.Fatalf("rule %d expanded len=%d, want %d", r.RuleID, len(keys), wantLen)
		}
		for _, k := range keys {
			if !k.AnyProtocol || k.Protocol != 0 || k.Port.Port != 0 || k.Port.MaskLen != 0 {
				t.Fatalf("rule %d unexpected compiled key: %+v", r.RuleID, k)
			}
		}
	}

	// 2. 非法组合均应拒收，且 any_protocol=false + protocol=0 仍必须拒收。
	badProto := uint32(ProtoTCP)
	badICMP := uint32(135)
	for name, pr := range map[string]*firewallv1.Rule{
		"any_false_zero_proto": {
			RuleId: 1, Ifindex: 2, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
			Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0A000001, Prefixlen: 32,
			Protocol: 0, AnyProtocol: false,
		},
		"any_with_nonzero_proto": {
			RuleId: 2, Ifindex: 2, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
			Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0A000001, Prefixlen: 32,
			Protocol: badProto, AnyProtocol: true,
		},
		"any_with_dst_port": {
			RuleId: 3, Ifindex: 2, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
			Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0A000001, Prefixlen: 32,
			AnyProtocol: true, DstPortStart: 80, DstPortEnd: 80,
		},
		"any_with_icmp_type": {
			RuleId: 4, Ifindex: 2, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
			Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0A000001, Prefixlen: 32,
			AnyProtocol: true, IcmpType: &badICMP,
		},
	} {
		if _, err := RuleFromProto(pr, 2); err == nil {
			t.Fatalf("%s: expected validation error", name)
		}
	}

	// 3. FormatNicFlags 格式化校验。
	if got := FormatNicFlags(0); got != "-" {
		t.Fatalf("FormatNicFlags(0) = %q, want '-'", got)
	}
	if got := FormatNicFlags(bpf.NicFlagAnyV4Black | bpf.NicFlagAnyV6White); got != "v4-black,v6-white" {
		t.Fatalf("FormatNicFlags combo = %q, want 'v4-black,v6-white'", got)
	}
}
