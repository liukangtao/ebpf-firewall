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
	if ProtoICMP.HasPorts() || ProtoGRE.HasPorts() || Protocol(200).HasPorts() {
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
