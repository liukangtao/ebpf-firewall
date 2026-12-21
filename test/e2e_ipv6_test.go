//go:build e2e

package test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"

	"ebpf-firewall/internal/bpf"
	"ebpf-firewall/internal/config"
	"ebpf-firewall/internal/engine"
	"ebpf-firewall/internal/model"
)

const (
	e2eTCActOK   uint32 = 0
	e2eTCActShot uint32 = 2
	e2eIfindex   uint32 = 1
)

func buildEthIPv6Pkt(vlans []uint16, nexthdr uint8, srcIP, dstIP [16]byte, extHeaders []byte, l4 []byte) []byte {
	return buildEthIPv6PktWithHopLimit(vlans, nexthdr, 64, srcIP, dstIP, extHeaders, l4)
}

func buildEthIPv6PktWithHopLimit(vlans []uint16, nexthdr, hopLimit uint8, srcIP, dstIP [16]byte, extHeaders []byte, l4 []byte) []byte {
	var buf bytes.Buffer
	// Eth dst(6) + src(6)
	buf.Write(make([]byte, 12))
	for _, tpid := range vlans {
		_ = binary.Write(&buf, binary.BigEndian, tpid)
		_ = binary.Write(&buf, binary.BigEndian, uint16(100))
	}
	_ = binary.Write(&buf, binary.BigEndian, uint16(0x86DD))

	// IPv6 固定头 40B
	var hdr [40]byte
	hdr[0] = 0x60 // version=6
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(extHeaders)+len(l4)))
	hdr[6] = nexthdr
	hdr[7] = hopLimit
	copy(hdr[8:24], srcIP[:])
	copy(hdr[24:40], dstIP[:])
	buf.Write(hdr[:])
	buf.Write(extHeaders)
	buf.Write(l4)
	return buf.Bytes()
}

func buildEthIPv4ICMPPkt(srcIP, dstIP uint32, typ, code uint8) []byte {
	var buf bytes.Buffer
	buf.Write(make([]byte, 12))
	_ = binary.Write(&buf, binary.BigEndian, uint16(0x0800))
	var ip [20]byte
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 28)
	ip[8] = 64
	ip[9] = uint8(model.ProtoICMP)
	binary.BigEndian.PutUint32(ip[12:16], srcIP)
	binary.BigEndian.PutUint32(ip[16:20], dstIP)
	buf.Write(ip[:])
	icmp := []byte{typ, code, 0, 0, 0, 0, 0, 0}
	buf.Write(icmp)
	return buf.Bytes()
}

func makeExtHdr8(nextHdr uint8) []byte {
	// Hop-by-Hop(0) / Routing(43) / DestOpts(60)：hdrlen=0 -> (0+1)*8 = 8B
	return []byte{nextHdr, 0, 0, 0, 0, 0, 0, 0}
}

func makeAHHdr(nextHdr uint8) []byte {
	// AH(51)：hdrlen=1 -> (1+2)*4 = 12B
	return []byte{nextHdr, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
}

func makeTCPHdr(srcPort, dstPort uint16, flags uint8) []byte {
	var b [20]byte
	binary.BigEndian.PutUint16(b[0:2], srcPort)
	binary.BigEndian.PutUint16(b[2:4], dstPort)
	b[12] = 0x50 // doff = 5
	b[13] = flags
	return b[:]
}

func makeUDPHdr(srcPort, dstPort uint16) []byte {
	var b [8]byte
	binary.BigEndian.PutUint16(b[0:2], srcPort)
	binary.BigEndian.PutUint16(b[2:4], dstPort)
	binary.BigEndian.PutUint16(b[4:6], 8)
	return b[:]
}

func makeL4PortsHdr(srcPort, dstPort uint16, size int) []byte {
	b := make([]byte, size)
	binary.BigEndian.PutUint16(b[0:2], srcPort)
	binary.BigEndian.PutUint16(b[2:4], dstPort)
	return b
}

func makeICMPv6Hdr(typ, code uint8, size int) []byte {
	b := make([]byte, size)
	b[0] = typ
	b[1] = code
	return b
}

func mustIPv6Bytes(t *testing.T, s string) [16]byte {
	t.Helper()
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is6() {
		t.Fatalf("parse ipv6 %q: %v", s, err)
	}
	return addr.As16()
}

func runTCProg(t *testing.T, prog *ebpf.Program, pkt []byte, ifindex uint32) uint32 {
	t.Helper()
	// struct __sk_buff 前 44 字节：offset 36=ingress_ifindex, offset 40=ifindex。
	var ctxBuf [44]byte
	binary.LittleEndian.PutUint32(ctxBuf[36:40], ifindex)
	binary.LittleEndian.PutUint32(ctxBuf[40:44], ifindex)
	opts := ebpf.RunOptions{
		Data:    pkt,
		Context: ctxBuf[:],
		Repeat:  1,
	}
	ret, err := prog.Run(&opts)
	if err != nil {
		t.Fatalf("prog.Run failed: %v", err)
	}
	return ret
}

type noopTC struct{}

func (noopTC) Attach(uint32, int, int) error                                 { return nil }
func (noopTC) Detach(uint32) error                                           { return nil }
func (noopTC) LinkExists(uint32) (bool, error)                               { return true, nil }
func (noopTC) WatchLinkDelete(context.Context) (<-chan uint32, <-chan error) { return nil, nil }

func TestIPv6DataPlaneAndExtHeadersE2E(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}

	cfg := config.DefaultDaemonConfig()
	cfg.NicMapSize = 16
	cfg.CTMapSize = 1024
	cfg.CT6MapSize = 1024
	cfg.AddrMapSize = 1024
	cfg.Addr6MapSize = 1024
	cfg.RuleMapSize = 4096
	cfg.CTGCInterval = 0

	objs, err := bpf.Load(cfg.ToBPFOptions())
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	defer objs.Close()

	perfSrc, err := engine.NewBPFPerfSource(objs, 64*1024)
	if err != nil {
		t.Fatalf("NewBPFPerfSource: %v", err)
	}
	eng := engine.New(cfg, "e2e-v6", engine.NewBPFMapStore(objs), noopTC{}, perfSrc, objs.IngressProg.FD(), objs.EgressProg.FD(), nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng.StartBackground(ctx)
	defer eng.Close()

	srcBL := mustIPv6Bytes(t, "2001:db8:1::10")
	srcBL64 := mustIPv6Bytes(t, "2001:db8:1::")
	srcWL := mustIPv6Bytes(t, "2001:db8:2::20")
	srcOther := mustIPv6Bytes(t, "2001:db8:9::99")
	dst := mustIPv6Bytes(t, "fd00::1")

	if _, err := eng.AttachNic(ctx, e2eIfindex, model.ModeWhitelist); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}
	_, err = eng.BatchApplyRules(ctx, e2eIfindex, []model.Rule{
		// /64 黑名单 TCP:8080 应压过 /128 白名单 TCP:8080
		{RuleID: 1, Ifindex: e2eIfindex, ListType: model.ListBlacklist, Direction: model.DirIngress, Family: model.FamilyIPv6, PeerIPv6: srcBL64, PrefixLen: 64, Protocol: model.ProtoTCP, DstPortStart: 8080, DstPortEnd: 8080},
		{RuleID: 2, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress, Family: model.FamilyIPv6, PeerIPv6: srcBL, PrefixLen: 128, Protocol: model.ProtoTCP, DstPortStart: 8080, DstPortEnd: 8080},
		// 白名单放行 TCP/UDP/SCTP/DCCP/UDPLite/ESP(50)/NoNextHdr(59)/GRE(47)
		{RuleID: 3, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress, Family: model.FamilyIPv6, PeerIPv6: srcWL, PrefixLen: 128, Protocol: model.ProtoTCP, DstPortStart: 443, DstPortEnd: 443},
		{RuleID: 4, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress, Family: model.FamilyIPv6, PeerIPv6: srcWL, PrefixLen: 128, Protocol: model.ProtoUDP, DstPortStart: 53, DstPortEnd: 53},
		{RuleID: 5, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress, Family: model.FamilyIPv6, PeerIPv6: srcWL, PrefixLen: 128, Protocol: model.ProtoSCTP, DstPortStart: 3868, DstPortEnd: 3868},
		{RuleID: 6, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress, Family: model.FamilyIPv6, PeerIPv6: srcWL, PrefixLen: 128, Protocol: model.ProtoDCCP, DstPortStart: 5000, DstPortEnd: 5000},
		{RuleID: 7, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress, Family: model.FamilyIPv6, PeerIPv6: srcWL, PrefixLen: 128, Protocol: model.ProtoUDPLite, DstPortStart: 6000, DstPortEnd: 6000},
		{RuleID: 8, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress, Family: model.FamilyIPv6, PeerIPv6: srcWL, PrefixLen: 128, Protocol: model.ProtoESP},
		{RuleID: 9, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress, Family: model.FamilyIPv6, PeerIPv6: srcWL, PrefixLen: 128, Protocol: model.Protocol(59)},
		{RuleID: 10, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress, Family: model.FamilyIPv6, PeerIPv6: srcWL, PrefixLen: 128, Protocol: model.ProtoGRE},
		{RuleID: 12, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress, Family: model.FamilyIPv6, PeerIPv6: srcWL, PrefixLen: 128, Protocol: model.Protocol(200)},
	}, nil)
	if err != nil {
		t.Fatalf("BatchApplyRules: %v", err)
	}

	// 1. 黑名单优先 & 各类带端口/无端口协议
	if got := runTCProg(t, objs.IngressProg, buildEthIPv6Pkt(nil, uint8(model.ProtoTCP), srcBL, dst, nil, makeTCPHdr(12345, 8080, 0x02)), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("expected /64 blacklist to override /128 whitelist, got %d", got)
	}
	for _, tc := range []struct {
		name string
		pkt  []byte
		want uint32
	}{
		{"tcp_wl", buildEthIPv6Pkt(nil, uint8(model.ProtoTCP), srcWL, dst, nil, makeTCPHdr(20001, 443, 0x02)), e2eTCActOK},
		{"udp_wl", buildEthIPv6Pkt(nil, uint8(model.ProtoUDP), srcWL, dst, nil, makeUDPHdr(20002, 53)), e2eTCActOK},
		{"sctp_wl", buildEthIPv6Pkt(nil, uint8(model.ProtoSCTP), srcWL, dst, nil, makeL4PortsHdr(20003, 3868, 12)), e2eTCActOK},
		{"dccp_wl", buildEthIPv6Pkt(nil, uint8(model.ProtoDCCP), srcWL, dst, nil, makeL4PortsHdr(20004, 5000, 12)), e2eTCActOK},
		{"udplite_wl", buildEthIPv6Pkt(nil, uint8(model.ProtoUDPLite), srcWL, dst, nil, makeL4PortsHdr(20005, 6000, 8)), e2eTCActOK},
		{"esp_stop", buildEthIPv6Pkt(nil, uint8(model.ProtoESP), srcWL, dst, nil, make([]byte, 16)), e2eTCActOK},
		{"nonexthdr_stop", buildEthIPv6Pkt(nil, 59, srcWL, dst, nil, nil), e2eTCActOK},
		{"gre_wl", buildEthIPv6Pkt(nil, uint8(model.ProtoGRE), srcWL, dst, nil, make([]byte, 8)), e2eTCActOK},
		{"custom_proto_200_wl", buildEthIPv6Pkt(nil, 200, srcWL, dst, nil, make([]byte, 8)), e2eTCActOK},
		// 标准扩展头 135(Mobility)/139(HIP)/140(Shim6) 必须穿透解析到内层 TCP，防止绕过黑名单端口规则
		{"mh_135_bypass_blocked", buildEthIPv6Pkt(nil, 135, srcBL, dst, makeExtHdr8(uint8(model.ProtoTCP)), makeTCPHdr(20010, 8080, 0x02)), e2eTCActShot},
		{"hip_139_bypass_blocked", buildEthIPv6Pkt(nil, 139, srcBL, dst, makeExtHdr8(uint8(model.ProtoTCP)), makeTCPHdr(20011, 8080, 0x02)), e2eTCActShot},
		{"shim6_140_bypass_blocked", buildEthIPv6Pkt(nil, 140, srcBL, dst, makeExtHdr8(uint8(model.ProtoTCP)), makeTCPHdr(20012, 8080, 0x02)), e2eTCActShot},
		{"hip_139_wl_tcp443", buildEthIPv6Pkt(nil, 139, srcWL, dst, makeExtHdr8(uint8(model.ProtoTCP)), makeTCPHdr(20013, 443, 0x02)), e2eTCActOK},
		// 实验扩展头 253/254（格式未定型）必须失败关闭（正式模式直接丢弃）
		{"exp_253_drop", buildEthIPv6Pkt(nil, 253, srcWL, dst, makeExtHdr8(uint8(model.ProtoTCP)), makeTCPHdr(20014, 443, 0x02)), e2eTCActShot},
		{"exp_254_drop", buildEthIPv6Pkt(nil, 254, srcWL, dst, makeExtHdr8(uint8(model.ProtoTCP)), makeTCPHdr(20015, 443, 0x02)), e2eTCActShot},
		// 白名单未放行 ICMPv6 时应阻断 NDP NS(135)（Hop Limit=255）
		{"ndp_blocked", buildEthIPv6PktWithHopLimit(nil, uint8(model.ProtoICMPv6), 255, srcWL, dst, nil, makeICMPv6Hdr(135, 0, 24)), e2eTCActShot},
	} {
		if got := runTCProg(t, objs.IngressProg, tc.pkt, e2eIfindex); got != tc.want {
			t.Fatalf("%s: got %d want %d", tc.name, got, tc.want)
		}
	}

	// 2. 验证反向连接命中 conntrack6_map（即使出向无规则也应快速放行）
	if got := runTCProg(t, objs.EgressProg, buildEthIPv6Pkt(nil, uint8(model.ProtoTCP), dst, srcWL, nil, makeTCPHdr(443, 20001, 0x12)), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("expected reverse IPv6 TCP packet allowed by conntrack6_map, got %d", got)
	}
	ct6, err := eng.DebugListConntrack(e2eIfindex, uint8(model.ProtoTCP), model.FamilyIPv6, 10)
	if err != nil || len(ct6) == 0 {
		t.Fatalf("expected conntrack6 entry created, got (%+v, %v)", ct6, err)
	}

	// 3. ICMPv6 Type/Code 细粒度管控、NDP Hop Limit==255 校验与无状态防串味
	if _, err := eng.BatchApplyRules(ctx, e2eIfindex, []model.Rule{
		{RuleID: 11, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress, Family: model.FamilyIPv6, PrefixLen: 0, Protocol: model.ProtoICMPv6, HasICMPType: true, ICMPType: 135},
		{RuleID: 13, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress, Family: model.FamilyIPv6, PrefixLen: 0, Protocol: model.ProtoICMPv6, HasICMPType: true, ICMPType: 136},
		{RuleID: 14, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress, Family: model.FamilyIPv6, PrefixLen: 0, Protocol: model.ProtoICMPv6, HasICMPType: true, ICMPType: 2},
		{RuleID: 15, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress, Family: model.FamilyIPv6, PrefixLen: 0, Protocol: model.ProtoICMPv6, HasICMPType: true, ICMPType: 3, HasICMPCode: true, ICMPCode: 0},
		// IPv4 ICMP 精确匹配 Type=8, Code=0
		{RuleID: 16, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress, Family: model.FamilyIPv4, PrefixLen: 0, Protocol: model.ProtoICMP, HasICMPType: true, ICMPType: 8, HasICMPCode: true, ICMPCode: 0},
	}, nil); err != nil {
		t.Fatalf("allow fine-grained icmp/icmpv6 rules: %v", err)
	}
	for _, tc := range []struct {
		name string
		pkt  []byte
		want uint32
	}{
		{"ndp_ns_hl255_allow", buildEthIPv6PktWithHopLimit(nil, uint8(model.ProtoICMPv6), 255, srcOther, dst, nil, makeICMPv6Hdr(135, 0, 24)), e2eTCActOK},
		{"ndp_na_hl255_allow", buildEthIPv6PktWithHopLimit(nil, uint8(model.ProtoICMPv6), 255, srcOther, dst, nil, makeICMPv6Hdr(136, 0, 24)), e2eTCActOK},
		{"ndp_ns_slowpath_hl255_allow", buildEthIPv6PktWithHopLimit(nil, 60, 255, srcOther, dst, makeExtHdr8(uint8(model.ProtoICMPv6)), makeICMPv6Hdr(135, 0, 24)), e2eTCActOK},
		{"ndp_ns_hl64_drop", buildEthIPv6PktWithHopLimit(nil, uint8(model.ProtoICMPv6), 64, srcOther, dst, nil, makeICMPv6Hdr(135, 0, 24)), e2eTCActShot},
		{"ndp_ns_slowpath_hl64_drop", buildEthIPv6PktWithHopLimit(nil, 60, 64, srcOther, dst, makeExtHdr8(uint8(model.ProtoICMPv6)), makeICMPv6Hdr(135, 0, 24)), e2eTCActShot},
		{"ndp_redirect_137_blocked", buildEthIPv6PktWithHopLimit(nil, uint8(model.ProtoICMPv6), 255, srcOther, dst, nil, makeICMPv6Hdr(137, 0, 24)), e2eTCActShot},
		{"icmpv6_echo_128_blocked", buildEthIPv6PktWithHopLimit(nil, uint8(model.ProtoICMPv6), 64, srcOther, dst, nil, makeICMPv6Hdr(128, 0, 8)), e2eTCActShot},
		{"icmpv6_ptb_2_hl64_allow", buildEthIPv6PktWithHopLimit(nil, uint8(model.ProtoICMPv6), 64, srcOther, dst, nil, makeICMPv6Hdr(2, 0, 8)), e2eTCActOK},
		{"icmpv6_type3_code0_allow", buildEthIPv6PktWithHopLimit(nil, uint8(model.ProtoICMPv6), 64, srcOther, dst, nil, makeICMPv6Hdr(3, 0, 8)), e2eTCActOK},
		{"icmpv6_type3_code1_blocked", buildEthIPv6PktWithHopLimit(nil, uint8(model.ProtoICMPv6), 64, srcOther, dst, nil, makeICMPv6Hdr(3, 1, 8)), e2eTCActShot},
		{"icmpv4_type8_code0_allow", buildEthIPv4ICMPPkt(0x0A000001, 0x0A000002, 8, 0), e2eTCActOK},
		{"icmpv4_type8_code1_blocked", buildEthIPv4ICMPPkt(0x0A000001, 0x0A000002, 8, 1), e2eTCActShot},
		{"icmpv4_type0_code0_blocked", buildEthIPv4ICMPPkt(0x0A000001, 0x0A000002, 0, 0), e2eTCActShot},
	} {
		if got := runTCProg(t, objs.IngressProg, tc.pkt, e2eIfindex); got != tc.want {
			t.Fatalf("%s: got %d want %d", tc.name, got, tc.want)
		}
	}
	// 验证 ICMP/ICMPv6 均不写入连接状态表（防止不同 Type 串味）
	if ct6ICMP, err := eng.DebugListConntrack(e2eIfindex, uint8(model.ProtoICMPv6), model.FamilyIPv6, 10); err != nil || len(ct6ICMP) != 0 {
		t.Fatalf("expected no ICMPv6 conntrack6 entry, got (%+v, %v)", ct6ICMP, err)
	}
	if ct4ICMP, err := eng.DebugListConntrack(e2eIfindex, uint8(model.ProtoICMP), model.FamilyIPv4, 10); err != nil || len(ct4ICMP) != 0 {
		t.Fatalf("expected no ICMP conntrack entry, got (%+v, %v)", ct4ICMP, err)
	}
	// 验证黑名单特定 Type(137) 仍压过白名单通配 ICMPv6(/0)
	if _, err := eng.BatchApplyRules(ctx, e2eIfindex, []model.Rule{
		{RuleID: 17, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress, Family: model.FamilyIPv6, PrefixLen: 0, Protocol: model.ProtoICMPv6},
		{RuleID: 18, Ifindex: e2eIfindex, ListType: model.ListBlacklist, Direction: model.DirIngress, Family: model.FamilyIPv6, PrefixLen: 0, Protocol: model.ProtoICMPv6, HasICMPType: true, ICMPType: 137},
	}, nil); err != nil {
		t.Fatalf("add wildcard whitelist + redirect blacklist: %v", err)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv6PktWithHopLimit(nil, uint8(model.ProtoICMPv6), 255, srcOther, dst, nil, makeICMPv6Hdr(137, 0, 24)), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("expected blacklist type=137 to override wildcard icmpv6 whitelist, got %d", got)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv6PktWithHopLimit(nil, uint8(model.ProtoICMPv6), 64, srcOther, dst, nil, makeICMPv6Hdr(128, 0, 8)), e2eTCActOK); got != e2eTCActOK {
		t.Fatalf("expected echo(128) allowed by wildcard icmpv6 whitelist, got %d", got)
	}

	// 4. 合法 6 层扩展头（含 AH 51 + 双层 VLAN 穿透）-> 必须准确解析到 TCP:443 放行
	var ext6 bytes.Buffer
	ext6.Write(makeExtHdr8(60)) // 1: Hop-by-Hop(0) -> DestOpts(60)
	ext6.Write(makeExtHdr8(43)) // 2: DestOpts(60) -> Routing(43)
	ext6.Write(makeExtHdr8(51)) // 3: Routing(43) -> AH(51)
	ext6.Write(makeAHHdr(60))   // 4: AH(51, 12B) -> DestOpts(60)
	ext6.Write(makeExtHdr8(60)) // 5: DestOpts(60) -> DestOpts(60)
	ext6.Write(makeExtHdr8(6))  // 6: DestOpts(60) -> TCP(6)
	pkt6VLAN := buildEthIPv6Pkt([]uint16{0x88A8, 0x8100}, 0, srcWL, dst, ext6.Bytes(), makeTCPHdr(30001, 443, 0x02))
	if got := runTCProg(t, objs.IngressProg, pkt6VLAN, e2eIfindex); got != e2eTCActOK {
		t.Fatalf("expected 6-layer IPv6 ext header chain with double VLAN to pass, got %d", got)
	}

	// 5. 切换到 blacklist-test 验证 7 层超限、非首层 Hop-by-Hop 与 Fragment(44) 均产生正确 56B Perf 日志
	if _, err := eng.SetNicMode(ctx, e2eIfindex, model.ModeBlacklistTest); err != nil {
		t.Fatalf("SetNicMode blacklist-test: %v", err)
	}
	subCh, err := eng.SubscribeBlockLogs(ctx, e2eIfindex)
	if err != nil {
		t.Fatalf("SubscribeBlockLogs: %v", err)
	}

	// 7 层扩展头 -> malformed, proto=0
	var ext7 bytes.Buffer
	ext7.Write(makeExtHdr8(60))
	ext7.Write(makeExtHdr8(60))
	ext7.Write(makeExtHdr8(60))
	ext7.Write(makeExtHdr8(60))
	ext7.Write(makeExtHdr8(60))
	ext7.Write(makeExtHdr8(60))
	ext7.Write(makeExtHdr8(6))
	if got := runTCProg(t, objs.IngressProg, buildEthIPv6Pkt(nil, 60, srcOther, dst, ext7.Bytes(), makeTCPHdr(1111, 80, 0x02)), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("test mode 7-ext should pass with log, got %d", got)
	}
	ev1 := waitIPv6Log(t, subCh)
	if ev1.Family != model.FamilyIPv6 || ev1.Reason != model.ReasonMalformed || ev1.Protocol != 0 {
		t.Fatalf("unexpected 7-ext log event: %+v", ev1)
	}

	// 非首层 Hop-by-Hop -> malformed, proto=0
	var extBadHBH bytes.Buffer
	extBadHBH.Write(makeExtHdr8(0))
	extBadHBH.Write(makeExtHdr8(6))
	runTCProg(t, objs.IngressProg, buildEthIPv6Pkt(nil, 60, srcOther, dst, extBadHBH.Bytes(), makeTCPHdr(1112, 80, 0x02)), e2eIfindex)
	ev2 := waitIPv6Log(t, subCh)
	if ev2.Reason != model.ReasonMalformed || ev2.Protocol != 0 {
		t.Fatalf("unexpected non-first HBH log event: %+v", ev2)
	}

	// Fragment(44) 原子分片 -> fragment, proto=44
	fragHdr := []byte{6, 0, 0, 0, 0, 0, 0, 1}
	runTCProg(t, objs.IngressProg, buildEthIPv6Pkt(nil, 44, srcOther, dst, fragHdr, makeTCPHdr(1113, 80, 0x02)), e2eIfindex)
	ev3 := waitIPv6Log(t, subCh)
	if ev3.Family != model.FamilyIPv6 || ev3.Reason != model.ReasonFragment || ev3.Protocol != 44 {
		t.Fatalf("unexpected fragment log event: %+v", ev3)
	}

	// 实验扩展头 253/254（首层、嵌套及第 6 层后）-> malformed, proto=0
	for _, tc := range []struct {
		name    string
		nexthdr uint8
		exts    []byte
	}{
		{"exp_253_first", 253, makeExtHdr8(6)},
		{"exp_254_nested", 60, append(makeExtHdr8(254), makeExtHdr8(6)...)},
		{"exp_253_after_6", 60, bytes.Join([][]byte{makeExtHdr8(60), makeExtHdr8(60), makeExtHdr8(60), makeExtHdr8(60), makeExtHdr8(60), makeExtHdr8(60), makeExtHdr8(253), makeExtHdr8(6)}, nil)},
	} {
		runTCProg(t, objs.IngressProg, buildEthIPv6Pkt(nil, tc.nexthdr, srcOther, dst, tc.exts, makeTCPHdr(1114, 80, 0x02)), e2eIfindex)
		ev := waitIPv6Log(t, subCh)
		if ev.Family != model.FamilyIPv6 || ev.Reason != model.ReasonMalformed || ev.Protocol != 0 {
			t.Fatalf("%s: unexpected exp ext header log event: %+v", tc.name, ev)
		}
	}

	// NDP(135) Hop Limit != 255 -> malformed, 保留 protocol=58
	runTCProg(t, objs.IngressProg, buildEthIPv6PktWithHopLimit(nil, uint8(model.ProtoICMPv6), 64, srcOther, dst, nil, makeICMPv6Hdr(135, 0, 24)), e2eIfindex)
	evHL := waitIPv6Log(t, subCh)
	if evHL.Family != model.FamilyIPv6 || evHL.Reason != model.ReasonMalformed || evHL.Protocol != model.ProtoICMPv6 {
		t.Fatalf("unexpected NDP hop_limit!=255 log event: %+v", evHL)
	}

	// 6. addr6_id_map 容积超限回滚测试
	objsSmall, err := bpf.Load(bpf.Options{
		NicMapSize: 8, CTMapSize: 64, CT6MapSize: 64, AddrMapSize: 64, Addr6MapSize: 1, RuleMapSize: 64,
	})
	if err != nil {
		t.Fatalf("load small objs: %v", err)
	}
	defer objsSmall.Close()
	cfgSmall := cfg
	cfgSmall.Addr6MapSize = 1
	engSmall := engine.New(cfgSmall, "e2e-small", engine.NewBPFMapStore(objsSmall), noopTC{}, nil, objsSmall.IngressProg.FD(), objsSmall.EgressProg.FD(), nil)
	defer engSmall.Close()
	if _, err := engSmall.AttachNic(ctx, e2eIfindex, model.ModeBlacklist); err != nil {
		t.Fatalf("AttachNic small: %v", err)
	}
	_, err = engSmall.BatchApplyRules(ctx, e2eIfindex, []model.Rule{
		{RuleID: 1, Ifindex: e2eIfindex, ListType: model.ListBlacklist, Direction: model.DirIngress, Family: model.FamilyIPv6, PeerIPv6: srcBL64, PrefixLen: 64, Protocol: model.ProtoTCP, DstPortStart: 80, DstPortEnd: 80},
		{RuleID: 2, Ifindex: e2eIfindex, ListType: model.ListBlacklist, Direction: model.DirIngress, Family: model.FamilyIPv6, PeerIPv6: srcWL, PrefixLen: 128, Protocol: model.ProtoTCP, DstPortStart: 80, DstPortEnd: 80},
	}, nil)
	if !errors.Is(err, engine.ErrResourceExhausted) {
		t.Fatalf("expected ErrResourceExhausted for addr6_id_map overflow, got %v", err)
	}
	if snap, err := engSmall.DebugListKernelRules(e2eIfindex); err != nil || len(snap.Entries) != 0 {
		t.Fatalf("expected zero residual kernel rules after addr6 overflow, got (%+v, %v)", snap, err)
	}
}

func waitIPv6Log(t *testing.T, ch <-chan engine.BlockLog) engine.BlockLog {
	t.Helper()
	select {
	case ev := <-ch:
		return ev
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for IPv6 block log event")
		return engine.BlockLog{}
	}
}
