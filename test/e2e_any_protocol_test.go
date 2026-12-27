//go:build e2e

package test

import (
	"bytes"
	"context"
	"encoding/binary"
	"sort"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"

	"ebpf-firewall/internal/bpf"
	"ebpf-firewall/internal/config"
	"ebpf-firewall/internal/engine"
	"ebpf-firewall/internal/model"
)

func buildEthIPv4ProtoPkt(srcIP, dstIP uint32, proto uint8, l4 []byte) []byte {
	var buf bytes.Buffer
	buf.Write(make([]byte, 12))
	_ = binary.Write(&buf, binary.BigEndian, uint16(0x0800))
	var ip [20]byte
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(l4)))
	ip[8] = 64
	ip[9] = proto
	binary.BigEndian.PutUint32(ip[12:16], srcIP)
	binary.BigEndian.PutUint32(ip[16:20], dstIP)
	buf.Write(ip[:])
	buf.Write(l4)
	return buf.Bytes()
}

func TestAnyProtocolDataPlaneE2E(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}

	cfg := config.DefaultDaemonConfig()
	cfg.NicMapSize = 16
	cfg.CTMapSize = 1024
	cfg.CT6MapSize = 1024
	cfg.AddrMapSize = 256
	cfg.Addr6MapSize = 256
	cfg.RuleMapSize = 1024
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
	eng := engine.New(cfg, "e2e-any", engine.NewBPFMapStore(objs), noopTC{}, perfSrc, objs.IngressProg.FD(), objs.EgressProg.FD(), nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng.StartBackground(ctx)
	defer eng.Close()

	logCh, err := eng.SubscribeBlockLogs(ctx, e2eIfindex)
	if err != nil {
		t.Fatalf("SubscribeBlockLogs: %v", err)
	}
	drainLog := func() (engine.BlockLog, bool) {
		select {
		case ev := <-logCh:
			return ev, true
		case <-time.After(500 * time.Millisecond):
			return engine.BlockLog{}, false
		}
	}

	ip4Src := uint32(0x0A010203) // 10.1.2.3
	ip4Dst := uint32(0x0A0102FE)
	ip4Other := uint32(0x0A090909)
	ip6Prefix := mustIPv6Bytes(t, "2001:db8:1::")
	ip6Src := mustIPv6Bytes(t, "2001:db8:1::3")
	ip6Dst := mustIPv6Bytes(t, "2001:db8:1::fe")
	ip6Other := mustIPv6Bytes(t, "2001:db8:9::9")

	if _, err := eng.AttachNic(ctx, e2eIfindex, model.ModeBlacklist); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}

	// 1. 黑名单模式：短掩码 /16 黑 any + 长掩码 /24 白 TCP 80 -> 严格黑名单优先，且伪造 IPv4 proto=0 判畸形拦截。
	if _, err := eng.BatchApplyRules(ctx, e2eIfindex, []model.Rule{
		{
			RuleID: 1, Ifindex: e2eIfindex, ListType: model.ListBlacklist, Direction: model.DirIngress,
			Family: model.FamilyIPv4, PeerIP: 0x0A010000, PrefixLen: 16, AnyProtocol: true,
		},
		{
			RuleID: 2, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress,
			Family: model.FamilyIPv4, PeerIP: 0x0A010200, PrefixLen: 24, Protocol: model.ProtoTCP,
			DstPortStart: 80, DstPortEnd: 80,
		},
		{
			RuleID: 3, Ifindex: e2eIfindex, ListType: model.ListBlacklist, Direction: model.DirIngress,
			Family: model.FamilyIPv6, PeerIPv6: ip6Prefix, PrefixLen: 64, AnyProtocol: true,
		},
	}, nil); err != nil {
		t.Fatalf("BatchApplyRules blacklist any: %v", err)
	}

	if got := runTCProg(t, objs.IngressProg, buildEthIPv4ProtoPkt(ip4Src, ip4Dst, uint8(model.ProtoTCP), makeTCPHdr(40001, 80, 0x02)), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("short /16 black any should beat /24 white tcp/80, got %d", got)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv4ProtoPkt(ip4Src, ip4Dst, uint8(model.ProtoUDP), makeUDPHdr(40002, 53)), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("v4 black any should block udp, got %d", got)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv4ProtoPkt(ip4Src, ip4Dst, uint8(model.ProtoGRE), make([]byte, 8)), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("v4 black any should block gre, got %d", got)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv4ICMPPkt(ip4Src, ip4Dst, 8, 0), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("v4 black any should block icmp, got %d", got)
	}
	// 无关源 IPv4 正常放行。
	if got := runTCProg(t, objs.IngressProg, buildEthIPv4ProtoPkt(ip4Other, ip4Dst, uint8(model.ProtoTCP), makeTCPHdr(40003, 443, 0x02)), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("unrelated v4 should pass, got %d", got)
	}
	// 伪造 IPv4 proto=0 即使来源不在黑名单，也必须判畸形丢弃。
	if got := runTCProg(t, objs.IngressProg, buildEthIPv4ProtoPkt(ip4Other, ip4Dst, 0, make([]byte, 8)), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("forged IPv4 proto=0 should be dropped as malformed, got %d", got)
	}

	// IPv6 黑 any 拦截 TCP、UDP、ICMPv6 与自定义协议 200；无关源放行。
	if got := runTCProg(t, objs.IngressProg, buildEthIPv6Pkt(nil, uint8(model.ProtoTCP), ip6Src, ip6Dst, nil, makeTCPHdr(41001, 443, 0x02)), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("v6 black any should block tcp, got %d", got)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv6Pkt(nil, 200, ip6Src, ip6Dst, nil, make([]byte, 8)), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("v6 black any should block proto 200, got %d", got)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv6Pkt(nil, uint8(model.ProtoICMPv6), ip6Src, ip6Dst, nil, make([]byte, 8)), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("v6 black any should block icmpv6, got %d", got)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv6Pkt(nil, uint8(model.ProtoUDP), ip6Other, ip6Dst, nil, makeUDPHdr(41002, 53)), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("unrelated v6 should pass, got %d", got)
	}

	// 校验内核 rule_lpm_map 中 any_protocol 条目的 hit_count 已累加。
	snap, err := eng.DebugListKernelRules(e2eIfindex)
	if err != nil {
		t.Fatalf("DebugListKernelRules: %v", err)
	}
	if len(snap.NicStates) != 1 || snap.NicStates[0].Flags != (bpf.NicFlagAnyV4Black|bpf.NicFlagAnyV6Black) {
		t.Fatalf("unexpected nic state flags: %+v", snap.NicStates)
	}
	var v4Hits, v6Hits uint64
	for _, e := range snap.Entries {
		if e.AnyProtocol && e.Family == model.FamilyIPv4 {
			v4Hits = e.HitCount
		}
		if e.AnyProtocol && e.Family == model.FamilyIPv6 {
			v6Hits = e.HitCount
		}
	}
	if v4Hits < 4 || v6Hits < 3 {
		t.Fatalf("expected any_protocol hit counts incremented (v4=%d, v6=%d)", v4Hits, v6Hits)
	}

	// 2. 黑名单测试模式：命中黑 any 上送日志应保留报文真实协议号；IPv4 proto=0 上送 ReasonMalformed。
	if _, err := eng.SetNicMode(ctx, e2eIfindex, model.ModeBlacklistTest); err != nil {
		t.Fatalf("SetNicMode blacklist-test: %v", err)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv4ProtoPkt(ip4Src, ip4Dst, uint8(model.ProtoGRE), make([]byte, 8)), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("blacklist-test should pass gre, got %d", got)
	}
	ev, ok := drainLog()
	if !ok || ev.Reason != model.ReasonBlacklist || ev.Protocol != model.ProtoGRE || ev.Family != model.FamilyIPv4 {
		t.Fatalf("expected real GRE proto in block log for any rule, got (%+v, %v)", ev, ok)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv4ProtoPkt(ip4Other, ip4Dst, 0, make([]byte, 8)), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("blacklist-test should pass malformed proto=0 with log, got %d", got)
	}
	ev, ok = drainLog()
	if !ok || ev.Reason != model.ReasonMalformed || ev.Protocol != 0 || ev.Family != model.FamilyIPv4 {
		t.Fatalf("expected malformed proto=0 log, got (%+v, %v)", ev, ok)
	}

	// 3. 白名单模式：黑 TCP 443 + 白 any（IPv6 与 IPv4 分别验证跨族互不干扰）；NDP HopLimit!=255 仍判畸形。
	if _, err := eng.SetNicMode(ctx, e2eIfindex, model.ModeWhitelist); err != nil {
		t.Fatalf("SetNicMode whitelist: %v", err)
	}
	if _, err := eng.SyncRules(ctx, e2eIfindex, []model.Rule{
		{
			RuleID: 10, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress,
			Family: model.FamilyIPv6, PeerIPv6: ip6Prefix, PrefixLen: 64, AnyProtocol: true,
		},
		{
			RuleID: 11, Ifindex: e2eIfindex, ListType: model.ListBlacklist, Direction: model.DirIngress,
			Family: model.FamilyIPv6, PeerIPv6: ip6Src, PrefixLen: 128, Protocol: model.ProtoTCP,
			DstPortStart: 443, DstPortEnd: 443,
		},
	}); err != nil {
		t.Fatalf("SyncRules whitelist: %v", err)
	}
	// IPv6 白 any 生效：UDP 放行、自定义协议 200 放行、黑名单 TCP 443 仍阻断；合法 NS(HL=255) 放行，伪造 NS(HL=64) 判畸形丢弃。
	if got := runTCProg(t, objs.IngressProg, buildEthIPv6Pkt(nil, uint8(model.ProtoUDP), ip6Src, ip6Dst, nil, makeUDPHdr(42001, 53)), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("v6 white any should allow udp, got %d", got)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv6Pkt(nil, 200, ip6Src, ip6Dst, nil, make([]byte, 8)), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("v6 white any should allow proto 200, got %d", got)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv6Pkt(nil, uint8(model.ProtoTCP), ip6Src, ip6Dst, nil, makeTCPHdr(42002, 443, 0x02)), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("v6 black tcp/443 should override white any, got %d", got)
	}
	ndpNS := []byte{135, 0, 0, 0, 0, 0, 0, 0}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv6PktWithHopLimit(nil, uint8(model.ProtoICMPv6), 255, ip6Src, ip6Dst, nil, ndpNS), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("v6 white any should allow valid NDP NS (HL=255), got %d", got)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv6PktWithHopLimit(nil, uint8(model.ProtoICMPv6), 64, ip6Src, ip6Dst, nil, ndpNS), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("v6 white any must not bypass NDP HL==255 malformed check, got %d", got)
	}
	// 跨族隔离：只配了 IPv6 白 any 时，IPv4 流量在白名单模式下必须仍被兜底丢弃。
	if got := runTCProg(t, objs.IngressProg, buildEthIPv4ProtoPkt(ip4Src, ip4Dst, uint8(model.ProtoUDP), makeUDPHdr(42003, 53)), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("v6 white any must not affect v4 traffic, got %d", got)
	}

	// 4. IPv4 白名单 any 数据面路径（独立验证）：放行 UDP/GRE/ICMP，黑 TCP 443 仍阻断；仅配 IPv4 白 any 时 IPv6 仍兜底丢弃。
	if _, err := eng.SyncRules(ctx, e2eIfindex, []model.Rule{
		{
			RuleID: 20, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress,
			Family: model.FamilyIPv4, PeerIP: 0x0A010200, PrefixLen: 24, AnyProtocol: true,
		},
		{
			RuleID: 21, Ifindex: e2eIfindex, ListType: model.ListBlacklist, Direction: model.DirIngress,
			Family: model.FamilyIPv4, PeerIP: ip4Src, PrefixLen: 32, Protocol: model.ProtoTCP,
			DstPortStart: 443, DstPortEnd: 443,
		},
	}); err != nil {
		t.Fatalf("SyncRules ipv4 whitelist any: %v", err)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv4ProtoPkt(ip4Src, ip4Dst, uint8(model.ProtoUDP), makeUDPHdr(43001, 5353)), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("v4 white any should allow udp, got %d", got)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv4ProtoPkt(ip4Src, ip4Dst, uint8(model.ProtoGRE), make([]byte, 8)), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("v4 white any should allow gre, got %d", got)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv4ICMPPkt(ip4Src, ip4Dst, 8, 0), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("v4 white any should allow icmp, got %d", got)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv4ProtoPkt(ip4Src, ip4Dst, uint8(model.ProtoTCP), makeTCPHdr(43002, 443, 0x02)), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("v4 black tcp/443 should override white any, got %d", got)
	}
	// 仅配了 IPv4 白 any 时，IPv6 流量在白名单模式下必须仍被兜底丢弃（使用未建链的新源/端口避免命中连接表）。
	if got := runTCProg(t, objs.IngressProg, buildEthIPv6Pkt(nil, uint8(model.ProtoUDP), ip6Other, ip6Dst, nil, makeUDPHdr(43003, 5353)), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("v4 white any must not affect v6 traffic, got %d", got)
	}

	// 5. 出向 egress any 规则：按目的 IP 匹配（不误伤 ingress 同源规则与无关目的 IP）。
	if _, err := eng.SetNicMode(ctx, e2eIfindex, model.ModeBlacklist); err != nil {
		t.Fatalf("SetNicMode blacklist for egress: %v", err)
	}
	egressDst4 := uint32(0xC6336405) // 198.51.100.5（高半区）
	egressOther4 := uint32(0xC6336409)
	egressDst6 := mustIPv6Bytes(t, "fd00:1::5") // 高半区
	egressOther6 := mustIPv6Bytes(t, "fd00:2::9")
	if _, err := eng.SyncRules(ctx, e2eIfindex, []model.Rule{
		{
			RuleID: 30, Ifindex: e2eIfindex, ListType: model.ListBlacklist, Direction: model.DirEgress,
			Family: model.FamilyIPv4, PeerIP: 0xC6336405, PrefixLen: 32, AnyProtocol: true,
		},
		{
			RuleID: 31, Ifindex: e2eIfindex, ListType: model.ListBlacklist, Direction: model.DirEgress,
			Family: model.FamilyIPv6, PeerIPv6: egressDst6, PrefixLen: 128, AnyProtocol: true,
		},
	}); err != nil {
		t.Fatalf("SyncRules egress any: %v", err)
	}
	if got := runTCProg(t, objs.EgressProg, buildEthIPv4ProtoPkt(ip4Src, egressDst4, uint8(model.ProtoUDP), makeUDPHdr(44001, 53)), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("v4 egress black any should block matching dst udp, got %d", got)
	}
	if got := runTCProg(t, objs.EgressProg, buildEthIPv4ProtoPkt(ip4Src, egressDst4, uint8(model.ProtoGRE), make([]byte, 8)), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("v4 egress black any should block matching dst gre, got %d", got)
	}
	if got := runTCProg(t, objs.EgressProg, buildEthIPv4ProtoPkt(ip4Src, egressOther4, uint8(model.ProtoUDP), makeUDPHdr(44002, 53)), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("v4 egress black any should allow non-matching dst, got %d", got)
	}
	// 方向隔离：源 IP 为 egressDst4 的 ingress 包不应被 egress 规则拦截。
	if got := runTCProg(t, objs.IngressProg, buildEthIPv4ProtoPkt(egressDst4, ip4Dst, uint8(model.ProtoUDP), makeUDPHdr(44003, 53)), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("v4 egress any rule must not affect ingress packet, got %d", got)
	}
	if got := runTCProg(t, objs.EgressProg, buildEthIPv6Pkt(nil, 200, ip6Src, egressDst6, nil, make([]byte, 8)), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("v6 egress black any should block matching dst proto 200, got %d", got)
	}
	if got := runTCProg(t, objs.EgressProg, buildEthIPv6Pkt(nil, 200, ip6Src, egressOther6, nil, make([]byte, 8)), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("v6 egress black any should allow non-matching dst, got %d", got)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv6Pkt(nil, 200, egressDst6, ip6Dst, nil, make([]byte, 8)), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("v6 egress any rule must not affect ingress packet, got %d", got)
	}

	// 6. 0.0.0.0/0 与 ::/0 的 any 数据面匹配（覆盖拆分后的两个 /1 高低半区分支）。
	if _, err := eng.SyncRules(ctx, e2eIfindex, []model.Rule{
		{
			RuleID: 40, Ifindex: e2eIfindex, ListType: model.ListBlacklist, Direction: model.DirIngress,
			Family: model.FamilyIPv4, PeerIP: 0, PrefixLen: 0, AnyProtocol: true,
		},
		{
			RuleID: 41, Ifindex: e2eIfindex, ListType: model.ListBlacklist, Direction: model.DirIngress,
			Family: model.FamilyIPv6, PrefixLen: 0, AnyProtocol: true,
		},
	}); err != nil {
		t.Fatalf("SyncRules /0 black any: %v", err)
	}
	ip4Low := uint32(0x0A020304)  // 10.2.3.4 (0.0.0.0/1)
	ip4High := uint32(0xC8020304) // 200.2.3.4 (128.0.0.0/1)
	ip6Low := mustIPv6Bytes(t, "2001:db8:2::4")
	ip6High := mustIPv6Bytes(t, "fd00:2::4")
	if got := runTCProg(t, objs.IngressProg, buildEthIPv4ProtoPkt(ip4Low, ip4Dst, uint8(model.ProtoUDP), makeUDPHdr(45001, 53)), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("0.0.0.0/0 black any should block low-half IPv4, got %d", got)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv4ProtoPkt(ip4High, ip4Dst, uint8(model.ProtoGRE), make([]byte, 8)), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("0.0.0.0/0 black any should block high-half IPv4, got %d", got)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv6Pkt(nil, uint8(model.ProtoUDP), ip6Low, ip6Dst, nil, makeUDPHdr(45002, 53)), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("::/0 black any should block low-half IPv6, got %d", got)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv6Pkt(nil, 200, ip6High, ip6Dst, nil, make([]byte, 8)), e2eIfindex); got != e2eTCActShot {
		t.Fatalf("::/0 black any should block high-half IPv6, got %d", got)
	}
	// 切为白名单模式并配置 0.0.0.0/0 与 ::/0 白 any：高低半区新流均应放行。
	if _, err := eng.SetNicMode(ctx, e2eIfindex, model.ModeWhitelist); err != nil {
		t.Fatalf("SetNicMode whitelist for /0: %v", err)
	}
	if _, err := eng.SyncRules(ctx, e2eIfindex, []model.Rule{
		{
			RuleID: 50, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress,
			Family: model.FamilyIPv4, PeerIP: 0, PrefixLen: 0, AnyProtocol: true,
		},
		{
			RuleID: 51, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress,
			Family: model.FamilyIPv6, PrefixLen: 0, AnyProtocol: true,
		},
	}); err != nil {
		t.Fatalf("SyncRules /0 white any: %v", err)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv4ProtoPkt(ip4Low, ip4Dst, uint8(model.ProtoUDP), makeUDPHdr(46001, 5354)), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("0.0.0.0/0 white any should allow low-half IPv4, got %d", got)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv4ProtoPkt(ip4High, ip4Dst, uint8(model.ProtoGRE), make([]byte, 8)), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("0.0.0.0/0 white any should allow high-half IPv4, got %d", got)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv6Pkt(nil, uint8(model.ProtoUDP), ip6Low, ip6Dst, nil, makeUDPHdr(46002, 5354)), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("::/0 white any should allow low-half IPv6, got %d", got)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv6Pkt(nil, 200, ip6High, ip6Dst, nil, make([]byte, 8)), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("::/0 white any should allow high-half IPv6, got %d", got)
	}
}

// TestAnyProtocolLookupOverheadE2E 使用 BPF_PROG_TEST_RUN 对比白名单模式下：
// 未启用通配（flags=0）与仅在另一方向（egress）启用通配规则时，ingress 地址命中但具体协议未命中的单包耗时（3 轮中位数）。
// 白名单兜底丢弃包不建连接表，确保每次重复执行都完整走过阶段三地址与规则树查询。
func TestAnyProtocolLookupOverheadE2E(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	cfg := config.DefaultDaemonConfig()
	cfg.NicMapSize = 16
	cfg.CTMapSize = 1024
	cfg.CT6MapSize = 1024
	cfg.AddrMapSize = 256
	cfg.Addr6MapSize = 256
	cfg.RuleMapSize = 1024
	cfg.CTGCInterval = 0

	objs, err := bpf.Load(cfg.ToBPFOptions())
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	defer objs.Close()

	eng := engine.New(cfg, "e2e-any-bench", engine.NewBPFMapStore(objs), noopTC{}, nil, objs.IngressProg.FD(), objs.EgressProg.FD(), nil)
	ctx := context.Background()
	defer eng.Close()

	if _, err := eng.AttachNic(ctx, e2eIfindex, model.ModeWhitelist); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}

	const repeat = 50000
	measureNs := func(prog *ebpf.Program, pkt []byte) float64 {
		t.Helper()
		var ctxBuf [44]byte
		binary.LittleEndian.PutUint32(ctxBuf[36:40], e2eIfindex)
		binary.LittleEndian.PutUint32(ctxBuf[40:44], e2eIfindex)
		samples := make([]float64, 3)
		for i := range samples {
			opts := ebpf.RunOptions{Data: pkt, Context: ctxBuf[:], Repeat: repeat}
			start := time.Now()
			ret, err := prog.Run(&opts)
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("prog.Run: %v", err)
			}
			if ret != e2eTCActShot {
				t.Fatalf("expected whitelist drop (%d), got %d", e2eTCActShot, ret)
			}
			samples[i] = float64(elapsed.Nanoseconds()) / float64(repeat)
		}
		sort.Float64s(samples)
		return samples[1]
	}

	ip4Src := uint32(0x0A010203)
	ip4Dst := uint32(0x0A0102FE)
	ip6Prefix := mustIPv6Bytes(t, "2001:db8:1::")
	ip6Src := mustIPv6Bytes(t, "2001:db8:1::3")
	ip6Dst := mustIPv6Bytes(t, "2001:db8:1::fe")
	pkt4 := buildEthIPv4ProtoPkt(ip4Src, ip4Dst, uint8(model.ProtoUDP), makeUDPHdr(50001, 5353))
	pkt6 := buildEthIPv6Pkt(nil, uint8(model.ProtoUDP), ip6Src, ip6Dst, nil, makeUDPHdr(50002, 5353))

	baseRules := []model.Rule{
		{
			RuleID: 1, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress,
			Family: model.FamilyIPv4, PeerIP: 0x0A010200, PrefixLen: 24, Protocol: model.ProtoTCP,
			DstPortStart: 80, DstPortEnd: 80,
		},
		{
			RuleID: 2, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirIngress,
			Family: model.FamilyIPv6, PeerIPv6: ip6Prefix, PrefixLen: 64, Protocol: model.ProtoTCP,
			DstPortStart: 80, DstPortEnd: 80,
		},
	}
	if _, err := eng.SyncRules(ctx, e2eIfindex, baseRules); err != nil {
		t.Fatalf("SyncRules base: %v", err)
	}
	base4 := measureNs(objs.IngressProg, pkt4)
	base6 := measureNs(objs.IngressProg, pkt6)

	// 仅在 egress + 无关网段（与 baseRules 同掩码 /24 与 /64，避免改变位图置位数量）添加 any 白名单规则，
	// 纯粹隔离出“同族 flags 置位导致多查 1 次 rule_lpm_map”的单次开销。
	withAnyRules := append(baseRules,
		model.Rule{
			RuleID: 3, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirEgress,
			Family: model.FamilyIPv4, PeerIP: 0xC6336400, PrefixLen: 24, AnyProtocol: true,
		},
		model.Rule{
			RuleID: 4, Ifindex: e2eIfindex, ListType: model.ListWhitelist, Direction: model.DirEgress,
			Family: model.FamilyIPv6, PeerIPv6: mustIPv6Bytes(t, "fd00:9::"), PrefixLen: 64, AnyProtocol: true,
		},
	)
	if _, err := eng.SyncRules(ctx, e2eIfindex, withAnyRules); err != nil {
		t.Fatalf("SyncRules with egress any: %v", err)
	}
	any4 := measureNs(objs.IngressProg, pkt4)
	any6 := measureNs(objs.IngressProg, pkt6)

	t.Logf("PERF_METRIC name=any_overhead_v4_no_flag value=%.1f unit=ns/pkt", base4)
	t.Logf("PERF_METRIC name=any_overhead_v4_with_egress_any value=%.1f unit=ns/pkt delta=+%.1f (+%.1f%%)",
		any4, any4-base4, (any4-base4)*100/base4)
	t.Logf("PERF_METRIC name=any_overhead_v6_no_flag value=%.1f unit=ns/pkt", base6)
	t.Logf("PERF_METRIC name=any_overhead_v6_with_egress_any value=%.1f unit=ns/pkt delta=+%.1f (+%.1f%%)",
		any6, any6-base6, (any6-base6)*100/base6)
}
