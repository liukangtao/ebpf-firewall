//go:build e2e

package test

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"

	"github.com/cilium/ebpf/rlimit"

	"ebpf-firewall/internal/bpf"
	"ebpf-firewall/internal/config"
	"ebpf-firewall/internal/engine"
	"ebpf-firewall/internal/model"
)

func buildEthIPv4RawPkt(ihl uint8, totLen uint16, proto uint8, srcIP, dstIP uint32, opts, l4 []byte) []byte {
	var buf bytes.Buffer
	buf.Write(make([]byte, 12))
	_ = binary.Write(&buf, binary.BigEndian, uint16(0x0800))

	var ip [20]byte
	ip[0] = (4 << 4) | (ihl & 0x0F)
	binary.BigEndian.PutUint16(ip[2:4], totLen)
	ip[8] = 64
	ip[9] = proto
	binary.BigEndian.PutUint32(ip[12:16], srcIP)
	binary.BigEndian.PutUint32(ip[16:20], dstIP)
	buf.Write(ip[:])
	buf.Write(opts)
	buf.Write(l4)
	return buf.Bytes()
}

func buildEthIPv6RawPayloadLenPkt(nexthdr uint8, payloadLen uint16, srcIP, dstIP [16]byte, extHeaders, l4 []byte) []byte {
	var buf bytes.Buffer
	buf.Write(make([]byte, 12))
	_ = binary.Write(&buf, binary.BigEndian, uint16(0x86DD))

	var hdr [40]byte
	hdr[0] = 0x60
	binary.BigEndian.PutUint16(hdr[4:6], payloadLen)
	hdr[6] = nexthdr
	hdr[7] = 64
	copy(hdr[8:24], srcIP[:])
	copy(hdr[24:40], dstIP[:])
	buf.Write(hdr[:])
	buf.Write(extHeaders)
	buf.Write(l4)
	return buf.Bytes()
}

func TestPacketParseBoundsRegressionE2E(t *testing.T) {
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
	eng := engine.New(cfg, "e2e-parse-bounds", engine.NewBPFMapStore(objs), noopTC{}, perfSrc, objs.IngressProg.FD(), objs.EgressProg.FD(), nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng.StartBackground(ctx)
	defer eng.Close()

	if _, err := eng.AttachNic(ctx, e2eIfindex, model.ModeBlacklistTest); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}
	subCh, err := eng.SubscribeBlockLogs(ctx, e2eIfindex)
	if err != nil {
		t.Fatalf("SubscribeBlockLogs: %v", err)
	}

	src4 := uint32(0x0A010203)
	dst4 := uint32(0x0A010201)
	src6 := mustIPv6Bytes(t, "2001:db8:1::10")
	dst6 := mustIPv6Bytes(t, "2001:db8:1::1")

	udpLenZero := makeUDPHdr(12345, 53)
	binary.BigEndian.PutUint16(udpLenZero[4:6], 0)

	malformedCases := []struct {
		name      string
		pkt       []byte
		wantFam   model.IpFamily
		wantProto model.Protocol
	}{
		// 1. IPv4 无端口协议（GRE）声明 ihl=15（60B 头）但实际仅 20B 头，且 tot_len=0 或 60。
		{
			name:      "ipv4_gre_truncated_ihl15_tot0",
			pkt:       buildEthIPv4RawPkt(15, 0, uint8(model.ProtoGRE), src4, dst4, nil, nil),
			wantFam:   model.FamilyIPv4,
			wantProto: model.ProtoGRE,
		},
		{
			name:      "ipv4_gre_truncated_ihl15_tot60",
			pkt:       buildEthIPv4RawPkt(15, 60, uint8(model.ProtoGRE), src4, dst4, nil, nil),
			wantFam:   model.FamilyIPv4,
			wantProto: model.ProtoGRE,
		},
		// 2. IPv4 声明载荷不足 L4 最小头，但帧尾塞有额外字节。
		{
			name:      "ipv4_tcp_declared_len_zero",
			pkt:       buildEthIPv4RawPkt(5, 20, uint8(model.ProtoTCP), src4, dst4, nil, makeTCPHdr(12345, 80, 0x02)),
			wantFam:   model.FamilyIPv4,
			wantProto: model.ProtoTCP,
		},
		{
			name:      "ipv4_udp_len_zero_declared_zero",
			pkt:       buildEthIPv4RawPkt(5, 20, uint8(model.ProtoUDP), src4, dst4, nil, udpLenZero),
			wantFam:   model.FamilyIPv4,
			wantProto: model.ProtoUDP,
		},
		{
			name:      "ipv4_sctp_declared_too_short",
			pkt:       buildEthIPv4RawPkt(5, 28, uint8(model.ProtoSCTP), src4, dst4, nil, makeL4PortsHdr(12345, 3868, 12)),
			wantFam:   model.FamilyIPv4,
			wantProto: model.ProtoSCTP,
		},
		{
			name:      "ipv4_dccp_declared_too_short",
			pkt:       buildEthIPv4RawPkt(5, 28, uint8(model.ProtoDCCP), src4, dst4, nil, makeL4PortsHdr(12345, 5000, 12)),
			wantFam:   model.FamilyIPv4,
			wantProto: model.ProtoDCCP,
		},
		{
			name:      "ipv4_udplite_declared_too_short",
			pkt:       buildEthIPv4RawPkt(5, 24, uint8(model.ProtoUDPLite), src4, dst4, nil, makeL4PortsHdr(12345, 6000, 8)),
			wantFam:   model.FamilyIPv4,
			wantProto: model.ProtoUDPLite,
		},
		{
			name:      "ipv4_icmp_declared_too_short",
			pkt:       buildEthIPv4RawPkt(5, 24, uint8(model.ProtoICMP), src4, dst4, nil, []byte{8, 0, 0, 0, 0, 0, 0, 0}),
			wantFam:   model.FamilyIPv4,
			wantProto: model.ProtoICMP,
		},
		// 3. IPv6 快路径声明载荷非 0 但不足 L4 最小头。
		{
			name:      "ipv6_fast_tcp_declared_too_short",
			pkt:       buildEthIPv6RawPayloadLenPkt(uint8(model.ProtoTCP), 12, src6, dst6, nil, makeTCPHdr(12345, 80, 0x02)),
			wantFam:   model.FamilyIPv6,
			wantProto: model.ProtoTCP,
		},
		{
			name:      "ipv6_fast_udp_len_zero_declared_too_short",
			pkt:       buildEthIPv6RawPayloadLenPkt(uint8(model.ProtoUDP), 4, src6, dst6, nil, udpLenZero),
			wantFam:   model.FamilyIPv6,
			wantProto: model.ProtoUDP,
		},
		{
			name:      "ipv6_fast_sctp_declared_too_short",
			pkt:       buildEthIPv6RawPayloadLenPkt(uint8(model.ProtoSCTP), 8, src6, dst6, nil, makeL4PortsHdr(12345, 3868, 12)),
			wantFam:   model.FamilyIPv6,
			wantProto: model.ProtoSCTP,
		},
		{
			name:      "ipv6_fast_dccp_declared_too_short",
			pkt:       buildEthIPv6RawPayloadLenPkt(uint8(model.ProtoDCCP), 8, src6, dst6, nil, makeL4PortsHdr(12345, 5000, 12)),
			wantFam:   model.FamilyIPv6,
			wantProto: model.ProtoDCCP,
		},
		{
			name:      "ipv6_fast_udplite_declared_too_short",
			pkt:       buildEthIPv6RawPayloadLenPkt(uint8(model.ProtoUDPLite), 4, src6, dst6, nil, makeL4PortsHdr(12345, 6000, 8)),
			wantFam:   model.FamilyIPv6,
			wantProto: model.ProtoUDPLite,
		},
		{
			name:      "ipv6_fast_icmpv6_declared_too_short",
			pkt:       buildEthIPv6RawPayloadLenPkt(uint8(model.ProtoICMPv6), 4, src6, dst6, nil, makeICMPv6Hdr(128, 0, 8)),
			wantFam:   model.FamilyIPv6,
			wantProto: model.ProtoICMPv6,
		},
		// 4. IPv6 慢路径：扩展头恰好耗尽 payload_len（rem_len == 0），不得误当作 payload_len == 0 跳过校验。
		{
			name:      "ipv6_slow_tcp_rem_zero",
			pkt:       buildEthIPv6RawPayloadLenPkt(60, 8, src6, dst6, makeExtHdr8(uint8(model.ProtoTCP)), makeTCPHdr(12345, 80, 0x02)),
			wantFam:   model.FamilyIPv6,
			wantProto: model.ProtoTCP,
		},
		{
			name:      "ipv6_slow_udp_len_zero_rem_zero",
			pkt:       buildEthIPv6RawPayloadLenPkt(60, 8, src6, dst6, makeExtHdr8(uint8(model.ProtoUDP)), udpLenZero),
			wantFam:   model.FamilyIPv6,
			wantProto: model.ProtoUDP,
		},
		{
			name:      "ipv6_slow_udp_len8_rem_zero",
			pkt:       buildEthIPv6RawPayloadLenPkt(60, 8, src6, dst6, makeExtHdr8(uint8(model.ProtoUDP)), makeUDPHdr(12345, 53)),
			wantFam:   model.FamilyIPv6,
			wantProto: model.ProtoUDP,
		},
		{
			name:      "ipv6_slow_sctp_rem_zero",
			pkt:       buildEthIPv6RawPayloadLenPkt(60, 8, src6, dst6, makeExtHdr8(uint8(model.ProtoSCTP)), makeL4PortsHdr(12345, 3868, 12)),
			wantFam:   model.FamilyIPv6,
			wantProto: model.ProtoSCTP,
		},
		{
			name:      "ipv6_slow_dccp_rem_zero",
			pkt:       buildEthIPv6RawPayloadLenPkt(60, 8, src6, dst6, makeExtHdr8(uint8(model.ProtoDCCP)), makeL4PortsHdr(12345, 5000, 12)),
			wantFam:   model.FamilyIPv6,
			wantProto: model.ProtoDCCP,
		},
		{
			name:      "ipv6_slow_udplite_rem_zero",
			pkt:       buildEthIPv6RawPayloadLenPkt(60, 8, src6, dst6, makeExtHdr8(uint8(model.ProtoUDPLite)), makeL4PortsHdr(12345, 6000, 8)),
			wantFam:   model.FamilyIPv6,
			wantProto: model.ProtoUDPLite,
		},
		{
			name:      "ipv6_slow_icmpv6_rem_zero",
			pkt:       buildEthIPv6RawPayloadLenPkt(60, 8, src6, dst6, makeExtHdr8(uint8(model.ProtoICMPv6)), makeICMPv6Hdr(128, 0, 8)),
			wantFam:   model.FamilyIPv6,
			wantProto: model.ProtoICMPv6,
		},
	}

	for _, tc := range malformedCases {
		if got := runTCProg(t, objs.IngressProg, tc.pkt, e2eIfindex); got != e2eTCActOK {
			t.Fatalf("%s: blacklist-test should pass with malformed log, got %d", tc.name, got)
		}
		ev := waitIPv6Log(t, subCh)
		if ev.Family != tc.wantFam || ev.Reason != model.ReasonMalformed || ev.Protocol != tc.wantProto {
			t.Fatalf("%s: unexpected event %+v (want family=%d reason=malformed proto=%d)",
				tc.name, ev, tc.wantFam, tc.wantProto)
		}
	}

	// 正向回归：完整选项 IPv4 GRE、声明 8B 的 UDP(len=0)、GSO/Jumbo payload_len=0 IPv6 包不得误判为畸形。
	validCases := []struct {
		name string
		pkt  []byte
	}{
		{"ipv4_gre_valid_ihl6", buildEthIPv4RawPkt(6, 24, uint8(model.ProtoGRE), src4, dst4, make([]byte, 4), nil)},
		{"ipv4_udp_len_zero_valid_tot28", buildEthIPv4RawPkt(5, 28, uint8(model.ProtoUDP), src4, dst4, nil, udpLenZero)},
		{"ipv6_fast_payload0_tcp", buildEthIPv6RawPayloadLenPkt(uint8(model.ProtoTCP), 0, src6, dst6, nil, makeTCPHdr(12345, 443, 0x02))},
		{"ipv6_slow_payload0_tcp", buildEthIPv6RawPayloadLenPkt(60, 0, src6, dst6, makeExtHdr8(uint8(model.ProtoTCP)), makeTCPHdr(12345, 443, 0x02))},
	}

	for _, tc := range validCases {
		if got := runTCProg(t, objs.IngressProg, tc.pkt, e2eIfindex); got != e2eTCActOK {
			t.Fatalf("%s: valid packet should pass, got %d", tc.name, got)
		}
		select {
		case ev := <-subCh:
			t.Fatalf("%s: valid packet unexpectedly logged: %+v", tc.name, ev)
		default:
		}
	}

	// 切换至正式黑名单模式，确认关键畸形包会被真实丢弃。
	if _, err := eng.SetNicMode(ctx, e2eIfindex, model.ModeBlacklist); err != nil {
		t.Fatalf("SetNicMode blacklist: %v", err)
	}
	for _, tc := range []struct {
		name string
		pkt  []byte
	}{
		{"drop_ipv4_gre_ihl15", malformedCases[0].pkt},
		{"drop_ipv4_icmp_short", malformedCases[7].pkt},
		{"drop_ipv6_slow_tcp_rem0", malformedCases[14].pkt},
	} {
		if got := runTCProg(t, objs.IngressProg, tc.pkt, e2eIfindex); got != e2eTCActShot {
			t.Fatalf("%s: expected TC_ACT_SHOT (%d), got %d", tc.name, e2eTCActShot, got)
		}
	}

	// 验证白名单单循环直接累加 hit_count（无二次查表与开关）：白名单模式与黑名单模式命中均当场 +1。
	if _, err := eng.SetNicMode(ctx, e2eIfindex, model.ModeWhitelist); err != nil {
		t.Fatalf("SetNicMode whitelist: %v", err)
	}
	if _, err := eng.BatchApplyRules(ctx, e2eIfindex, []model.Rule{
		{
			RuleID:       1,
			Ifindex:      e2eIfindex,
			ListType:     model.ListWhitelist,
			Direction:    model.DirIngress,
			Family:       model.FamilyIPv4,
			PeerIP:       src4,
			PrefixLen:    32,
			Protocol:     model.ProtoICMP,
			DstPortStart: 0,
			DstPortEnd:   0,
		},
	}, nil); err != nil {
		t.Fatalf("BatchApplyRules whitelist ICMP: %v", err)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv4ICMPPkt(src4, dst4, 8, 0), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("whitelist ICMP should pass in whitelist mode, got %d", got)
	}
	if _, err := eng.SetNicMode(ctx, e2eIfindex, model.ModeBlacklist); err != nil {
		t.Fatalf("SetNicMode blacklist: %v", err)
	}
	if got := runTCProg(t, objs.IngressProg, buildEthIPv4ICMPPkt(src4, dst4, 8, 0), e2eIfindex); got != e2eTCActOK {
		t.Fatalf("whitelist ICMP should pass in blacklist mode, got %d", got)
	}
	snap, err := eng.DebugListKernelRules(e2eIfindex)
	if err != nil {
		t.Fatalf("DebugListKernelRules: %v", err)
	}
	var sawWL bool
	for _, entry := range snap.Entries {
		if entry.ListType == model.ListWhitelist && entry.Protocol == model.ProtoICMP {
			sawWL = true
			if entry.HitCount != 2 {
				t.Fatalf("expected whitelist HitCount=2 (whitelist+blacklist modes), got %d", entry.HitCount)
			}
		}
	}
	if !sawWL {
		t.Fatal("expected whitelist ICMP kernel rule entry to exist")
	}
}
