//go:build scale

package test

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"ebpf-firewall/internal/bpf"
	"ebpf-firewall/internal/config"
	"ebpf-firewall/internal/engine"
	"ebpf-firewall/internal/model"
	firewallv1 "ebpf-firewall/internal/pb/firewall/v1"
	"ebpf-firewall/internal/server"
	"ebpf-firewall/internal/tc"
)

func TestScale200kRulesSyncAndIncrementalUpdateE2E(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	pair := setupIsolatedVethPair(t, "10.202.1.1/24", "10.202.1.2/24")

	cfg := config.DefaultDaemonConfig()
	objs, err := bpf.Load(cfg.ToBPFOptions())
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	defer objs.Close()

	tcMgr, err := tc.NewManagerAt(pair.nsA, 1)
	if err != nil {
		t.Fatalf("NewManagerAt: %v", err)
	}
	defer tcMgr.Close()

	eng := engine.New(
		cfg,
		"scale",
		engine.NewBPFMapStore(objs),
		tcMgr,
		nil,
		objs.IngressProg.FD(),
		objs.EgressProg.FD(),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	defer eng.Close()

	dir, err := os.MkdirTemp("/tmp", "fw-scale-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(dir)

	uds, err := server.AcquireUDSListener(filepath.Join(dir, "d.sock"), 0o600, filepath.Join(dir, "d.lock"))
	if err != nil {
		t.Fatalf("AcquireUDSListener: %v", err)
	}
	defer uds.Close()

	srv := server.NewGRPCServer(eng)
	go func() { _ = srv.Serve(uds.Listener) }()
	defer srv.Stop()

	conn, err := grpc.NewClient(
		"unix://"+filepath.Join(dir, "d.sock"),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(dir, "d.sock"))
		}),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer conn.Close()
	cli := firewallv1.NewFirewallServiceClient(conn)

	ctx := context.Background()
	ifIdx := uint32(pair.linkA.Attrs().Index)
	if _, err := cli.AttachNic(ctx, &firewallv1.AttachNicRequest{
		Ifindex: ifIdx,
		Mode:    firewallv1.NicMode_NIC_MODE_BLACKLIST,
	}); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}

	// 流式全量同步 10 万黑名单 + 10 万白名单（共 20 万条独立 IPv4 规则）。
	const totalPerList = 100000
	const chunkSize = 2000

	start := time.Now()
	syncStream, err := cli.SyncRules(ctx)
	if err != nil {
		t.Fatalf("SyncRules open: %v", err)
	}

	buildRule := func(id uint64, list firewallv1.ListType, ipOffset uint32) *firewallv1.Rule {
		protocol := uint32(model.ProtoTCP)
		if id == 1 {
			// 保留一条能由测试虚拟网卡真实命中的规则，用来验证规模加载后的数据面查表。
			protocol = uint32(model.ProtoUDP)
		}
		return &firewallv1.Rule{
			RuleId:       id,
			Ifindex:      ifIdx,
			ListType:     list,
			Direction:    firewallv1.Direction_DIRECTION_INGRESS,
			PeerIp:       0x0A000000 | ipOffset,
			Prefixlen:    32,
			Protocol:     protocol,
			DstPortStart: 443,
			DstPortEnd:   443,
		}
	}
	buildRuleForTestPeer := func(id uint64, list firewallv1.ListType) *firewallv1.Rule {
		rule := buildRule(id, list, 0)
		if id == 1 {
			rule.PeerIp = 0x0ACA0102 // 10.202.1.2
		}
		return rule
	}

	var buf []*firewallv1.Rule
	flushChunk := func(commit bool) {
		if err := syncStream.Send(&firewallv1.SyncRulesRequest{
			Ifindex: ifIdx,
			Rules:   buf,
			Commit:  commit,
		}); err != nil {
			t.Fatalf("SyncRules Send: %v", err)
		}
		buf = buf[:0]
	}

	for i := uint32(1); i <= totalPerList; i++ {
		if i == 1 {
			buf = append(buf, buildRuleForTestPeer(uint64(i), firewallv1.ListType_LIST_TYPE_BLACKLIST))
		} else {
			buf = append(buf, buildRule(uint64(i), firewallv1.ListType_LIST_TYPE_BLACKLIST, i))
		}
		if len(buf) >= chunkSize {
			flushChunk(false)
		}
	}
	for i := uint32(1); i <= totalPerList; i++ {
		id := uint64(totalPerList) + uint64(i)
		buf = append(buf, buildRule(id, firewallv1.ListType_LIST_TYPE_WHITELIST, 0x01000000|i))
		isLast := i == totalPerList
		if len(buf) >= chunkSize || isLast {
			flushChunk(isLast)
		}
	}

	syncResp, err := syncStream.CloseAndRecv()
	if err != nil {
		t.Fatalf("SyncRules CloseAndRecv: %v", err)
	}
	elapsed := time.Since(start)
	t.Logf("200k rules full sync completed in %s (added=%d, bl=%d, wl=%d)",
		elapsed, syncResp.AddedCount, syncResp.Nic.BlacklistCount, syncResp.Nic.WhitelistCount)

	if syncResp.Nic.BlacklistCount != totalPerList || syncResp.Nic.WhitelistCount != totalPerList {
		t.Fatalf("unexpected rule counts: %+v", syncResp.Nic)
	}

	blocked, err := listenUDPInNS(pair.nsA, pair.origNS, "10.202.1.1", 443)
	if err != nil {
		t.Fatalf("listen blocked UDP port: %v", err)
	}
	defer blocked.Close()
	allowed, err := listenUDPInNS(pair.nsA, pair.origNS, "10.202.1.1", 444)
	if err != nil {
		t.Fatalf("listen control UDP port: %v", err)
	}
	defer allowed.Close()
	source, err := listenUDPInNS(pair.nsB, pair.origNS, "10.202.1.2", 0)
	if err != nil {
		t.Fatalf("open scale traffic source: %v", err)
	}
	defer source.Close()
	if err := sendAndExpectUDP(source, blocked, "10.202.1.1", 443, "scale-rule-hit", false); err != nil {
		t.Fatalf("200k-rule data-plane hit check: %v", err)
	}
	control, err := listenUDPInNS(pair.nsB, pair.origNS, "10.202.1.2", 0)
	if err != nil {
		t.Fatalf("open scale control source: %v", err)
	}
	defer control.Close()
	if err := sendAndExpectUDP(control, allowed, "10.202.1.1", 444, "scale-control-pass", true); err != nil {
		t.Fatalf("200k-rule data-plane control check: %v", err)
	}

	// 增量批量改删 1,000 条，验证低耗时。
	bStart := time.Now()
	bStream, err := cli.BatchApplyRules(ctx)
	if err != nil {
		t.Fatalf("BatchApplyRules open: %v", err)
	}
	upserts := make([]*firewallv1.Rule, 0, 500)
	deletes := make([]uint64, 0, 500)
	for i := uint32(1); i <= 500; i++ {
		upserts = append(upserts, buildRule(uint64(i), firewallv1.ListType_LIST_TYPE_BLACKLIST, 0x02000000|i))
		deletes = append(deletes, uint64(totalPerList+i))
	}
	if err := bStream.Send(&firewallv1.BatchApplyRulesRequest{
		Ifindex:       ifIdx,
		UpsertRules:   upserts,
		DeleteRuleIds: deletes,
		Commit:        true,
	}); err != nil {
		t.Fatalf("BatchApplyRules send: %v", err)
	}
	bResp, err := bStream.CloseAndRecv()
	if err != nil {
		t.Fatalf("BatchApplyRules CloseAndRecv: %v", err)
	}
	t.Logf("1k incremental upsert/delete on 200k baseline took %s (bl=%d, wl=%d)",
		time.Since(bStart), bResp.Nic.BlacklistCount, bResp.Nic.WhitelistCount)
}

func TestScaleCapacityExhaustionPreservesPolicyE2E(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	pair := setupIsolatedVethPair(t, "10.203.1.1/24", "10.203.1.2/24")

	cfg := config.DefaultDaemonConfig()
	cfg.NicMapSize = 8
	cfg.CTMapSize = 1024
	cfg.AddrMapSize = 16
	cfg.RuleMapSize = 16

	objs, err := bpf.Load(cfg.ToBPFOptions())
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	defer objs.Close()

	tcMgr, err := tc.NewManagerAt(pair.nsA, 1)
	if err != nil {
		t.Fatalf("NewManagerAt: %v", err)
	}
	defer tcMgr.Close()

	eng := engine.New(cfg, "scale-cap", engine.NewBPFMapStore(objs), tcMgr, nil, objs.IngressProg.FD(), objs.EgressProg.FD(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer eng.Close()

	dir, err := os.MkdirTemp("/tmp", "fw-cap-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(dir)

	uds, err := server.AcquireUDSListener(filepath.Join(dir, "d.sock"), 0o600, filepath.Join(dir, "d.lock"))
	if err != nil {
		t.Fatalf("AcquireUDSListener: %v", err)
	}
	defer uds.Close()

	srv := server.NewGRPCServer(eng)
	go func() { _ = srv.Serve(uds.Listener) }()
	defer srv.Stop()

	conn, err := grpc.NewClient(
		"unix://"+filepath.Join(dir, "d.sock"),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(dir, "d.sock"))
		}),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer conn.Close()
	cli := firewallv1.NewFirewallServiceClient(conn)

	ctx := context.Background()
	ifIdx := uint32(pair.linkA.Attrs().Index)
	if _, err := cli.AttachNic(ctx, &firewallv1.AttachNicRequest{
		Ifindex: ifIdx,
		Mode:    firewallv1.NicMode_NIC_MODE_BLACKLIST,
	}); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}

	// 先下发 1 条规则，再下发超限批次，必须返回 ResourceExhausted 且原状态完好。
	s1, err := cli.BatchApplyRules(ctx)
	if err != nil {
		t.Fatalf("s1: %v", err)
	}
	if err := s1.Send(&firewallv1.BatchApplyRulesRequest{
		Ifindex: ifIdx,
		UpsertRules: []*firewallv1.Rule{
			{RuleId: 1, Ifindex: ifIdx, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST, Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0A000001, Prefixlen: 32, Protocol: uint32(model.ProtoICMP)},
			{RuleId: 2, Ifindex: ifIdx, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST, Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0ACB0102, Prefixlen: 32, Protocol: uint32(model.ProtoUDP), DstPortStart: 25301, DstPortEnd: 25301},
		},
		Commit: true,
	}); err != nil {
		t.Fatalf("seed rule send failed: %v", err)
	}
	if _, err := s1.CloseAndRecv(); err != nil {
		t.Fatalf("seed rule failed: %v", err)
	}

	s2, err := cli.BatchApplyRules(ctx)
	if err != nil {
		t.Fatalf("s2: %v", err)
	}
	var over []*firewallv1.Rule
	for i := uint32(3); i <= 30; i++ {
		over = append(over, &firewallv1.Rule{
			RuleId:    uint64(i),
			Ifindex:   ifIdx,
			ListType:  firewallv1.ListType_LIST_TYPE_BLACKLIST,
			Direction: firewallv1.Direction_DIRECTION_INGRESS,
			PeerIp:    0x0A000000 | i,
			Prefixlen: 32,
			Protocol:  uint32(model.ProtoICMP),
		})
	}
	if err := s2.Send(&firewallv1.BatchApplyRulesRequest{
		Ifindex:     ifIdx,
		UpsertRules: over,
		Commit:      true,
	}); err != nil {
		t.Fatalf("over-capacity batch send failed: %v", err)
	}
	_, err = s2.CloseAndRecv()
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("expected ResourceExhausted, got %v", err)
	}

	st, err := cli.GetStatus(ctx, &firewallv1.GetStatusRequest{})
	if err != nil || len(st.Nics) != 1 || st.Nics[0].BlacklistCount != 2 {
		t.Fatalf("expected failed update preserving 2 rules, got %+v (err=%v)", st, err)
	}
	debug, err := eng.DebugListKernelRules(ifIdx)
	if err != nil || len(debug.Entries) != 2 {
		t.Fatalf("expected 2 unchanged kernel entries, got %d entries (err=%v)", len(debug.Entries), err)
	}

	blocked, err := listenUDPInNS(pair.nsA, pair.origNS, "10.203.1.1", 25301)
	if err != nil {
		t.Fatalf("listen capacity blocked port: %v", err)
	}
	defer blocked.Close()
	allowed, err := listenUDPInNS(pair.nsA, pair.origNS, "10.203.1.1", 25302)
	if err != nil {
		t.Fatalf("listen capacity control port: %v", err)
	}
	defer allowed.Close()
	source, err := listenUDPInNS(pair.nsB, pair.origNS, "10.203.1.2", 0)
	if err != nil {
		t.Fatalf("open capacity traffic source: %v", err)
	}
	defer source.Close()
	if err := sendAndExpectUDP(source, blocked, "10.203.1.1", 25301, "capacity-preserved-block", false); err != nil {
		t.Fatalf("capacity failure changed existing kernel policy: %v", err)
	}
	control, err := listenUDPInNS(pair.nsB, pair.origNS, "10.203.1.2", 0)
	if err != nil {
		t.Fatalf("open capacity control source: %v", err)
	}
	defer control.Close()
	if err := sendAndExpectUDP(control, allowed, "10.203.1.1", 25302, "capacity-control-pass", true); err != nil {
		t.Fatalf("capacity failure broke control traffic: %v", err)
	}
}

func TestScaleIPv6200kRulesSyncAndIncrementalUpdateE2E(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	pair := setupIsolatedVethPair(t, "10.202.2.1/24", "10.202.2.2/24")
	const (
		ipA = "fd00:202:1::1"
		ipB = "fd00:202:1::2"
	)
	addIPv6AddrNoDAD(t, pair.nlA, "veth-a", ipA+"/64")
	addIPv6AddrNoDAD(t, pair.nlB, "veth-b", ipB+"/64")
	peerBytes := mustIPv616(t, ipB)

	cfg := config.DefaultDaemonConfig()
	objs, err := bpf.Load(cfg.ToBPFOptions())
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	defer objs.Close()

	// 核验实测内核 Map 规格与默认配置完全一致，确保预分配内存测试口径无偏差。
	assertConntrackMapSpec(t, "conntrack_map", objs.ConntrackMap, 20, 16, cfg.CTMapSize)
	assertConntrackMapSpec(t, "conntrack6_map", objs.Conntrack6Map, 44, 16, cfg.CT6MapSize)

	tcMgr, err := tc.NewManagerAt(pair.nsA, 1)
	if err != nil {
		t.Fatalf("NewManagerAt: %v", err)
	}
	defer tcMgr.Close()

	eng := engine.New(
		cfg,
		"scale-v6",
		engine.NewBPFMapStore(objs),
		tcMgr,
		nil,
		objs.IngressProg.FD(),
		objs.EgressProg.FD(),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	defer eng.Close()

	dir, err := os.MkdirTemp("/tmp", "fw-scale-v6-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(dir)

	uds, err := server.AcquireUDSListener(filepath.Join(dir, "d.sock"), 0o600, filepath.Join(dir, "d.lock"))
	if err != nil {
		t.Fatalf("AcquireUDSListener: %v", err)
	}
	defer uds.Close()

	srv := server.NewGRPCServer(eng)
	go func() { _ = srv.Serve(uds.Listener) }()
	defer srv.Stop()

	conn, err := grpc.NewClient(
		"unix://"+filepath.Join(dir, "d.sock"),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(dir, "d.sock"))
		}),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer conn.Close()
	cli := firewallv1.NewFirewallServiceClient(conn)

	ctx := context.Background()
	ifIdx := uint32(pair.linkA.Attrs().Index)
	if _, err := cli.AttachNic(ctx, &firewallv1.AttachNicRequest{
		Ifindex: ifIdx,
		Mode:    firewallv1.NicMode_NIC_MODE_BLACKLIST,
	}); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}

	const totalPerList = 100000
	const chunkSize = 2000

	syncAll := func(build func(pos uint32, list firewallv1.ListType) *firewallv1.Rule) (*firewallv1.SyncRulesResponse, time.Duration) {
		start := time.Now()
		stream, err := cli.SyncRules(ctx)
		if err != nil {
			t.Fatalf("SyncRules open: %v", err)
		}
		buf := make([]*firewallv1.Rule, 0, chunkSize)
		flush := func(commit bool) {
			if err := stream.Send(&firewallv1.SyncRulesRequest{
				Ifindex: ifIdx,
				Rules:   buf,
				Commit:  commit,
			}); err != nil {
				t.Fatalf("SyncRules Send: %v", err)
			}
			buf = buf[:0]
		}
		for i := uint32(1); i <= totalPerList; i++ {
			buf = append(buf, build(i, firewallv1.ListType_LIST_TYPE_BLACKLIST))
			if len(buf) >= chunkSize {
				flush(false)
			}
		}
		for i := uint32(1); i <= totalPerList; i++ {
			buf = append(buf, build(i, firewallv1.ListType_LIST_TYPE_WHITELIST))
			isLast := i == totalPerList
			if len(buf) >= chunkSize || isLast {
				flush(isLast)
			}
		}
		resp, err := stream.CloseAndRecv()
		if err != nil {
			t.Fatalf("SyncRules CloseAndRecv: %v", err)
		}
		return resp, time.Since(start)
	}

	buildSimpleV6 := func(pos uint32, list firewallv1.ListType) *firewallv1.Rule {
		id := uint64(pos)
		ip := make([]byte, 16)
		ip[0], ip[1], ip[2], ip[3] = 0x20, 0x01, 0x0d, 0xb8
		if list == firewallv1.ListType_LIST_TYPE_BLACKLIST {
			ip[5] = 0x10
		} else {
			id += totalPerList
			ip[5] = 0x20
		}
		binary.BigEndian.PutUint32(ip[12:16], pos)
		protocol := uint32(model.ProtoTCP)
		if list == firewallv1.ListType_LIST_TYPE_BLACKLIST && pos == 1 {
			protocol = uint32(model.ProtoUDP)
			copy(ip, peerBytes[:])
		}
		return &firewallv1.Rule{
			RuleId:       id,
			Ifindex:      ifIdx,
			ListType:     list,
			Direction:    firewallv1.Direction_DIRECTION_INGRESS,
			Family:       firewallv1.IpFamily_IP_FAMILY_IPV6,
			PeerIpV6:     ip,
			Prefixlen:    128,
			Protocol:     protocol,
			DstPortStart: 443,
			DstPortEnd:   443,
		}
	}

	// 1. 全量同步 10 万黑名单 + 10 万白名单（20 万条简单 IPv6 /128 规则）。
	simpleResp, simpleElapsed := syncAll(buildSimpleV6)
	logDurationMetric(t, "sync_ipv6_200k_simple", simpleElapsed)
	t.Logf("IPv6 200k simple rules full sync completed in %s (added=%d, bl=%d, wl=%d)",
		simpleElapsed, simpleResp.AddedCount, simpleResp.Nic.BlacklistCount, simpleResp.Nic.WhitelistCount)
	assertRuleCounts(t, simpleResp.Nic, totalPerList, totalPerList)
	assertIPv6DataPlaneTraffic(t, pair, ipA, ipB, 443, 444)

	// 2. 流式查询 20 万条 IPv6 原始规则。
	listElapsed, listed := listAllPerformanceRules(t, ctx, cli, ifIdx)
	if listed != totalPerList*2 {
		t.Fatalf("IPv6 ListRules returned %d rules, want %d", listed, totalPerList*2)
	}
	logDurationMetric(t, "list_ipv6_200k", listElapsed)
	t.Logf("PERF_METRIC name=list_ipv6_200k_count value=%d unit=rules", listed)

	// 3. 在 20 万 IPv6 基线上增量修改 500 条黑名单 + 删除 500 条白名单（保留 rule 1）。
	bStart := time.Now()
	bStream, err := cli.BatchApplyRules(ctx)
	if err != nil {
		t.Fatalf("BatchApplyRules open: %v", err)
	}
	upserts := make([]*firewallv1.Rule, 0, 500)
	deletes := make([]uint64, 0, 500)
	for i := uint32(1); i <= 500; i++ {
		ip := make([]byte, 16)
		ip[0], ip[1], ip[2], ip[3], ip[5] = 0x20, 0x01, 0x0d, 0xb8, 0x30
		binary.BigEndian.PutUint32(ip[12:16], i)
		upserts = append(upserts, &firewallv1.Rule{
			RuleId:       uint64(i + 1),
			Ifindex:      ifIdx,
			ListType:     firewallv1.ListType_LIST_TYPE_BLACKLIST,
			Direction:    firewallv1.Direction_DIRECTION_INGRESS,
			Family:       firewallv1.IpFamily_IP_FAMILY_IPV6,
			PeerIpV6:     ip,
			Prefixlen:    128,
			Protocol:     uint32(model.ProtoTCP),
			DstPortStart: 443,
			DstPortEnd:   443,
		})
		deletes = append(deletes, uint64(totalPerList+i))
	}
	if err := bStream.Send(&firewallv1.BatchApplyRulesRequest{
		Ifindex:       ifIdx,
		UpsertRules:   upserts,
		DeleteRuleIds: deletes,
		Commit:        true,
	}); err != nil {
		t.Fatalf("BatchApplyRules send: %v", err)
	}
	bResp, err := bStream.CloseAndRecv()
	if err != nil {
		t.Fatalf("BatchApplyRules CloseAndRecv: %v", err)
	}
	incElapsed := time.Since(bStart)
	logDurationMetric(t, "incremental_ipv6_1k", incElapsed)
	assertRuleCounts(t, bResp.Nic, totalPerList, totalPerList-500)
	t.Logf("IPv6 1k incremental upsert/delete on 200k baseline took %s (bl=%d, wl=%d)",
		incElapsed, bResp.Nic.BlacklistCount, bResp.Nic.WhitelistCount)
	assertIPv6DataPlaneTraffic(t, pair, ipA, ipB, 443, 444)

	// 4. 清空后全量同步 20 万条混合 IPv6 规则（覆盖 ::/0、/32、/48、/56、/64、/128、端口段与去重）。
	clearStream, err := cli.SyncRules(ctx)
	if err != nil {
		t.Fatalf("open clear SyncRules: %v", err)
	}
	if err := clearStream.Send(&firewallv1.SyncRulesRequest{Ifindex: ifIdx, Commit: true}); err != nil {
		t.Fatalf("send clear SyncRules: %v", err)
	}
	if _, err := clearStream.CloseAndRecv(); err != nil {
		t.Fatalf("close clear SyncRules: %v", err)
	}

	buildMixedV6 := func(pos uint32, list firewallv1.ListType) *firewallv1.Rule {
		if list == firewallv1.ListType_LIST_TYPE_BLACKLIST && pos == 1 {
			return buildSimpleV6(pos, list)
		}
		id := uint64(pos)
		if list == firewallv1.ListType_LIST_TYPE_WHITELIST {
			id += totalPerList
		}
		ip := make([]byte, 16)
		// ::/0 + 全端口规则（显式传满 16 个零字节）。
		if pos%100 == 0 {
			return &firewallv1.Rule{
				RuleId:       id,
				Ifindex:      ifIdx,
				ListType:     list,
				Direction:    firewallv1.Direction_DIRECTION_INGRESS,
				Family:       firewallv1.IpFamily_IP_FAMILY_IPV6,
				PeerIpV6:     ip,
				Prefixlen:    0,
				Protocol:     uint32(model.ProtoTCP),
				DstPortStart: 0,
				DstPortEnd:   65535,
			}
		}

		var prefixlen, portStart, portEnd uint32
		switch pos % 4 {
		case 0:
			ip[0], ip[1], ip[2], ip[3], ip[5] = 0x20, 0x01, 0x0d, 0xb8, 0x21
			binary.BigEndian.PutUint16(ip[14:16], uint16(pos))
			prefixlen, portStart, portEnd = 128, 443, 443
		case 1:
			ip[0], ip[1], ip[2], ip[3], ip[5] = 0x20, 0x01, 0x0d, 0xb8, 0x22
			binary.BigEndian.PutUint16(ip[6:8], uint16(pos))
			prefixlen, portStart, portEnd = 64, 1000, 1023
		case 2:
			if (pos/4)%2 == 0 {
				ip[0], ip[1], ip[2], ip[3] = 0x20, 0x01, 0x0d, 0xb8
				binary.BigEndian.PutUint16(ip[4:6], uint16(pos&0x0FFF))
				prefixlen = 48
			} else {
				ip[0], ip[1] = 0x20, 0x01
				binary.BigEndian.PutUint16(ip[2:4], uint16(pos&0x0FFF))
				prefixlen = 32
			}
			portStart, portEnd = 0, 65535
		case 3:
			ip[0], ip[1], ip[2], ip[3], ip[4] = 0x20, 0x01, 0x0d, 0xb8, 0x34
			binary.BigEndian.PutUint16(ip[5:7], uint16(pos))
			prefixlen, portStart, portEnd = 56, 49150, 49152
		}
		if list == firewallv1.ListType_LIST_TYPE_WHITELIST {
			ip[0] ^= 0x10
		}
		return &firewallv1.Rule{
			RuleId:       id,
			Ifindex:      ifIdx,
			ListType:     list,
			Direction:    firewallv1.Direction_DIRECTION_INGRESS,
			Family:       firewallv1.IpFamily_IP_FAMILY_IPV6,
			PeerIpV6:     ip,
			Prefixlen:    prefixlen,
			Protocol:     uint32(model.ProtoTCP),
			DstPortStart: portStart,
			DstPortEnd:   portEnd,
		}
	}

	mixedResp, mixedElapsed := syncAll(buildMixedV6)
	logDurationMetric(t, "sync_ipv6_200k_mixed", mixedElapsed)
	assertRuleCounts(t, mixedResp.Nic, totalPerList, totalPerList)

	st, err := cli.GetStatus(ctx, &firewallv1.GetStatusRequest{})
	if err != nil {
		t.Fatalf("GetStatus after IPv6 mixed sync: %v", err)
	}
	compiled := mapUsage(st, "rule_lpm")
	addr6Used := mapUsage(st, "addr6_id")
	t.Logf("PERF_METRIC name=mixed_ipv6_compiled_rules value=%d unit=entries", compiled)
	t.Logf("PERF_METRIC name=mixed_ipv6_addr6_entries value=%d unit=entries", addr6Used)
	if compiled == 0 || addr6Used == 0 {
		t.Fatalf("expected non-zero IPv6 map usages after mixed sync, rule_lpm=%d addr6_id=%d", compiled, addr6Used)
	}
	t.Logf("IPv6 200k mixed rules full sync completed in %s (rule_lpm=%d, addr6_id=%d)",
		mixedElapsed, compiled, addr6Used)
	assertIPv6DataPlaneTraffic(t, pair, ipA, ipB, 443, 444)
}

func TestScaleConntrack6PreallocMemoryE2E(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}

	// 预热一次，减少首次 slab/页缓存初始化对首组测量的扰动。
	if warm, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.LRUHash,
		KeySize:    44,
		ValueSize:  16,
		MaxEntries: 1,
	}); err == nil {
		_ = warm.Close()
	}

	cases := []struct {
		label      string
		keySize    uint32
		valueSize  uint32
		maxEntries uint32
	}{
		{label: "ct6_1", keySize: 44, valueSize: 16, maxEntries: 1},
		{label: "ct6_65536", keySize: 44, valueSize: 16, maxEntries: 65536},
		{label: "ct6_262144", keySize: 44, valueSize: 16, maxEntries: bpf.DefaultCT6MapSize},
		{label: "ct6_524288", keySize: 44, valueSize: 16, maxEntries: 524288},
		{label: "ct4_524288", keySize: 20, valueSize: 16, maxEntries: bpf.DefaultCTMapSize},
	}

	const rounds = 3
	for _, tc := range cases {
		var (
			memlockMiB    = make([]float64, 0, rounds)
			slabAlloc     = make([]float64, 0, rounds)
			sunrecAlloc   = make([]float64, 0, rounds)
			percpuAlloc   = make([]float64, 0, rounds)
			vmallocAlloc  = make([]float64, 0, rounds)
			memAvailDrop  = make([]float64, 0, rounds)
			sunrecFree    = make([]float64, 0, rounds)
			memlockListed bool
		)

		for r := 0; r < rounds; r++ {
			runtime.GC()
			time.Sleep(50 * time.Millisecond)
			before := readHostMemInfo(t)

			m, err := ebpf.NewMap(&ebpf.MapSpec{
				Type:       ebpf.LRUHash,
				KeySize:    tc.keySize,
				ValueSize:  tc.valueSize,
				MaxEntries: tc.maxEntries,
				Flags:      0,
			})
			if err != nil {
				t.Fatalf("create LRUHash %s (round %d): %v", tc.label, r, err)
			}
			mlBytes, ok := readMapFDMemlock(t, m.FD())
			if ok {
				memlockListed = true
			}
			time.Sleep(50 * time.Millisecond)
			after := readHostMemInfo(t)

			if err := m.Close(); err != nil {
				t.Fatalf("close LRUHash %s: %v", tc.label, err)
			}
			time.Sleep(50 * time.Millisecond)
			afterClose := readHostMemInfo(t)

			memlockMiB = append(memlockMiB, bytesToMiB(float64(mlBytes)))
			slabAlloc = append(slabAlloc, bytesDeltaMiB(after.slab, before.slab))
			sunrecAlloc = append(sunrecAlloc, bytesDeltaMiB(after.sUnreclaim, before.sUnreclaim))
			percpuAlloc = append(percpuAlloc, bytesDeltaMiB(after.percpu, before.percpu))
			vmallocAlloc = append(vmallocAlloc, bytesDeltaMiB(after.vmallocUsed, before.vmallocUsed))
			memAvailDrop = append(memAvailDrop, bytesDeltaMiB(before.memAvailable, after.memAvailable))
			sunrecFree = append(sunrecFree, bytesDeltaMiB(after.sUnreclaim, afterClose.sUnreclaim))
		}

		mlMed := medianFloat64(memlockMiB)
		slabMed := medianFloat64(slabAlloc)
		sunrecMed := medianFloat64(sunrecAlloc)
		percpuMed := medianFloat64(percpuAlloc)
		vmMed := medianFloat64(vmallocAlloc)
		availMed := medianFloat64(memAvailDrop)
		freeMed := medianFloat64(sunrecFree)

		t.Logf("CT_PREALLOC label=%s key=%dB val=%dB max_entries=%d memlock_reported=%v memlock=%.3fMiB slab_alloc=%.3fMiB sunreclaim_alloc=%.3fMiB sunreclaim_free=%.3fMiB percpu_alloc=%.3fMiB vmalloc_alloc=%.3fMiB memavail_drop=%.3fMiB",
			tc.label, tc.keySize, tc.valueSize, tc.maxEntries, memlockListed, mlMed, slabMed, sunrecMed, freeMed, percpuMed, vmMed, availMed)
		t.Logf("PERF_METRIC name=ct_prealloc_%s_memlock value=%.3f unit=MiB", tc.label, mlMed)
		t.Logf("PERF_METRIC name=ct_prealloc_%s_sunreclaim_alloc value=%.3f unit=MiB", tc.label, sunrecMed)
		t.Logf("PERF_METRIC name=ct_prealloc_%s_sunreclaim_free value=%.3f unit=MiB", tc.label, freeMed)
		t.Logf("PERF_METRIC name=ct_prealloc_%s_slab_alloc value=%.3f unit=MiB", tc.label, slabMed)
		t.Logf("PERF_METRIC name=ct_prealloc_%s_percpu_alloc value=%.3f unit=MiB", tc.label, percpuMed)
		t.Logf("PERF_METRIC name=ct_prealloc_%s_vmalloc_alloc value=%.3f unit=MiB", tc.label, vmMed)
		t.Logf("PERF_METRIC name=ct_prealloc_%s_memavail_drop value=%.3f unit=MiB", tc.label, availMed)
	}
}

func assertConntrackMapSpec(t *testing.T, name string, m *ebpf.Map, wantKey, wantVal, wantMax uint32) {
	t.Helper()
	if m == nil {
		t.Fatalf("%s is nil", name)
	}
	if m.Type() != ebpf.LRUHash || m.KeySize() != wantKey || m.ValueSize() != wantVal || m.Flags() != 0 || m.MaxEntries() != wantMax {
		t.Fatalf("%s spec mismatch: type=%v key=%d val=%d flags=%d max=%d; want LRUHash key=%d val=%d flags=0 max=%d",
			name, m.Type(), m.KeySize(), m.ValueSize(), m.Flags(), m.MaxEntries(), wantKey, wantVal, wantMax)
	}
}

func addIPv6AddrNoDAD(t *testing.T, nl *netlink.Handle, linkName, cidr string) {
	t.Helper()
	l, err := nl.LinkByName(linkName)
	if err != nil {
		t.Fatalf("LinkByName %s: %v", linkName, err)
	}
	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		t.Fatalf("ParseAddr %s: %v", cidr, err)
	}
	addr.Flags |= unix.IFA_F_NODAD
	if err := nl.AddrAdd(l, addr); err != nil {
		t.Fatalf("AddrAdd %s on %s: %v", cidr, linkName, err)
	}
}

func mustIPv616(t *testing.T, s string) [16]byte {
	t.Helper()
	ip := net.ParseIP(s).To16()
	if ip == nil {
		t.Fatalf("invalid IPv6 address %q", s)
	}
	var out [16]byte
	copy(out[:], ip)
	return out
}

func listenUDP6InNS(ns, orig netns.NsHandle, ipStr string, port int) (*net.UDPConn, error) {
	var conn *net.UDPConn
	err := runInNS(ns, orig, func() error {
		var err error
		conn, err = net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP(ipStr), Port: port})
		return err
	})
	return conn, err
}

func assertIPv6DataPlaneTraffic(t *testing.T, pair *isolatedNetNS, ipA, ipB string, blockedPort, allowedPort int) {
	t.Helper()
	blocked, err := listenUDP6InNS(pair.nsA, pair.origNS, ipA, blockedPort)
	if err != nil {
		t.Fatalf("listen IPv6 blocked port: %v", err)
	}
	defer blocked.Close()
	allowed, err := listenUDP6InNS(pair.nsA, pair.origNS, ipA, allowedPort)
	if err != nil {
		t.Fatalf("listen IPv6 allowed port: %v", err)
	}
	defer allowed.Close()
	source, err := listenUDP6InNS(pair.nsB, pair.origNS, ipB, 0)
	if err != nil {
		t.Fatalf("open IPv6 blocked source: %v", err)
	}
	defer source.Close()
	if err := sendAndExpectUDP(source, blocked, ipA, blockedPort, "scale-v6-rule-hit", false); err != nil {
		t.Fatalf("IPv6 200k-rule data-plane hit check: %v", err)
	}
	control, err := listenUDP6InNS(pair.nsB, pair.origNS, ipB, 0)
	if err != nil {
		t.Fatalf("open IPv6 control source: %v", err)
	}
	defer control.Close()
	if err := sendAndExpectUDP(control, allowed, ipA, allowedPort, "scale-v6-control-pass", true); err != nil {
		t.Fatalf("IPv6 200k-rule data-plane control check: %v", err)
	}
}

type hostMemInfo struct {
	memAvailable uint64
	slab         uint64
	sUnreclaim   uint64
	percpu       uint64
	vmallocUsed  uint64
}

func readHostMemInfo(t *testing.T) hostMemInfo {
	t.Helper()
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		t.Fatalf("open /proc/meminfo: %v", err)
	}
	defer f.Close()

	var info hostMemInfo
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		parse := func() uint64 {
			v, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				t.Fatalf("parse /proc/meminfo line %q: %v", line, err)
			}
			return v * 1024
		}
		switch fields[0] {
		case "MemAvailable:":
			info.memAvailable = parse()
		case "Slab:":
			info.slab = parse()
		case "SUnreclaim:":
			info.sUnreclaim = parse()
		case "Percpu:":
			info.percpu = parse()
		case "VmallocUsed:":
			info.vmallocUsed = parse()
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan /proc/meminfo: %v", err)
	}
	return info
}

func readMapFDMemlock(t *testing.T, fd int) (uint64, bool) {
	t.Helper()
	f, err := os.Open(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
	if err != nil {
		t.Fatalf("open fdinfo for map fd %d: %v", fd, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "memlock:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			t.Fatalf("invalid fdinfo memlock line %q", line)
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			t.Fatalf("parse fdinfo memlock %q: %v", line, err)
		}
		return v, true
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan fdinfo for map fd %d: %v", fd, err)
	}
	return 0, false
}

func bytesToMiB(b float64) float64 {
	return b / float64(1024*1024)
}

func bytesDeltaMiB(after, before uint64) float64 {
	return bytesToMiB(float64(int64(after) - int64(before)))
}

func medianFloat64(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	return sorted[(len(sorted)-1)/2]
}

// TestScaleIPv6CapacityExhaustionPreservesPolicyE2E 与 IPv4 容量耗尽用例对称：
// 通过真实 gRPC + veth 链路验证 addr6_id_map 打满时返回 ResourceExhausted，
// 且既有 IPv6 内核规则与真实流量阻断/放行策略不受任何影响。
func TestScaleIPv6CapacityExhaustionPreservesPolicyE2E(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	pair := setupIsolatedVethPair(t, "10.203.2.1/24", "10.203.2.2/24")
	const (
		ipA = "fd00:203:1::1"
		ipB = "fd00:203:1::2"
	)
	addIPv6AddrNoDAD(t, pair.nlA, "veth-a", ipA+"/64")
	addIPv6AddrNoDAD(t, pair.nlB, "veth-b", ipB+"/64")
	peerBytes := mustIPv616(t, ipB)

	cfg := config.DefaultDaemonConfig()
	cfg.NicMapSize = 8
	cfg.CTMapSize = 1024
	cfg.CT6MapSize = 1024
	cfg.AddrMapSize = 16
	cfg.Addr6MapSize = 16
	cfg.RuleMapSize = 64

	objs, err := bpf.Load(cfg.ToBPFOptions())
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	defer objs.Close()

	tcMgr, err := tc.NewManagerAt(pair.nsA, 1)
	if err != nil {
		t.Fatalf("NewManagerAt: %v", err)
	}
	defer tcMgr.Close()

	eng := engine.New(cfg, "scale-cap-v6", engine.NewBPFMapStore(objs), tcMgr, nil, objs.IngressProg.FD(), objs.EgressProg.FD(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer eng.Close()

	dir, err := os.MkdirTemp("/tmp", "fw-cap-v6-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(dir)

	uds, err := server.AcquireUDSListener(filepath.Join(dir, "d.sock"), 0o600, filepath.Join(dir, "d.lock"))
	if err != nil {
		t.Fatalf("AcquireUDSListener: %v", err)
	}
	defer uds.Close()

	srv := server.NewGRPCServer(eng)
	go func() { _ = srv.Serve(uds.Listener) }()
	defer srv.Stop()

	conn, err := grpc.NewClient(
		"unix://"+filepath.Join(dir, "d.sock"),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(dir, "d.sock"))
		}),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer conn.Close()
	cli := firewallv1.NewFirewallServiceClient(conn)

	ctx := context.Background()
	ifIdx := uint32(pair.linkA.Attrs().Index)
	if _, err := cli.AttachNic(ctx, &firewallv1.AttachNicRequest{
		Ifindex: ifIdx,
		Mode:    firewallv1.NicMode_NIC_MODE_BLACKLIST,
	}); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}

	// 1. 先下发 2 条 IPv6 黑名单规则并确认生效。
	seedIP := mustIPv616(t, "2001:db8:ca0::1")
	s1, err := cli.BatchApplyRules(ctx)
	if err != nil {
		t.Fatalf("s1 open: %v", err)
	}
	if err := s1.Send(&firewallv1.BatchApplyRulesRequest{
		Ifindex: ifIdx,
		UpsertRules: []*firewallv1.Rule{
			{
				RuleId:    1,
				Ifindex:   ifIdx,
				ListType:  firewallv1.ListType_LIST_TYPE_BLACKLIST,
				Direction: firewallv1.Direction_DIRECTION_INGRESS,
				Family:    firewallv1.IpFamily_IP_FAMILY_IPV6,
				PeerIpV6:  seedIP[:],
				Prefixlen: 128,
				Protocol:  uint32(model.ProtoICMPv6),
			},
			{
				RuleId:       2,
				Ifindex:      ifIdx,
				ListType:     firewallv1.ListType_LIST_TYPE_BLACKLIST,
				Direction:    firewallv1.Direction_DIRECTION_INGRESS,
				Family:       firewallv1.IpFamily_IP_FAMILY_IPV6,
				PeerIpV6:     peerBytes[:],
				Prefixlen:    128,
				Protocol:     uint32(model.ProtoUDP),
				DstPortStart: 25401,
				DstPortEnd:   25401,
			},
		},
		Commit: true,
	}); err != nil {
		t.Fatalf("seed v6 send: %v", err)
	}
	if _, err := s1.CloseAndRecv(); err != nil {
		t.Fatalf("seed v6 commit: %v", err)
	}

	// 2. 下发超过 Addr6MapSize(16) 的批次，断言返回 ResourceExhausted 且零残留回滚。
	s2, err := cli.BatchApplyRules(ctx)
	if err != nil {
		t.Fatalf("s2 open: %v", err)
	}
	var over []*firewallv1.Rule
	for i := uint32(3); i <= 30; i++ {
		ip := mustIPv616(t, "2001:db8:ca0::1")
		ip[15] = byte(i)
		over = append(over, &firewallv1.Rule{
			RuleId:    uint64(i),
			Ifindex:   ifIdx,
			ListType:  firewallv1.ListType_LIST_TYPE_BLACKLIST,
			Direction: firewallv1.Direction_DIRECTION_INGRESS,
			Family:    firewallv1.IpFamily_IP_FAMILY_IPV6,
			PeerIpV6:  ip[:],
			Prefixlen: 128,
			Protocol:  uint32(model.ProtoICMPv6),
		})
	}
	if err := s2.Send(&firewallv1.BatchApplyRulesRequest{
		Ifindex:     ifIdx,
		UpsertRules: over,
		Commit:      true,
	}); err != nil {
		t.Fatalf("over-capacity v6 send: %v", err)
	}
	_, err = s2.CloseAndRecv()
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("expected ResourceExhausted for addr6_id_map overflow, got %v", err)
	}

	st, err := cli.GetStatus(ctx, &firewallv1.GetStatusRequest{})
	if err != nil || len(st.Nics) != 1 || st.Nics[0].BlacklistCount != 2 {
		t.Fatalf("expected failed IPv6 update preserving 2 rules, got %+v (err=%v)", st, err)
	}
	debug, err := eng.DebugListKernelRules(ifIdx)
	if err != nil || len(debug.Entries) != 2 {
		t.Fatalf("expected 2 unchanged IPv6 kernel entries, got %d (err=%v)", len(debug.Entries), err)
	}
	assertIPv6DataPlaneTraffic(t, pair, ipA, ipB, 25401, 25402)
}

// TestScaleDualStack400kSharedRuleMapE2E 启动独立 efd 守护进程，在默认容量配置下同时装载
// IPv4 20 万条 + IPv6 20 万条（共 40 万条）共享 rule_lpm_map，实测同步、查询、双栈增量改删、
// 真实双栈流量生效与独立 daemon 进程 RSS 水位。
func TestScaleDualStack400kSharedRuleMapE2E(t *testing.T) {
	d := startPerformanceDaemon(t, "10.215.1.1/24", "10.215.1.2/24")
	const (
		ipA6 = "fd00:215:1::1"
		ipB6 = "fd00:215:1::2"
	)
	addIPv6AddrNoDAD(t, d.pair.nlA, "veth-a", ipA6+"/64")
	addIPv6AddrNoDAD(t, d.pair.nlB, "veth-b", ipB6+"/64")
	peerV6 := mustIPv616(t, ipB6)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()

	if _, err := d.client.AttachNic(ctx, &firewallv1.AttachNicRequest{
		Ifindex: d.ifindex,
		Mode:    firewallv1.NicMode_NIC_MODE_BLACKLIST,
	}); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}

	baseMem := readProcessMemory(t, d.command.Process.Pid)
	logMemoryMetric(t, "dual400k_daemon_baseline_rss", baseMem.rss)

	const perListPerFamily = 100000
	const chunkSize = 2000

	syncStart := time.Now()
	stream, err := d.client.SyncRules(ctx)
	if err != nil {
		t.Fatalf("SyncRules open: %v", err)
	}
	buf := make([]*firewallv1.Rule, 0, chunkSize)
	flush := func(commit bool) {
		if err := stream.Send(&firewallv1.SyncRulesRequest{
			Ifindex: d.ifindex,
			Rules:   buf,
			Commit:  commit,
		}); err != nil {
			t.Fatalf("SyncRules Send: %v", err)
		}
		buf = buf[:0]
	}

	// IPv4 黑/白各 10 万条（RuleID 1..200000）
	for i := 1; i <= perListPerFamily; i++ {
		r := simplePerformanceRule(i, firewallv1.ListType_LIST_TYPE_BLACKLIST, d.ifindex)
		if i == 1 {
			r.PeerIp = mustIPv4(t, "10.215.1.2")
			r.Prefixlen = 32
			r.Protocol = uint32(model.ProtoUDP)
			r.DstPortStart = 443
			r.DstPortEnd = 443
		}
		buf = append(buf, r)
		if len(buf) >= chunkSize {
			flush(false)
		}
	}
	for i := 1; i <= perListPerFamily; i++ {
		buf = append(buf, simplePerformanceRule(i, firewallv1.ListType_LIST_TYPE_WHITELIST, d.ifindex))
		if len(buf) >= chunkSize {
			flush(false)
		}
	}

	// IPv6 黑/白各 10 万条（RuleID 200001..400000）
	buildV6 := func(pos uint32, list firewallv1.ListType) *firewallv1.Rule {
		id := uint64(200000 + pos)
		ip := make([]byte, 16)
		ip[0], ip[1], ip[2], ip[3] = 0x20, 0x01, 0x0d, 0xb8
		if list == firewallv1.ListType_LIST_TYPE_BLACKLIST {
			ip[5] = 0x20
		} else {
			id += perListPerFamily
			ip[5] = 0x30
		}
		ip[12] = byte(pos >> 24)
		ip[13] = byte(pos >> 16)
		ip[14] = byte(pos >> 8)
		ip[15] = byte(pos)
		r := &firewallv1.Rule{
			RuleId:       id,
			Ifindex:      d.ifindex,
			ListType:     list,
			Direction:    firewallv1.Direction_DIRECTION_INGRESS,
			Family:       firewallv1.IpFamily_IP_FAMILY_IPV6,
			PeerIpV6:     ip,
			Prefixlen:    128,
			Protocol:     uint32(model.ProtoTCP),
			DstPortStart: uint32(10000 + (pos % 1000)),
			DstPortEnd:   uint32(10000 + (pos % 1000)),
		}
		if list == firewallv1.ListType_LIST_TYPE_BLACKLIST && pos == 1 {
			r.PeerIpV6 = peerV6[:]
			r.Protocol = uint32(model.ProtoUDP)
			r.DstPortStart = 443
			r.DstPortEnd = 443
		}
		return r
	}
	for i := uint32(1); i <= perListPerFamily; i++ {
		buf = append(buf, buildV6(i, firewallv1.ListType_LIST_TYPE_BLACKLIST))
		if len(buf) >= chunkSize {
			flush(false)
		}
	}
	for i := uint32(1); i <= perListPerFamily; i++ {
		buf = append(buf, buildV6(i, firewallv1.ListType_LIST_TYPE_WHITELIST))
		isLast := i == perListPerFamily
		if len(buf) >= chunkSize || isLast {
			flush(isLast)
		}
	}
	syncResp, err := stream.CloseAndRecv()
	if err != nil {
		t.Fatalf("SyncRules 400k CloseAndRecv: %v", err)
	}
	syncDur := time.Since(syncStart)
	assertRuleCounts(t, syncResp.Nic, perListPerFamily*2, perListPerFamily*2)
	logDurationMetric(t, "sync_dual400k", syncDur)

	// 验证双栈真实 UDP 拦截/放行同时生效。
	assertPerformanceTraffic(t, d.pair, "10.215.1.1", "10.215.1.2", 443, 444)
	assertIPv6DataPlaneTraffic(t, d.pair, ipA6, ipB6, 443, 444)

	listDur, listed := listAllPerformanceRules(t, ctx, d.client, d.ifindex)
	if listed != perListPerFamily*4 {
		t.Fatalf("ListRules returned %d rules, want %d", listed, perListPerFamily*4)
	}
	logDurationMetric(t, "list_dual400k", listDur)

	// 1,000 条双栈增量改删（IPv4 + IPv6 各 250 覆盖 + 250 删除）。
	incStart := time.Now()
	bStream, err := d.client.BatchApplyRules(ctx)
	if err != nil {
		t.Fatalf("BatchApplyRules open: %v", err)
	}
	var upserts []*firewallv1.Rule
	var deletes []uint64
	for i := uint32(2); i <= 251; i++ {
		u4 := simplePerformanceRule(int(i), firewallv1.ListType_LIST_TYPE_BLACKLIST, d.ifindex)
		u4.DstPortStart = 20000
		u4.DstPortEnd = 20000
		upserts = append(upserts, u4)
		deletes = append(deletes, uint64(i+250))

		u6 := buildV6(i, firewallv1.ListType_LIST_TYPE_BLACKLIST)
		u6.DstPortStart = 20000
		u6.DstPortEnd = 20000
		upserts = append(upserts, u6)
		deletes = append(deletes, uint64(200000+i+250))
	}
	if err := bStream.Send(&firewallv1.BatchApplyRulesRequest{
		Ifindex:       d.ifindex,
		UpsertRules:   upserts,
		DeleteRuleIds: deletes,
		Commit:        true,
	}); err != nil {
		t.Fatalf("BatchApplyRules send: %v", err)
	}
	bResp, err := bStream.CloseAndRecv()
	if err != nil {
		t.Fatalf("BatchApplyRules commit: %v", err)
	}
	incDur := time.Since(incStart)
	assertRuleCounts(t, bResp.Nic, perListPerFamily*2-500, perListPerFamily*2)
	logDurationMetric(t, "batch_1k_on_dual400k", incDur)

	st, err := d.client.GetStatus(ctx, &firewallv1.GetStatusRequest{})
	if err != nil {
		t.Fatalf("GetStatus: %v", err)
	}
	t.Logf("PERF_METRIC name=dual400k_rule_lpm value=%d unit=entries", mapUsage(st, "rule_lpm"))
	t.Logf("PERF_METRIC name=dual400k_addr_id value=%d unit=entries", mapUsage(st, "addr_id"))
	t.Logf("PERF_METRIC name=dual400k_addr6_id value=%d unit=entries", mapUsage(st, "addr6_id"))

	peakMem := readProcessMemory(t, d.command.Process.Pid)
	logMemoryMetric(t, "dual400k_daemon_peak_rss", peakMem.peak)
	delta := uint64(0)
	if peakMem.peak > baseMem.rss {
		delta = peakMem.peak - baseMem.rss
	}
	logMemoryMetric(t, "dual400k_daemon_peak_rss_delta", delta)
}
