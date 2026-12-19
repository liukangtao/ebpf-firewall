//go:build scale

package test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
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
