package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"ebpf-firewall/internal/bpf"
	"ebpf-firewall/internal/config"
	"ebpf-firewall/internal/engine"
	"ebpf-firewall/internal/model"
	firewallv1 "ebpf-firewall/internal/pb/firewall/v1"
	"ebpf-firewall/internal/tc"
)

type memMaps struct {
	mu         sync.Mutex
	nicStates  map[uint32]bpf.NicStateVal
	addrIDs    map[bpf.AddrIdKey]uint32
	addr6IDs   map[bpf.Addr6IdKey]uint32
	rules      map[bpf.RuleLpmKey]bpf.RuleLpmVal
	conntrack  map[bpf.ConntrackKey]bpf.ConntrackVal
	conntrack6 map[bpf.Conntrack6Key]bpf.ConntrackVal
}

func newMemMaps() *memMaps {
	return &memMaps{
		nicStates:  make(map[uint32]bpf.NicStateVal),
		addrIDs:    make(map[bpf.AddrIdKey]uint32),
		addr6IDs:   make(map[bpf.Addr6IdKey]uint32),
		rules:      make(map[bpf.RuleLpmKey]bpf.RuleLpmVal),
		conntrack:  make(map[bpf.ConntrackKey]bpf.ConntrackVal),
		conntrack6: make(map[bpf.Conntrack6Key]bpf.ConntrackVal),
	}
}

func (m *memMaps) PutNicState(ifindex uint32, val bpf.NicStateVal) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nicStates[ifindex] = val
	return nil
}
func (m *memMaps) DelNicState(ifindex uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.nicStates, ifindex)
	return nil
}
func (m *memMaps) IterNicStates(fn func(uint32, bpf.NicStateVal) bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.nicStates {
		if !fn(k, v) {
			break
		}
	}
	return nil
}
func (m *memMaps) PutAddrID(k bpf.AddrIdKey, id uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addrIDs[k] = id
	return nil
}
func (m *memMaps) DelAddrID(k bpf.AddrIdKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.addrIDs, k)
	return nil
}
func (m *memMaps) IterAddrIDs(fn func(bpf.AddrIdKey, uint32) bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.addrIDs {
		if !fn(k, v) {
			break
		}
	}
	return nil
}
func (m *memMaps) PutRule(k bpf.RuleLpmKey, v bpf.RuleLpmVal) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rules[k] = v
	return nil
}
func (m *memMaps) DelRule(k bpf.RuleLpmKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.rules, k)
	return nil
}
func (m *memMaps) IterRules(fn func(bpf.RuleLpmKey, bpf.RuleLpmVal) bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.rules {
		if !fn(k, v) {
			break
		}
	}
	return nil
}
func (m *memMaps) IterConntrack(fn func(bpf.ConntrackKey, bpf.ConntrackVal) bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.conntrack {
		if !fn(k, v) {
			break
		}
	}
	return nil
}
func (m *memMaps) DelConntrack(bpf.ConntrackKey) error { return nil }
func (m *memMaps) CountConntrack() (uint64, error)     { return 0, nil }
func (m *memMaps) PutAddr6ID(k bpf.Addr6IdKey, id uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addr6IDs[k] = id
	return nil
}
func (m *memMaps) DelAddr6ID(k bpf.Addr6IdKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.addr6IDs, k)
	return nil
}
func (m *memMaps) IterAddr6IDs(fn func(bpf.Addr6IdKey, uint32) bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.addr6IDs {
		if !fn(k, v) {
			break
		}
	}
	return nil
}
func (m *memMaps) IterConntrack6(fn func(bpf.Conntrack6Key, bpf.ConntrackVal) bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.conntrack6 {
		if !fn(k, v) {
			break
		}
	}
	return nil
}
func (m *memMaps) DelConntrack6(k bpf.Conntrack6Key) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.conntrack6, k)
	return nil
}
func (m *memMaps) CountConntrack6() (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return uint64(len(m.conntrack6)), nil
}

type memTC struct{}

func (memTC) Attach(uint32, int, int) error                                 { return nil }
func (memTC) Detach(uint32) error                                           { return nil }
func (memTC) LinkExists(uint32) (bool, error)                               { return true, nil }
func (memTC) WatchLinkDelete(context.Context) (<-chan uint32, <-chan error) { return nil, nil }

func TestUDSLockPermissionsAndStaleRecovery(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "efd-uds-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(dir)

	sockPath := filepath.Join(dir, "d.sock")
	lockPath := filepath.Join(dir, "d.lock")

	// 预先放置一个无人监听的陈旧 .sock，应能被自动清理重建。
	if err := os.WriteFile(sockPath, nil, 0o600); err != nil {
		t.Fatalf("write stale sock: %v", err)
	}

	u1, err := AcquireUDSListener(sockPath, 0o600, lockPath)
	if err != nil {
		t.Fatalf("AcquireUDSListener: %v", err)
	}
	defer u1.Close()

	info, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat sock: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("socket perm = %#o, want 0600", info.Mode().Perm())
	}

	// 持锁期间第二个实例必须启动失败。
	if _, err := AcquireUDSListener(sockPath, 0o600, lockPath); err == nil {
		t.Fatal("expected second AcquireUDSListener to fail under flock")
	}
}

func TestGRPCStreamingCommitProtectionAndQueries(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "efd-grpc-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(dir)

	sockPath := filepath.Join(dir, "d.sock")
	lockPath := filepath.Join(dir, "d.lock")
	uds, err := AcquireUDSListener(sockPath, 0o600, lockPath)
	if err != nil {
		t.Fatalf("AcquireUDSListener: %v", err)
	}
	defer uds.Close()

	cfg := config.DefaultDaemonConfig()
	eng := engine.New(cfg, "v-test", newMemMaps(), memTC{}, nil, 1, 2, slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv := NewGRPCServer(eng)
	go func() {
		_ = srv.Serve(uds.Listener)
	}()
	defer srv.Stop()

	conn, err := grpc.NewClient(
		"unix://"+sockPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
		}),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer conn.Close()

	cli := firewallv1.NewFirewallServiceClient(conn)
	ctx := context.Background()

	// 1. AttachNic 默认应进入建设模式。
	attResp, err := cli.AttachNic(ctx, &firewallv1.AttachNicRequest{Ifindex: 2})
	if err != nil || attResp.Nic.Mode != firewallv1.NicMode_NIC_MODE_SETUP {
		t.Fatalf("AttachNic = (%+v, %v)", attResp, err)
	}

	// 2. 重复挂载应返回 AlreadyExists。
	_, err = cli.AttachNic(ctx, &firewallv1.AttachNicRequest{Ifindex: 2})
	if status.Code(err) != codes.AlreadyExists {
		t.Fatalf("duplicate attach code = %v, want AlreadyExists", status.Code(err))
	}

	// 3. BatchApplyRules 未发送 commit=true 提前结束，应报错且不写入任何规则。
	badStream, err := cli.BatchApplyRules(ctx)
	if err != nil {
		t.Fatalf("BatchApplyRules open: %v", err)
	}
	if err := badStream.Send(&firewallv1.BatchApplyRulesRequest{
		Ifindex: 2,
		UpsertRules: []*firewallv1.Rule{
			{RuleId: 1, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST, Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0A000001, Prefixlen: 32, Protocol: uint32(model.ProtoTCP), DstPortStart: 80, DstPortEnd: 80},
		},
		Commit: false,
	}); err != nil {
		t.Fatalf("badStream.Send: %v", err)
	}
	if _, err := badStream.CloseAndRecv(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument without commit=true, got %v", err)
	}

	// 4. 分片流式下发 1200 条规则并提交（跨流验证删除与覆盖顺序），测试 ListRules 分块推送与提前取消。
	goodStream, err := cli.BatchApplyRules(ctx)
	if err != nil {
		t.Fatalf("BatchApplyRules open 2: %v", err)
	}
	var batch []*firewallv1.Rule
	for i := uint64(1); i <= 1200; i++ {
		batch = append(batch, &firewallv1.Rule{
			RuleId:       i,
			ListType:     firewallv1.ListType_LIST_TYPE_BLACKLIST,
			Direction:    firewallv1.Direction_DIRECTION_INGRESS,
			PeerIp:       0x0A000000 | uint32(i),
			Prefixlen:    32,
			Protocol:     uint32(model.ProtoTCP),
			DstPortStart: 80,
			DstPortEnd:   80,
		})
	}
	if err := goodStream.Send(&firewallv1.BatchApplyRulesRequest{Ifindex: 2, UpsertRules: batch[:600], Commit: false}); err != nil {
		t.Fatalf("send chunk 1: %v", err)
	}
	if err := goodStream.Send(&firewallv1.BatchApplyRulesRequest{
		Ifindex:       2,
		UpsertRules:   batch[600:],
		DeleteRuleIds: []uint64{1},
		Commit:        true,
	}); err != nil {
		t.Fatalf("send chunk 2: %v", err)
	}
	batchResp, err := goodStream.CloseAndRecv()
	if err != nil || batchResp.Nic.BlacklistCount != 1199 {
		t.Fatalf("batchResp = (%+v, %v)", batchResp, err)
	}

	// 切出建设模式再查 DebugListKernelRules 应返回分块内核条目。
	if _, err := cli.SetNicMode(ctx, &firewallv1.SetNicModeRequest{
		Ifindex: 2,
		Mode:    firewallv1.NicMode_NIC_MODE_BLACKLIST,
	}); err != nil {
		t.Fatalf("SetNicMode: %v", err)
	}

	listStream, err := cli.ListRules(ctx, &firewallv1.ListRulesRequest{Ifindex: 2})
	if err != nil {
		t.Fatalf("ListRules: %v", err)
	}
	var totalListed int
	for {
		resp, err := listStream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("listStream.Recv: %v", err)
		}
		totalListed += len(resp.Rules)
	}
	if totalListed != 1199 {
		t.Fatalf("totalListed = %d, want 1199", totalListed)
	}

	dbgStream, err := cli.DebugListKernelRules(ctx, &firewallv1.DebugListKernelRulesRequest{Ifindex: 2})
	if err != nil {
		t.Fatalf("DebugListKernelRules: %v", err)
	}
	var totalKernel int
	for {
		resp, err := dbgStream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("dbgStream.Recv: %v", err)
		}
		totalKernel += len(resp.Entries)
	}
	if totalKernel != 1199 {
		t.Fatalf("totalKernel = %d, want 1199", totalKernel)
	}
}

type fakePerfSource struct {
	ch   chan []byte
	done chan struct{}
	once sync.Once
}

func newFakePerfSource() *fakePerfSource {
	return &fakePerfSource{
		ch:   make(chan []byte, 8),
		done: make(chan struct{}),
	}
}

func (f *fakePerfSource) ReadSample() ([]byte, error) {
	select {
	case <-f.done:
		return nil, errors.New("perf closed")
	case b := <-f.ch:
		return b, nil
	}
}

func (f *fakePerfSource) Close() error {
	f.once.Do(func() { close(f.done) })
	return nil
}

func encodeFakeBlockSample(t *testing.T, ifindex uint32) []byte {
	t.Helper()
	var srcIP, dstIP [16]byte
	binary.BigEndian.PutUint32(srcIP[:4], 0x0A000001)
	binary.BigEndian.PutUint32(dstIP[:4], 0x0A000002)
	ev := bpf.BlockLogEvent{
		TimestampNs: 123456789,
		Ifindex:     ifindex,
		SrcPort:     model.Htons(54321),
		DstPort:     model.Htons(443),
		SrcIP:       srcIP,
		DstIP:       dstIP,
		Proto:       6,
		Direction:   bpf.DirIngress,
		Mode:        bpf.ModeBlacklistTest,
		Reason:      bpf.ReasonBlacklist,
		Family:      bpf.FamilyIPv4,
	}
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.NativeEndian, ev); err != nil {
		t.Fatalf("binary.Write: %v", err)
	}
	return buf.Bytes()
}

func TestGRPCServerUncoveredMethodsAndValidation(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "efd-grpc2-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(dir)

	sockPath := filepath.Join(dir, "d.sock")
	lockPath := filepath.Join(dir, "d.lock")
	uds, err := AcquireUDSListener(sockPath, 0o600, lockPath)
	if err != nil {
		t.Fatalf("AcquireUDSListener: %v", err)
	}
	defer uds.Close()

	perf := newFakePerfSource()
	cfg := config.DefaultDaemonConfig()
	cfg.CTGCInterval = 0
	eng := engine.New(cfg, "v-cov", newMemMaps(), memTC{}, perf, 1, 2, slog.New(slog.NewTextHandler(io.Discard, nil)))
	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()
	eng.StartBackground(bgCtx)
	defer eng.Close()

	srv := NewGRPCServer(eng)
	go func() { _ = srv.Serve(uds.Listener) }()
	defer srv.Stop()

	conn, err := grpc.NewClient(
		"unix://"+sockPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
		}),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer conn.Close()

	cli := firewallv1.NewFirewallServiceClient(conn)
	ctx := context.Background()

	// DebugListKernelRules 空态。
	emptyDbg, err := cli.DebugListKernelRules(ctx, &firewallv1.DebugListKernelRulesRequest{})
	if err != nil {
		t.Fatalf("DebugListKernelRules empty: %v", err)
	}
	if _, err := emptyDbg.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF on empty DebugListKernelRules, got %v", err)
	}

	// AttachNic / SetNicMode / DetachNic 参数校验。
	if _, err := cli.AttachNic(ctx, &firewallv1.AttachNicRequest{Ifindex: 0}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("AttachNic(0) code=%v", status.Code(err))
	}
	if _, err := cli.AttachNic(ctx, &firewallv1.AttachNicRequest{Ifindex: 4, Mode: firewallv1.NicMode(99)}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("AttachNic bad mode code=%v", status.Code(err))
	}
	swapResp, err := cli.AttachNic(ctx, &firewallv1.AttachNicRequest{Ifindex: 5, SwapDirection: true})
	if err != nil || !swapResp.Nic.SwapDirection {
		t.Fatalf("AttachNic(swap_direction=true) = (%+v, %v)", swapResp, err)
	}
	if err := func() error {
		_, e := cli.DetachNic(ctx, &firewallv1.DetachNicRequest{Ifindex: 5})
		return e
	}(); err != nil {
		t.Fatalf("DetachNic(5): %v", err)
	}
	if _, err := cli.DetachNic(ctx, &firewallv1.DetachNicRequest{Ifindex: 0}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("DetachNic(0) code=%v", status.Code(err))
	}
	if _, err := cli.SetNicMode(ctx, &firewallv1.SetNicModeRequest{Ifindex: 0, Mode: firewallv1.NicMode_NIC_MODE_SETUP}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("SetNicMode(0) code=%v", status.Code(err))
	}
	if _, err := cli.SetNicMode(ctx, &firewallv1.SetNicModeRequest{Ifindex: 4, Mode: firewallv1.NicMode_NIC_MODE_UNSPECIFIED}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("SetNicMode unspecified code=%v", status.Code(err))
	}

	// 挂载网卡进入建设模式并验证 DebugListKernelRules 仅返回 NicStates（无 Entries）。
	if _, err := cli.AttachNic(ctx, &firewallv1.AttachNicRequest{Ifindex: 4}); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}
	setupDbg, err := cli.DebugListKernelRules(ctx, &firewallv1.DebugListKernelRulesRequest{Ifindex: 4})
	if err != nil {
		t.Fatalf("DebugListKernelRules setup: %v", err)
	}
	dbgResp, err := setupDbg.Recv()
	if err != nil || len(dbgResp.NicStates) != 1 || len(dbgResp.Entries) != 0 {
		t.Fatalf("unexpected setup DebugListKernelRules resp=%+v err=%v", dbgResp, err)
	}
	if _, err := setupDbg.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after NicStates frame, got %v", err)
	}

	// SyncRules 异常分支：ifindex=0 / 不一致 ifindex / 非法规则 / 未提交 / commit 后追加帧。
	syncNoIf, _ := cli.SyncRules(ctx)
	_ = syncNoIf.Send(&firewallv1.SyncRulesRequest{Commit: true})
	if _, err := syncNoIf.CloseAndRecv(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("SyncRules(0) code=%v", status.Code(err))
	}

	syncMismatch, _ := cli.SyncRules(ctx)
	_ = syncMismatch.Send(&firewallv1.SyncRulesRequest{Ifindex: 4})
	_ = syncMismatch.Send(&firewallv1.SyncRulesRequest{Ifindex: 5, Commit: true})
	if _, err := syncMismatch.CloseAndRecv(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("SyncRules mismatch code=%v", status.Code(err))
	}

	syncNoCommit, _ := cli.SyncRules(ctx)
	_ = syncNoCommit.Send(&firewallv1.SyncRulesRequest{Ifindex: 4, Commit: false})
	if _, err := syncNoCommit.CloseAndRecv(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("SyncRules no commit code=%v", status.Code(err))
	}

	syncPostCommit, _ := cli.SyncRules(ctx)
	_ = syncPostCommit.Send(&firewallv1.SyncRulesRequest{Ifindex: 4, Commit: true})
	_ = syncPostCommit.Send(&firewallv1.SyncRulesRequest{Ifindex: 4, Commit: false})
	if _, err := syncPostCommit.CloseAndRecv(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("SyncRules after commit code=%v", status.Code(err))
	}

	syncBadRule, _ := cli.SyncRules(ctx)
	_ = syncBadRule.Send(&firewallv1.SyncRulesRequest{
		Ifindex: 4,
		Rules:   []*firewallv1.Rule{{RuleId: 1}},
		Commit:  true,
	})
	if _, err := syncBadRule.CloseAndRecv(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("SyncRules bad rule code=%v", status.Code(err))
	}

	// SyncRules 成功路径。
	syncOK, err := cli.SyncRules(ctx)
	if err != nil {
		t.Fatalf("SyncRules open: %v", err)
	}
	if err := syncOK.Send(&firewallv1.SyncRulesRequest{
		Ifindex: 4,
		Rules: []*firewallv1.Rule{
			{
				RuleId: 10, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
				Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0A00000A,
				Prefixlen: 32, Protocol: uint32(model.ProtoTCP),
				DstPortStart: 80, DstPortEnd: 80,
			},
			{
				RuleId: 11, ListType: firewallv1.ListType_LIST_TYPE_WHITELIST,
				Direction: firewallv1.Direction_DIRECTION_EGRESS, PeerIp: 0x0A00000B,
				Prefixlen: 32, Protocol: uint32(model.ProtoUDP),
				DstPortStart: 53, DstPortEnd: 53,
			},
		},
		Commit: true,
	}); err != nil {
		t.Fatalf("SyncRules send: %v", err)
	}
	syncResp, err := syncOK.CloseAndRecv()
	if err != nil || syncResp.AddedCount != 2 || syncResp.Nic.WhitelistCount != 1 {
		t.Fatalf("SyncRules resp=(%+v, %v)", syncResp, err)
	}

	// SyncRules 同流内重复 Rule ID 后发覆盖先发，且即时去重后差量计数准确。
	syncDedup, err := cli.SyncRules(ctx)
	if err != nil {
		t.Fatalf("SyncRules dedup open: %v", err)
	}
	if err := syncDedup.Send(&firewallv1.SyncRulesRequest{
		Ifindex: 4,
		Rules: []*firewallv1.Rule{
			{
				RuleId: 10, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
				Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0A00000A,
				Prefixlen: 32, Protocol: uint32(model.ProtoTCP),
				DstPortStart: 8080, DstPortEnd: 8080,
			},
			{
				RuleId: 10, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
				Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0A00000A,
				Prefixlen: 32, Protocol: uint32(model.ProtoTCP),
				DstPortStart: 443, DstPortEnd: 443,
			},
			{
				RuleId: 11, ListType: firewallv1.ListType_LIST_TYPE_WHITELIST,
				Direction: firewallv1.Direction_DIRECTION_EGRESS, PeerIp: 0x0A00000B,
				Prefixlen: 32, Protocol: uint32(model.ProtoUDP),
				DstPortStart: 53, DstPortEnd: 53,
			},
		},
		Commit: true,
	}); err != nil {
		t.Fatalf("SyncRules dedup send: %v", err)
	}
	dedupResp, err := syncDedup.CloseAndRecv()
	if err != nil || dedupResp.AddedCount != 0 || dedupResp.UpdatedCount != 1 || dedupResp.DeletedCount != 0 || dedupResp.Nic.BlacklistCount != 1 || dedupResp.Nic.WhitelistCount != 1 {
		t.Fatalf("SyncRules dedup resp=(%+v, %v)", dedupResp, err)
	}
	listStream, err := cli.ListRules(ctx, &firewallv1.ListRulesRequest{Ifindex: 4, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST})
	if err != nil {
		t.Fatalf("ListRules after dedup: %v", err)
	}
	listResp, err := listStream.Recv()
	if err != nil || len(listResp.Rules) != 1 || listResp.Rules[0].DstPortStart != 443 {
		t.Fatalf("ListRules after dedup got=(%+v, %v), want single blacklist rule port 443", listResp, err)
	}

	// BatchApplyRules 异常校验。
	batchAfterCommit, _ := cli.BatchApplyRules(ctx)
	_ = batchAfterCommit.Send(&firewallv1.BatchApplyRulesRequest{Ifindex: 4, Commit: true})
	_ = batchAfterCommit.Send(&firewallv1.BatchApplyRulesRequest{Ifindex: 4})
	if _, err := batchAfterCommit.CloseAndRecv(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("BatchApplyRules after commit code=%v", status.Code(err))
	}

	batchBadDel, _ := cli.BatchApplyRules(ctx)
	_ = batchBadDel.Send(&firewallv1.BatchApplyRulesRequest{Ifindex: 4, DeleteRuleIds: []uint64{0}, Commit: true})
	if _, err := batchBadDel.CloseAndRecv(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("BatchApplyRules delete id 0 code=%v", status.Code(err))
	}

	batchMismatch, _ := cli.BatchApplyRules(ctx)
	_ = batchMismatch.Send(&firewallv1.BatchApplyRulesRequest{Ifindex: 4})
	_ = batchMismatch.Send(&firewallv1.BatchApplyRulesRequest{Ifindex: 9, Commit: true})
	if _, err := batchMismatch.CloseAndRecv(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("BatchApplyRules mismatch code=%v", status.Code(err))
	}

	// ListRules 过滤与参数校验。
	badList1, _ := cli.ListRules(ctx, &firewallv1.ListRulesRequest{Ifindex: 0})
	if _, err := badList1.Recv(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("ListRules(0) code=%v", status.Code(err))
	}
	badList2, _ := cli.ListRules(ctx, &firewallv1.ListRulesRequest{Ifindex: 4, ListType: firewallv1.ListType(99)})
	if _, err := badList2.Recv(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("ListRules bad list_type code=%v", status.Code(err))
	}
	badList3, _ := cli.ListRules(ctx, &firewallv1.ListRulesRequest{Ifindex: 4, Direction: firewallv1.Direction(99)})
	if _, err := badList3.Recv(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("ListRules bad direction code=%v", status.Code(err))
	}

	filteredList, err := cli.ListRules(ctx, &firewallv1.ListRulesRequest{
		Ifindex:   4,
		ListType:  firewallv1.ListType_LIST_TYPE_WHITELIST,
		Direction: firewallv1.Direction_DIRECTION_EGRESS,
	})
	if err != nil {
		t.Fatalf("ListRules filtered: %v", err)
	}
	lrResp, err := filteredList.Recv()
	if err != nil || len(lrResp.Rules) != 1 || lrResp.Rules[0].RuleId != 11 {
		t.Fatalf("filtered ListRules = (%+v, %v)", lrResp, err)
	}

	// GetStatus 应返回当前挂载网卡与 5 张表容量统计。
	stResp, err := cli.GetStatus(ctx, &firewallv1.GetStatusRequest{})
	if err != nil || !stResp.Ready || stResp.Version != "v-cov" || len(stResp.Nics) != 1 || len(stResp.MapUsages) == 0 {
		t.Fatalf("GetStatus = (%+v, %v)", stResp, err)
	}

	// SubscribeBlockLogs 接收实时事件并支持取消退出。
	subCtx, subCancel := context.WithTimeout(ctx, 3*time.Second)
	defer subCancel()
	logStream, err := cli.SubscribeBlockLogs(subCtx, &firewallv1.SubscribeBlockLogsRequest{Ifindex: 4})
	if err != nil {
		t.Fatalf("SubscribeBlockLogs: %v", err)
	}
	// 等待服务端注册完成再注入非目标网卡(99)与目标网卡(4)样本。
	time.Sleep(40 * time.Millisecond)
	perf.ch <- encodeFakeBlockSample(t, 99)
	perf.ch <- encodeFakeBlockSample(t, 4)

	ev, err := logStream.Recv()
	if err != nil {
		t.Fatalf("logStream.Recv: %v", err)
	}
	if ev.Ifindex != 4 || ev.DstPort != 443 || ev.Reason != firewallv1.BlockReason_BLOCK_REASON_BLACKLIST {
		t.Fatalf("unexpected BlockLogEvent: %+v", ev)
	}
	subCancel()
	if _, err := logStream.Recv(); err == nil {
		t.Fatal("expected stream end after cancel")
	}

	// DetachNic 成功与二次卸载返回 NotFound。
	if _, err := cli.DetachNic(ctx, &firewallv1.DetachNicRequest{Ifindex: 4}); err != nil {
		t.Fatalf("DetachNic: %v", err)
	}
	if _, err := cli.DetachNic(ctx, &firewallv1.DetachNicRequest{Ifindex: 4}); status.Code(err) != codes.NotFound {
		t.Fatalf("second DetachNic code=%v, want NotFound", status.Code(err))
	}
}

func TestToGRPCErrorMappings(t *testing.T) {
	if toGRPCError(nil) != nil {
		t.Fatal("expected nil for nil error")
	}
	stErr := status.Error(codes.PermissionDenied, "denied")
	if got := toGRPCError(stErr); status.Code(got) != codes.PermissionDenied {
		t.Fatalf("passthrough gRPC error code=%v", status.Code(got))
	}

	cases := []struct {
		err  error
		want codes.Code
	}{
		{context.Canceled, codes.Canceled},
		{context.DeadlineExceeded, codes.DeadlineExceeded},
		{engine.ErrWriteLockTimeout, codes.DeadlineExceeded},
		{engine.ErrInvalidArgument, codes.InvalidArgument},
		{engine.ErrNicNotAttached, codes.NotFound},
		{tc.ErrLinkNotFound, codes.NotFound},
		{engine.ErrNicAlreadyAttached, codes.AlreadyExists},
		{engine.ErrNotReady, codes.FailedPrecondition},
		{engine.ErrResourceExhausted, codes.ResourceExhausted},
		{errors.New("boom"), codes.Internal},
	}
	for _, tcCase := range cases {
		if got := status.Code(toGRPCError(tcCase.err)); got != tcCase.want {
			t.Fatalf("toGRPCError(%v) = %v, want %v", tcCase.err, got, tcCase.want)
		}
	}
}

func TestUDSEdgeCases(t *testing.T) {
	if _, err := AcquireUDSListener("", 0o600, "/tmp/x.lock"); err == nil {
		t.Fatal("expected empty socket path error")
	}
	if _, err := AcquireUDSListener("/tmp/x.sock", 0o600, ""); err == nil {
		t.Fatal("expected empty lock path error")
	}
	var nilUDS *UDSListener
	if err := nilUDS.Close(); err != nil {
		t.Fatalf("nil UDSListener.Close error: %v", err)
	}

	dir, err := os.MkdirTemp("/tmp", "efd-uds-edge-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(dir)

	sockPath := filepath.Join(dir, "live.sock")
	lis, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer lis.Close()

	// 锁文件不同但 .sock 正被活跃进程监听时，应拒绝覆盖。
	if _, err := AcquireUDSListener(sockPath, 0o600, filepath.Join(dir, "other.lock")); err == nil {
		t.Fatal("expected error when unix socket is already active")
	}

	// 验证新建受限目录与原子创建后的 Socket 权限正确，且不残留临时子目录。
	subDir := filepath.Join(dir, "restricted")
	newSock := filepath.Join(subDir, "daemon.sock")
	newLock := filepath.Join(dir, "locks", "daemon.lock")
	uds, err := AcquireUDSListener(newSock, 0o600, newLock)
	if err != nil {
		t.Fatalf("AcquireUDSListener(restricted): %v", err)
	}
	defer uds.Close()

	dirInfo, err := os.Stat(subDir)
	if err != nil {
		t.Fatalf("stat restricted dir: %v", err)
	}
	if got := dirInfo.Mode().Perm(); got != 0o700 {
		t.Fatalf("restricted dir perm = %#o, want 0700", got)
	}
	sockInfo, err := os.Stat(newSock)
	if err != nil {
		t.Fatalf("stat newSock: %v", err)
	}
	if got := sockInfo.Mode().Perm(); got != 0o600 {
		t.Fatalf("newSock perm = %#o, want 0600", got)
	}
	entries, err := os.ReadDir(subDir)
	if err != nil {
		t.Fatalf("ReadDir(subDir): %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "daemon.sock" {
		t.Fatalf("unexpected entries left in socket dir: %+v", entries)
	}

	// 验证 socketParentDirMode 映射关系。
	if socketParentDirMode(0o600) != 0o700 || socketParentDirMode(0o660) != 0o750 || socketParentDirMode(0o666) != 0o755 {
		t.Fatal("unexpected socketParentDirMode mapping")
	}

	// 验证 Close() 后删除 .sock 但保留 .lock（防 POSIX flock unlink 双开竞态），且可立即复用。
	if err := uds.Close(); err != nil {
		t.Fatalf("uds.Close: %v", err)
	}
	if _, err := os.Stat(newSock); !os.IsNotExist(err) {
		t.Fatalf("expected socket removed on close, stat err=%v", err)
	}
	if _, err := os.Stat(newLock); err != nil {
		t.Fatalf("expected lock file retained on close, stat err=%v", err)
	}
	uds2, err := AcquireUDSListener(newSock, 0o600, newLock)
	if err != nil {
		t.Fatalf("re-acquire UDS listener with retained lock: %v", err)
	}
	if err := uds2.Close(); err != nil {
		t.Fatalf("uds2.Close: %v", err)
	}
}

func TestGRPCDebugListConntrack(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "efd-ct-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(dir)

	uds, err := AcquireUDSListener(filepath.Join(dir, "d.sock"), 0o600, filepath.Join(dir, "d.lock"))
	if err != nil {
		t.Fatalf("AcquireUDSListener: %v", err)
	}
	defer uds.Close()

	maps := newMemMaps()
	maps.conntrack[bpf.ConntrackKey{
		Ifindex: 4,
		IpA:     model.HostU32ToNetU32(0x0A000001),
		IpB:     model.HostU32ToNetU32(0x0A000002),
		PortA:   model.Htons(50000),
		PortB:   model.Htons(80),
		Proto:   uint8(model.ProtoTCP),
	}] = bpf.ConntrackVal{LastSeenNs: 1, Flags: bpf.CTFlagActive}

	eng := engine.New(config.DefaultDaemonConfig(), "v-ct", maps, memTC{}, nil, 1, 2, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer eng.Close()
	srv := NewGRPCServer(eng)
	go func() { _ = srv.Serve(uds.Listener) }()
	defer srv.Stop()

	conn, err := grpc.NewClient("unix://"+filepath.Join(dir, "d.sock"),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(dir, "d.sock"))
		}))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer conn.Close()
	cli := firewallv1.NewFirewallServiceClient(conn)
	ctx := context.Background()

	if _, err := cli.AttachNic(ctx, &firewallv1.AttachNicRequest{Ifindex: 4}); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}
	badStream, _ := cli.DebugListConntrack(ctx, &firewallv1.DebugListConntrackRequest{Protocol: 256})
	if _, err := badStream.Recv(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for protocol=256, got %v", status.Code(err))
	}
	st, err := cli.DebugListConntrack(ctx, &firewallv1.DebugListConntrackRequest{Ifindex: 4, Protocol: uint32(model.ProtoTCP), Limit: 10})
	if err != nil {
		t.Fatalf("DebugListConntrack: %v", err)
	}
	resp, err := st.Recv()
	if err != nil || len(resp.Entries) != 1 || resp.Entries[0].IpA != 0x0A000001 || resp.Entries[0].PortB != 80 {
		t.Fatalf("unexpected DebugListConntrack resp=(%+v, %v)", resp, err)
	}
}

func TestGRPCICMPTypeCodeValidationAndRoundTrip(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "efd-icmp-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(dir)

	uds, err := AcquireUDSListener(filepath.Join(dir, "d.sock"), 0o600, filepath.Join(dir, "d.lock"))
	if err != nil {
		t.Fatalf("AcquireUDSListener: %v", err)
	}
	defer uds.Close()

	eng := engine.New(config.DefaultDaemonConfig(), "v-icmp", newMemMaps(), memTC{}, nil, 1, 2, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer eng.Close()
	srv := NewGRPCServer(eng)
	go func() { _ = srv.Serve(uds.Listener) }()
	defer srv.Stop()

	conn, err := grpc.NewClient("unix://"+filepath.Join(dir, "d.sock"),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(dir, "d.sock"))
		}))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer conn.Close()
	cli := firewallv1.NewFirewallServiceClient(conn)
	ctx := context.Background()

	if _, err := cli.AttachNic(ctx, &firewallv1.AttachNicRequest{Ifindex: 4, Mode: firewallv1.NicMode_NIC_MODE_WHITELIST}); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}

	// 1. 合法 IPv6 ICMPv6 Type=135（仅 Type）与 IPv4 ICMP Type=0/Code=0 往返保留 presence。
	zero16 := make([]byte, 16)
	t135 := uint32(135)
	t0 := uint32(0)
	c0 := uint32(0)
	bs, err := cli.BatchApplyRules(ctx)
	if err != nil {
		t.Fatalf("BatchApplyRules: %v", err)
	}
	if err := bs.Send(&firewallv1.BatchApplyRulesRequest{
		Ifindex: 4,
		UpsertRules: []*firewallv1.Rule{
			{
				RuleId: 1, Ifindex: 4, ListType: firewallv1.ListType_LIST_TYPE_WHITELIST,
				Direction: firewallv1.Direction_DIRECTION_INGRESS, Family: firewallv1.IpFamily_IP_FAMILY_IPV6,
				PeerIpV6: zero16, Prefixlen: 0, Protocol: uint32(model.ProtoICMPv6), IcmpType: &t135,
			},
			{
				RuleId: 2, Ifindex: 4, ListType: firewallv1.ListType_LIST_TYPE_WHITELIST,
				Direction: firewallv1.Direction_DIRECTION_INGRESS, Family: firewallv1.IpFamily_IP_FAMILY_IPV4,
				PeerIp: 0, Prefixlen: 0, Protocol: uint32(model.ProtoICMP), IcmpType: &t0, IcmpCode: &c0,
			},
		},
		Commit: true,
	}); err != nil {
		t.Fatalf("BatchApplyRules Send: %v", err)
	}
	if _, err := bs.CloseAndRecv(); err != nil {
		t.Fatalf("BatchApplyRules CloseAndRecv: %v", err)
	}

	ls, err := cli.ListRules(ctx, &firewallv1.ListRulesRequest{Ifindex: 4})
	if err != nil {
		t.Fatalf("ListRules: %v", err)
	}
	lr, err := ls.Recv()
	if err != nil || len(lr.Rules) != 2 {
		t.Fatalf("ListRules resp=(%+v, %v)", lr, err)
	}
	if lr.Rules[0].IcmpType == nil || *lr.Rules[0].IcmpType != 135 || lr.Rules[0].IcmpCode != nil {
		t.Fatalf("unexpected icmpv6 rule roundtrip: %+v", lr.Rules[0])
	}
	if lr.Rules[1].IcmpType == nil || *lr.Rules[1].IcmpType != 0 || lr.Rules[1].IcmpCode == nil || *lr.Rules[1].IcmpCode != 0 {
		t.Fatalf("unexpected icmp rule roundtrip: %+v", lr.Rules[1])
	}

	// 2. 非法组合（非 ICMP 协议传 icmp_type）必须返回 INVALID_ARGUMENT。
	badBS, err := cli.BatchApplyRules(ctx)
	if err != nil {
		t.Fatalf("BatchApplyRules bad: %v", err)
	}
	_ = badBS.Send(&firewallv1.BatchApplyRulesRequest{
		Ifindex: 4,
		UpsertRules: []*firewallv1.Rule{
			{
				RuleId: 3, Ifindex: 4, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
				Direction: firewallv1.Direction_DIRECTION_INGRESS, Family: firewallv1.IpFamily_IP_FAMILY_IPV6,
				PeerIpV6: zero16, Prefixlen: 0, Protocol: uint32(model.ProtoTCP), IcmpType: &t135,
			},
		},
		Commit: true,
	})
	if _, err := badBS.CloseAndRecv(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for tcp with icmp_type, got %v", status.Code(err))
	}
}

func TestGRPCIPv6DualStackAndConntrackFamilyFilter(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "efd-v6-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(dir)

	uds, err := AcquireUDSListener(filepath.Join(dir, "d.sock"), 0o600, filepath.Join(dir, "d.lock"))
	if err != nil {
		t.Fatalf("AcquireUDSListener: %v", err)
	}
	defer uds.Close()

	maps := newMemMaps()
	var ip6A, ip6B [16]byte
	ip6A[0], ip6A[1], ip6A[15] = 0x20, 0x01, 0x01
	ip6B[0], ip6B[1], ip6B[15] = 0x20, 0x01, 0x02
	maps.conntrack[bpf.ConntrackKey{
		Ifindex: 4, IpA: model.HostU32ToNetU32(0x0A000001), IpB: model.HostU32ToNetU32(0x0A000002),
		PortA: model.Htons(40000), PortB: model.Htons(443), Proto: uint8(model.ProtoTCP),
	}] = bpf.ConntrackVal{LastSeenNs: 1, Flags: bpf.CTFlagActive}
	maps.conntrack6[bpf.Conntrack6Key{
		Ifindex: 4, IpA: ip6A, IpB: ip6B,
		PortA: model.Htons(50000), PortB: model.Htons(443), Proto: uint8(model.ProtoUDP),
	}] = bpf.ConntrackVal{LastSeenNs: 1, Flags: bpf.CTFlagActive}

	eng := engine.New(config.DefaultDaemonConfig(), "v-v6", maps, memTC{}, nil, 1, 2, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer eng.Close()
	srv := NewGRPCServer(eng)
	go func() { _ = srv.Serve(uds.Listener) }()
	defer srv.Stop()

	conn, err := grpc.NewClient("unix://"+filepath.Join(dir, "d.sock"),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(dir, "d.sock"))
		}))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer conn.Close()
	cli := firewallv1.NewFirewallServiceClient(conn)
	ctx := context.Background()

	if _, err := cli.AttachNic(ctx, &firewallv1.AttachNicRequest{Ifindex: 4, Mode: firewallv1.NicMode_NIC_MODE_BLACKLIST}); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}

	// 1. 双字段冲突（family=ipv6 且 peer_ip!=0）必须返回 INVALID_ARGUMENT。
	badBS, err := cli.BatchApplyRules(ctx)
	if err != nil {
		t.Fatalf("BatchApplyRules bad: %v", err)
	}
	_ = badBS.Send(&firewallv1.BatchApplyRulesRequest{
		Ifindex: 4,
		UpsertRules: []*firewallv1.Rule{
			{
				RuleId: 1, Ifindex: 4, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
				Direction: firewallv1.Direction_DIRECTION_INGRESS, Family: firewallv1.IpFamily_IP_FAMILY_IPV6,
				PeerIp: 0x0A000001, PeerIpV6: ip6A[:], Prefixlen: 128,
				Protocol: uint32(model.ProtoTCP), DstPortStart: 443, DstPortEnd: 443,
			},
		},
		Commit: true,
	})
	if _, err := badBS.CloseAndRecv(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for conflicting v4/v6 fields, got %v", status.Code(err))
	}

	// 2. ::ffff: 映射地址（/120 >= /96）经 gRPC 入库后应规范化为 IPv4 回显。
	mapped := make([]byte, 16)
	mapped[10], mapped[11], mapped[12], mapped[13], mapped[14], mapped[15] = 0xff, 0xff, 192, 0, 2, 9
	bs, err := cli.BatchApplyRules(ctx)
	if err != nil {
		t.Fatalf("BatchApplyRules mapped: %v", err)
	}
	if err := bs.Send(&firewallv1.BatchApplyRulesRequest{
		Ifindex: 4,
		UpsertRules: []*firewallv1.Rule{
			{
				RuleId: 2, Ifindex: 4, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
				Direction: firewallv1.Direction_DIRECTION_INGRESS, Family: firewallv1.IpFamily_IP_FAMILY_IPV6,
				PeerIpV6: mapped, Prefixlen: 120, Protocol: uint32(model.ProtoUDP), DstPortStart: 53, DstPortEnd: 53,
			},
		},
		Commit: true,
	}); err != nil {
		t.Fatalf("BatchApplyRules Send mapped: %v", err)
	}
	if _, err := bs.CloseAndRecv(); err != nil {
		t.Fatalf("BatchApplyRules CloseAndRecv mapped: %v", err)
	}
	ls, err := cli.ListRules(ctx, &firewallv1.ListRulesRequest{Ifindex: 4})
	if err != nil {
		t.Fatalf("ListRules: %v", err)
	}
	lr, err := ls.Recv()
	if err != nil || len(lr.Rules) != 1 || lr.Rules[0].Family != firewallv1.IpFamily_IP_FAMILY_IPV4 || lr.Rules[0].PeerIp != 0xC0000200 || lr.Rules[0].Prefixlen != 24 {
		t.Fatalf("unexpected normalized mapped rule via gRPC: (%+v, %v)", lr, err)
	}

	// 3. DebugListConntrack --family v6 仅返回 IPv6 条目；未指定且 limit=1 时只返回 IPv4（验证优先扫 v4）。
	st6, err := cli.DebugListConntrack(ctx, &firewallv1.DebugListConntrackRequest{Ifindex: 4, Family: firewallv1.IpFamily_IP_FAMILY_IPV6, Limit: 10})
	if err != nil {
		t.Fatalf("DebugListConntrack v6: %v", err)
	}
	resp6, err := st6.Recv()
	if err != nil || len(resp6.Entries) != 1 || resp6.Entries[0].Family != firewallv1.IpFamily_IP_FAMILY_IPV6 || !bytes.Equal(resp6.Entries[0].IpAV6, ip6A[:]) {
		t.Fatalf("unexpected DebugListConntrack v6 resp: (%+v, %v)", resp6, err)
	}
	stLim, err := cli.DebugListConntrack(ctx, &firewallv1.DebugListConntrackRequest{Ifindex: 4, Limit: 1})
	if err != nil {
		t.Fatalf("DebugListConntrack limit=1: %v", err)
	}
	respLim, err := stLim.Recv()
	// limit=1 时服务端最多收集 limit+1=2 条供客户端探测截断，且优先扫描 IPv4 再扫描 IPv6。
	if err != nil || len(respLim.Entries) != 2 || respLim.Entries[0].Family != firewallv1.IpFamily_IP_FAMILY_IPV4 || respLim.Entries[1].Family != firewallv1.IpFamily_IP_FAMILY_IPV6 {
		t.Fatalf("expected IPv4 prioritized under limit=1 (with limit+1 probe), got (%+v, %v)", respLim, err)
	}
}

func TestGRPCAnyProtocolValidationAndRoundTrip(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "efd-any-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(dir)

	uds, err := AcquireUDSListener(filepath.Join(dir, "d.sock"), 0o600, filepath.Join(dir, "d.lock"))
	if err != nil {
		t.Fatalf("AcquireUDSListener: %v", err)
	}
	defer uds.Close()

	eng := engine.New(config.DefaultDaemonConfig(), "v-any", newMemMaps(), memTC{}, nil, 1, 2, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer eng.Close()
	srv := NewGRPCServer(eng)
	go func() { _ = srv.Serve(uds.Listener) }()
	defer srv.Stop()

	conn, err := grpc.NewClient("unix://"+filepath.Join(dir, "d.sock"),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(dir, "d.sock"))
		}))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer conn.Close()
	cli := firewallv1.NewFirewallServiceClient(conn)
	ctx := context.Background()

	if _, err := cli.AttachNic(ctx, &firewallv1.AttachNicRequest{Ifindex: 4, Mode: firewallv1.NicMode_NIC_MODE_BLACKLIST}); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}

	// 1. 非法组合均应返回 InvalidArgument。
	for name, bad := range map[string]*firewallv1.Rule{
		"zero_proto_without_flag": {
			RuleId: 1, Ifindex: 4, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
			Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0A000001, Prefixlen: 32,
		},
		"any_with_proto": {
			RuleId: 2, Ifindex: 4, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
			Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0A000001, Prefixlen: 32,
			Protocol: uint32(model.ProtoUDP), AnyProtocol: true,
		},
		"any_with_port": {
			RuleId: 3, Ifindex: 4, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
			Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0A000001, Prefixlen: 32,
			AnyProtocol: true, DstPortStart: 53, DstPortEnd: 53,
		},
	} {
		bs, _ := cli.BatchApplyRules(ctx)
		_ = bs.Send(&firewallv1.BatchApplyRulesRequest{Ifindex: 4, UpsertRules: []*firewallv1.Rule{bad}, Commit: true})
		if _, err := bs.CloseAndRecv(); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("%s: expected InvalidArgument, got %v", name, status.Code(err))
		}
	}

	// 2. 合法 any_protocol 下发后，ListRules 与 DebugListKernelRules 应完整回显。
	bs, err := cli.BatchApplyRules(ctx)
	if err != nil {
		t.Fatalf("BatchApplyRules: %v", err)
	}
	if err := bs.Send(&firewallv1.BatchApplyRulesRequest{
		Ifindex: 4,
		UpsertRules: []*firewallv1.Rule{
			{
				RuleId: 10, Ifindex: 4, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST,
				Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0A000000, Prefixlen: 24,
				AnyProtocol: true,
			},
		},
		Commit: true,
	}); err != nil {
		t.Fatalf("BatchApplyRules Send: %v", err)
	}
	if _, err := bs.CloseAndRecv(); err != nil {
		t.Fatalf("BatchApplyRules CloseAndRecv: %v", err)
	}

	ls, err := cli.ListRules(ctx, &firewallv1.ListRulesRequest{Ifindex: 4})
	if err != nil {
		t.Fatalf("ListRules: %v", err)
	}
	lr, err := ls.Recv()
	if err != nil || len(lr.Rules) != 1 || !lr.Rules[0].AnyProtocol || lr.Rules[0].Protocol != 0 {
		t.Fatalf("unexpected ListRules any_protocol resp: (%+v, %v)", lr, err)
	}

	ds, err := cli.DebugListKernelRules(ctx, &firewallv1.DebugListKernelRulesRequest{Ifindex: 4})
	if err != nil {
		t.Fatalf("DebugListKernelRules: %v", err)
	}
	dr, err := ds.Recv()
	if err != nil || len(dr.NicStates) != 1 || dr.NicStates[0].Flags != uint32(bpf.NicFlagAnyV4Black) ||
		len(dr.Entries) != 1 || !dr.Entries[0].AnyProtocol || dr.Entries[0].Protocol != 0 || dr.Entries[0].PortMasklen != 0 {
		t.Fatalf("unexpected DebugListKernelRules any_protocol resp: (%+v, %v)", dr, err)
	}
}
