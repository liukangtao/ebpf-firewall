//go:build scale

package test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"ebpf-firewall/internal/bpf"
	"ebpf-firewall/internal/config"
	"ebpf-firewall/internal/engine"
	"ebpf-firewall/internal/model"
	firewallv1 "ebpf-firewall/internal/pb/firewall/v1"
	"ebpf-firewall/internal/server"
	"ebpf-firewall/internal/tc"
)

const (
	performanceRulesPerList = 100000
	performanceChunkSize    = 2000

	defaultMaxSync200k        = 30 * time.Second
	defaultMaxMixedSync       = 60 * time.Second
	defaultMaxList200k        = 30 * time.Second
	defaultMaxIncrementalCall = 10 * time.Second
	defaultMaxLogBurst        = 20 * time.Second
	defaultMaxControlRTT      = 2 * time.Second
	defaultMaxDaemonRSSMiB    = 1024
)

// TestPerformanceDaemon200kRulesE2E 使用独立 efd 进程测量默认容量下的规则同步、
// 查询、增改删延迟和用户态内存峰值，避免把测试客户端内存算入守护进程。
func TestPerformanceDaemon200kRulesE2E(t *testing.T) {
	d := startPerformanceDaemon(t, "10.212.1.1/24", "10.212.1.2/24")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()

	if _, err := d.client.AttachNic(ctx, &firewallv1.AttachNicRequest{
		Ifindex: d.ifindex,
		Mode:    firewallv1.NicMode_NIC_MODE_BLACKLIST,
	}); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}

	baselineMemory := readProcessMemory(t, d.command.Process.Pid)
	logMemoryMetric(t, "daemon_baseline_rss", baselineMemory.rss)

	simpleResp, simpleDuration := syncPerformanceRules(
		t,
		ctx,
		d.client,
		d.ifindex,
		simplePerformanceRule,
	)
	assertRuleCounts(t, simpleResp.Nic, performanceRulesPerList, performanceRulesPerList)
	logDurationMetric(t, "sync_200k_simple", simpleDuration)
	assertDurationBudget(
		t,
		"EF_FW_PERF_MAX_SYNC_200K",
		defaultMaxSync200k,
		simpleDuration,
	)

	assertPerformanceTraffic(t, d.pair, "10.212.1.1", "10.212.1.2", 443, 444)

	listDuration, listed := listAllPerformanceRules(t, ctx, d.client, d.ifindex)
	if listed != performanceRulesPerList*2 {
		t.Fatalf("ListRules returned %d rules, want %d", listed, performanceRulesPerList*2)
	}
	logDurationMetric(t, "list_200k", listDuration)
	t.Logf("PERF_METRIC name=list_200k_count value=%d unit=rules", listed)
	assertDurationBudget(
		t,
		"EF_FW_PERF_MAX_LIST_200K",
		defaultMaxList200k,
		listDuration,
	)

	assertIncrementalLatency(t, ctx, d.client, d.ifindex)

	clearStream, err := d.client.SyncRules(ctx)
	if err != nil {
		t.Fatalf("open clear SyncRules: %v", err)
	}
	if err := clearStream.Send(&firewallv1.SyncRulesRequest{
		Ifindex: d.ifindex,
		Commit:  true,
	}); err != nil {
		t.Fatalf("send clear SyncRules commit: %v", err)
	}
	if _, err := clearStream.CloseAndRecv(); err != nil {
		t.Fatalf("clear rules: %v", err)
	}

	mixedResp, mixedDuration := syncPerformanceRules(
		t,
		ctx,
		d.client,
		d.ifindex,
		mixedPerformanceRule,
	)
	assertRuleCounts(t, mixedResp.Nic, performanceRulesPerList, performanceRulesPerList)
	logDurationMetric(t, "sync_200k_mixed", mixedDuration)
	assertDurationBudget(
		t,
		"EF_FW_PERF_MAX_MIXED_SYNC",
		defaultMaxMixedSync,
		mixedDuration,
	)

	status, err := d.client.GetStatus(ctx, &firewallv1.GetStatusRequest{})
	if err != nil {
		t.Fatalf("GetStatus after mixed sync: %v", err)
	}
	compiledRules := mapUsage(status, "rule_lpm")
	t.Logf(
		"PERF_METRIC name=mixed_compiled_rules value=%d unit=entries",
		compiledRules,
	)
	if compiledRules == 0 {
		t.Fatal("mixed workload produced no compiled rule_lpm_map entries")
	}

	assertPerformanceTraffic(t, d.pair, "10.212.1.1", "10.212.1.2", 443, 444)

	peakMemory := readProcessMemory(t, d.command.Process.Pid)
	logMemoryMetric(t, "daemon_peak_rss", peakMemory.peak)
	rssDelta := uint64(0)
	if peakMemory.peak > baselineMemory.rss {
		rssDelta = peakMemory.peak - baselineMemory.rss
	}
	logMemoryMetric(t, "daemon_peak_rss_delta", rssDelta)
	maxRSSMiB := durationOrByteIntegerEnv(
		t,
		"EF_FW_PERF_MAX_DAEMON_RSS_MIB",
		defaultMaxDaemonRSSMiB,
	)
	const mib = uint64(1024 * 1024)
	if rssDelta > uint64(maxRSSMiB)*mib {
		t.Fatalf(
			"daemon RSS high-water delta = %d MiB, exceeds %d MiB; "+
				"set EF_FW_PERF_MAX_DAEMON_RSS_MIB on a dedicated performance host if needed",
			rssDelta/mib,
			maxRSSMiB,
		)
	}
}

// TestPerformanceBlockLogBurstE2E 验证测试模式大量产生 Perf 事件时，
// 无订阅者和不消费 gRPC 流的慢订阅者都不会阻塞 Perf 读取或数据转发。
func TestPerformanceBlockLogBurstE2E(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	pair := setupIsolatedVethPair(t, "10.213.1.1/24", "10.213.1.2/24")

	cfg := config.DefaultDaemonConfig()
	cfg.NicMapSize = 16
	cfg.CTMapSize = 4096
	cfg.AddrMapSize = 4096
	cfg.RuleMapSize = 8192
	cfg.CTGCInterval = 0

	objs, err := bpf.Load(cfg.ToBPFOptions())
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	defer func() { _ = objs.Close() }()

	perfSrc, err := engine.NewBPFPerfSource(objs, 128*1024)
	if err != nil {
		t.Fatalf("NewBPFPerfSource: %v", err)
	}
	tcMgr, err := tc.NewManagerAt(pair.nsA, 1)
	if err != nil {
		t.Fatalf("NewManagerAt: %v", err)
	}
	defer func() { _ = tcMgr.Close() }()

	eng := engine.New(
		cfg,
		"perf-log-burst",
		engine.NewBPFMapStore(objs),
		tcMgr,
		perfSrc,
		objs.IngressProg.FD(),
		objs.EgressProg.FD(),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	bgCtx, cancelBackground := context.WithCancel(context.Background())
	eng.StartBackground(bgCtx)
	defer func() {
		cancelBackground()
		_ = eng.Close()
	}()

	dir := t.TempDir()
	sockPath := filepath.Join(dir, "daemon.sock")
	uds, err := server.AcquireUDSListener(
		sockPath,
		0o600,
		filepath.Join(dir, "daemon.lock"),
	)
	if err != nil {
		t.Fatalf("AcquireUDSListener: %v", err)
	}
	defer func() { _ = uds.Close() }()

	srv := server.NewGRPCServer(eng)
	go func() { _ = srv.Serve(uds.Listener) }()
	defer srv.Stop()

	conn, err := grpc.NewClient(
		"unix://"+sockPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
		}),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer func() { _ = conn.Close() }()
	cli := firewallv1.NewFirewallServiceClient(conn)

	ctx := context.Background()
	ifIndex := uint32(pair.linkA.Attrs().Index)
	if _, err := cli.AttachNic(ctx, &firewallv1.AttachNicRequest{
		Ifindex: ifIndex,
		Mode:    firewallv1.NicMode_NIC_MODE_BLACKLIST_TEST,
	}); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}
	apply, err := cli.BatchApplyRules(ctx)
	if err != nil {
		t.Fatalf("open rule stream: %v", err)
	}
	if err := apply.Send(&firewallv1.BatchApplyRulesRequest{
		Ifindex: ifIndex,
		UpsertRules: []*firewallv1.Rule{{
			RuleId:       1,
			Ifindex:      ifIndex,
			ListType:     firewallv1.ListType_LIST_TYPE_BLACKLIST,
			Direction:    firewallv1.Direction_DIRECTION_INGRESS,
			PeerIp:       mustIPv4(t, "10.213.1.2") & 0xFFFFFF00,
			Prefixlen:    24,
			Protocol:     uint32(model.ProtoUDP),
			DstPortStart: 27001,
			DstPortEnd:   27001,
		}},
		Commit: true,
	}); err != nil {
		t.Fatalf("send burst-test rule: %v", err)
	}
	if _, err := apply.CloseAndRecv(); err != nil {
		t.Fatalf("commit burst-test rule: %v", err)
	}

	frame := buildEthIPv4UDPFrame(
		pair.linkA.Attrs().HardwareAddr,
		pair.linkB.Attrs().HardwareAddr,
		0,
		"10.213.1.2",
		"10.213.1.1",
		28000,
		27001,
		0,
	)
	const burstPackets = 20000

	noSubscriberDuration, err := sendRawFrameBurst(
		pair.nsB,
		pair.origNS,
		pair.linkB.Attrs().Index,
		frame,
		burstPackets,
	)
	if err != nil {
		t.Fatalf("send no-subscriber burst: %v", err)
	}
	logDurationMetric(t, "block_log_burst_no_subscriber", noSubscriberDuration)
	assertDurationBudget(
		t,
		"EF_FW_PERF_MAX_LOG_BURST",
		defaultMaxLogBurst,
		noSubscriberDuration,
	)
	assertControlForwarding(t, pair, "10.213.1.1", "10.213.1.2", 27002)

	logCtx, cancelLog := context.WithTimeout(context.Background(), 60*time.Second)
	stream, err := cli.SubscribeBlockLogs(logCtx, &firewallv1.SubscribeBlockLogsRequest{
		Ifindex: ifIndex,
	})
	if err != nil {
		cancelLog()
		t.Fatalf("SubscribeBlockLogs: %v", err)
	}
	// 首包用于确认 gRPC 服务端已建立订阅；之后故意不再 Recv，形成慢订阅者。
	stopWarmup := make(chan struct{})
	warmupDone := make(chan error, 1)
	go func() {
		for attempt := 0; attempt < 200; attempt++ {
			if err := sendRawEthInNS(
				pair.nsB,
				pair.origNS,
				pair.linkB.Attrs().Index,
				frame,
			); err != nil {
				cancelLog()
				warmupDone <- err
				return
			}
			select {
			case <-stopWarmup:
				warmupDone <- nil
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
		cancelLog()
		warmupDone <- errors.New("subscription warmup exhausted attempts")
	}()
	warmup, err := stream.Recv()
	if err != nil {
		cancelLog()
		close(stopWarmup)
		_ = <-warmupDone
		t.Fatalf("receive subscription warmup: %v", err)
	}
	if warmup.GetReason() != firewallv1.BlockReason_BLOCK_REASON_BLACKLIST {
		cancelLog()
		close(stopWarmup)
		_ = <-warmupDone
		t.Fatalf("unexpected warmup event: %+v", warmup)
	}
	close(stopWarmup)
	if err := <-warmupDone; err != nil {
		cancelLog()
		t.Fatalf("establish subscription warmup: %v", err)
	}

	slowSubscriberDuration, err := sendRawFrameBurst(
		pair.nsB,
		pair.origNS,
		pair.linkB.Attrs().Index,
		frame,
		burstPackets,
	)
	if err != nil {
		cancelLog()
		t.Fatalf("send slow-subscriber burst: %v", err)
	}
	logDurationMetric(t, "block_log_burst_slow_subscriber", slowSubscriberDuration)
	assertDurationBudget(
		t,
		"EF_FW_PERF_MAX_LOG_BURST",
		defaultMaxLogBurst,
		slowSubscriberDuration,
	)
	assertControlForwarding(t, pair, "10.213.1.1", "10.213.1.2", 27003)
	cancelLog()
}

type performanceDaemon struct {
	pair    *isolatedNetNS
	client  firewallv1.FirewallServiceClient
	command *exec.Cmd
	ifindex uint32
}

func startPerformanceDaemon(t *testing.T, cidrA, cidrB string) *performanceDaemon {
	t.Helper()

	buildDir := t.TempDir()
	daemonBinary := filepath.Join(buildDir, "efd")
	build := exec.Command("go", "build", "-o", daemonBinary, "./cmd/daemon")
	build.Dir = ".."
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build efd: %v\n%s", err, output)
	}

	pair := setupIsolatedVethPair(t, cidrA, cidrB)
	runDir := t.TempDir()
	sockPath := filepath.Join(runDir, "daemon.sock")
	lockPath := filepath.Join(runDir, "daemon.lock")

	var logs bytes.Buffer
	cmd := exec.Command(
		daemonBinary,
		"--socket", sockPath,
		"--lock-file", lockPath,
		"--log-file", "stdout",
		"--ct-gc-interval", "0",
		"--shutdown-timeout", "3s",
	)
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if err := runInNS(pair.nsA, pair.origNS, cmd.Start); err != nil {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		t.Fatalf("start efd in isolated netns: %v", err)
	}

	var conn *grpc.ClientConn
	t.Cleanup(func() {
		if conn != nil {
			_ = conn.Close()
		}
		if cmd.Process == nil {
			return
		}
		_ = cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		if t.Failed() {
			t.Logf("efd output:\n%s", logs.String())
		}
	})

	var err error
	conn, err = grpc.NewClient(
		"unix://"+sockPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
		}),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}

	client := firewallv1.NewFirewallServiceClient(conn)
	deadline := time.Now().Add(10 * time.Second)
	var readyErr error
	for time.Now().Before(deadline) {
		callCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_, readyErr = client.GetStatus(callCtx, &firewallv1.GetStatusRequest{})
		cancel()
		if readyErr == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if readyErr != nil {
		t.Fatalf("efd did not become ready: %v", readyErr)
	}

	return &performanceDaemon{
		pair:    pair,
		client:  client,
		command: cmd,
		ifindex: uint32(pair.linkA.Attrs().Index),
	}
}

func syncPerformanceRules(
	t *testing.T,
	ctx context.Context,
	client firewallv1.FirewallServiceClient,
	ifIndex uint32,
	build func(position int, listType firewallv1.ListType, ifIndex uint32) *firewallv1.Rule,
) (*firewallv1.SyncRulesResponse, time.Duration) {
	t.Helper()

	stream, err := client.SyncRules(ctx)
	if err != nil {
		t.Fatalf("SyncRules: %v", err)
	}
	start := time.Now()
	pending := make([]*firewallv1.Rule, 0, performanceChunkSize)
	flush := func(commit bool) {
		if err := stream.Send(&firewallv1.SyncRulesRequest{
			Ifindex: ifIndex,
			Rules:   pending,
			Commit:  commit,
		}); err != nil {
			t.Fatalf("SyncRules.Send: %v", err)
		}
		pending = pending[:0]
	}

	for position := 1; position <= performanceRulesPerList; position++ {
		pending = append(
			pending,
			build(position, firewallv1.ListType_LIST_TYPE_BLACKLIST, ifIndex),
		)
		if len(pending) == performanceChunkSize {
			flush(false)
		}
	}
	for position := 1; position <= performanceRulesPerList; position++ {
		pending = append(
			pending,
			build(position, firewallv1.ListType_LIST_TYPE_WHITELIST, ifIndex),
		)
		if len(pending) == performanceChunkSize ||
			position == performanceRulesPerList {
			flush(position == performanceRulesPerList)
		}
	}
	resp, err := stream.CloseAndRecv()
	duration := time.Since(start)
	if err != nil {
		t.Fatalf("SyncRules.CloseAndRecv: %v", err)
	}
	return resp, duration
}

func simplePerformanceRule(
	position int,
	listType firewallv1.ListType,
	ifIndex uint32,
) *firewallv1.Rule {
	id := uint64(position)
	if listType == firewallv1.ListType_LIST_TYPE_WHITELIST {
		id += performanceRulesPerList
	}
	protocol := uint32(model.ProtoTCP)
	peerIP := uint32(0x0A000000) | uint32(position)
	if listType == firewallv1.ListType_LIST_TYPE_WHITELIST {
		peerIP = uint32(0x0B000000) | uint32(position)
	}
	if listType == firewallv1.ListType_LIST_TYPE_BLACKLIST && position == 1 {
		protocol = uint32(model.ProtoUDP)
		peerIP = 0x0AD40102 // 10.212.1.2
	}
	return &firewallv1.Rule{
		RuleId:       id,
		Ifindex:      ifIndex,
		ListType:     listType,
		Direction:    firewallv1.Direction_DIRECTION_INGRESS,
		PeerIp:       peerIP,
		Prefixlen:    32,
		Protocol:     protocol,
		DstPortStart: 443,
		DstPortEnd:   443,
	}
}

func mixedPerformanceRule(
	position int,
	listType firewallv1.ListType,
	ifIndex uint32,
) *firewallv1.Rule {
	rule := simplePerformanceRule(position, listType, ifIndex)
	if listType == firewallv1.ListType_LIST_TYPE_WHITELIST {
		rule.PeerIp ^= 0x40000000
	}

	// 保留第一条 UDP 命中规则，供混合工作负载加载后的真实流量验证。
	if listType == firewallv1.ListType_LIST_TYPE_BLACKLIST && position == 1 {
		return rule
	}
	// 定期混入 /0 + 全端口规则，验证用户态拆分和引用计数去重路径。
	if position%100 == 0 {
		rule.PeerIp = 0
		rule.Prefixlen = 0
		rule.Protocol = uint32(model.ProtoTCP)
		rule.DstPortStart = 0
		rule.DstPortEnd = 65535
		return rule
	}

	rule.Protocol = uint32(model.ProtoTCP)
	switch position % 4 {
	case 0:
		rule.PeerIp = 0x21000000 | (uint32(position) & 0x0000FFFF)
		rule.Prefixlen = 32
		rule.DstPortStart = 443
		rule.DstPortEnd = 443
	case 1:
		rule.PeerIp = 0x22000000 | ((uint32(position) << 8) & 0x00FFFF00)
		rule.Prefixlen = 24
		rule.DstPortStart = 1000
		rule.DstPortEnd = 1023
	case 2:
		rule.PeerIp = 0x23000000 | ((uint32(position) << 16) & 0x0FFF0000)
		rule.Prefixlen = 16
		rule.DstPortStart = 0
		rule.DstPortEnd = 65535
	case 3:
		rule.PeerIp = 0x34000000 | ((uint32(position) << 8) & 0x00FFFF00)
		rule.Prefixlen = 24
		rule.DstPortStart = 49150
		rule.DstPortEnd = 49152
	}
	if listType == firewallv1.ListType_LIST_TYPE_WHITELIST {
		rule.PeerIp ^= 0x40000000
	}
	return rule
}

func listAllPerformanceRules(
	t *testing.T,
	ctx context.Context,
	client firewallv1.FirewallServiceClient,
	ifIndex uint32,
) (time.Duration, uint64) {
	t.Helper()
	stream, err := client.ListRules(ctx, &firewallv1.ListRulesRequest{
		Ifindex: ifIndex,
	})
	if err != nil {
		t.Fatalf("ListRules: %v", err)
	}
	start := time.Now()
	count := uint64(0)
	for {
		resp, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return time.Since(start), count
		}
		if err != nil {
			t.Fatalf("ListRules.Recv: %v", err)
		}
		count += uint64(len(resp.Rules))
	}
}

func assertIncrementalLatency(
	t *testing.T,
	ctx context.Context,
	client firewallv1.FirewallServiceClient,
	ifIndex uint32,
) {
	t.Helper()
	const samples = 30
	const firstID = uint64(1_000_000)

	add := make([]time.Duration, 0, samples)
	update := make([]time.Duration, 0, samples)
	remove := make([]time.Duration, 0, samples)

	for i := 0; i < samples; i++ {
		rule := &firewallv1.Rule{
			RuleId:       firstID + uint64(i),
			Ifindex:      ifIndex,
			ListType:     firewallv1.ListType_LIST_TYPE_BLACKLIST,
			Direction:    firewallv1.Direction_DIRECTION_INGRESS,
			PeerIp:       0x30000000 | uint32(i),
			Prefixlen:    32,
			Protocol:     uint32(model.ProtoTCP),
			DstPortStart: 31000,
			DstPortEnd:   31000,
		}
		start := time.Now()
		applySingleRule(t, ctx, client, ifIndex, rule, nil)
		add = append(add, time.Since(start))

		rule.PeerIp = 0x31000000 | uint32(i)
		start = time.Now()
		applySingleRule(t, ctx, client, ifIndex, rule, nil)
		update = append(update, time.Since(start))

		start = time.Now()
		applySingleRule(t, ctx, client, ifIndex, nil, []uint64{rule.RuleId})
		remove = append(remove, time.Since(start))
	}

	maxBudget := durationEnv(
		t,
		"EF_FW_PERF_MAX_INCREMENTAL_CALL",
		defaultMaxIncrementalCall,
	)
	for name, values := range map[string][]time.Duration{
		"incremental_add":    add,
		"incremental_update": update,
		"incremental_delete": remove,
	} {
		p50, p95, max := durationDistribution(values)
		logDurationMetric(t, name+"_p50", p50)
		logDurationMetric(t, name+"_p95", p95)
		logDurationMetric(t, name+"_max", max)
		if max > maxBudget {
			t.Fatalf(
				"%s max latency %s exceeds %s; set EF_FW_PERF_MAX_INCREMENTAL_CALL if needed",
				name,
				max,
				maxBudget,
			)
		}
	}
}

func applySingleRule(
	t *testing.T,
	ctx context.Context,
	client firewallv1.FirewallServiceClient,
	ifIndex uint32,
	upsert *firewallv1.Rule,
	deleteIDs []uint64,
) {
	t.Helper()
	stream, err := client.BatchApplyRules(ctx)
	if err != nil {
		t.Fatalf("BatchApplyRules: %v", err)
	}
	req := &firewallv1.BatchApplyRulesRequest{
		Ifindex:       ifIndex,
		DeleteRuleIds: deleteIDs,
		Commit:        true,
	}
	if upsert != nil {
		req.UpsertRules = []*firewallv1.Rule{upsert}
	}
	if err := stream.Send(req); err != nil {
		t.Fatalf("BatchApplyRules.Send: %v", err)
	}
	if _, err := stream.CloseAndRecv(); err != nil {
		t.Fatalf("BatchApplyRules.CloseAndRecv: %v", err)
	}
}

func assertPerformanceTraffic(
	t *testing.T,
	pair *isolatedNetNS,
	ipA string,
	ipB string,
	blockedPort int,
	allowedPort int,
) {
	t.Helper()
	blocked, err := listenUDPInNS(pair.nsA, pair.origNS, ipA, blockedPort)
	if err != nil {
		t.Fatalf("listen blocked UDP port: %v", err)
	}
	defer func() { _ = blocked.Close() }()
	allowed, err := listenUDPInNS(pair.nsA, pair.origNS, ipA, allowedPort)
	if err != nil {
		t.Fatalf("listen allowed UDP port: %v", err)
	}
	defer func() { _ = allowed.Close() }()

	source, err := listenUDPInNS(pair.nsB, pair.origNS, ipB, 0)
	if err != nil {
		t.Fatalf("open blocked source: %v", err)
	}
	defer func() { _ = source.Close() }()
	if err := sendAndExpectUDP(
		source,
		blocked,
		ipA,
		blockedPort,
		"scale-rule-hit",
		false,
	); err != nil {
		t.Fatalf("scale rule did not block traffic: %v", err)
	}

	control, err := listenUDPInNS(pair.nsB, pair.origNS, ipB, 0)
	if err != nil {
		t.Fatalf("open control source: %v", err)
	}
	defer func() { _ = control.Close() }()
	if err := sendAndExpectUDP(
		control,
		allowed,
		ipA,
		allowedPort,
		"scale-control-pass",
		true,
	); err != nil {
		t.Fatalf("scale control traffic did not pass: %v", err)
	}
}

func assertControlForwarding(
	t *testing.T,
	pair *isolatedNetNS,
	ipA string,
	ipB string,
	port int,
) {
	t.Helper()
	dst, err := listenUDPInNS(pair.nsA, pair.origNS, ipA, port)
	if err != nil {
		t.Fatalf("listen control port: %v", err)
	}
	defer func() { _ = dst.Close() }()
	src, err := listenUDPInNS(pair.nsB, pair.origNS, ipB, 0)
	if err != nil {
		t.Fatalf("open control source: %v", err)
	}
	defer func() { _ = src.Close() }()

	maxRTT := durationEnv(t, "EF_FW_PERF_MAX_CONTROL_RTT", defaultMaxControlRTT)
	if err := dst.SetReadDeadline(time.Now().Add(maxRTT)); err != nil {
		t.Fatalf("set control deadline: %v", err)
	}
	start := time.Now()
	if _, err := src.WriteToUDP(
		[]byte("control-after-burst"),
		&net.UDPAddr{IP: net.ParseIP(ipA), Port: port},
	); err != nil {
		t.Fatalf("write control packet: %v", err)
	}
	buf := make([]byte, 64)
	n, _, err := dst.ReadFromUDP(buf)
	rtt := time.Since(start)
	if err != nil {
		t.Fatalf("control packet blocked by log burst: %v", err)
	}
	if string(buf[:n]) != "control-after-burst" {
		t.Fatalf("unexpected control payload %q", string(buf[:n]))
	}
	logDurationMetric(t, fmt.Sprintf("control_rtt_port_%d", port), rtt)
	if rtt > maxRTT {
		t.Fatalf("control RTT %s exceeds %s", rtt, maxRTT)
	}
}

func sendRawFrameBurst(
	ns netns.NsHandle,
	orig netns.NsHandle,
	ifIndex int,
	frame []byte,
	count int,
) (time.Duration, error) {
	var elapsed time.Duration
	err := runInNS(ns, orig, func() error {
		var protoBytes [2]byte
		protoBytes[0] = byte(unix.ETH_P_ALL >> 8)
		protoBytes[1] = byte(unix.ETH_P_ALL)
		proto := int(binary.NativeEndian.Uint16(protoBytes[:]))
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, proto)
		if err != nil {
			return fmt.Errorf("AF_PACKET socket: %w", err)
		}
		defer unix.Close(fd)
		if err := unix.Bind(fd, &unix.SockaddrLinklayer{
			Ifindex:  ifIndex,
			Protocol: uint16(proto),
		}); err != nil {
			return fmt.Errorf("bind AF_PACKET: %w", err)
		}

		start := time.Now()
		defer func() { elapsed = time.Since(start) }()
		for i := 0; i < count; i++ {
			for {
				_, err = unix.Write(fd, frame)
				if !errors.Is(err, unix.EINTR) {
					break
				}
			}
			if err != nil {
				return fmt.Errorf("write burst frame %d: %w", i, err)
			}
		}
		return nil
	})
	return elapsed, err
}

type processMemorySample struct {
	rss  uint64
	peak uint64
}

func readProcessMemory(t *testing.T, pid int) processMemorySample {
	t.Helper()
	file, err := os.Open(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatalf("open process status: %v", err)
	}
	defer func() { _ = file.Close() }()

	var sample processMemorySample
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, "VmRSS:"):
			sample.rss = parseStatusKiB(t, line)
		case strings.HasPrefix(line, "VmHWM:"):
			sample.peak = parseStatusKiB(t, line)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan process status: %v", err)
	}
	if sample.rss == 0 || sample.peak == 0 {
		t.Fatalf("process memory fields missing from /proc/%d/status", pid)
	}
	return sample
}

func parseStatusKiB(t *testing.T, line string) uint64 {
	t.Helper()
	fields := strings.Fields(line)
	if len(fields) < 2 {
		t.Fatalf("invalid process status line %q", line)
	}
	value, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		t.Fatalf("parse process memory %q: %v", line, err)
	}
	return value * 1024
}

func mapUsage(status *firewallv1.GetStatusResponse, nameFragment string) uint64 {
	for _, usage := range status.MapUsages {
		if strings.Contains(usage.Name, nameFragment) {
			return usage.Used
		}
	}
	return 0
}

func assertRuleCounts(t *testing.T, nic *firewallv1.NicInfo, black, white uint64) {
	t.Helper()
	if nic == nil || nic.BlacklistCount != black || nic.WhitelistCount != white {
		t.Fatalf("unexpected rule counts: %+v", nic)
	}
}

func durationDistribution(samples []time.Duration) (p50, p95, max time.Duration) {
	if len(samples) == 0 {
		return 0, 0, 0
	}
	ordered := append([]time.Duration(nil), samples...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	p50 = ordered[(len(ordered)-1)/2]
	p95Index := (len(ordered)*95+99)/100 - 1
	if p95Index < 0 {
		p95Index = 0
	}
	if p95Index >= len(ordered) {
		p95Index = len(ordered) - 1
	}
	p95 = ordered[p95Index]
	return p50, p95, ordered[len(ordered)-1]
}

func durationEnv(t *testing.T, name string, fallback time.Duration) time.Duration {
	t.Helper()
	raw, ok := os.LookupEnv(name)
	if !ok || strings.TrimSpace(raw) == "" {
		return fallback
	}
	value, err := time.ParseDuration(raw)
	if err != nil || value <= 0 {
		t.Fatalf("%s must be a positive duration, got %q", name, raw)
	}
	return value
}

func durationOrByteIntegerEnv(t *testing.T, name string, fallback uint64) uint64 {
	t.Helper()
	raw, ok := os.LookupEnv(name)
	if !ok || strings.TrimSpace(raw) == "" {
		return fallback
	}
	value, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
	if err != nil || value == 0 {
		t.Fatalf("%s must be a positive integer, got %q", name, raw)
	}
	return value
}

func assertDurationBudget(
	t *testing.T,
	envName string,
	fallback time.Duration,
	actual time.Duration,
) {
	t.Helper()
	budget := durationEnv(t, envName, fallback)
	if actual > budget {
		t.Fatalf(
			"duration %s exceeds %s budget %s; set %s on a dedicated performance host if needed",
			actual,
			envName,
			budget,
			envName,
		)
	}
}

func logDurationMetric(t *testing.T, name string, value time.Duration) {
	t.Helper()
	t.Logf(
		"PERF_METRIC name=%s value=%.3f unit=ms",
		name,
		float64(value)/float64(time.Millisecond),
	)
}

func logMemoryMetric(t *testing.T, name string, value uint64) {
	t.Helper()
	t.Logf(
		"PERF_METRIC name=%s value=%.3f unit=MiB",
		name,
		float64(value)/float64(1024*1024),
	)
}

func mustIPv4(t *testing.T, value string) uint32 {
	t.Helper()
	ip := net.ParseIP(value).To4()
	if ip == nil {
		t.Fatalf("invalid IPv4 address %q", value)
	}
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}
