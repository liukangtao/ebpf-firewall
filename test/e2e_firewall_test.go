//go:build e2e

package test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"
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

func TestTCAttachPreservationAndSweepE2E(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	pair := setupIsolatedVethPair(t, "10.201.0.1/24", "10.201.0.2/24")

	objs, err := bpf.Load(bpf.Options{NicMapSize: 16, CTMapSize: 1024, AddrMapSize: 1024, RuleMapSize: 2048})
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	defer objs.Close()

	ifIdx := uint32(pair.linkA.Attrs().Index)

	// 预先在测试网卡创建 clsact 队列，并挂载一个占用 Priority=1, Handle=1 的第三方无关 Filter。
	qdisc := &netlink.Clsact{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: int(ifIdx),
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
	}
	if err := pair.nlA.QdiscAdd(qdisc); err != nil {
		t.Fatalf("QdiscAdd: %v", err)
	}
	thirdParty := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: int(ifIdx),
			Parent:    netlink.HANDLE_MIN_INGRESS,
			Handle:    netlink.MakeHandle(0, 1),
			Priority:  1,
			Protocol:  unix.ETH_P_ALL,
		},
		Name:         "third_party_cni_filter",
		DirectAction: true,
		Fd:           objs.IngressProg.FD(),
	}
	if err := pair.nlA.FilterAdd(thirdParty); err != nil {
		t.Fatalf("FilterAdd thirdParty: %v", err)
	}

	tcMgr, err := tc.NewManagerAt(pair.nsA, 1)
	if err != nil {
		t.Fatalf("NewManagerAt: %v", err)
	}
	defer tcMgr.Close()

	if err := tcMgr.Attach(ifIdx, objs.IngressProg.FD(), objs.EgressProg.FD()); err != nil {
		t.Fatalf("tcMgr.Attach: %v", err)
	}

	ingFilters, err := pair.nlA.FilterList(pair.linkA, netlink.HANDLE_MIN_INGRESS)
	if err != nil || len(ingFilters) != 2 {
		t.Fatalf("expected 2 ingress filters (third_party + ours), got %d (err=%v)", len(ingFilters), err)
	}

	// 卸载时绝不能删除 clsact 或第三方 Filter。
	if err := tcMgr.Detach(ifIdx); err != nil {
		t.Fatalf("tcMgr.Detach: %v", err)
	}
	qdiscs, err := pair.nlA.QdiscList(pair.linkA)
	if err != nil || len(qdiscs) == 0 {
		t.Fatalf("clsact qdisc was deleted unexpectedly: qdiscs=%+v err=%v", qdiscs, err)
	}
	ingFilters, err = pair.nlA.FilterList(pair.linkA, netlink.HANDLE_MIN_INGRESS)
	if err != nil || len(ingFilters) != 1 || ingFilters[0].(*netlink.BpfFilter).Name != "third_party_cni_filter" {
		t.Fatalf("third_party filter was damaged by Detach: %+v", ingFilters)
	}

	// 重新挂载后运行全机扫残，同样必须保留第三方 Filter。
	if err := tcMgr.Attach(ifIdx, objs.IngressProg.FD(), objs.EgressProg.FD()); err != nil {
		t.Fatalf("re-attach: %v", err)
	}
	cleaned, err := tcMgr.SweepAll()
	if err != nil || cleaned != 2 {
		t.Fatalf("SweepAll = (%d, %v), want (2, nil)", cleaned, err)
	}
	ingFilters, _ = pair.nlA.FilterList(pair.linkA, netlink.HANDLE_MIN_INGRESS)
	if len(ingFilters) != 1 || ingFilters[0].(*netlink.BpfFilter).Name != "third_party_cni_filter" {
		t.Fatalf("third_party filter was damaged by SweepAll: %+v", ingFilters)
	}
}

func TestDataPlanePolicyLoggingAndConntrackE2E(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	pair := setupIsolatedVethPair(t, "10.201.1.1/24", "10.201.1.2/24")

	cfg := config.DefaultDaemonConfig()
	cfg.NicMapSize = 16
	cfg.CTMapSize = 2048
	cfg.AddrMapSize = 2048
	cfg.RuleMapSize = 4096
	cfg.TCPCloseTimeout = 1 * time.Second
	cfg.CTGCInterval = 0 // 由测试显式调用 GCConntrackOnce 控制时序

	objs, err := bpf.Load(cfg.ToBPFOptions())
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	defer objs.Close()

	perfSrc, err := engine.NewBPFPerfSource(objs, 64*1024)
	if err != nil {
		t.Fatalf("NewBPFPerfSource: %v", err)
	}

	tcMgr, err := tc.NewManagerAt(pair.nsA, 1)
	if err != nil {
		t.Fatalf("NewManagerAt: %v", err)
	}
	defer tcMgr.Close()

	eng := engine.New(
		cfg,
		"e2e",
		engine.NewBPFMapStore(objs),
		tcMgr,
		perfSrc,
		objs.IngressProg.FD(),
		objs.EgressProg.FD(),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()
	eng.StartBackground(bgCtx)
	defer eng.Close()

	dir, err := os.MkdirTemp("/tmp", "fw-e2e-*")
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

	// 1. 建设模式挂载与暂存规则（不应拦截包，内核规则视图为空，原始规则视图有记录）。
	if _, err := cli.AttachNic(ctx, &firewallv1.AttachNicRequest{Ifindex: ifIdx}); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}

	bStream, err := cli.BatchApplyRules(ctx)
	if err != nil {
		t.Fatalf("BatchApplyRules open: %v", err)
	}
	if err := bStream.Send(&firewallv1.BatchApplyRulesRequest{
		Ifindex: ifIdx,
		UpsertRules: []*firewallv1.Rule{
			// 白名单：10.201.1.0/24 UDP 19000-19003
			{RuleId: 1, ListType: firewallv1.ListType_LIST_TYPE_WHITELIST, Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0AC90100, Prefixlen: 24, Protocol: uint32(model.ProtoUDP), DstPortStart: 19000, DstPortEnd: 19003},
			// 黑名单覆盖：10.201.0.0/16 UDP 19002
			{RuleId: 2, ListType: firewallv1.ListType_LIST_TYPE_BLACKLIST, Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0AC90000, Prefixlen: 16, Protocol: uint32(model.ProtoUDP), DstPortStart: 19002, DstPortEnd: 19002},
			// 白名单：10.201.1.0/24 TCP 19010
			{RuleId: 3, ListType: firewallv1.ListType_LIST_TYPE_WHITELIST, Direction: firewallv1.Direction_DIRECTION_INGRESS, PeerIp: 0x0AC90100, Prefixlen: 24, Protocol: uint32(model.ProtoTCP), DstPortStart: 19010, DstPortEnd: 19010},
		},
		Commit: true,
	}); err != nil {
		t.Fatalf("BatchApplyRules send: %v", err)
	}
	if _, err := bStream.CloseAndRecv(); err != nil {
		t.Fatalf("BatchApplyRules CloseAndRecv: %v", err)
	}

	dbgResp, err := collectDebug(ctx, cli, ifIdx)
	if err != nil || len(dbgResp) != 0 {
		t.Fatalf("setup mode expected 0 kernel entries, got %d (err=%v)", len(dbgResp), err)
	}

	udpA19001, err := listenUDPInNS(pair.nsA, pair.origNS, "10.201.1.1", 19001)
	if err != nil {
		t.Fatalf("listen 19001: %v", err)
	}
	defer udpA19001.Close()
	udpA19002, err := listenUDPInNS(pair.nsA, pair.origNS, "10.201.1.1", 19002)
	if err != nil {
		t.Fatalf("listen 19002: %v", err)
	}
	defer udpA19002.Close()
	udpA19005, err := listenUDPInNS(pair.nsA, pair.origNS, "10.201.1.1", 19005)
	if err != nil {
		t.Fatalf("listen 19005: %v", err)
	}
	defer udpA19005.Close()
	udpB, err := listenUDPInNS(pair.nsB, pair.origNS, "10.201.1.2", 0)
	if err != nil {
		t.Fatalf("listen udpB: %v", err)
	}
	defer udpB.Close()

	// 建设模式下 19002 放行。
	if err := sendAndExpectUDP(udpB, udpA19002, "10.201.1.1", 19002, "setup-pass", true); err != nil {
		t.Fatalf("setup mode traffic check: %v", err)
	}

	// 2. 切出到白名单模式：19001 放行建状态，19002 黑名单覆盖丢弃（白名单 /24 长于黑名单 /16，扫描时白名单当场计为 1 次尝试命中），19005 兜底丢弃。
	if _, err := cli.SetNicMode(ctx, &firewallv1.SetNicModeRequest{
		Ifindex: ifIdx,
		Mode:    firewallv1.NicMode_NIC_MODE_WHITELIST,
	}); err != nil {
		t.Fatalf("SetNicMode whitelist: %v", err)
	}

	if err := sendAndExpectUDP(udpB, udpA19001, "10.201.1.1", 19001, "wl-allow", true); err != nil {
		t.Fatalf("whitelist allow check: %v", err)
	}
	// 验证出向回包通过 conntrack 快速放行（白名单模式未配 egress 规则）。
	bAddr := udpB.LocalAddr().(*net.UDPAddr)
	if err := sendAndExpectUDP(udpA19001, udpB, "10.201.1.2", bAddr.Port, "ct-reply", true); err != nil {
		t.Fatalf("conntrack reply check: %v", err)
	}
	if err := sendAndExpectUDP(udpB, udpA19002, "10.201.1.1", 19002, "bl-override", false); err != nil {
		t.Fatalf("blacklist override check: %v", err)
	}
	if err := sendAndExpectUDP(udpB, udpA19005, "10.201.1.1", 19005, "wl-drop", false); err != nil {
		t.Fatalf("whitelist default drop check: %v", err)
	}

	dbgResp, err = collectDebug(ctx, cli, ifIdx)
	if err != nil {
		t.Fatalf("collectDebug: %v", err)
	}
	var wlHit, blHit uint64
	for _, e := range dbgResp {
		if e.ListType == firewallv1.ListType_LIST_TYPE_WHITELIST && e.Protocol == uint32(model.ProtoUDP) {
			wlHit = e.HitCount
		}
		if e.ListType == firewallv1.ListType_LIST_TYPE_BLACKLIST && e.Protocol == uint32(model.ProtoUDP) {
			blHit = e.HitCount
		}
	}
	if wlHit != 2 || blHit != 1 {
		t.Fatalf("unexpected hit counts: wl=%d (want 2), bl=%d (want 1)", wlHit, blHit)
	}

	// 3. 切到黑名单测试模式 + 订阅阻断日志，验证 19002 放行记日志、VLAN 穿透记日志、IPv4 分片记日志。
	if _, err := cli.SetNicMode(ctx, &firewallv1.SetNicModeRequest{
		Ifindex: ifIdx,
		Mode:    firewallv1.NicMode_NIC_MODE_BLACKLIST_TEST,
	}); err != nil {
		t.Fatalf("SetNicMode blacklist-test: %v", err)
	}

	logStream, logCancel := readyBlockLogStreamEndpoint(
		t,
		pair,
		cli,
		ifIdx,
		"10.201.1.1",
		"10.201.1.2",
		firewallv1.BlockReason_BLOCK_REASON_BLACKLIST,
		19002,
		37000,
	)
	defer logCancel()

	if err := sendAndExpectUDP(udpB, udpA19002, "10.201.1.1", 19002, "bl-test-pass", true); err != nil {
		t.Fatalf("blacklist-test should pass packet: %v", err)
	}

	// 发送 802.1Q VLAN 封装的命中黑名单帧。
	vlanFrame := buildEthIPv4UDPFrame(pair.linkB.Attrs().HardwareAddr, pair.linkA.Attrs().HardwareAddr, 100, "10.201.1.2", "10.201.1.1", 40001, 19002, 0)
	if err := sendRawEthInNS(pair.nsB, pair.origNS, pair.linkB.Attrs().Index, vlanFrame); err != nil {
		t.Fatalf("send VLAN frame: %v", err)
	}

	// 发送 IPv4 分片帧（MF=1 -> 0x2000）。
	fragFrame := buildEthIPv4UDPFrame(pair.linkB.Attrs().HardwareAddr, pair.linkA.Attrs().HardwareAddr, 0, "10.201.1.2", "10.201.1.1", 40002, 19001, 0x2000)
	if err := sendRawEthInNS(pair.nsB, pair.origNS, pair.linkB.Attrs().Index, fragFrame); err != nil {
		t.Fatalf("send fragment frame: %v", err)
	}

	var gotBL, gotVLANBL, gotFrag bool
	for i := 0; i < 6 && !(gotBL && gotVLANBL && gotFrag); i++ {
		ev, err := logStream.Recv()
		if err != nil {
			t.Fatalf("logStream.Recv: %v", err)
		}
		if ev.Reason == firewallv1.BlockReason_BLOCK_REASON_BLACKLIST && ev.SrcPort != 40001 && ev.DstPort == 19002 {
			gotBL = true
		}
		if ev.Reason == firewallv1.BlockReason_BLOCK_REASON_BLACKLIST && ev.SrcPort == 40001 && ev.DstPort == 19002 {
			gotVLANBL = true
		}
		if ev.Reason == firewallv1.BlockReason_BLOCK_REASON_FRAGMENT && ev.SrcIp == 0x0AC90102 && ev.DstIp == 0x0AC90101 && ev.SrcPort == 0 && ev.DstPort == 0 {
			gotFrag = true
		}
	}
	if !gotBL || !gotVLANBL || !gotFrag {
		t.Fatalf("missing expected block log events: bl=%v vlan_bl=%v frag=%v", gotBL, gotVLANBL, gotFrag)
	}
	logCancel()

	// 4. 验证 TCP FIN 触发短超时标志，随后 1s 后 GCConntrackOnce 自动清除。
	if err := testTCPFinShortTimeoutAndGC(pair, eng); err != nil {
		t.Fatalf("TCP FIN GC check: %v", err)
	}

	// 5. 切回建设模式：内核清空、19002 恢复直接放行，但原始规则仍在守护进程保留。
	if _, err := cli.SetNicMode(ctx, &firewallv1.SetNicModeRequest{
		Ifindex: ifIdx,
		Mode:    firewallv1.NicMode_NIC_MODE_SETUP,
	}); err != nil {
		t.Fatalf("SetNicMode back to setup: %v", err)
	}
	dbgResp, err = collectDebug(ctx, cli, ifIdx)
	if err != nil || len(dbgResp) != 0 {
		t.Fatalf("expected 0 kernel entries after returning to setup, got %d (err=%v)", len(dbgResp), err)
	}
	rawRules, err := eng.ListRules(ifIdx, 0, 0)
	if err != nil || len(rawRules) != 3 {
		t.Fatalf("expected 3 raw rules retained in daemon memory, got %d (err=%v)", len(rawRules), err)
	}
}

func testTCPFinShortTimeoutAndGC(pair *isolatedNetNS, eng *engine.Engine) error {
	var ln net.Listener
	if err := runInNS(pair.nsA, pair.origNS, func() error {
		var err error
		ln, err = net.Listen("tcp4", "10.201.1.1:19010")
		return err
	}); err != nil {
		return err
	}
	defer ln.Close()

	srvDone := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			srvDone <- err
			return
		}
		buf := make([]byte, 32)
		_, _ = c.Read(buf)
		_ = c.Close()
		srvDone <- nil
	}()

	if err := runInNS(pair.nsB, pair.origNS, func() error {
		c, err := net.DialTimeout("tcp4", "10.201.1.1:19010", 2*time.Second)
		if err != nil {
			return err
		}
		_, _ = c.Write([]byte("hi"))
		return c.Close()
	}); err != nil {
		return err
	}
	if err := <-srvDone; err != nil {
		return err
	}

	// 超过测试配置的 TCPCloseTimeout=1s 后执行 GC，应自动删除已关闭的 TCP 状态条目。
	time.Sleep(1200 * time.Millisecond)
	deleted, _, err := eng.GCConntrackOnce()
	if err != nil {
		return err
	}
	if deleted < 1 {
		return fmt.Errorf("expected at least 1 expired TCP closing entry swept by GC, got %d", deleted)
	}
	return nil
}

func TestDaemonLifecycleAndCLIE2E(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	pair := setupIsolatedVethPair(t, "10.201.2.1/24", "10.201.2.2/24")

	binDir := t.TempDir()
	efdBin := filepath.Join(binDir, "efd")
	efctlBin := filepath.Join(binDir, "efctl")

	buildCmd := func(pkg, out string) {
		c := exec.Command("go", "build", "-o", out, pkg)
		c.Dir = ".."
		c.Env = append(os.Environ(), "CGO_ENABLED=0")
		if res, err := c.CombinedOutput(); err != nil {
			t.Fatalf("build %s failed: %v\n%s", pkg, err, string(res))
		}
	}
	buildCmd("./cmd/daemon", efdBin)
	buildCmd("./cmd/cli", efctlBin)

	runDir, err := os.MkdirTemp("/tmp", "efd-cli-e2e-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(runDir)

	sock := filepath.Join(runDir, "daemon.sock")
	lock := filepath.Join(runDir, "daemon.lock")
	logFile := filepath.Join(runDir, "daemon.log")

	startDaemonInNS := func() *exec.Cmd {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := netns.Set(pair.nsA); err != nil {
			t.Fatalf("netns.Set nsA: %v", err)
		}
		defer func() { _ = netns.Set(pair.origNS) }()

		cmd := exec.Command(efdBin,
			"--socket", sock,
			"--lock-file", lock,
			"--log-file", logFile,
			"--nic-map-size", "16",
			"--ct-map-size", "1024",
			"--addr-map-size", "1024",
			"--rule-map-size", "2048",
			"--shutdown-timeout", "3s",
		)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start efd: %v", err)
		}
		return cmd
	}

	runCLIInNS := func(args ...string) (string, int) {
		var out []byte
		var code int
		if err := runInNS(pair.nsA, pair.origNS, func() error {
			fullArgs := append([]string{"--socket", sock}, args...)
			c := exec.Command(efctlBin, fullArgs...)
			var err error
			out, err = c.CombinedOutput()
			if err != nil {
				var ee *exec.ExitError
				if errors.As(err, &ee) {
					code = ee.ExitCode()
				} else {
					code = 1
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("run efctl in isolated netns: %v", err)
		}
		return string(out), code
	}

	waitSocket := func() {
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if _, code := runCLIInNS("status"); code == 0 {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		rawLog, _ := os.ReadFile(logFile)
		t.Fatalf("efd did not become ready in time; log:\n%s", string(rawLog))
	}

	// 1. 启动首个 efd，校验文件权限 0600 及防双开锁。
	d1 := startDaemonInNS()
	defer func() {
		if d1.Process != nil {
			_ = d1.Process.Signal(syscall.SIGKILL)
			_, _ = d1.Process.Wait()
		}
	}()
	waitSocket()

	stInfo, err := os.Stat(sock)
	if err != nil || stInfo.Mode().Perm() != 0o600 {
		t.Fatalf("socket perm check failed: info=%v err=%v", stInfo, err)
	}

	// 第二个 efd 实例应立即因单实例锁失败退出。
	dDup := startDaemonInNS()
	if err := dDup.Wait(); err == nil {
		t.Fatal("expected second efd instance to fail on single-instance lock")
	}

	// 2. 用真实 efctl 完成挂载 -> 写规则 -> 切模式 -> 查列表 -> 校验退出码。
	if out, code := runCLIInNS("nic", "attach", "--nic", "veth-a"); code != 0 {
		t.Fatalf("efctl nic attach failed (%d): %s", code, out)
	}
	if out, code := runCLIInNS("rule", "set", "--nic", "veth-a", "--id", "7", "--list", "black", "--dir", "ingress", "--cidr", "10.201.2.2", "--proto", "udp", "--dport", "19555"); code != 0 {
		t.Fatalf("efctl rule set failed (%d): %s", code, out)
	}
	if out, code := runCLIInNS("nic", "mode", "--nic", "veth-a", "--mode", "blacklist"); code != 0 {
		t.Fatalf("efctl nic mode failed (%d): %s", code, out)
	}
	if out, code := runCLIInNS("rule", "list", "--nic", "veth-a"); code != 0 || !strings.Contains(out, "veth-a") {
		t.Fatalf("efctl rule list unexpected (%d): %s", code, out)
	}
	if _, code := runCLIInNS("nic", "attach", "--nic", "missing-nic"); code != 2 {
		t.Fatalf("expected exit code 2 for missing nic, got %d", code)
	}

	// 3. SIGKILL 强杀制造失效 .sock 与 TC 残留，重启新 efd 应自动扫残重建。
	_ = d1.Process.Signal(syscall.SIGKILL)
	_, _ = d1.Process.Wait()

	ingBefore, _ := pair.nlA.FilterList(pair.linkA, netlink.HANDLE_MIN_INGRESS)
	if len(ingBefore) == 0 {
		t.Fatal("expected residual filter on veth-a after SIGKILL")
	}

	d2 := startDaemonInNS()
	defer func() {
		if d2.Process != nil {
			_ = d2.Process.Signal(syscall.SIGTERM)
			_, _ = d2.Process.Wait()
		}
	}()
	waitSocket()

	ingAfterSweep, _ := pair.nlA.FilterList(pair.linkA, netlink.HANDLE_MIN_INGRESS)
	if len(ingAfterSweep) != 0 {
		t.Fatalf("expected residual filter swept by new efd, got %d", len(ingAfterSweep))
	}

	// 4. 挂载并删除测试网卡 veth-a，校验 RTM_DELLINK 自动清理。
	if out, code := runCLIInNS("nic", "attach", "--nic", "veth-a"); code != 0 {
		t.Fatalf("re-attach failed (%d): %s", code, out)
	}
	if err := pair.nlA.LinkDel(pair.linkA); err != nil {
		t.Fatalf("LinkDel veth-a: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	cleaned := false
	for time.Now().Before(deadline) {
		out, code := runCLIInNS("nic", "list")
		if code == 0 && strings.Contains(out, "当前无已挂载网卡") {
			cleaned = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !cleaned {
		out, _ := runCLIInNS("nic", "list")
		t.Fatalf("vanished nic was not auto cleaned in time: %s", out)
	}

	// 5. 发送 SIGTERM 优雅停机并校验 .sock 已清理。
	if err := d2.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM d2: %v", err)
	}
	if err := d2.Wait(); err != nil {
		t.Fatalf("d2 graceful exit failed: %v", err)
	}
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Fatalf("expected .sock removed after graceful shutdown, stat err=%v", err)
	}
}

func collectDebug(ctx context.Context, cli firewallv1.FirewallServiceClient, ifIdx uint32) ([]*firewallv1.KernelRuleEntry, error) {
	st, err := cli.DebugListKernelRules(ctx, &firewallv1.DebugListKernelRulesRequest{Ifindex: ifIdx})
	if err != nil {
		return nil, err
	}
	var out []*firewallv1.KernelRuleEntry
	for {
		resp, err := st.Recv()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		out = append(out, resp.Entries...)
	}
}

var _ = model.ModeSetup

func TestSwapDirectionVethPairE2E(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	pair := setupIsolatedVethPair(t, "10.201.9.1/24", "10.201.9.2/24")

	cfg := config.DefaultDaemonConfig()
	cfg.NicMapSize = 16
	cfg.CTMapSize = 1024
	cfg.AddrMapSize = 1024
	cfg.RuleMapSize = 2048
	cfg.CTGCInterval = 0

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
		"e2e-swap",
		engine.NewBPFMapStore(objs),
		tcMgr,
		nil,
		objs.IngressProg.FD(),
		objs.EgressProg.FD(),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	defer eng.Close()

	ctx := context.Background()
	ifIdx := uint32(pair.linkA.Attrs().Index)
	// 将 linkA 作为宿主机侧 veth 挂载并开启 swap_direction，使策略方向与 nsB（模拟容器）视角一致。
	sum, err := eng.AttachNicWithOptions(ctx, ifIdx, model.ModeBlacklist, true)
	if err != nil || !sum.SwapDirection {
		t.Fatalf("AttachNicWithOptions = (%+v, %v)", sum, err)
	}

	// 1. 模拟外部(10.201.9.1)访问容器(10.201.9.2:21001)：linkA 上走 egress，但反挂后命中 ingress 规则并匹配源 IP。
	// 2. 模拟容器(10.201.9.2)访问外部(10.201.9.1:21003)：linkA 上走 ingress，但反挂后命中 egress 规则并匹配目的 IP。
	rules := []model.Rule{
		{RuleID: 1, Ifindex: ifIdx, ListType: model.ListBlacklist, Direction: model.DirIngress, PeerIP: 0x0AC90901, PrefixLen: 32, Protocol: model.ProtoUDP, DstPortStart: 21001, DstPortEnd: 21001},
		{RuleID: 2, Ifindex: ifIdx, ListType: model.ListBlacklist, Direction: model.DirEgress, PeerIP: 0x0AC90902, PrefixLen: 32, Protocol: model.ProtoUDP, DstPortStart: 21002, DstPortEnd: 21002},
		{RuleID: 3, Ifindex: ifIdx, ListType: model.ListBlacklist, Direction: model.DirEgress, PeerIP: 0x0AC90901, PrefixLen: 32, Protocol: model.ProtoUDP, DstPortStart: 21003, DstPortEnd: 21003},
	}
	if _, err := eng.BatchApplyRules(ctx, ifIdx, rules, nil); err != nil {
		t.Fatalf("BatchApplyRules: %v", err)
	}

	udpA21003, err := listenUDPInNS(pair.nsA, pair.origNS, "10.201.9.1", 21003)
	if err != nil {
		t.Fatalf("listen udpA21003: %v", err)
	}
	defer udpA21003.Close()
	udpASrc, err := listenUDPInNS(pair.nsA, pair.origNS, "10.201.9.1", 0)
	if err != nil {
		t.Fatalf("listen udpASrc: %v", err)
	}
	defer udpASrc.Close()
	udpB21001, err := listenUDPInNS(pair.nsB, pair.origNS, "10.201.9.2", 21001)
	if err != nil {
		t.Fatalf("listen udpB21001: %v", err)
	}
	defer udpB21001.Close()
	udpB21002, err := listenUDPInNS(pair.nsB, pair.origNS, "10.201.9.2", 21002)
	if err != nil {
		t.Fatalf("listen udpB21002: %v", err)
	}
	defer udpB21002.Close()
	udpBSrc, err := listenUDPInNS(pair.nsB, pair.origNS, "10.201.9.2", 0)
	if err != nil {
		t.Fatalf("listen udpBSrc: %v", err)
	}
	defer udpBSrc.Close()

	if err := sendAndExpectUDP(udpASrc, udpB21001, "10.201.9.2", 21001, "swap-in-block", false); err != nil {
		t.Fatalf("swapped ingress block check: %v", err)
	}
	if err := sendAndExpectUDP(udpASrc, udpB21002, "10.201.9.2", 21002, "swap-in-pass", true); err != nil {
		t.Fatalf("swapped ingress should not hit egress rule: %v", err)
	}
	if err := sendAndExpectUDP(udpBSrc, udpA21003, "10.201.9.1", 21003, "swap-out-block", false); err != nil {
		t.Fatalf("swapped egress block check: %v", err)
	}

	// 验证卸载仍按挂点固定名称精准清理两个方向 Filter。
	if err := eng.DetachNic(ctx, ifIdx); err != nil {
		t.Fatalf("DetachNic: %v", err)
	}
	for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
		fs, err := pair.nlA.FilterList(pair.linkA, parent)
		if err != nil || len(fs) != 0 {
			t.Fatalf("expected 0 filters left on parent %#x after detach, got %d (err=%v)", parent, len(fs), err)
		}
	}
}

func buildThreeLayerVLANFrame(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP string) []byte {
	base := buildEthIPv4UDPFrame(srcMAC, dstMAC, 0, srcIP, dstIP, 41001, 21010, 0)
	// 在 12 字节 MAC 后插入 3 层 VLAN 标签：802.1AD(100) + 802.1Q(200) + 802.1Q(300)。
	tags := []byte{
		0x88, 0xA8, 0x00, 0x64,
		0x81, 0x00, 0x00, 0xC8,
		0x81, 0x00, 0x01, 0x2C,
	}
	out := make([]byte, 0, len(base)+len(tags))
	out = append(out, base[:12]...)
	out = append(out, tags...)
	out = append(out, base[12:]...)
	return out
}

func TestExcessVLANPolicyE2E(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}

	for _, tcCase := range []struct {
		name           string
		dropExcessVLAN bool
		wantMalformed  bool
		cidrA, cidrB   string
		ipA, ipB       string
	}{
		{"default_pass", false, false, "10.201.10.1/24", "10.201.10.2/24", "10.201.10.1", "10.201.10.2"},
		{"drop_as_malformed", true, true, "10.201.11.1/24", "10.201.11.2/24", "10.201.11.1", "10.201.11.2"},
	} {
		t.Run(tcCase.name, func(t *testing.T) {
			pair := setupIsolatedVethPair(t, tcCase.cidrA, tcCase.cidrB)
			cfg := config.DefaultDaemonConfig()
			cfg.NicMapSize = 16
			cfg.CTMapSize = 1024
			cfg.AddrMapSize = 1024
			cfg.RuleMapSize = 2048
			cfg.CTGCInterval = 0
			cfg.DropExcessVlan = tcCase.dropExcessVLAN

			objs, err := bpf.Load(cfg.ToBPFOptions())
			if err != nil {
				t.Fatalf("bpf.Load: %v", err)
			}
			defer objs.Close()

			perfSrc, err := engine.NewBPFPerfSource(objs, 64*1024)
			if err != nil {
				t.Fatalf("NewBPFPerfSource: %v", err)
			}
			tcMgr, err := tc.NewManagerAt(pair.nsA, 1)
			if err != nil {
				t.Fatalf("NewManagerAt: %v", err)
			}
			defer tcMgr.Close()

			eng := engine.New(
				cfg,
				"e2e-vlan",
				engine.NewBPFMapStore(objs),
				tcMgr,
				perfSrc,
				objs.IngressProg.FD(),
				objs.EgressProg.FD(),
				slog.New(slog.NewTextHandler(io.Discard, nil)),
			)
			bgCtx, cancelBG := context.WithCancel(context.Background())
			eng.StartBackground(bgCtx)
			defer func() {
				cancelBG()
				_ = eng.Close()
			}()

			ifIdx := uint32(pair.linkA.Attrs().Index)
			if _, err := eng.AttachNic(bgCtx, ifIdx, model.ModeBlacklistTest); err != nil {
				t.Fatalf("AttachNic: %v", err)
			}

			subCtx, cancelSub := context.WithTimeout(bgCtx, 5*time.Second)
			defer cancelSub()
			logCh, err := eng.SubscribeBlockLogs(subCtx, ifIdx)
			if err != nil {
				t.Fatalf("SubscribeBlockLogs: %v", err)
			}

			// 先发 2 层 QinQ 帧确认不会误判为畸形，再发 3 层嵌套 VLAN 帧与分片哨兵帧。
			vlan2 := buildThreeLayerVLANFrame(pair.linkB.Attrs().HardwareAddr, pair.linkA.Attrs().HardwareAddr, tcCase.ipB, tcCase.ipA)
			vlan2 = append(vlan2[:20], vlan2[24:]...) // 去掉第 3 层标签，保留 2 层（802.1AD + 802.1Q）。
			if err := sendRawEthInNS(pair.nsB, pair.origNS, pair.linkB.Attrs().Index, vlan2); err != nil {
				t.Fatalf("send 2-layer vlan frame: %v", err)
			}
			vlan3 := buildThreeLayerVLANFrame(pair.linkB.Attrs().HardwareAddr, pair.linkA.Attrs().HardwareAddr, tcCase.ipB, tcCase.ipA)
			if err := sendRawEthInNS(pair.nsB, pair.origNS, pair.linkB.Attrs().Index, vlan3); err != nil {
				t.Fatalf("send 3-layer vlan frame: %v", err)
			}
			sentinel := buildEthIPv4UDPFrame(pair.linkB.Attrs().HardwareAddr, pair.linkA.Attrs().HardwareAddr, 0, tcCase.ipB, tcCase.ipA, 41002, 21011, 0x2000)
			if err := sendRawEthInNS(pair.nsB, pair.origNS, pair.linkB.Attrs().Index, sentinel); err != nil {
				t.Fatalf("send sentinel fragment frame: %v", err)
			}

			var malformedCount int
			var gotSentinel bool
			for !gotSentinel {
				select {
				case ev, ok := <-logCh:
					if !ok {
						t.Fatal("log channel closed before sentinel")
					}
					if ev.Reason == model.ReasonMalformed {
						malformedCount++
					}
					if ev.Reason == model.ReasonFragment {
						gotSentinel = true
					}
				case <-subCtx.Done():
					t.Fatalf("timed out waiting for sentinel fragment event (malformedCount=%d)", malformedCount)
				}
			}
			wantCount := 0
			if tcCase.wantMalformed {
				wantCount = 1
			}
			if malformedCount != wantCount {
				t.Fatalf("malformedCount = %d, want %d (2-layer QinQ must not trigger malformed)", malformedCount, wantCount)
			}
		})
	}
}

func buildCustomIPv4Frame(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP string, proto uint8, payload []byte) []byte {
	var buf []byte
	buf = append(buf, dstMAC...)
	buf = append(buf, srcMAC...)
	buf = append(buf, 0x08, 0x00) // ETH_P_IP

	totLen := uint16(20 + len(payload))
	ipHdr := make([]byte, 20)
	ipHdr[0] = 0x45
	ipHdr[2] = byte(totLen >> 8)
	ipHdr[3] = byte(totLen)
	ipHdr[8] = 64
	ipHdr[9] = proto
	copy(ipHdr[12:16], net.ParseIP(srcIP).To4())
	copy(ipHdr[16:20], net.ParseIP(dstIP).To4())
	csum := ipChecksum(ipHdr)
	ipHdr[10] = byte(csum >> 8)
	ipHdr[11] = byte(csum)

	buf = append(buf, ipHdr...)
	buf = append(buf, payload...)
	return buf
}

func TestAllIPv4ProtocolsE2E(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	pair := setupIsolatedVethPair(t, "10.201.12.1/24", "10.201.12.2/24")

	cfg := config.DefaultDaemonConfig()
	cfg.NicMapSize = 16
	cfg.CTMapSize = 1024
	cfg.AddrMapSize = 1024
	cfg.RuleMapSize = 2048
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
	tcMgr, err := tc.NewManagerAt(pair.nsA, 1)
	if err != nil {
		t.Fatalf("NewManagerAt: %v", err)
	}
	defer tcMgr.Close()

	eng := engine.New(
		cfg,
		"e2e-allproto",
		engine.NewBPFMapStore(objs),
		tcMgr,
		perfSrc,
		objs.IngressProg.FD(),
		objs.EgressProg.FD(),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	bgCtx, cancelBG := context.WithCancel(context.Background())
	eng.StartBackground(bgCtx)
	defer func() {
		cancelBG()
		_ = eng.Close()
	}()

	ifIdx := uint32(pair.linkA.Attrs().Index)
	if _, err := eng.AttachNic(bgCtx, ifIdx, model.ModeBlacklistTest); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}

	// 黑名单规则覆盖：SCTP(132) 带端口 9900、GRE(47) 无端口、未命名协议 253 无端口。
	rules := []model.Rule{
		{RuleID: 1, Ifindex: ifIdx, ListType: model.ListBlacklist, Direction: model.DirIngress, PeerIP: 0x0AC90C02, PrefixLen: 32, Protocol: model.ProtoSCTP, DstPortStart: 9900, DstPortEnd: 9900},
		{RuleID: 2, Ifindex: ifIdx, ListType: model.ListBlacklist, Direction: model.DirIngress, PeerIP: 0x0AC90C02, PrefixLen: 32, Protocol: model.ProtoGRE},
		{RuleID: 3, Ifindex: ifIdx, ListType: model.ListBlacklist, Direction: model.DirIngress, PeerIP: 0x0AC90C02, PrefixLen: 32, Protocol: model.Protocol(253)},
	}
	if _, err := eng.BatchApplyRules(bgCtx, ifIdx, rules, nil); err != nil {
		t.Fatalf("BatchApplyRules: %v", err)
	}

	subCtx, cancelSub := context.WithTimeout(bgCtx, 5*time.Second)
	defer cancelSub()
	logCh, err := eng.SubscribeBlockLogs(subCtx, ifIdx)
	if err != nil {
		t.Fatalf("SubscribeBlockLogs: %v", err)
	}

	srcMAC := pair.linkB.Attrs().HardwareAddr
	dstMAC := pair.linkA.Attrs().HardwareAddr

	// 12B SCTP 公共头：src_port=45000(0xAFC8), dst_port=9900(0x26AC)
	sctpHit := buildCustomIPv4Frame(srcMAC, dstMAC, "10.201.12.2", "10.201.12.1", uint8(model.ProtoSCTP), []byte{
		0xAF, 0xC8, 0x26, 0xAC, 0, 0, 0, 0, 0, 0, 0, 0,
	})
	// 12B SCTP 公共头：dst_port=9901（不应命中 9900 规则）
	sctpMiss := buildCustomIPv4Frame(srcMAC, dstMAC, "10.201.12.2", "10.201.12.1", uint8(model.ProtoSCTP), []byte{
		0xAF, 0xC9, 0x26, 0xAD, 0, 0, 0, 0, 0, 0, 0, 0,
	})
	greFrame := buildCustomIPv4Frame(srcMAC, dstMAC, "10.201.12.2", "10.201.12.1", uint8(model.ProtoGRE), []byte{0, 0, 0x08, 0})
	proto253Frame := buildCustomIPv4Frame(srcMAC, dstMAC, "10.201.12.2", "10.201.12.1", 253, []byte{1, 2, 3, 4})
	sentinel := buildEthIPv4UDPFrame(srcMAC, dstMAC, 0, "10.201.12.2", "10.201.12.1", 45001, 21020, 0x2000)

	for _, frame := range [][]byte{sctpHit, sctpMiss, greFrame, proto253Frame, sentinel} {
		if err := sendRawEthInNS(pair.nsB, pair.origNS, pair.linkB.Attrs().Index, frame); err != nil {
			t.Fatalf("sendRawEthInNS: %v", err)
		}
	}

	var gotSCTP, gotBadSCTPPort, gotGRE, got253, gotSentinel bool
	for !gotSentinel {
		select {
		case ev, ok := <-logCh:
			if !ok {
				t.Fatal("log channel closed before sentinel")
			}
			if ev.Reason == model.ReasonBlacklist && ev.Protocol == model.ProtoSCTP {
				if ev.DstPort == 9900 && ev.SrcPort == 45000 {
					gotSCTP = true
				} else {
					gotBadSCTPPort = true
				}
			}
			if ev.Reason == model.ReasonBlacklist && ev.Protocol == model.ProtoGRE && ev.SrcPort == 0 && ev.DstPort == 0 {
				gotGRE = true
			}
			if ev.Reason == model.ReasonBlacklist && ev.Protocol == model.Protocol(253) && ev.SrcPort == 0 && ev.DstPort == 0 {
				got253 = true
			}
			if ev.Reason == model.ReasonFragment {
				gotSentinel = true
			}
		case <-subCtx.Done():
			t.Fatalf("timed out waiting for all-proto sentinel: sctp=%v gre=%v p253=%v", gotSCTP, gotGRE, got253)
		}
	}
	if !gotSCTP || gotBadSCTPPort || !gotGRE || !got253 {
		t.Fatalf("unexpected all-proto results: sctp=%v badSctpPort=%v gre=%v p253=%v", gotSCTP, gotBadSCTPPort, gotGRE, got253)
	}
}
