package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"ebpf-firewall/internal/bpf"
	"ebpf-firewall/internal/config"
	"ebpf-firewall/internal/engine"
	"ebpf-firewall/internal/model"
	firewallv1 "ebpf-firewall/internal/pb/firewall/v1"
	"ebpf-firewall/internal/server"
)

type fakeIfaceResolver struct {
	byName map[string]uint32
	byIdx  map[uint32]string
}

func (f fakeIfaceResolver) ResolveIndex(name string) (uint32, error) {
	idx, ok := f.byName[name]
	if !ok {
		return 0, fmt.Errorf("nic %q not found", name)
	}
	return idx, nil
}

func (f fakeIfaceResolver) ResolveName(ifindex uint32) string {
	if name, ok := f.byIdx[ifindex]; ok {
		return name
	}
	return "<unknown>"
}

type mockMapStore struct {
	mu        sync.Mutex
	nicStates map[uint32]bpf.NicStateVal
	addrIDs   map[bpf.AddrIdKey]uint32
	addr6IDs  map[bpf.Addr6IdKey]uint32
	rules     map[bpf.RuleLpmKey]bpf.RuleLpmVal
}

func newMockMapStore() *mockMapStore {
	return &mockMapStore{
		nicStates: make(map[uint32]bpf.NicStateVal),
		addrIDs:   make(map[bpf.AddrIdKey]uint32),
		addr6IDs:  make(map[bpf.Addr6IdKey]uint32),
		rules:     make(map[bpf.RuleLpmKey]bpf.RuleLpmVal),
	}
}

func (m *mockMapStore) PutNicState(i uint32, v bpf.NicStateVal) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nicStates[i] = v
	return nil
}
func (m *mockMapStore) DelNicState(i uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.nicStates, i)
	return nil
}
func (m *mockMapStore) IterNicStates(fn func(uint32, bpf.NicStateVal) bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.nicStates {
		if !fn(k, v) {
			break
		}
	}
	return nil
}
func (m *mockMapStore) PutAddrID(k bpf.AddrIdKey, id uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addrIDs[k] = id
	return nil
}
func (m *mockMapStore) DelAddrID(k bpf.AddrIdKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.addrIDs, k)
	return nil
}
func (m *mockMapStore) IterAddrIDs(fn func(bpf.AddrIdKey, uint32) bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.addrIDs {
		if !fn(k, v) {
			break
		}
	}
	return nil
}
func (m *mockMapStore) PutRule(k bpf.RuleLpmKey, v bpf.RuleLpmVal) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rules[k] = v
	return nil
}
func (m *mockMapStore) DelRule(k bpf.RuleLpmKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.rules, k)
	return nil
}
func (m *mockMapStore) IterRules(fn func(bpf.RuleLpmKey, bpf.RuleLpmVal) bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.rules {
		if !fn(k, v) {
			break
		}
	}
	return nil
}
func (m *mockMapStore) IterConntrack(func(bpf.ConntrackKey, bpf.ConntrackVal) bool) error { return nil }
func (m *mockMapStore) DelConntrack(bpf.ConntrackKey) error                               { return nil }
func (m *mockMapStore) CountConntrack() (uint64, error)                                   { return 0, nil }
func (m *mockMapStore) PutAddr6ID(k bpf.Addr6IdKey, id uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addr6IDs[k] = id
	return nil
}
func (m *mockMapStore) DelAddr6ID(k bpf.Addr6IdKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.addr6IDs, k)
	return nil
}
func (m *mockMapStore) IterAddr6IDs(fn func(bpf.Addr6IdKey, uint32) bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.addr6IDs {
		if !fn(k, v) {
			break
		}
	}
	return nil
}
func (m *mockMapStore) IterConntrack6(func(bpf.Conntrack6Key, bpf.ConntrackVal) bool) error {
	return nil
}
func (m *mockMapStore) DelConntrack6(bpf.Conntrack6Key) error { return nil }
func (m *mockMapStore) CountConntrack6() (uint64, error)      { return 0, nil }

type mockTC struct{}

func (mockTC) Attach(uint32, int, int) error                                 { return nil }
func (mockTC) Detach(uint32) error                                           { return nil }
func (mockTC) LinkExists(uint32) (bool, error)                               { return true, nil }
func (mockTC) WatchLinkDelete(context.Context) (<-chan uint32, <-chan error) { return nil, nil }

type stubPerfSource struct {
	ch chan []byte
}

func (s *stubPerfSource) ReadSample() ([]byte, error) {
	b, ok := <-s.ch
	if !ok {
		return nil, io.EOF
	}
	return b, nil
}
func (s *stubPerfSource) Close() error {
	close(s.ch)
	return nil
}

func startTestCLIDaemon(t *testing.T, cfgOverrides ...func(*config.DaemonConfig)) (string, *engine.Engine, func()) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "efctl-test-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	sock := filepath.Join(dir, "d.sock")
	lock := filepath.Join(dir, "d.lock")

	uds, err := server.AcquireUDSListener(sock, 0o600, lock)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("AcquireUDSListener: %v", err)
	}

	cfg := config.DefaultDaemonConfig()
	for _, fn := range cfgOverrides {
		fn(&cfg)
	}
	eng := engine.New(cfg, "test-1.0", newMockMapStore(), mockTC{}, nil, 1, 2, slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv := server.NewGRPCServer(eng)
	go func() { _ = srv.Serve(uds.Listener) }()

	cleanup := func() {
		srv.Stop()
		_ = eng.Close()
		_ = uds.Close()
		_ = os.RemoveAll(dir)
	}
	return sock, eng, cleanup
}

func runCLI(t *testing.T, sock string, ifaces IfaceResolver, args ...string) (string, string, int) {
	t.Helper()
	return runCLIWithCtx(context.Background(), t, sock, ifaces, args...)
}

func runCLIWithCtx(ctx context.Context, _ *testing.T, sock string, ifaces IfaceResolver, args ...string) (string, string, int) {
	var outBuf, errBuf bytes.Buffer
	getenv := func(k string) string {
		if k == config.EnvCLISocket && sock != "" {
			return sock
		}
		return ""
	}
	a := newApp(&outBuf, &errBuf, getenv, ifaces, defaultDialer)
	root := a.buildRootCmd()
	root.SetArgs(args)
	err := root.ExecuteContext(ctx)
	return outBuf.String(), errBuf.String(), exitCodeOf(err)
}

func TestCLIFullFlowNicShieldingAndTruncation(t *testing.T) {
	sock, _, cleanup := startTestCLIDaemon(t)
	defer cleanup()

	ifaces := fakeIfaceResolver{
		byName: map[string]uint32{"eth0": 98765, "eth1": 77123},
		byIdx:  map[uint32]string{98765: "eth0", 77123: "eth1"},
	}

	// 1. version 不连 UDS，直接成功返回 0。
	out, _, code := runCLI(t, "/nonexistent/d.sock", ifaces, "version")
	if code != ExitOK || !strings.Contains(out, "efctl version") {
		t.Fatalf("version failed: code=%d out=%q", code, out)
	}

	// 2. 挂载 eth0、写规则、切换模式、查规则与内核调试视图，全程屏蔽 ifindex 42。
	out, _, code = runCLI(t, sock, ifaces, "nic", "attach", "--nic", "eth0", "--swap-direction")
	if code != ExitOK || !strings.Contains(out, "eth0") || !strings.Contains(out, "swapped") {
		t.Fatalf("nic attach failed: code=%d out=%q", code, out)
	}
	if strings.Contains(out, "98765") {
		t.Fatalf("nic attach leaked raw ifindex 98765: %q", out)
	}

	out, _, code = runCLI(t, sock, ifaces,
		"rule", "set", "--nic", "eth0", "--id", "10", "--list", "black",
		"--dir", "ingress", "--cidr", "10.0.0.5/24", "--proto", "tcp", "--dport", "80-82",
	)
	if code != ExitOK || !strings.Contains(out, "eth0") {
		t.Fatalf("rule set failed: code=%d out=%q", code, out)
	}

	out, _, code = runCLI(t, sock, ifaces, "nic", "mode", "--nic", "eth0", "--mode", "blacklist")
	if code != ExitOK || !strings.Contains(out, "blacklist") {
		t.Fatalf("nic mode failed: code=%d out=%q", code, out)
	}

	out, _, code = runCLI(t, sock, ifaces, "status")
	if code != ExitOK || !strings.Contains(out, "eth0") || !strings.Contains(out, "DIR_VIEW") || !strings.Contains(out, "swapped") || strings.Contains(out, "98765") {
		t.Fatalf("status output unexpected: code=%d out=%q", code, out)
	}

	out, _, code = runCLI(t, sock, ifaces, "nic", "list")
	if code != ExitOK || !strings.Contains(out, "eth0") || strings.Contains(out, "98765") {
		t.Fatalf("nic list unexpected: code=%d out=%q", code, out)
	}

	out, _, code = runCLI(t, sock, ifaces, "debug", "kernel-rules", "--nic", "eth0")
	if code != ExitOK || !strings.Contains(out, "eth0") || !strings.Contains(out, "10.0.0.0/24") || strings.Contains(out, "98765") {
		t.Fatalf("debug kernel-rules unexpected: code=%d out=%q", code, out)
	}

	// 3. 写入 105 条规则验证默认 --limit 100 截断提示与 --all 全量展示。
	for i := 100; i < 205; i++ {
		_, _, c := runCLI(t, sock, ifaces,
			"rule", "set", "--nic", "eth0", "--id", fmt.Sprintf("%d", i),
			"--list", "white", "--dir", "egress", "--cidr", fmt.Sprintf("172.16.0.%d", i), "--proto", "icmp",
		)
		if c != ExitOK {
			t.Fatalf("seed rule %d failed with code %d", i, c)
		}
	}

	out, _, code = runCLI(t, sock, ifaces, "rule", "list", "--nic", "eth0")
	if code != ExitOK || !strings.Contains(out, "前 100 条") || strings.Contains(out, "98765") {
		t.Fatalf("rule list truncation unexpected: code=%d out=%q", code, out)
	}

	out, _, code = runCLI(t, sock, ifaces, "rule", "list", "--nic", "eth0", "--all")
	if code != ExitOK || strings.Contains(out, "截断") || !strings.Contains(out, "172.16.0.204/32") {
		t.Fatalf("rule list --all unexpected: code=%d out=%q", code, out)
	}

	_, _, code = runCLI(t, sock, ifaces, "rule", "del", "--nic", "eth0", "--id", "10")
	if code != ExitOK {
		t.Fatalf("rule del failed: code=%d", code)
	}

	_, _, code = runCLI(t, sock, ifaces, "nic", "detach", "--nic", "eth0")
	if code != ExitOK {
		t.Fatalf("nic detach failed: code=%d", code)
	}
}

func TestCLIExitCodesMapping(t *testing.T) {
	sock, _, cleanup := startTestCLIDaemon(t, func(c *config.DaemonConfig) {
		c.NicMapSize = 1
	})
	defer cleanup()

	ifaces := fakeIfaceResolver{
		byName: map[string]uint32{"eth0": 2, "eth1": 3},
		byIdx:  map[uint32]string{2: "eth0", 3: "eth1"},
	}

	// 退出码 2：语法/格式/本地网卡不存在/--all与--limit冲突。
	for _, args := range [][]string{
		{"nic", "attach", "--nic", "nonexistent0"},
		{"rule", "set", "--nic", "eth0", "--id", "0", "--list", "black", "--dir", "ingress", "--cidr", "10.0.0.1", "--proto", "tcp", "--dport", "80"},
		{"rule", "set", "--nic", "eth0", "--id", "1", "--list", "black", "--dir", "ingress", "--cidr", "bad-cidr", "--proto", "tcp", "--dport", "80"},
		{"rule", "set", "--nic", "eth0", "--id", "1", "--list", "black", "--dir", "ingress", "--cidr", "10.0.0.1", "--proto", "tcp"}, // 缺少 --dport
		{"rule", "list", "--nic", "eth0", "--all", "--limit", "5"},
		{"unknown-subcmd"},
	} {
		_, _, code := runCLI(t, sock, ifaces, args...)
		if code != ExitSyntax {
			t.Fatalf("args %v got exit code %d, want %d (ExitSyntax)", args, code, ExitSyntax)
		}
	}

	// 退出码 3：通信连接失败（UDS 不存在）。
	_, _, code := runCLI(t, "/tmp/efctl-definitely-missing.sock", ifaces, "status")
	if code != ExitCommError {
		t.Fatalf("missing socket got exit code %d, want %d (ExitCommError)", code, ExitCommError)
	}

	// 退出码 4：未挂载网卡 / 重复挂载冲突。
	_, _, code = runCLI(t, sock, ifaces, "nic", "detach", "--nic", "eth0")
	if code != ExitConflict {
		t.Fatalf("detach unattached nic got exit code %d, want %d", code, ExitConflict)
	}

	_, _, code = runCLI(t, sock, ifaces, "nic", "attach", "--nic", "eth0")
	if code != ExitOK {
		t.Fatalf("attach eth0 got code %d", code)
	}
	_, _, code = runCLI(t, sock, ifaces, "nic", "attach", "--nic", "eth0")
	if code != ExitConflict {
		t.Fatalf("duplicate attach got exit code %d, want %d", code, ExitConflict)
	}

	// 退出码 5：超过 NicMapSize=1 容量上限。
	_, _, code = runCLI(t, sock, ifaces, "nic", "attach", "--nic", "eth1")
	if code != ExitResourceFull {
		t.Fatalf("exceed capacity got exit code %d, want %d (ExitResourceFull)", code, ExitResourceFull)
	}

	// 退出码 1：服务端 Internal 错误映射验证。
	if got := exitCodeOf(wrapRPCError(status.Error(codes.Internal, "boom"))); got != ExitInternal {
		t.Fatalf("Internal code = %d, want %d", got, ExitInternal)
	}
}

func TestCLILogWatchGracefulCancel(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "efctl-log-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "d.sock")
	lock := filepath.Join(dir, "d.lock")
	uds, err := server.AcquireUDSListener(sock, 0o600, lock)
	if err != nil {
		t.Fatalf("AcquireUDSListener: %v", err)
	}
	defer uds.Close()

	perf := &stubPerfSource{ch: make(chan []byte, 4)}
	eng := engine.New(config.DefaultDaemonConfig(), "t", newMockMapStore(), mockTC{}, perf, 1, 2, slog.New(slog.NewTextHandler(io.Discard, nil)))
	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()
	eng.StartBackground(bgCtx)
	defer eng.Close()

	srv := server.NewGRPCServer(eng)
	go func() { _ = srv.Serve(uds.Listener) }()
	defer srv.Stop()

	ifaces := fakeIfaceResolver{
		byName: map[string]uint32{"eth0": 5},
		byIdx:  map[uint32]string{5: "eth0"},
	}

	watchCtx, watchCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer watchCancel()

	// 先注入一条阻断事件，验证格式与网卡名反查输出，随后取消上下文校验退出码 0。
	go func() {
		time.Sleep(80 * time.Millisecond)
		var srcIP, dstIP [16]byte
		binary.BigEndian.PutUint32(srcIP[:4], 0x0A000001)
		binary.BigEndian.PutUint32(dstIP[:4], 0x0A000002)
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.NativeEndian, bpf.BlockLogEvent{
			TimestampNs: 123456,
			Ifindex:     5,
			SrcPort:     model.Htons(1234),
			DstPort:     model.Htons(443),
			SrcIP:       srcIP,
			DstIP:       dstIP,
			Proto:       6,
			Direction:   bpf.DirIngress,
			Mode:        bpf.ModeBlacklistTest,
			Reason:      bpf.ReasonBlacklist,
			Family:      bpf.FamilyIPv4,
		})
		perf.ch <- buf.Bytes()
		time.Sleep(80 * time.Millisecond)
		watchCancel()
	}()

	out, _, code := runCLIWithCtx(watchCtx, t, sock, ifaces, "log", "watch", "--nic", "eth0")
	if code != ExitOK {
		t.Fatalf("log watch graceful cancel got exit code %d, want 0", code)
	}
	if !strings.Contains(out, "nic=eth0") || !strings.Contains(out, "src=10.0.0.1:1234") || !strings.Contains(out, "dst=10.0.0.2:443") {
		t.Fatalf("unexpected log watch output: %q", out)
	}
}

func TestCLIFormattingHelpersExitCodesAndEdgeBranches(t *testing.T) {
	// exit.go 分支验证。
	if exitCodeOf(nil) != ExitOK {
		t.Fatal("exitCodeOf(nil) != ExitOK")
	}
	se := syntaxErrorf("bad %s", "arg")
	if se.Error() != "bad arg" || exitCodeOf(se) != ExitSyntax {
		t.Fatalf("syntaxErrorf unexpected: err=%q code=%d", se.Error(), exitCodeOf(se))
	}
	if wrapRPCError(nil) != nil {
		t.Fatal("wrapRPCError(nil) != nil")
	}
	if got := wrapRPCError(se); exitCodeOf(got) != ExitSyntax {
		t.Fatalf("wrapRPCError passthrough cliError code=%d", exitCodeOf(got))
	}
	for _, tc := range []struct {
		err  error
		want int
	}{
		{status.Error(codes.Unavailable, "down"), ExitCommError},
		{status.Error(codes.DeadlineExceeded, "slow"), ExitCommError},
		{status.Error(codes.Canceled, "bye"), ExitCommError},
		{context.DeadlineExceeded, ExitCommError},
		{os.ErrPermission, ExitCommError},
		{&net.OpError{Op: "dial", Net: "unix", Err: errors.New("refused")}, ExitCommError},
		{context.Canceled, ExitCommError},
		{errors.New("plain"), ExitInternal},
	} {
		if got := exitCodeOf(wrapRPCError(tc.err)); got != tc.want {
			t.Fatalf("exitCodeOf(wrapRPCError(%v)) = %d, want %d", tc.err, got, tc.want)
		}
	}
	if exitCodeOf(errors.New("unknown flag: --nope")) != ExitSyntax {
		t.Fatal("expected ExitSyntax for cobra flag error")
	}
	if exitCodeOf(errors.New(`invalid argument "abc" for "--id" flag`)) != ExitSyntax {
		t.Fatal("expected ExitSyntax for invalid flag value error")
	}
	if exitCodeOf(errors.New("other internal error")) != ExitInternal {
		t.Fatal("expected ExitInternal for generic error")
	}
	for _, args := range [][]string{
		{"rule", "set", "--nic", "eth0", "--id", "abc", "--list", "black", "--dir", "ingress", "--cidr", "10.0.0.1", "--proto", "tcp", "--dport", "80"},
		{"status", "--timeout", "bad"},
	} {
		cliApp := newApp(&bytes.Buffer{}, &bytes.Buffer{}, nil, fakeIfaceResolver{byName: map[string]uint32{"eth0": 2}, byIdx: map[uint32]string{2: "eth0"}}, nil)
		root := cliApp.buildRootCmd()
		root.SetArgs(args)
		if err := root.Execute(); exitCodeOf(err) != ExitSyntax {
			t.Fatalf("args=%v got err=%v code=%d, want ExitSyntax(2)", args, err, exitCodeOf(err))
		}
	}

	// app.go 格式化函数、Socket 解析与参数边界。
	t.Setenv(config.EnvCLISocket, "")
	a := newApp(&bytes.Buffer{}, &bytes.Buffer{}, nil, nil, nil)
	if got := a.resolveSocketPath(); got != config.DefaultSocketPath {
		t.Fatalf("default resolveSocketPath = %q, want %q", got, config.DefaultSocketPath)
	}
	var outBuf, errBuf bytes.Buffer
	envApp := newApp(&outBuf, &errBuf, func(k string) string {
		if k == config.EnvCLISocket {
			return "/tmp/env.sock"
		}
		return ""
	}, fakeIfaceResolver{byName: map[string]uint32{}, byIdx: map[uint32]string{}}, nil)
	if got := envApp.resolveSocketPath(); got != "/tmp/env.sock" {
		t.Fatalf("resolveSocketPath env = %q", got)
	}
	envApp.socketFlag = "/tmp/flag.sock"
	if got := envApp.resolveSocketPath(); got != "/tmp/flag.sock" {
		t.Fatalf("resolveSocketPath flag = %q", got)
	}
	envApp.printNicTable(nil)
	if !strings.Contains(outBuf.String(), "当前无已挂载网卡") {
		t.Fatalf("unexpected empty nic table: %q", outBuf.String())
	}

	if formatProtoMode(firewallv1.NicMode_NIC_MODE_UNSPECIFIED) != "unknown" ||
		formatProtoList(firewallv1.ListType_LIST_TYPE_UNSPECIFIED) != "unknown" ||
		formatProtoDir(firewallv1.Direction_DIRECTION_UNSPECIFIED) != "unknown" ||
		formatProtoProtocol(0) != "-" ||
		formatProtoProtocol(6) != "tcp" ||
		formatProtoProtocol(47) != "gre" ||
		formatProtoProtocol(200) != "200" {
		t.Fatal("formatProto helper mismatch")
	}
	if formatProtoReason(firewallv1.BlockReason_BLOCK_REASON_BLACKLIST) != "blacklist" ||
		formatProtoReason(firewallv1.BlockReason_BLOCK_REASON_WHITELIST_DROP) != "whitelist-drop" ||
		formatProtoReason(firewallv1.BlockReason_BLOCK_REASON_FRAGMENT) != "fragment" ||
		formatProtoReason(firewallv1.BlockReason_BLOCK_REASON_MALFORMED) != "malformed" ||
		formatProtoReason(firewallv1.BlockReason_BLOCK_REASON_UNSPECIFIED) != "unknown" {
		t.Fatal("formatProtoReason mismatch")
	}
	if formatPortDisplay(uint32(model.ProtoICMP), 0, 0) != "-" ||
		formatPortDisplay(uint32(model.ProtoGRE), 0, 0) != "-" ||
		formatPortDisplay(uint32(model.ProtoTCP), 0, 65535) != "any" ||
		formatPortDisplay(uint32(model.ProtoSCTP), 0, 65535) != "any" ||
		formatPortDisplay(uint32(model.ProtoTCP), 80, 80) != "80" ||
		formatPortDisplay(uint32(model.ProtoUDP), 1000, 2000) != "1000-2000" {
		t.Fatal("formatPortDisplay mismatch")
	}
	v6Sample := make([]byte, 16)
	v6Sample[0], v6Sample[1], v6Sample[2], v6Sample[3], v6Sample[15] = 0x20, 0x01, 0x0d, 0xb8, 0x01
	if formatEndpoint(uint32(model.ProtoTCP), firewallv1.IpFamily_IP_FAMILY_IPV4, 0x0A000001, nil, 443) != "10.0.0.1:443" ||
		formatEndpoint(uint32(model.ProtoGRE), firewallv1.IpFamily_IP_FAMILY_IPV4, 0x0A000002, nil, 0) != "10.0.0.2" ||
		formatEndpoint(uint32(model.ProtoTCP), firewallv1.IpFamily_IP_FAMILY_IPV6, 0, v6Sample, 443) != "[2001:db8::1]:443" ||
		formatEndpoint(uint32(model.ProtoICMPv6), firewallv1.IpFamily_IP_FAMILY_IPV6, 0, v6Sample, 0) != "2001:db8::1" ||
		formatCTState(0) != "active" || formatCTState(1) != "closing" ||
		formatTTLMs(0) != "expired" || formatTTLMs(-5) != "expired" ||
		formatTTLMs(1500) != "1.5s" || formatDurationMs(45) != "45ms" {
		t.Fatal("conntrack format helper mismatch")
	}

	// 启动测试服务端覆盖空列表/过滤异常/无效参数/Socket 环境变量调用。
	sock, _, cleanup := startTestCLIDaemon(t)
	defer cleanup()
	ifaces := fakeIfaceResolver{
		byName: map[string]uint32{"eth0": 2},
		byIdx:  map[uint32]string{2: "eth0"},
	}

	out, _, code := runCLI(t, sock, ifaces, "nic", "attach", "--nic", "eth0")
	if code != ExitOK || !strings.Contains(out, "eth0") {
		t.Fatalf("attach eth0 failed: %d %q", code, out)
	}
	out, _, code = runCLI(t, sock, ifaces, "debug", "conntrack", "--nic", "eth0")
	if code != ExitOK || !strings.Contains(out, "无匹配连接条目") {
		t.Fatalf("empty debug conntrack failed: %d %q", code, out)
	}
	if _, _, code = runCLI(t, sock, ifaces, "debug", "conntrack", "--all", "--limit", "10"); code != ExitSyntax {
		t.Fatalf("expected ExitSyntax for --all --limit, got %d", code)
	}
	if _, _, code = runCLI(t, sock, ifaces, "debug", "conntrack", "--proto", "notaproto"); code != ExitSyntax {
		t.Fatalf("expected ExitSyntax for invalid --proto, got %d", code)
	}

	// rule list 空结果与 debug kernel-rules 全局无条目。
	out, _, code = runCLI(t, sock, ifaces, "rule", "list", "--nic", "eth0", "--list", "black", "--dir", "ingress")
	if code != ExitOK || !strings.Contains(out, "无匹配规则") {
		t.Fatalf("empty rule list unexpected: code=%d out=%q", code, out)
	}
	out, _, code = runCLI(t, sock, ifaces, "debug", "kernel-rules")
	if code != ExitOK || !strings.Contains(out, "内核 rule_lpm_map 无规则条目") {
		t.Fatalf("empty debug kernel-rules unexpected: code=%d out=%q", code, out)
	}

	// 各类 --timeout 0 / 语法错误路径（退出码 2）。
	for _, args := range [][]string{
		{"status", "--timeout", "0s"},
		{"nic", "attach", "--nic", "eth0", "--mode", "badmode"},
		{"nic", "mode", "--nic", "eth0", "--mode", "badmode"},
		{"rule", "del", "--nic", "eth0", "--id", "0"},
		{"rule", "list", "--nic", "eth0", "--list", "bad"},
		{"rule", "list", "--nic", "eth0", "--dir", "bad"},
		{"rule", "list", "--nic", "eth0", "--limit", "-1"},
		{"debug", "kernel-rules", "--nic", "missing0"},
		{"debug", "kernel-rules", "--limit", "-1"},
		{"log", "watch", "--nic", "missing0"},
	} {
		_, _, c := runCLI(t, sock, ifaces, args...)
		if c != ExitSyntax {
			t.Fatalf("args %v code=%d, want %d", args, c, ExitSyntax)
		}
	}
}

func TestCLIIPv6DualStackAndHelpWarnings(t *testing.T) {
	sock, _, cleanup := startTestCLIDaemon(t)
	defer cleanup()
	ifaces := fakeIfaceResolver{
		byName: map[string]uint32{"eth0": 5},
		byIdx:  map[uint32]string{5: "eth0"},
	}

	// 校验 nic attach / nic mode / rule set 帮助信息中包含 ICMPv6/NDP 白名单提醒。
	for _, helpArgs := range [][]string{
		{"nic", "attach", "--help"},
		{"nic", "mode", "--help"},
		{"rule", "set", "--help"},
	} {
		out, _, code := runCLI(t, sock, ifaces, helpArgs...)
		if code != ExitOK || !strings.Contains(out, "icmpv6") || !strings.Contains(out, "NDP") {
			t.Fatalf("help %v missing ICMPv6/NDP warning: code=%d out=%q", helpArgs, code, out)
		}
	}

	if _, _, code := runCLI(t, sock, ifaces, "nic", "attach", "--nic", "eth0", "--mode", "blacklist"); code != ExitOK {
		t.Fatalf("attach failed: %d", code)
	}
	// IPv6 规则 + icmpv6 细粒度规则 + ::ffff: 映射地址规则
	for _, args := range [][]string{
		{"rule", "set", "--nic", "eth0", "--id", "1", "--list", "black", "--dir", "ingress", "--cidr", "2001:db8::/64", "--proto", "tcp", "--dport", "80-90"},
		{"rule", "set", "--nic", "eth0", "--id", "2", "--list", "white", "--dir", "ingress", "--cidr", "::/0", "--proto", "icmpv6", "--icmp-type", "135"},
		{"rule", "set", "--nic", "eth0", "--id", "3", "--list", "black", "--dir", "ingress", "--cidr", "::ffff:192.0.2.0/120", "--proto", "udp", "--dport", "53"},
		{"rule", "set", "--nic", "eth0", "--id", "4", "--list", "white", "--dir", "ingress", "--cidr", "0.0.0.0/0", "--proto", "icmp", "--icmp-type", "0", "--icmp-code", "0"},
	} {
		if _, errOut, code := runCLI(t, sock, ifaces, args...); code != ExitOK {
			t.Fatalf("cmd %v failed: code=%d err=%s", args, code, errOut)
		}
	}
	out, _, code := runCLI(t, sock, ifaces, "rule", "list", "--nic", "eth0")
	if code != ExitOK || !strings.Contains(out, "2001:db8::/64") || !strings.Contains(out, "icmpv6") || !strings.Contains(out, "type=135") || !strings.Contains(out, "type=0,code=0") || !strings.Contains(out, "192.0.2.0/24") {
		t.Fatalf("unexpected dual-stack rule list: code=%d out=%q", code, out)
	}
	out, _, code = runCLI(t, sock, ifaces, "debug", "kernel-rules", "--nic", "eth0")
	if code != ExitOK || !strings.Contains(out, "IPV6_MASKS") || !strings.Contains(out, "/64") || !strings.Contains(out, "/1") || !strings.Contains(out, "type=135/8") || !strings.Contains(out, "type=0,code=0/16") {
		t.Fatalf("unexpected dual-stack debug kernel-rules: code=%d out=%q", code, out)
	}
	// 非法 ICMP Type/Code 参数组合必须返回退出码 2。
	for _, badArgs := range [][]string{
		{"rule", "set", "--nic", "eth0", "--id", "10", "--list", "black", "--dir", "ingress", "--cidr", "::/0", "--proto", "tcp", "--dport", "80", "--icmp-type", "135"},
		{"rule", "set", "--nic", "eth0", "--id", "11", "--list", "black", "--dir", "ingress", "--cidr", "::/0", "--proto", "icmpv6", "--icmp-code", "0"},
		{"rule", "set", "--nic", "eth0", "--id", "12", "--list", "black", "--dir", "ingress", "--cidr", "::/0", "--proto", "icmpv6", "--icmp-type", "256"},
		{"rule", "set", "--nic", "eth0", "--id", "13", "--list", "black", "--dir", "ingress", "--cidr", "::/0", "--proto", "icmpv6", "--dport", "80", "--icmp-type", "135"},
	} {
		if _, _, code := runCLI(t, sock, ifaces, badArgs...); code != ExitSyntax {
			t.Fatalf("badArgs %v got exit code %d, want %d", badArgs, code, ExitSyntax)
		}
	}
	if out, _, code = runCLI(t, sock, ifaces, "debug", "conntrack"); code != ExitOK || !strings.Contains(out, "conntrack_map / conntrack6_map") {
		t.Fatalf("debug conntrack dual-stack empty msg unexpected: code=%d out=%q", code, out)
	}
	if out, _, code = runCLI(t, sock, ifaces, "debug", "conntrack", "--family", "v4"); code != ExitOK || !strings.Contains(out, "conntrack_map 无匹配连接条目") {
		t.Fatalf("debug conntrack --family v4 empty msg unexpected: code=%d out=%q", code, out)
	}
	if out, _, code = runCLI(t, sock, ifaces, "debug", "conntrack", "--family", "v6"); code != ExitOK || !strings.Contains(out, "conntrack6_map 无匹配连接条目") {
		t.Fatalf("debug conntrack --family v6 failed: code=%d out=%q", code, out)
	}
	if _, _, code := runCLI(t, sock, ifaces, "debug", "conntrack", "--family", "v99"); code != ExitSyntax {
		t.Fatalf("expected syntax error for invalid --family, got %d", code)
	}
}

func TestCLIAnyProtocolCommands(t *testing.T) {
	sock, _, cleanup := startTestCLIDaemon(t)
	defer cleanup()
	ifaces := fakeIfaceResolver{
		byName: map[string]uint32{"eth0": 5},
		byIdx:  map[uint32]string{5: "eth0"},
	}
	if _, _, code := runCLI(t, sock, ifaces, "nic", "attach", "--nic", "eth0", "--mode", "blacklist"); code != ExitOK {
		t.Fatalf("attach failed: %d", code)
	}

	// 非法组合必须返回退出码 2。
	for _, badArgs := range [][]string{
		{"rule", "set", "--nic", "eth0", "--id", "1", "--list", "black", "--dir", "ingress", "--cidr", "10.0.0.0/24", "--proto", "any", "--dport", "80"},
		{"rule", "set", "--nic", "eth0", "--id", "2", "--list", "black", "--dir", "ingress", "--cidr", "10.0.0.0/24", "--proto", "any", "--dport", "any"},
		{"rule", "set", "--nic", "eth0", "--id", "3", "--list", "black", "--dir", "ingress", "--cidr", "::/0", "--proto", "any", "--icmp-type", "135"},
		{"rule", "set", "--nic", "eth0", "--id", "4", "--list", "black", "--dir", "ingress", "--cidr", "::/0", "--proto", "any", "--icmp-code", "0"},
		{"rule", "set", "--nic", "eth0", "--id", "5", "--list", "black", "--dir", "ingress", "--cidr", "10.0.0.0/24", "--proto", "0"},
	} {
		if _, _, code := runCLI(t, sock, ifaces, badArgs...); code != ExitSyntax {
			t.Fatalf("badArgs %v got exit code %d, want %d", badArgs, code, ExitSyntax)
		}
	}

	// 下发 IPv4 黑通配与 IPv6 白通配（大小写不敏感）。
	for _, args := range [][]string{
		{"rule", "set", "--nic", "eth0", "--id", "10", "--list", "black", "--dir", "ingress", "--cidr", "10.0.0.0/24", "--proto", "any"},
		{"rule", "set", "--nic", "eth0", "--id", "11", "--list", "white", "--dir", "ingress", "--cidr", "2001:db8::/32", "--proto", "ANY"},
	} {
		if _, errOut, code := runCLI(t, sock, ifaces, args...); code != ExitOK {
			t.Fatalf("cmd %v failed: code=%d err=%s", args, code, errOut)
		}
	}

	out, _, code := runCLI(t, sock, ifaces, "rule", "list", "--nic", "eth0")
	if code != ExitOK || !strings.Contains(out, "any") || !strings.Contains(out, "10.0.0.0/24") || !strings.Contains(out, "2001:db8::/32") {
		t.Fatalf("unexpected rule list for any protocol: code=%d out=%q", code, out)
	}

	out, _, code = runCLI(t, sock, ifaces, "debug", "kernel-rules", "--nic", "eth0")
	if code != ExitOK || !strings.Contains(out, "ANY_FLAGS") || !strings.Contains(out, "v4-black,v6-white") || !strings.Contains(out, "any/0") {
		t.Fatalf("unexpected debug kernel-rules for any protocol: code=%d out=%q", code, out)
	}
}
