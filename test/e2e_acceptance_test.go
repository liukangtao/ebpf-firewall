//go:build e2e

package test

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
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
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

type e2eHarness struct {
	pair     *isolatedNetNS
	objs     *bpf.Objects
	engine   *engine.Engine
	client   firewallv1.FirewallServiceClient
	ifindex  uint32
	ipA      string
	ipB      string
	peerIPv4 uint32
}

type mapStoreWrapper func(engine.MapStore) engine.MapStore

func newE2EHarness(
	t *testing.T,
	cidrA string,
	cidrB string,
	ipA string,
	ipB string,
	overrideConfig func(*config.DaemonConfig),
	wrapStore mapStoreWrapper,
) *e2eHarness {
	t.Helper()
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}

	pair := setupIsolatedVethPair(t, cidrA, cidrB)
	cfg := config.DefaultDaemonConfig()
	cfg.NicMapSize = 16
	cfg.CTMapSize = 4096
	cfg.AddrMapSize = 4096
	cfg.RuleMapSize = 8192
	cfg.CTGCInterval = 0
	if overrideConfig != nil {
		overrideConfig(&cfg)
	}

	objs, err := bpf.Load(cfg.ToBPFOptions())
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	t.Cleanup(func() {
		if err := objs.Close(); err != nil {
			t.Errorf("close eBPF objects: %v", err)
		}
	})

	tcMgr, err := tc.NewManagerAt(pair.nsA, 1)
	if err != nil {
		t.Fatalf("NewManagerAt: %v", err)
	}
	t.Cleanup(func() {
		if err := tcMgr.Close(); err != nil {
			t.Errorf("close TC manager: %v", err)
		}
	})

	var store engine.MapStore = engine.NewBPFMapStore(objs)
	if wrapStore != nil {
		store = wrapStore(store)
	}
	perfSrc, err := engine.NewBPFPerfSource(objs, 64*1024)
	if err != nil {
		t.Fatalf("NewBPFPerfSource: %v", err)
	}
	eng := engine.New(
		cfg,
		"e2e-acceptance",
		store,
		tcMgr,
		perfSrc,
		objs.IngressProg.FD(),
		objs.EgressProg.FD(),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	bgCtx, cancelBackground := context.WithCancel(context.Background())
	eng.StartBackground(bgCtx)
	t.Cleanup(func() {
		cancelBackground()
		if err := eng.Close(); err != nil {
			t.Errorf("close engine: %v", err)
		}
	})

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
	t.Cleanup(func() {
		if err := uds.Close(); err != nil {
			t.Errorf("close UDS listener: %v", err)
		}
	})

	srv := server.NewGRPCServer(eng)
	go func() { _ = srv.Serve(uds.Listener) }()
	t.Cleanup(srv.Stop)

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
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close gRPC connection: %v", err)
		}
	})

	ip := net.ParseIP(ipB).To4()
	if ip == nil {
		t.Fatalf("invalid test peer IPv4 %q", ipB)
	}
	return &e2eHarness{
		pair:     pair,
		objs:     objs,
		engine:   eng,
		client:   firewallv1.NewFirewallServiceClient(conn),
		ifindex:  uint32(pair.linkA.Attrs().Index),
		ipA:      ipA,
		ipB:      ipB,
		peerIPv4: binary.BigEndian.Uint32(ip),
	}
}

func (h *e2eHarness) attach(t *testing.T, mode firewallv1.NicMode) {
	t.Helper()
	if _, err := h.client.AttachNic(context.Background(), &firewallv1.AttachNicRequest{
		Ifindex: h.ifindex,
		Mode:    mode,
	}); err != nil {
		t.Fatalf("AttachNic(%v): %v", mode, err)
	}
}

func (h *e2eHarness) setMode(t *testing.T, mode firewallv1.NicMode) {
	t.Helper()
	if _, err := h.client.SetNicMode(context.Background(), &firewallv1.SetNicModeRequest{
		Ifindex: h.ifindex,
		Mode:    mode,
	}); err != nil {
		t.Fatalf("SetNicMode(%v): %v", mode, err)
	}
}

func (h *e2eHarness) syncRules(t *testing.T, rules ...*firewallv1.Rule) {
	t.Helper()
	stream, err := h.client.SyncRules(context.Background())
	if err != nil {
		t.Fatalf("SyncRules: %v", err)
	}
	if err := stream.Send(&firewallv1.SyncRulesRequest{
		Ifindex: h.ifindex,
		Rules:   rules,
		Commit:  true,
	}); err != nil {
		t.Fatalf("SyncRules.Send: %v", err)
	}
	if _, err := stream.CloseAndRecv(); err != nil {
		t.Fatalf("SyncRules.CloseAndRecv: %v", err)
	}
}

func (h *e2eHarness) listenUDP(t *testing.T, port int) *net.UDPConn {
	t.Helper()
	conn, err := listenUDPInNS(h.pair.nsA, h.pair.origNS, h.ipA, port)
	if err != nil {
		t.Fatalf("listen UDP %s:%d: %v", h.ipA, port, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func (h *e2eHarness) sendFreshUDP(
	t *testing.T,
	dst *net.UDPConn,
	dstPort int,
	payload string,
	expectPass bool,
) uint16 {
	t.Helper()
	src, err := listenUDPInNS(h.pair.nsB, h.pair.origNS, h.ipB, 0)
	if err != nil {
		t.Fatalf("open source UDP socket: %v", err)
	}
	// 保留源套接字直到测试结束，避免内核复用源端口而被旧连接状态绕过。
	t.Cleanup(func() { _ = src.Close() })
	srcPort := uint16(src.LocalAddr().(*net.UDPAddr).Port)
	if err := sendAndExpectUDP(src, dst, h.ipA, dstPort, payload, expectPass); err != nil {
		t.Fatalf("UDP flow %d -> %d (%s): %v", srcPort, dstPort, payload, err)
	}
	return srcPort
}

func TestAllFiveModesEnforceExpectedTrafficE2E(t *testing.T) {
	h := newE2EHarness(
		t,
		"10.204.1.1/24",
		"10.204.1.2/24",
		"10.204.1.1",
		"10.204.1.2",
		nil,
		nil,
	)
	dstBlack := h.listenUDP(t, 22001)
	dstWhite := h.listenUDP(t, 22002)
	dstDefault := h.listenUDP(t, 22003)

	blacklistRule := &firewallv1.Rule{
		RuleId:       1,
		Ifindex:      h.ifindex,
		ListType:     firewallv1.ListType_LIST_TYPE_BLACKLIST,
		Direction:    firewallv1.Direction_DIRECTION_INGRESS,
		PeerIp:       h.peerIPv4 & 0xFFFFFF00,
		Prefixlen:    24,
		Protocol:     uint32(model.ProtoUDP),
		DstPortStart: 22001,
		DstPortEnd:   22001,
	}
	whitelistRule := &firewallv1.Rule{
		RuleId:       2,
		Ifindex:      h.ifindex,
		ListType:     firewallv1.ListType_LIST_TYPE_WHITELIST,
		Direction:    firewallv1.Direction_DIRECTION_INGRESS,
		PeerIp:       h.peerIPv4 & 0xFFFFFF00,
		Prefixlen:    24,
		Protocol:     uint32(model.ProtoUDP),
		DstPortStart: 22002,
		DstPortEnd:   22002,
	}

	h.attach(t, firewallv1.NicMode_NIC_MODE_SETUP)
	h.syncRules(t, blacklistRule, whitelistRule)
	h.sendFreshUDP(t, dstBlack, 22001, "setup-black", true)
	h.sendFreshUDP(t, dstWhite, 22002, "setup-white", true)

	h.setMode(t, firewallv1.NicMode_NIC_MODE_BLACKLIST)
	h.sendFreshUDP(t, dstBlack, 22001, "blacklist-block", false)
	h.sendFreshUDP(t, dstWhite, 22002, "blacklist-other-pass", true)
	h.sendFreshUDP(t, dstDefault, 22003, "blacklist-miss-pass", true)

	h.setMode(t, firewallv1.NicMode_NIC_MODE_WHITELIST)
	h.sendFreshUDP(t, dstBlack, 22001, "whitelist-black-block", false)
	h.sendFreshUDP(t, dstWhite, 22002, "whitelist-white-pass", true)
	h.sendFreshUDP(t, dstDefault, 22003, "whitelist-miss-block", false)

	h.setMode(t, firewallv1.NicMode_NIC_MODE_BLACKLIST_TEST)
	blacklistStream, blacklistCancel := readyBlockLogStream(
		t,
		h,
		firewallv1.BlockReason_BLOCK_REASON_BLACKLIST,
		22001,
		35000,
	)
	defer blacklistCancel()

	whitePort := h.sendFreshUDP(t, dstWhite, 22002, "blacklist-test-white", true)
	defaultPort := h.sendFreshUDP(t, dstDefault, 22003, "blacklist-test-miss", true)
	sentinelPort := h.sendFreshUDP(t, dstBlack, 22001, "blacklist-test-sentinel", true)
	seen := 0
	for {
		event := recvBlockEvent(t, blacklistStream)
		seen++
		if event.Reason == firewallv1.BlockReason_BLOCK_REASON_BLACKLIST &&
			event.SrcPort == uint32(sentinelPort) && event.DstPort == 22001 {
			break
		}
		if uint32(event.SrcPort) == uint32(whitePort) || uint32(event.SrcPort) == uint32(defaultPort) {
			t.Fatalf("blacklist-test emitted an unexpected event: %+v", event)
		}
	}
	if seen != 1 {
		t.Fatalf("blacklist-test emitted %d events before sentinel, want only sentinel", seen)
	}
	blacklistCancel()

	h.setMode(t, firewallv1.NicMode_NIC_MODE_WHITELIST_TEST)
	whitelistStream, whitelistCancel := readyBlockLogStream(
		t,
		h,
		firewallv1.BlockReason_BLOCK_REASON_WHITELIST_DROP,
		22003,
		36000,
	)
	defer whitelistCancel()

	whitePort = h.sendFreshUDP(t, dstWhite, 22002, "whitelist-test-white", true)
	blackPort := h.sendFreshUDP(t, dstBlack, 22001, "whitelist-test-black", true)
	gotBlack := false
	for {
		event := recvBlockEvent(t, whitelistStream)
		if event.Reason == firewallv1.BlockReason_BLOCK_REASON_BLACKLIST &&
			event.SrcPort == uint32(blackPort) && event.DstPort == 22001 {
			gotBlack = true
			break
		}
		if event.SrcPort == uint32(whitePort) {
			t.Fatalf("whitelist-test emitted an event for an allowed whitelist flow: %+v", event)
		}
		t.Fatalf("whitelist-test emitted an unexpected event: %+v", event)
	}
	if !gotBlack {
		t.Fatal("whitelist-test did not report the blacklisted flow")
	}
	sentinelPort = h.sendFreshUDP(t, dstDefault, 22003, "whitelist-test-sentinel", true)
	for {
		event := recvBlockEvent(t, whitelistStream)
		if event.Reason == firewallv1.BlockReason_BLOCK_REASON_WHITELIST_DROP &&
			event.SrcPort == uint32(sentinelPort) && event.DstPort == 22003 {
			break
		}
		t.Fatalf("whitelist-test emitted an unexpected event: %+v", event)
	}
}

func startBlockLogStream(
	t *testing.T,
	client firewallv1.FirewallServiceClient,
	ifindex uint32,
) (firewallv1.FirewallService_SubscribeBlockLogsClient, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	stream, err := client.SubscribeBlockLogs(ctx, &firewallv1.SubscribeBlockLogsRequest{
		Ifindex: ifindex,
	})
	if err != nil {
		cancel()
		t.Fatalf("SubscribeBlockLogs: %v", err)
	}
	return stream, cancel
}

func recvBlockEvent(
	t *testing.T,
	stream firewallv1.FirewallService_SubscribeBlockLogsClient,
) *firewallv1.BlockLogEvent {
	t.Helper()
	event, err := stream.Recv()
	if err != nil {
		t.Fatalf("receive block event: %v", err)
	}
	return event
}

func requireBlockEvent(
	t *testing.T,
	stream firewallv1.FirewallService_SubscribeBlockLogsClient,
	match func(*firewallv1.BlockLogEvent) bool,
	description string,
) {
	t.Helper()
	for {
		event := recvBlockEvent(t, stream)
		if match(event) {
			return
		}
	}
}

func readyBlockLogStream(
	t *testing.T,
	h *e2eHarness,
	reason firewallv1.BlockReason,
	dstPort uint16,
	baseSourcePort uint16,
) (firewallv1.FirewallService_SubscribeBlockLogsClient, context.CancelFunc) {
	t.Helper()
	return readyBlockLogStreamEndpoint(
		t,
		h.pair,
		h.client,
		h.ifindex,
		h.ipA,
		h.ipB,
		reason,
		dstPort,
		baseSourcePort,
	)
}

func readyBlockLogStreamEndpoint(
	t *testing.T,
	pair *isolatedNetNS,
	client firewallv1.FirewallServiceClient,
	ifindex uint32,
	ipA string,
	ipB string,
	reason firewallv1.BlockReason,
	dstPort uint16,
	baseSourcePort uint16,
) (firewallv1.FirewallService_SubscribeBlockLogsClient, context.CancelFunc) {
	t.Helper()
	stream, cancel := startBlockLogStream(t, client, ifindex)
	stop := make(chan struct{})
	senderDone := make(chan error, 1)
	go func() {
		for attempt := 0; attempt < 200; attempt++ {
			frame := buildVLANStackUDPFrame(
				pair.linkA.Attrs().HardwareAddr,
				pair.linkB.Attrs().HardwareAddr,
				[]uint16{100},
				ipB,
				ipA,
				baseSourcePort+uint16(attempt),
				dstPort,
			)
			if err := sendRawEthInNS(
				pair.nsB,
				pair.origNS,
				pair.linkB.Attrs().Index,
				frame,
			); err != nil {
				senderDone <- err
				return
			}
			select {
			case <-stop:
				senderDone <- nil
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
		senderDone <- errors.New("warmup sender exhausted attempts")
	}()

	requireBlockEvent(t, stream, func(event *firewallv1.BlockLogEvent) bool {
		return event.Reason == reason && event.DstPort == uint32(dstPort)
	}, "subscription warmup event")
	close(stop)
	if err := <-senderDone; err != nil {
		cancel()
		t.Fatalf("establish block-log subscription: %v", err)
	}

	// 排空订阅建立期间产生的预热事件，后续“没有日志”的判断只观察本场景报文。
	const drainSourcePort = uint16(39999)
	if err := sendRawEthInNS(
		pair.nsB,
		pair.origNS,
		pair.linkB.Attrs().Index,
		buildVLANStackUDPFrame(
			pair.linkA.Attrs().HardwareAddr,
			pair.linkB.Attrs().HardwareAddr,
			[]uint16{100},
			ipB,
			ipA,
			drainSourcePort,
			dstPort,
		),
	); err != nil {
		cancel()
		t.Fatalf("send subscription drain packet: %v", err)
	}
	for {
		event := recvBlockEvent(t, stream)
		if event.Reason == reason &&
			event.SrcPort == uint32(drainSourcePort) &&
			event.DstPort == uint32(dstPort) {
			break
		}
	}
	return stream, cancel
}

func TestPacketBoundaryAndProtocolExclusionsE2E(t *testing.T) {
	h := newE2EHarness(
		t,
		"10.204.2.1/24",
		"10.204.2.2/24",
		"10.204.2.1",
		"10.204.2.2",
		nil,
		nil,
	)
	h.attach(t, firewallv1.NicMode_NIC_MODE_BLACKLIST_TEST)
	h.syncRules(
		t,
		&firewallv1.Rule{
			RuleId:       1,
			Ifindex:      h.ifindex,
			ListType:     firewallv1.ListType_LIST_TYPE_BLACKLIST,
			Direction:    firewallv1.Direction_DIRECTION_INGRESS,
			PeerIp:       h.peerIPv4 & 0xFFFFFF00,
			Prefixlen:    24,
			Protocol:     uint32(model.ProtoUDP),
			DstPortStart: 24002,
			DstPortEnd:   24002,
		},
		&firewallv1.Rule{
			RuleId:       2,
			Ifindex:      h.ifindex,
			ListType:     firewallv1.ListType_LIST_TYPE_BLACKLIST,
			Direction:    firewallv1.Direction_DIRECTION_INGRESS,
			PeerIp:       h.peerIPv4 & 0xFFFFFF00,
			Prefixlen:    24,
			Protocol:     uint32(model.ProtoUDP),
			DstPortStart: 24003,
			DstPortEnd:   24003,
		},
		&firewallv1.Rule{
			RuleId:       3,
			Ifindex:      h.ifindex,
			ListType:     firewallv1.ListType_LIST_TYPE_BLACKLIST,
			Direction:    firewallv1.Direction_DIRECTION_INGRESS,
			PeerIp:       h.peerIPv4 & 0xFFFFFF00,
			Prefixlen:    24,
			Protocol:     uint32(model.ProtoICMP),
			DstPortStart: 1234,
			DstPortEnd:   5432,
		},
	)

	stream, cancel := readyBlockLogStream(
		t,
		h,
		firewallv1.BlockReason_BLOCK_REASON_BLACKLIST,
		24002,
		34000,
	)
	defer cancel()
	sendRaw := func(frame []byte) {
		t.Helper()
		if err := sendRawEthInNS(
			h.pair.nsB,
			h.pair.origNS,
			h.pair.linkB.Attrs().Index,
			frame,
		); err != nil {
			t.Fatalf("send raw Ethernet frame: %v", err)
		}
	}
	dstMAC := h.pair.linkA.Attrs().HardwareAddr
	srcMAC := h.pair.linkB.Attrs().HardwareAddr

	sendRaw(buildVLANStackUDPFrame(
		dstMAC, srcMAC, []uint16{100}, h.ipB, h.ipA, 34001, 24002,
	))
	sendRaw(buildVLANStackUDPFrame(
		dstMAC, srcMAC, []uint16{100, 200}, h.ipB, h.ipA, 34002, 24003,
	))
	sendRaw(buildEthIPv4UDPFrame(
		dstMAC, srcMAC, 0, h.ipB, h.ipA, 34003, 24002, 0x2000,
	))
	sendRaw(buildTruncatedIPv4Frame(dstMAC, srcMAC))
	sendRaw(buildICMPEchoFrame(dstMAC, srcMAC, h.ipB, h.ipA, 1))

	// 下列报文在当前用例规则下均不得生成阻断日志（IPv6 UDP 未命中黑名单规则；ARP 等非 IP 全放行），随后用一条确定事件作为顺序哨兵。
	sendRaw(buildIPv6UDPFrame(dstMAC, srcMAC, 34004, 24002))
	sendRaw(buildARPFrame(dstMAC, srcMAC))
	sendRaw(buildUnsupportedIPv4Frame(dstMAC, srcMAC, h.ipB, h.ipA))
	sendRaw(buildVLANStackUDPFrame(
		dstMAC, srcMAC, []uint16{100}, h.ipB, h.ipA, 34999, 24002,
	))

	var gotVLAN, gotDoubleVLAN, gotFragment, gotMalformed, gotICMP, gotSentinel bool
	received := 0
	for i := 0; i < 16; i++ {
		event := recvBlockEvent(t, stream)
		received++
		switch {
		case event.Reason == firewallv1.BlockReason_BLOCK_REASON_BLACKLIST &&
			event.SrcPort == 34001 && event.DstPort == 24002:
			gotVLAN = true
		case event.Reason == firewallv1.BlockReason_BLOCK_REASON_BLACKLIST &&
			event.SrcPort == 34002 && event.DstPort == 24003:
			gotDoubleVLAN = true
		case event.Reason == firewallv1.BlockReason_BLOCK_REASON_FRAGMENT:
			gotFragment = true
		case event.Reason == firewallv1.BlockReason_BLOCK_REASON_MALFORMED:
			gotMalformed = true
		case event.Reason == firewallv1.BlockReason_BLOCK_REASON_BLACKLIST &&
			event.Protocol == uint32(model.ProtoICMP) &&
			event.SrcPort == 0 && event.DstPort == 0:
			gotICMP = true
		case event.Reason == firewallv1.BlockReason_BLOCK_REASON_BLACKLIST &&
			event.SrcPort == 34999 && event.DstPort == 24002:
			gotSentinel = true
		}
		if gotSentinel {
			break
		}
	}
	if !gotVLAN || !gotDoubleVLAN || !gotFragment || !gotMalformed || !gotICMP || !gotSentinel {
		t.Fatalf("missing boundary events: vlan=%v double-vlan=%v fragment=%v malformed=%v icmp=%v sentinel=%v",
			gotVLAN, gotDoubleVLAN, gotFragment, gotMalformed, gotICMP, gotSentinel)
	}
	if received != 6 {
		t.Fatalf("received %d events before sentinel, want exactly 6", received)
	}
	cancel()

	// 正式模式必须真的丢弃分片；再用正常报文证明接收链路本身可用。
	h.setMode(t, firewallv1.NicMode_NIC_MODE_BLACKLIST)
	dstFragment := h.listenUDP(t, 24004)
	first, second := buildFragmentedUDPFrames(
		dstMAC, srcMAC, h.ipB, h.ipA, 34005, 24004,
	)
	sendRaw(first)
	sendRaw(second)
	if err := expectNoUDP(dstFragment); err != nil {
		t.Fatalf("formal mode delivered a fragmented datagram: %v", err)
	}
	h.sendFreshUDP(t, dstFragment, 24004, "fragment-control-pass", true)
}

func expectNoUDP(conn *net.UDPConn) error {
	if err := conn.SetReadDeadline(time.Now().Add(750 * time.Millisecond)); err != nil {
		return err
	}
	buf := make([]byte, 128)
	n, _, err := conn.ReadFromUDP(buf)
	if err == nil {
		return fmt.Errorf("received unexpected UDP payload %q", string(buf[:n]))
	}
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		return nil
	}
	return err
}

func buildVLANStackUDPFrame(
	dstMAC, srcMAC net.HardwareAddr,
	vlans []uint16,
	srcIP, dstIP string,
	srcPort, dstPort uint16,
) []byte {
	frame := appendEthernetHeader(dstMAC, srcMAC, vlans, 0x0800)
	ipHeader := buildIPv4Header(srcIP, dstIP, 17, 20+8+4, 0x1234, 0)
	frame = append(frame, ipHeader...)
	frame = binary.BigEndian.AppendUint16(frame, srcPort)
	frame = binary.BigEndian.AppendUint16(frame, dstPort)
	frame = binary.BigEndian.AppendUint16(frame, 12)
	frame = append(frame, "test"...)
	return frame
}

func appendEthernetHeader(
	dstMAC, srcMAC net.HardwareAddr,
	vlans []uint16,
	etherType uint16,
) []byte {
	frame := append(make([]byte, 0, 64), dstMAC...)
	frame = append(frame, srcMAC...)
	for _, vlan := range vlans {
		frame = binary.BigEndian.AppendUint16(frame, 0x8100)
		frame = binary.BigEndian.AppendUint16(frame, vlan&0x0FFF)
	}
	return binary.BigEndian.AppendUint16(frame, etherType)
}

func buildIPv4Header(
	srcIP, dstIP string,
	protocol uint8,
	totalLength int,
	id uint16,
	fragmentField uint16,
) []byte {
	header := make([]byte, 20)
	header[0] = 0x45
	binary.BigEndian.PutUint16(header[2:4], uint16(totalLength))
	binary.BigEndian.PutUint16(header[4:6], id)
	binary.BigEndian.PutUint16(header[6:8], fragmentField)
	header[8] = 64
	header[9] = protocol
	copy(header[12:16], net.ParseIP(srcIP).To4())
	copy(header[16:20], net.ParseIP(dstIP).To4())
	binary.BigEndian.PutUint16(header[10:12], ipChecksum(header))
	return header
}

func buildTruncatedIPv4Frame(dstMAC, srcMAC net.HardwareAddr) []byte {
	frame := appendEthernetHeader(dstMAC, srcMAC, nil, 0x0800)
	// IHL=4 小于 IPv4 最小头部长度；即使以太网发送时补零，也必须判为畸形。
	return append(frame, 0x44, 0, 0, 40, 0, 0, 0, 0, 64, 17)
}

func buildICMPEchoFrame(
	dstMAC, srcMAC net.HardwareAddr,
	srcIP, dstIP string,
	identifier uint16,
) []byte {
	icmp := []byte{8, 0, 0, 0, 0, 1, 0, 1}
	binary.BigEndian.PutUint16(icmp[4:6], identifier)
	icmp = append(icmp, "ping"...)
	binary.BigEndian.PutUint16(icmp[2:4], ipChecksum(icmp))

	frame := appendEthernetHeader(dstMAC, srcMAC, nil, 0x0800)
	frame = append(frame, buildIPv4Header(srcIP, dstIP, 1, 20+len(icmp), 0x2345, 0)...)
	return append(frame, icmp...)
}

func buildIPv6UDPFrame(
	dstMAC, srcMAC net.HardwareAddr,
	srcPort, dstPort uint16,
) []byte {
	frame := appendEthernetHeader(dstMAC, srcMAC, nil, 0x86DD)
	ip := make([]byte, 40)
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], 12)
	ip[6] = 17
	ip[7] = 64
	copy(ip[8:24], net.ParseIP("2001:db8::2").To16())
	copy(ip[24:40], net.ParseIP("2001:db8::1").To16())
	frame = append(frame, ip...)
	frame = binary.BigEndian.AppendUint16(frame, srcPort)
	frame = binary.BigEndian.AppendUint16(frame, dstPort)
	frame = binary.BigEndian.AppendUint16(frame, 12)
	return append(frame, "test"...)
}

func buildARPFrame(dstMAC, srcMAC net.HardwareAddr) []byte {
	frame := appendEthernetHeader(dstMAC, srcMAC, nil, 0x0806)
	arp := make([]byte, 28)
	binary.BigEndian.PutUint16(arp[0:2], 1)
	binary.BigEndian.PutUint16(arp[2:4], 0x0800)
	arp[4], arp[5] = 6, 4
	binary.BigEndian.PutUint16(arp[6:8], 1)
	copy(arp[8:14], srcMAC)
	copy(arp[14:18], net.ParseIP("10.204.2.2").To4())
	copy(arp[24:28], net.ParseIP("10.204.2.1").To4())
	return append(frame, arp...)
}

func buildUnsupportedIPv4Frame(
	dstMAC, srcMAC net.HardwareAddr,
	srcIP, dstIP string,
) []byte {
	frame := appendEthernetHeader(dstMAC, srcMAC, nil, 0x0800)
	frame = append(frame, buildIPv4Header(srcIP, dstIP, 47, 28, 0x3456, 0)...)
	return append(frame, make([]byte, 8)...)
}

func buildFragmentedUDPFrames(
	dstMAC, srcMAC net.HardwareAddr,
	srcIP, dstIP string,
	srcPort, dstPort uint16,
) ([]byte, []byte) {
	udp := make([]byte, 24)
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], "fragment-payload")

	first := appendEthernetHeader(dstMAC, srcMAC, nil, 0x0800)
	first = append(first, buildIPv4Header(srcIP, dstIP, 17, 20+16, 0x4567, 0x2000)...)
	first = append(first, udp[:16]...)

	second := appendEthernetHeader(dstMAC, srcMAC, nil, 0x0800)
	second = append(second, buildIPv4Header(srcIP, dstIP, 17, 20+8, 0x4567, 0x0002)...)
	second = append(second, udp[16:]...)
	return first, second
}

type controlledMapStore struct {
	engine.MapStore
	mu sync.Mutex

	putRuleCalls  int
	failPutRuleAt int
	putRuleDelay  time.Duration
	delRuleCalls  int
	failDelRuleAt int
}

func (s *controlledMapStore) PutRule(
	key bpf.RuleLpmKey,
	value bpf.RuleLpmVal,
) error {
	s.mu.Lock()
	s.putRuleCalls++
	fail := s.failPutRuleAt > 0 && s.putRuleCalls == s.failPutRuleAt
	delay := s.putRuleDelay
	s.mu.Unlock()

	if fail {
		return errors.New("injected real-map PutRule failure")
	}
	if delay > 0 {
		time.Sleep(delay)
	}
	return s.MapStore.PutRule(key, value)
}

func (s *controlledMapStore) DelRule(key bpf.RuleLpmKey) error {
	s.mu.Lock()
	s.delRuleCalls++
	fail := s.failDelRuleAt > 0 && s.delRuleCalls == s.failDelRuleAt
	s.mu.Unlock()
	if fail {
		return errors.New("injected real-map DelRule failure")
	}
	return s.MapStore.DelRule(key)
}

func (s *controlledMapStore) armPutFailure(call int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.putRuleCalls = 0
	s.failPutRuleAt = call
}

func (s *controlledMapStore) armDeleteFailure(call int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delRuleCalls = 0
	s.failDelRuleAt = call
}

func (s *controlledMapStore) setPutDelay(delay time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.putRuleDelay = delay
}

func kernelStructure(snapshot engine.KernelDebugSnapshot) []string {
	structure := make([]string, 0, len(snapshot.NicStates)+len(snapshot.Entries))
	for _, state := range snapshot.NicStates {
		structure = append(structure, fmt.Sprintf(
			"nic:%d:%s:%08x",
			state.Ifindex,
			state.Mode,
			state.MaskBitmap,
		))
	}
	for _, entry := range snapshot.Entries {
		structure = append(structure, fmt.Sprintf(
			"rule:%d:%s:%s:%s:%d:%08x/%d:%d/%d",
			entry.Ifindex,
			entry.ListType,
			entry.Direction,
			entry.Protocol,
			entry.AddrID,
			entry.PeerIP,
			entry.IPMasklen,
			entry.DstPort,
			entry.PortMasklen,
		))
	}
	sort.Strings(structure)
	return structure
}

func TestRealKernelTransactionFailureRollsBackE2E(t *testing.T) {
	type testCase struct {
		name       string
		baseline   func(*e2eHarness) []*firewallv1.Rule
		target     func(*e2eHarness) []*firewallv1.Rule
		arm        func(*controlledMapStore)
		blockedOld int
		allowedNew int
	}

	cases := []testCase{
		{
			name: "partially added rules",
			baseline: func(h *e2eHarness) []*firewallv1.Rule {
				return []*firewallv1.Rule{udpRule(h, 1, h.peerIPv4, 25001)}
			},
			target: func(h *e2eHarness) []*firewallv1.Rule {
				return []*firewallv1.Rule{
					udpRule(h, 2, h.peerIPv4, 25002),
					udpRule(h, 3, h.peerIPv4, 25003),
				}
			},
			arm:        func(store *controlledMapStore) { store.armPutFailure(2) },
			blockedOld: 25001,
			allowedNew: 25002,
		},
		{
			name: "partially removed rules",
			baseline: func(h *e2eHarness) []*firewallv1.Rule {
				return []*firewallv1.Rule{
					udpRule(h, 11, h.peerIPv4, 25011),
					udpRule(h, 12, h.peerIPv4, 25012),
				}
			},
			target: func(h *e2eHarness) []*firewallv1.Rule {
				return []*firewallv1.Rule{udpRule(h, 13, h.peerIPv4, 25013)}
			},
			arm:        func(store *controlledMapStore) { store.armDeleteFailure(2) },
			blockedOld: 25011,
			allowedNew: 25013,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var controlled *controlledMapStore
			h := newE2EHarness(
				t,
				"10.204.3.1/24",
				"10.204.3.2/24",
				"10.204.3.1",
				"10.204.3.2",
				nil,
				func(base engine.MapStore) engine.MapStore {
					controlled = &controlledMapStore{MapStore: base}
					return controlled
				},
			)
			h.attach(t, firewallv1.NicMode_NIC_MODE_BLACKLIST)
			baseline := tc.baseline(h)
			h.syncRules(t, baseline...)

			beforeSnapshot, err := h.engine.DebugListKernelRules(h.ifindex)
			if err != nil {
				t.Fatalf("capture baseline kernel state: %v", err)
			}
			beforeStructure := kernelStructure(beforeSnapshot)

			tc.arm(controlled)
			stream, err := h.client.SyncRules(context.Background())
			if err != nil {
				t.Fatalf("open failing SyncRules: %v", err)
			}
			if err := stream.Send(&firewallv1.SyncRulesRequest{
				Ifindex: h.ifindex,
				Rules:   tc.target(h),
				Commit:  true,
			}); err != nil {
				t.Fatalf("send failing SyncRules: %v", err)
			}
			if _, err := stream.CloseAndRecv(); status.Code(err) != codes.Internal {
				t.Fatalf("failing SyncRules returned %v, want Internal", err)
			}

			afterSnapshot, err := h.engine.DebugListKernelRules(h.ifindex)
			if err != nil {
				t.Fatalf("capture rollback kernel state: %v", err)
			}
			afterStructure := kernelStructure(afterSnapshot)
			if !reflect.DeepEqual(afterStructure, beforeStructure) {
				t.Fatalf("real kernel state changed after rollback:\n before: %v\n  after: %v",
					beforeStructure, afterStructure)
			}
			rules, err := h.engine.ListRules(h.ifindex, 0, 0)
			if err != nil || len(rules) != len(baseline) {
				t.Fatalf("business rules changed after rollback: rules=%d err=%v", len(rules), err)
			}

			oldDst := h.listenUDP(t, tc.blockedOld)
			newDst := h.listenUDP(t, tc.allowedNew)
			h.sendFreshUDP(t, oldDst, tc.blockedOld, "rollback-old-rule", false)
			h.sendFreshUDP(t, newDst, tc.allowedNew, "rollback-new-rule", true)
		})
	}
}

func TestTrafficContinuesDuringRuleUpdateE2E(t *testing.T) {
	var controlled *controlledMapStore
	h := newE2EHarness(
		t,
		"10.204.4.1/24",
		"10.204.4.2/24",
		"10.204.4.1",
		"10.204.4.2",
		nil,
		func(base engine.MapStore) engine.MapStore {
			controlled = &controlledMapStore{MapStore: base}
			return controlled
		},
	)
	h.attach(t, firewallv1.NicMode_NIC_MODE_BLACKLIST)
	h.syncRules(t, udpRule(h, 1, h.peerIPv4, 25101))

	const sourceCount = 96
	sources := make([]*net.UDPConn, 0, sourceCount)
	for i := 0; i < sourceCount; i++ {
		conn, err := listenUDPInNS(h.pair.nsB, h.pair.origNS, h.ipB, 0)
		if err != nil {
			t.Fatalf("prepare concurrent source %d: %v", i, err)
		}
		sources = append(sources, conn)
		t.Cleanup(func() { _ = conn.Close() })
	}
	dstDuring := h.listenUDP(t, 25102)

	targetRules := []*firewallv1.Rule{
		udpRule(h, 2, h.peerIPv4, 25102),
	}
	for i := 1; i < 6; i++ {
		targetRules = append(targetRules, udpRule(
			h,
			uint64(2+i),
			h.peerIPv4+uint32(i),
			uint16(25200+i),
		))
	}

	started := make(chan struct{})
	sendDone := make(chan error, 1)
	var sent atomic.Int64
	go func() {
		for i, conn := range sources {
			if _, err := conn.WriteToUDP(
				[]byte(fmt.Sprintf("during-update-%d", i)),
				&net.UDPAddr{IP: net.ParseIP(h.ipA), Port: 25102},
			); err != nil {
				sendDone <- err
				return
			}
			sent.Add(1)
			if i == 0 {
				close(started)
			}
			time.Sleep(3 * time.Millisecond)
		}
		sendDone <- nil
	}()
	<-started

	// 仅延长真实 Map 写入窗口，确保更新期间确有新连接报文持续经过数据面。
	controlled.setPutDelay(30 * time.Millisecond)
	startCount := sent.Load()
	h.syncRules(t, targetRules...)
	endCount := sent.Load()
	controlled.setPutDelay(0)
	if endCount <= startCount {
		t.Fatalf("rule update completed without overlapping traffic: sent before=%d after=%d",
			startCount, endCount)
	}
	if err := <-sendDone; err != nil {
		t.Fatalf("send traffic during update: %v", err)
	}

	// 更新完成后，旧规则必须消失、新规则必须对新连接生效。
	// 关闭更新期间使用的接收套接字，排掉已经放行并排队的历史报文，避免误当成新连接结果。
	if err := dstDuring.Close(); err != nil {
		t.Fatalf("close update-period receiver: %v", err)
	}
	dstAfter := h.listenUDP(t, 25102)
	h.sendFreshUDP(t, dstAfter, 25102, "new-rule-after-update", false)
	oldDst := h.listenUDP(t, 25101)
	h.sendFreshUDP(t, oldDst, 25101, "old-rule-after-update", true)
}

func udpRule(
	h *e2eHarness,
	id uint64,
	peerIP uint32,
	port uint16,
) *firewallv1.Rule {
	return &firewallv1.Rule{
		RuleId:       id,
		Ifindex:      h.ifindex,
		ListType:     firewallv1.ListType_LIST_TYPE_BLACKLIST,
		Direction:    firewallv1.Direction_DIRECTION_INGRESS,
		PeerIp:       peerIP,
		Prefixlen:    32,
		Protocol:     uint32(model.ProtoUDP),
		DstPortStart: uint32(port),
		DstPortEnd:   uint32(port),
	}
}

type blockingMapStore struct {
	engine.MapStore
	mu         sync.Mutex
	armed      bool
	markerFile string
}

func (s *blockingMapStore) armAfterNextPutRule(markerFile string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.armed = true
	s.markerFile = markerFile
}

func (s *blockingMapStore) PutRule(
	key bpf.RuleLpmKey,
	value bpf.RuleLpmVal,
) error {
	if err := s.MapStore.PutRule(key, value); err != nil {
		return err
	}
	s.mu.Lock()
	block := s.armed
	if block {
		s.armed = false
	}
	markerFile := s.markerFile
	s.mu.Unlock()
	if block {
		if err := os.WriteFile(markerFile, []byte("written\n"), 0o600); err != nil {
			return fmt.Errorf("write mid-transaction marker: %w", err)
		}
		for {
			time.Sleep(time.Hour)
		}
	}
	return nil
}

func TestCrashDuringRealMapWriteHelper(t *testing.T) {
	if os.Getenv("EBPF_FW_CRASH_HELPER") != "1" {
		return
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	iface, err := net.InterfaceByName("veth-a")
	if err != nil {
		t.Fatalf("find veth-a in inherited netns: %v", err)
	}
	ifindex := uint32(iface.Index)
	markerFile := os.Getenv("EBPF_FW_CRASH_MARKER")
	if markerFile == "" {
		t.Fatal("EBPF_FW_CRASH_MARKER is empty")
	}

	cfg := config.DefaultDaemonConfig()
	cfg.NicMapSize = 8
	cfg.CTMapSize = 256
	cfg.AddrMapSize = 128
	cfg.RuleMapSize = 128
	objs, err := bpf.Load(cfg.ToBPFOptions())
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	defer objs.Close()
	tcMgr, err := tc.NewManager(1)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer tcMgr.Close()
	store := &blockingMapStore{MapStore: engine.NewBPFMapStore(objs)}
	eng := engine.New(
		cfg,
		"crash-helper",
		store,
		tcMgr,
		nil,
		objs.IngressProg.FD(),
		objs.EgressProg.FD(),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	defer eng.Close()

	ctx := context.Background()
	if _, err := eng.AttachNic(ctx, ifindex, model.ModeBlacklist); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}
	const peerIPv4 = uint32(0x0ACC0502) // 10.204.5.2
	baseline := model.Rule{
		RuleID:       1,
		Ifindex:      ifindex,
		ListType:     model.ListBlacklist,
		Direction:    model.DirIngress,
		PeerIP:       peerIPv4,
		PrefixLen:    32,
		Protocol:     model.ProtoUDP,
		DstPortStart: 26001,
		DstPortEnd:   26001,
	}
	if _, err := eng.SyncRules(ctx, ifindex, []model.Rule{baseline}); err != nil {
		t.Fatalf("seed baseline rule: %v", err)
	}
	store.armAfterNextPutRule(markerFile)
	if _, err := eng.SyncRules(ctx, ifindex, []model.Rule{
		{
			RuleID:       2,
			Ifindex:      ifindex,
			ListType:     model.ListBlacklist,
			Direction:    model.DirIngress,
			PeerIP:       peerIPv4,
			PrefixLen:    32,
			Protocol:     model.ProtoUDP,
			DstPortStart: 26002,
			DstPortEnd:   26002,
		},
		{
			RuleID:       3,
			Ifindex:      ifindex,
			ListType:     model.ListBlacklist,
			Direction:    model.DirIngress,
			PeerIP:       peerIPv4,
			PrefixLen:    32,
			Protocol:     model.ProtoUDP,
			DstPortStart: 26003,
			DstPortEnd:   26003,
		},
	}); err != nil {
		t.Fatalf("blocking SyncRules returned: %v", err)
	}
	t.Fatal("blocking SyncRules unexpectedly completed")
}

func TestSIGKILLDuringRealMapWriteIsCleanedOnRecoveryE2E(t *testing.T) {
	pair := setupIsolatedVethPair(t, "10.204.5.1/24", "10.204.5.2/24")
	markerFile := filepath.Join(t.TempDir(), "mid-transaction.marker")

	var output bytes.Buffer
	child := exec.Command(
		os.Args[0],
		"-test.run=^TestCrashDuringRealMapWriteHelper$",
		"-test.v",
	)
	child.Env = append(
		os.Environ(),
		"EBPF_FW_CRASH_HELPER=1",
		"EBPF_FW_CRASH_MARKER="+markerFile,
	)
	child.Stdout = &output
	child.Stderr = &output

	runtime.LockOSThread()
	origNS, err := netns.Get()
	if err == nil {
		err = netns.Set(pair.nsA)
	}
	if err == nil {
		err = child.Start()
	}
	if origNS.IsOpen() {
		if restoreErr := netns.Set(origNS); err == nil && restoreErr != nil {
			err = fmt.Errorf("restore parent netns: %w", restoreErr)
		}
		_ = origNS.Close()
	}
	runtime.UnlockOSThread()
	if err != nil {
		t.Fatalf("start crash helper in isolated netns: %v", err)
	}

	deadline := time.Now().Add(8 * time.Second)
	for {
		if _, err := os.Stat(markerFile); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = child.Process.Kill()
			_ = child.Wait()
			t.Fatalf("helper did not reach a real-map write in time:\n%s", output.String())
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatalf("kill helper during map write: %v", err)
	}
	_ = child.Wait()

	ingress, err := pair.nlA.FilterList(pair.linkA, netlink.HANDLE_MIN_INGRESS)
	if err != nil || len(ingress) == 0 {
		t.Fatalf("expected firewall filter after killed writer, ingress=%d err=%v", len(ingress), err)
	}
	tcMgr, err := tc.NewManagerAt(pair.nsA, 1)
	if err != nil {
		t.Fatalf("NewManagerAt recovery: %v", err)
	}
	defer tcMgr.Close()
	cleaned, err := tcMgr.SweepAll()
	if err != nil || cleaned != 2 {
		t.Fatalf("startup-equivalent sweep cleaned %d filters, want 2 (err=%v)", cleaned, err)
	}
	ingress, err = pair.nlA.FilterList(pair.linkA, netlink.HANDLE_MIN_INGRESS)
	if err != nil || len(ingress) != 0 {
		t.Fatalf("ingress filter remained after recovery sweep: %d (err=%v)", len(ingress), err)
	}

	dst, err := listenUDPInNS(pair.nsA, pair.origNS, "10.204.5.1", 26002)
	if err != nil {
		t.Fatalf("listen recovery control port: %v", err)
	}
	defer dst.Close()
	src, err := listenUDPInNS(pair.nsB, pair.origNS, "10.204.5.2", 0)
	if err != nil {
		t.Fatalf("open recovery control source: %v", err)
	}
	defer src.Close()
	if err := sendAndExpectUDP(src, dst, "10.204.5.1", 26002, "post-crash-recovered", true); err != nil {
		t.Fatalf("traffic remained blocked after recovery sweep: %v", err)
	}
}
