//go:build scale

package test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"ebpf-firewall/internal/bpf"
	"ebpf-firewall/internal/config"
	"ebpf-firewall/internal/engine"
	"ebpf-firewall/internal/model"
	"ebpf-firewall/internal/tc"
)

const (
	defaultIPv6ThroughputDuration  = 4 * time.Second
	defaultIPv6ThroughputWorkers   = 8
	ipv6ThroughputDestinationPorts = 1024
)

// TestPerformanceIPv6ThroughputE2E 在三个隔离 netns 中测量持续 IPv6 转发吞吐：
//
//	发送端 --veth--> [防火墙 ingress] 防火墙路由 [防火墙 egress] --veth--> 接收端
//
// 成功包数取防火墙出接口的 TxPackets，避免把接收进程读取速度计入项目吞吐。
func TestPerformanceIPv6ThroughputE2E(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}

	topology := setupIPv6ThroughputTopology(t)
	duration := durationEnv(
		t,
		"EF_FW_PERF_IPV6_DURATION",
		defaultIPv6ThroughputDuration,
	)
	workers := positiveIntEnv(
		t,
		"EF_FW_PERF_IPV6_WORKERS",
		defaultIPv6ThroughputWorkers,
	)

	srcPrefix := mustIPv616(t, "2001:db8:100::")
	srcAssigned := mustIPv616(t, "2001:db8:100::2")
	dstAssigned := mustIPv616(t, "2001:db8:200::2")

	baselineProfile := ipv6UDPProfile(
		"no_firewall",
		srcPrefix,
		dstAssigned,
		440,
		true,
		false,
	)
	warmupIPv6Forwarding(t, topology, srcAssigned, dstAssigned)
	baseline := runIPv6ThroughputLoad(
		t,
		topology,
		baselineProfile,
		duration,
		workers,
	)
	logIPv6ThroughputMetric(t, baseline, 0)

	cfg := config.DefaultDaemonConfig()
	cfg.CTGCInterval = 0
	objs, err := bpf.Load(cfg.ToBPFOptions())
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	defer func() { _ = objs.Close() }()

	tcMgr, err := tc.NewManagerAt(topology.nsFirewall, 1)
	if err != nil {
		t.Fatalf("NewManagerAt: %v", err)
	}
	defer func() { _ = tcMgr.Close() }()

	eng := engine.New(
		cfg,
		"ipv6-throughput",
		engine.NewBPFMapStore(objs),
		tcMgr,
		nil,
		objs.IngressProg.FD(),
		objs.EgressProg.FD(),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	defer func() { _ = eng.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	ifIndex := uint32(topology.firewallIn.Attrs().Index)
	if _, err := eng.AttachNic(ctx, ifIndex, model.ModeSetup); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}

	setupResult := runIPv6ThroughputLoad(
		t,
		topology,
		ipv6UDPProfile(
			"setup_pass",
			srcPrefix,
			dstAssigned,
			440,
			true,
			false,
		),
		duration,
		workers,
	)
	logIPv6ThroughputMetric(t, setupResult, baseline.mpps)

	// 使用精确 /128 地址和 1024 个精确 UDP 端口规则，避免依赖通配端口 LPM。
	syncThroughputRules(
		t,
		eng,
		ctx,
		ifIndex,
		ipv6ThroughputTargetRules(ifIndex, srcAssigned),
	)
	if _, err := eng.SetNicMode(ctx, ifIndex, model.ModeWhitelist); err != nil {
		t.Fatalf("SetNicMode whitelist: %v", err)
	}
	whitelistSnapshot, err := eng.DebugListKernelRules(ifIndex)
	if err != nil {
		t.Fatalf("read whitelist kernel rules: %v", err)
	}
	if len(whitelistSnapshot.Entries) == 0 {
		t.Fatal("whitelist mode compiled no kernel rule entries")
	}
	// 先验证一个固定已配置源地址可以命中白名单，避免把发包器/规则失配算成性能结果。
	warmupIPv6Forwarding(t, topology, srcAssigned, dstAssigned)
	newFlowProfile := ipv6UDPProfile(
		"port_rules_new",
		srcAssigned,
		dstAssigned,
		443,
		false,
		false,
	)
	newFlowProfile.varyingPorts = true
	newFlowProfile.destinationPortCount = ipv6ThroughputDestinationPorts
	singleNew := runIPv6ThroughputLoad(
		t,
		topology,
		newFlowProfile,
		duration,
		workers,
	)
	logIPv6ThroughputMetric(t, singleNew, baseline.mpps)

	// 固定源地址和端口，先预热建立状态，再测量 conntrack6_map 快速路径。
	syncThroughputRules(t, eng, ctx, ifIndex, []model.Rule{
		ipv6ThroughputRule(
			1,
			ifIndex,
			srcAssigned,
			128,
			model.ProtoUDP,
			445,
		),
	})
	establishedProfile := ipv6UDPProfile(
		"established",
		srcAssigned,
		dstAssigned,
		445,
		false,
		false,
	)
	_ = runIPv6ThroughputLoad(
		t,
		topology,
		establishedProfile,
		100*time.Millisecond,
		workers,
	)
	established := runIPv6ThroughputLoad(
		t,
		topology,
		establishedProfile,
		duration,
		workers,
	)
	logIPv6ThroughputMetric(t, established, baseline.mpps)

	// 目标规则外再加入 10 万条同为 /128 的无关 IPv6 规则，验证大容量 addr6_id_map 下的新连接查询成本。
	largeRules := make(
		[]model.Rule,
		0,
		performanceRulesPerList+ipv6ThroughputDestinationPorts,
	)
	largeRules = append(
		largeRules,
		ipv6ThroughputTargetRules(ifIndex, srcAssigned)...,
	)
	unrelatedBase := mustIPv616(t, "2001:db8:300::")
	for i := uint32(1); i <= performanceRulesPerList; i++ {
		peer := unrelatedBase
		binary.BigEndian.PutUint32(peer[12:16], i)
		largeRules = append(largeRules, ipv6ThroughputRule(
			uint64(i+ipv6ThroughputDestinationPorts),
			ifIndex,
			peer,
			128,
			model.ProtoTCP,
			80,
		))
	}
	syncThroughputRules(t, eng, ctx, ifIndex, largeRules)
	largeNewProfile := ipv6UDPProfile(
		"100k_rules_new",
		srcAssigned,
		dstAssigned,
		444,
		false,
		false,
	)
	largeNewProfile.varyingPorts = true
	largeNewProfile.destinationPortCount = ipv6ThroughputDestinationPorts
	largeNew := runIPv6ThroughputLoad(
		t,
		topology,
		largeNewProfile,
		duration,
		workers,
	)
	logIPv6ThroughputMetric(t, largeNew, baseline.mpps)

	// 现有精确端口规则包含 UDP:446，可直接测量 Destination Options 慢路径。
	extensionProfile := ipv6UDPProfile(
		"ext_header_new",
		srcAssigned,
		dstAssigned,
		446,
		false,
		true,
	)
	extensionProfile.varyingPorts = true
	extensionProfile.destinationPortCount = ipv6ThroughputDestinationPorts
	extensionResult := runIPv6ThroughputLoad(
		t,
		topology,
		extensionProfile,
		duration,
		workers,
	)
	logIPv6ThroughputMetric(t, extensionResult, baseline.mpps)

	sixHeaderProfile := ipv6UDPProfile(
		"ext_6_headers_new",
		srcAssigned,
		dstAssigned,
		447,
		false,
		true,
	)
	sixHeaderProfile.extensionLayers = 6
	sixHeaderProfile.varyingPorts = true
	sixHeaderProfile.destinationPortCount = ipv6ThroughputDestinationPorts
	sixHeaderResult := runIPv6ThroughputLoad(
		t,
		topology,
		sixHeaderProfile,
		duration,
		workers,
	)
	logIPv6ThroughputMetric(t, sixHeaderResult, baseline.mpps)

	// ICMPv6 按 Type/Code 匹配且跳过连接表，单独测量其无状态慢/规则路径。
	syncThroughputRules(t, eng, ctx, ifIndex, []model.Rule{
		ipv6ThroughputRule(
			1,
			ifIndex,
			srcAssigned,
			128,
			model.ProtoICMPv6,
			0,
		),
	})
	icmpResult := runIPv6ThroughputLoad(
		t,
		topology,
		ipv6ThroughputProfile{
			name:           "icmpv6_type_code",
			source:         srcAssigned,
			destination:    dstAssigned,
			protocol:       uint8(model.ProtoICMPv6),
			icmpType:       128,
			icmpCode:       0,
			extDestination: false,
		},
		duration,
		workers,
	)
	logIPv6ThroughputMetric(t, icmpResult, baseline.mpps)
}

type ipv6ThroughputNetNS struct {
	origNS netns.NsHandle

	nsSender   netns.NsHandle
	nsFirewall netns.NsHandle
	nsReceiver netns.NsHandle

	nlSender   *netlink.Handle
	nlFirewall *netlink.Handle
	nlReceiver *netlink.Handle

	sender      netlink.Link
	firewallIn  netlink.Link
	firewallOut netlink.Link
	receiver    netlink.Link
}

func setupIPv6ThroughputTopology(t *testing.T) *ipv6ThroughputNetNS {
	t.Helper()

	topology := &ipv6ThroughputNetNS{}
	runtime.LockOSThread()
	origNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatalf("get original netns: %v", err)
	}
	topology.origNS = origNS
	runtime.UnlockOSThread()
	t.Cleanup(topology.close)

	topology.nsSender = newIsolatedNetNS(t, origNS)
	topology.nsFirewall = newIsolatedNetNS(t, origNS)
	topology.nsReceiver = newIsolatedNetNS(t, origNS)

	topology.nlSender = newNetlinkHandleAt(t, topology.nsSender)
	topology.nlFirewall = newNetlinkHandleAt(t, topology.nsFirewall)
	topology.nlReceiver = newNetlinkHandleAt(t, topology.nsReceiver)

	firstPair := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "tx0"},
		PeerName:  "fw-in",
	}
	if err := topology.nlSender.LinkAdd(firstPair); err != nil {
		t.Fatalf("create sender/firewall veth: %v", err)
	}
	firewallIn, err := topology.nlSender.LinkByName("fw-in")
	if err != nil {
		t.Fatalf("find fw-in before move: %v", err)
	}
	if err := topology.nlSender.LinkSetNsFd(
		firewallIn,
		int(topology.nsFirewall),
	); err != nil {
		t.Fatalf("move fw-in: %v", err)
	}

	secondPair := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "fw-out"},
		PeerName:  "rx0",
	}
	if err := topology.nlFirewall.LinkAdd(secondPair); err != nil {
		t.Fatalf("create firewall/receiver veth: %v", err)
	}
	receiverLink, err := topology.nlFirewall.LinkByName("rx0")
	if err != nil {
		t.Fatalf("find rx0 before move: %v", err)
	}
	if err := topology.nlFirewall.LinkSetNsFd(
		receiverLink,
		int(topology.nsReceiver),
	); err != nil {
		t.Fatalf("move rx0: %v", err)
	}

	topology.sender = mustLinkByName(t, topology.nlSender, "tx0")
	topology.firewallIn = mustLinkByName(t, topology.nlFirewall, "fw-in")
	topology.firewallOut = mustLinkByName(t, topology.nlFirewall, "fw-out")
	topology.receiver = mustLinkByName(t, topology.nlReceiver, "rx0")

	setLinkUp(t, topology.nlSender, "lo")
	setLinkUp(t, topology.nlFirewall, "lo")
	setLinkUp(t, topology.nlReceiver, "lo")
	setLinkUp(t, topology.nlSender, "tx0")
	setLinkUp(t, topology.nlFirewall, "fw-in")
	setLinkUp(t, topology.nlFirewall, "fw-out")
	setLinkUp(t, topology.nlReceiver, "rx0")

	addIPv6AddrNoDAD(t, topology.nlSender, "tx0", "2001:db8:100::2/64")
	addIPv6AddrNoDAD(t, topology.nlFirewall, "fw-in", "2001:db8:100::1/64")
	addIPv6AddrNoDAD(t, topology.nlFirewall, "fw-out", "2001:db8:200::1/64")
	addIPv6AddrNoDAD(t, topology.nlReceiver, "rx0", "2001:db8:200::2/64")

	waitCarrier(t, topology.nlSender, "tx0")
	waitCarrier(t, topology.nlFirewall, "fw-in")
	waitCarrier(t, topology.nlFirewall, "fw-out")
	waitCarrier(t, topology.nlReceiver, "rx0")

	if err := runInNS(
		topology.nsFirewall,
		topology.origNS,
		func() error {
			return os.WriteFile(
				"/proc/sys/net/ipv6/conf/all/forwarding",
				[]byte("1\n"),
				0o644,
			)
		},
	); err != nil {
		t.Fatalf("enable IPv6 forwarding in firewall netns: %v", err)
	}

	// 静态邻居避免把 NDP 包混入吞吐统计，也避免首次发包等待邻居解析。
	neighbor := &netlink.Neigh{
		LinkIndex:    topology.firewallOut.Attrs().Index,
		Family:       unix.AF_INET6,
		State:        netlink.NUD_PERMANENT,
		IP:           net.ParseIP("2001:db8:200::2"),
		HardwareAddr: topology.receiver.Attrs().HardwareAddr,
	}
	if err := topology.nlFirewall.NeighAdd(neighbor); err != nil {
		t.Fatalf("add static IPv6 neighbor: %v", err)
	}

	return topology
}

func newIsolatedNetNS(t *testing.T, orig netns.NsHandle) netns.NsHandle {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ns, err := netns.New()
	if err != nil {
		t.Fatalf("create netns: %v", err)
	}
	if err := netns.Set(orig); err != nil {
		_ = ns.Close()
		t.Fatalf("restore original netns: %v", err)
	}
	return ns
}

func newNetlinkHandleAt(t *testing.T, ns netns.NsHandle) *netlink.Handle {
	t.Helper()
	handle, err := netlink.NewHandleAt(ns)
	if err != nil {
		t.Fatalf("create netlink handle: %v", err)
	}
	return handle
}

func mustLinkByName(t *testing.T, handle *netlink.Handle, name string) netlink.Link {
	t.Helper()
	link, err := handle.LinkByName(name)
	if err != nil {
		t.Fatalf("find link %s: %v", name, err)
	}
	return link
}

func setLinkUp(t *testing.T, handle *netlink.Handle, name string) {
	t.Helper()
	link := mustLinkByName(t, handle, name)
	if err := handle.LinkSetUp(link); err != nil {
		t.Fatalf("set %s up: %v", name, err)
	}
}

func (n *ipv6ThroughputNetNS) close() {
	for _, handle := range []*netlink.Handle{
		n.nlReceiver,
		n.nlFirewall,
		n.nlSender,
	} {
		if handle != nil {
			handle.Close()
		}
	}
	for _, ns := range []netns.NsHandle{
		n.nsReceiver,
		n.nsFirewall,
		n.nsSender,
		n.origNS,
	} {
		if ns.IsOpen() {
			_ = ns.Close()
		}
	}
}

func ipv6ThroughputRule(
	id uint64,
	ifIndex uint32,
	peer [16]byte,
	prefixLen uint8,
	protocol model.Protocol,
	dstPort uint16,
) model.Rule {
	rule := model.Rule{
		RuleID:    id,
		Ifindex:   ifIndex,
		ListType:  model.ListWhitelist,
		Direction: model.DirIngress,
		Family:    model.FamilyIPv6,
		PeerIPv6:  peer,
		PrefixLen: prefixLen,
		Protocol:  protocol,
	}
	if protocol.HasPorts() {
		rule.DstPortStart = dstPort
		rule.DstPortEnd = dstPort
	}
	if protocol == model.ProtoICMPv6 {
		rule.HasICMPType = true
		rule.ICMPType = 128
		rule.HasICMPCode = true
		rule.ICMPCode = 0
	}
	return rule
}

func ipv6ThroughputTargetRules(
	ifIndex uint32,
	source [16]byte,
) []model.Rule {
	rules := make([]model.Rule, 0, ipv6ThroughputDestinationPorts)
	for port := 0; port < ipv6ThroughputDestinationPorts; port++ {
		rules = append(rules, ipv6ThroughputRule(
			uint64(port+1),
			ifIndex,
			source,
			128,
			model.ProtoUDP,
			uint16(port),
		))
	}
	return rules
}

func syncThroughputRules(
	t *testing.T,
	eng *engine.Engine,
	ctx context.Context,
	ifIndex uint32,
	rules []model.Rule,
) {
	t.Helper()
	if _, err := eng.SyncRules(ctx, ifIndex, rules); err != nil {
		t.Fatalf("SyncRules(%d rules): %v", len(rules), err)
	}
}

type ipv6ThroughputProfile struct {
	name                 string
	source               [16]byte
	destination          [16]byte
	varyingSource        bool
	protocol             uint8
	dstPort              uint16
	icmpType             uint8
	icmpCode             uint8
	extDestination       bool
	extensionLayers      int
	varyingPorts         bool
	destinationPortCount int
}

func ipv6UDPProfile(
	name string,
	source [16]byte,
	destination [16]byte,
	dstPort uint16,
	varyingSource bool,
	extDestination bool,
) ipv6ThroughputProfile {
	return ipv6ThroughputProfile{
		name:           name,
		source:         source,
		destination:    destination,
		varyingSource:  varyingSource,
		protocol:       uint8(model.ProtoUDP),
		dstPort:        dstPort,
		extDestination: extDestination,
	}
}

type ipv6ThroughputResult struct {
	name      string
	attempted uint64
	delivered uint64
	elapsed   time.Duration
	mpps      float64
	lossPct   float64
}

func runIPv6ThroughputLoad(
	t *testing.T,
	topology *ipv6ThroughputNetNS,
	profile ipv6ThroughputProfile,
	duration time.Duration,
	workers int,
) ipv6ThroughputResult {
	t.Helper()

	template := buildIPv6ThroughputFrame(t, topology, profile)
	startGate := make(chan struct{})
	type workerResult struct {
		attempted uint64
		err       error
	}
	results := make(chan workerResult, workers)
	var ready sync.WaitGroup
	ready.Add(workers)

	for worker := 0; worker < workers; worker++ {
		worker := worker
		go func() {
			var readyOnce sync.Once
			markReady := func() {
				readyOnce.Do(ready.Done)
			}
			var attempted uint64
			err := runInNS(
				topology.nsSender,
				topology.origNS,
				func() error {
					fd, err := openPacketSocket(
						topology.sender.Attrs().Index,
					)
					if err != nil {
						markReady()
						return err
					}
					defer unix.Close(fd)
					markReady()
					<-startGate

					frame := append([]byte(nil), template...)
					udpOffset := 14 + 40
					extensionLayerCount := profile.extensionLayers
					if profile.extDestination && extensionLayerCount == 0 {
						extensionLayerCount = 1
					}
					udpOffset += extensionLayerCount * 8
					deadline := time.Now().Add(duration)
					var sequence uint64
					for {
						for i := 0; i < 128; i++ {
							if profile.varyingSource {
								suffix := uint64(worker+1)<<56 |
									(sequence & 0x00FFFFFFFFFFFFFF)
								binary.BigEndian.PutUint64(
									frame[30:38],
									suffix,
								)
								sequence++
							}
							if profile.varyingPorts {
								ports := uint32(sequence)
								binary.BigEndian.PutUint16(
									frame[udpOffset:udpOffset+2],
									uint16(ports),
								)
								destinationPort := uint16(ports >> 16)
								if profile.destinationPortCount > 0 {
									destinationPort %= uint16(
										profile.destinationPortCount,
									)
								}
								binary.BigEndian.PutUint16(
									frame[udpOffset+2:udpOffset+4],
									destinationPort,
								)
								sequence++
							}
							if err := writePacketFrame(fd, frame); err != nil {
								return err
							}
							attempted++
						}
						if time.Now().After(deadline) {
							return nil
						}
					}
				},
			)
			markReady()
			results <- workerResult{attempted: attempted, err: err}
		}()
	}

	ready.Wait()
	before := interfaceTxPackets(
		t,
		topology.nlFirewall,
		"fw-out",
	)
	start := time.Now()
	close(startGate)

	totalAttempted := uint64(0)
	var firstErr error
	for i := 0; i < workers; i++ {
		result := <-results
		totalAttempted += result.attempted
		if result.err != nil && firstErr == nil {
			firstErr = result.err
		}
	}
	elapsed := time.Since(start)
	if firstErr != nil {
		t.Fatalf("send IPv6 throughput scenario %q: %v", profile.name, firstErr)
	}

	after := waitForStableTxPackets(
		t,
		topology.nlFirewall,
		"fw-out",
	)
	delivered := uint64(0)
	if after > before {
		delivered = after - before
	}
	if totalAttempted == 0 {
		t.Fatalf("IPv6 throughput scenario %q sent no packets", profile.name)
	}
	if delivered == 0 {
		t.Fatalf(
			"IPv6 throughput scenario %q delivered no packets (attempted=%d)",
			profile.name,
			totalAttempted,
		)
	}

	mpps := float64(delivered) / (float64(elapsed) / float64(time.Second)) / 1e6
	lossPct := 0.0
	if delivered < totalAttempted {
		lossPct = 100 * float64(totalAttempted-delivered) /
			float64(totalAttempted)
	}
	return ipv6ThroughputResult{
		name:      profile.name,
		attempted: totalAttempted,
		delivered: delivered,
		elapsed:   elapsed,
		mpps:      mpps,
		lossPct:   lossPct,
	}
}

func buildIPv6ThroughputFrame(
	t *testing.T,
	topology *ipv6ThroughputNetNS,
	profile ipv6ThroughputProfile,
) []byte {
	t.Helper()
	frame := make(
		[]byte,
		0,
		14+40+6*8+32,
	)
	frame = append(frame, topology.firewallIn.Attrs().HardwareAddr...)
	frame = append(frame, topology.sender.Attrs().HardwareAddr...)
	frame = binary.BigEndian.AppendUint16(frame, 0x86DD)

	extensionLayers := profile.extensionLayers
	if profile.extDestination && extensionLayers == 0 {
		extensionLayers = 1
	}
	extension := []byte(nil)
	nextHeader := profile.protocol
	if extensionLayers > 0 {
		extension = profileExtensionHeaders(extensionLayers)
		nextHeader = 60
	}

	l4 := make([]byte, 0, 16)
	switch profile.protocol {
	case uint8(model.ProtoUDP):
		l4 = binary.BigEndian.AppendUint16(l4, 12345)
		l4 = binary.BigEndian.AppendUint16(l4, profile.dstPort)
		l4 = binary.BigEndian.AppendUint16(l4, 8)
		l4 = append(l4, 0, 0)
	case uint8(model.ProtoICMPv6):
		l4 = append(
			l4,
			profile.icmpType,
			profile.icmpCode,
			0,
			0,
			0,
			1,
			0,
			1,
		)
	default:
		t.Fatalf("unsupported throughput protocol %d", profile.protocol)
	}

	ipHeader := make([]byte, 40)
	ipHeader[0] = 0x60
	binary.BigEndian.PutUint16(
		ipHeader[4:6],
		uint16(len(extension)+len(l4)),
	)
	ipHeader[6] = nextHeader
	ipHeader[7] = 64
	copy(ipHeader[8:24], profile.source[:])
	copy(ipHeader[24:40], profile.destination[:])
	frame = append(frame, ipHeader...)
	frame = append(frame, extension...)
	frame = append(frame, l4...)
	return frame
}

func profileExtensionHeaders(layers int) []byte {
	header := make([]byte, 0, layers*8)
	for layer := 0; layer < layers; layer++ {
		next := uint8(model.ProtoUDP)
		if layer+1 < layers {
			next = 60
		}
		header = append(header, next, 0, 0, 0, 0, 0, 0, 0)
	}
	return header
}

func openPacketSocket(ifIndex int) (int, error) {
	var protocolBytes [2]byte
	binary.BigEndian.PutUint16(protocolBytes[:], unix.ETH_P_IPV6)
	protocol := int(binary.NativeEndian.Uint16(protocolBytes[:]))
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, protocol)
	if err != nil {
		return -1, fmt.Errorf("AF_PACKET socket: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{
		Ifindex:  ifIndex,
		Protocol: uint16(protocol),
	}); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("bind AF_PACKET: %w", err)
	}
	return fd, nil
}

func writePacketFrame(fd int, frame []byte) error {
	for {
		written, err := unix.Write(fd, frame)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("write packet frame: %w", err)
		}
		if written != len(frame) {
			return fmt.Errorf("short packet write: %d != %d", written, len(frame))
		}
		return nil
	}
}

func interfaceTxPackets(
	t *testing.T,
	handle *netlink.Handle,
	name string,
) uint64 {
	t.Helper()
	link := mustLinkByName(t, handle, name)
	if link.Attrs().Statistics == nil {
		t.Fatalf("link %s has no statistics", name)
	}
	return link.Attrs().Statistics.TxPackets
}

func waitForStableTxPackets(
	t *testing.T,
	handle *netlink.Handle,
	name string,
) uint64 {
	t.Helper()
	last := interfaceTxPackets(t, handle, name)
	stable := 0
	for i := 0; i < 30; i++ {
		time.Sleep(10 * time.Millisecond)
		current := interfaceTxPackets(t, handle, name)
		if current == last {
			stable++
			if stable >= 2 {
				return current
			}
			continue
		}
		last = current
		stable = 0
	}
	return last
}

func warmupIPv6Forwarding(
	t *testing.T,
	topology *ipv6ThroughputNetNS,
	source [16]byte,
	destination [16]byte,
) {
	t.Helper()
	profile := ipv6UDPProfile(
		"warmup",
		source,
		destination,
		440,
		false,
		false,
	)
	frame := buildIPv6ThroughputFrame(t, topology, profile)
	before := interfaceTxPackets(t, topology.nlFirewall, "fw-out")
	if err := sendRawEthInNS(
		topology.nsSender,
		topology.origNS,
		topology.sender.Attrs().Index,
		frame,
	); err != nil {
		t.Fatalf("send IPv6 forwarding warmup: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		if interfaceTxPackets(t, topology.nlFirewall, "fw-out") > before {
			return
		}
	}
	t.Fatal("IPv6 forwarding warmup did not reach firewall output interface")
}

func logIPv6ThroughputMetric(
	t *testing.T,
	result ipv6ThroughputResult,
	baselineMpps float64,
) {
	t.Helper()
	name := strings.ReplaceAll(result.name, "-", "_")
	t.Logf(
		"PERF_METRIC name=ipv6_throughput_%s value=%.3f unit=Mpps",
		name,
		result.mpps,
	)
	t.Logf(
		"IPV6_THROUGHPUT name=%s attempted=%d delivered=%d "+
			"duration_ms=%.3f loss_pct=%.3f",
		name,
		result.attempted,
		result.delivered,
		float64(result.elapsed)/float64(time.Millisecond),
		result.lossPct,
	)
	if baselineMpps > 0 {
		t.Logf(
			"PERF_METRIC name=ipv6_throughput_%s_ratio value=%.3f unit=percent_of_baseline",
			name,
			100*result.mpps/baselineMpps,
		)
	}
}

func positiveIntEnv(t *testing.T, name string, fallback int) int {
	t.Helper()
	raw, ok := os.LookupEnv(name)
	if !ok || strings.TrimSpace(raw) == "" {
		return fallback
	}
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || value <= 0 {
		t.Fatalf("%s must be a positive integer, got %q", name, raw)
	}
	return value
}
