package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"time"

	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

const (
	dirIngress = uint8(0)
	dirEgress  = uint8(1)

	modeSetup         = uint8(0)
	modeBlacklistTest = uint8(1)
	modeWhitelistTest = uint8(2)
	modeBlacklist     = uint8(3)
	modeWhitelist     = uint8(4)

	listBlack = uint8(0)
	listWhite = uint8(1)

	reasonBlacklist     = uint8(1)
	reasonWhitelistDrop = uint8(2)

	ctFlagActive  = uint32(0)
	ctFlagClosing = uint32(1)

	protoICMP = uint8(1)
	protoTCP  = uint8(6)
	protoUDP  = uint8(17)

	ruleHeadBits = uint32(80)
)

type blockLogEvent struct {
	TimestampNs uint64
	Ifindex     uint32
	SrcIP       uint32
	DstIP       uint32
	SrcPort     uint16
	DstPort     uint16
	Proto       uint8
	Direction   uint8
	Mode        uint8
	Reason      uint8
	Pad         uint32
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	origNS, err := netns.Get()
	if err != nil {
		return fmt.Errorf("get original netns: %w", err)
	}
	defer origNS.Close()
	defer func() {
		_ = netns.Set(origNS)
	}()

	nsA, err := netns.New()
	if err != nil {
		return fmt.Errorf("create netns A: %w", err)
	}
	defer nsA.Close()
	if err := netns.Set(origNS); err != nil {
		return fmt.Errorf("restore original netns after A: %w", err)
	}

	nsB, err := netns.New()
	if err != nil {
		return fmt.Errorf("create netns B: %w", err)
	}
	defer nsB.Close()
	if err := netns.Set(origNS); err != nil {
		return fmt.Errorf("restore original netns after B: %w", err)
	}

	nlA, err := netlink.NewHandleAt(nsA)
	if err != nil {
		return fmt.Errorf("netlink handle A: %w", err)
	}
	defer nlA.Close()

	nlB, err := netlink.NewHandleAt(nsB)
	if err != nil {
		return fmt.Errorf("netlink handle B: %w", err)
	}
	defer nlB.Close()

	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "veth-a"},
		PeerName:  "veth-b",
	}
	if err := nlA.LinkAdd(veth); err != nil {
		return fmt.Errorf("add veth pair: %w", err)
	}
	defer func() {
		if link, lErr := nlA.LinkByName("veth-a"); lErr == nil {
			_ = nlA.LinkDel(link)
		}
	}()

	linkA, err := nlA.LinkByName("veth-a")
	if err != nil {
		return fmt.Errorf("lookup veth-a: %w", err)
	}
	linkB, err := nlA.LinkByName("veth-b")
	if err != nil {
		return fmt.Errorf("lookup veth-b: %w", err)
	}
	if err := nlA.LinkSetNsFd(linkB, int(nsB)); err != nil {
		return fmt.Errorf("move veth-b to netns B: %w", err)
	}

	if err := setupLink(nlA, "lo", ""); err != nil {
		return err
	}
	if err := setupLink(nlA, "veth-a", "10.200.200.1/24"); err != nil {
		return err
	}
	if err := setupLink(nlB, "lo", ""); err != nil {
		return err
	}
	if err := setupLink(nlB, "veth-b", "10.200.200.2/24"); err != nil {
		return err
	}
	if err := waitLinkRunning(nlA, "veth-a"); err != nil {
		return err
	}
	if err := waitLinkRunning(nlB, "veth-b"); err != nil {
		return err
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("remove memlock rlimit: %w", err)
	}

	objs := firewallProtoObjects{}
	if err := loadFirewallProtoObjects(&objs, nil); err != nil {
		return fmt.Errorf("load eBPF objects (verifier/maps): %w", err)
	}
	defer objs.Close()
	fmt.Println("[PASS] Kernel Verifier accepted 32-round __noinline eBPF programs & all 5 BPF Maps created.")

	ifIdx := uint32(linkA.Attrs().Index)

	qdisc := &netlink.Clsact{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: int(ifIdx),
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
	}
	if err := nlA.QdiscAdd(qdisc); err != nil {
		return fmt.Errorf("add clsact on veth-a: %w", err)
	}
	defer func() {
		_ = nlA.QdiscDel(qdisc)
	}()

	ingFilter := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: int(ifIdx),
			Parent:    netlink.HANDLE_MIN_INGRESS,
			Handle:    netlink.MakeHandle(0, 1),
			Priority:  1,
			Protocol:  unix.ETH_P_ALL,
		},
		Name:         "proto_fw_ingress",
		DirectAction: true,
		Fd:           objs.TcFwIngress.FD(),
	}
	if err := nlA.FilterAdd(ingFilter); err != nil {
		return fmt.Errorf("attach ingress filter: %w", err)
	}
	defer func() {
		_ = nlA.FilterDel(ingFilter)
	}()

	egrFilter := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: int(ifIdx),
			Parent:    netlink.HANDLE_MIN_EGRESS,
			Handle:    netlink.MakeHandle(0, 1),
			Priority:  1,
			Protocol:  unix.ETH_P_ALL,
		},
		Name:         "proto_fw_egress",
		DirectAction: true,
		Fd:           objs.TcFwEgress.FD(),
	}
	if err := nlA.FilterAdd(egrFilter); err != nil {
		return fmt.Errorf("attach egress filter: %w", err)
	}
	defer func() {
		_ = nlA.FilterDel(egrFilter)
	}()

	// 写入地址 ID：addr1 = 10.200.200.0/24, addr2 = 10.200.0.0/16
	addrID1 := uint32(1)
	addrID2 := uint32(2)
	if err := putAddrID(&objs, "10.200.200.0", 24, addrID1); err != nil {
		return err
	}
	if err := putAddrID(&objs, "10.200.0.0", 16, addrID2); err != nil {
		return err
	}

	// 白名单规则：10.200.200.0/24 UDP 目的端口 19000-19003 (前缀 19000/14)
	wlUDPRule := makeRuleKey(ifIdx, addrID1, protoUDP, dirIngress, listWhite, 19000, 14)
	if err := putRule(&objs, wlUDPRule); err != nil {
		return err
	}

	// 黑名单规则：10.200.0.0/16 UDP 目的端口 19002 (精确端口 19002/16)
	blUDPRule := makeRuleKey(ifIdx, addrID2, protoUDP, dirIngress, listBlack, 19002, 16)
	if err := putRule(&objs, blUDPRule); err != nil {
		return err
	}

	// TCP 白名单规则：10.200.200.0/24 TCP 目的端口 19010 (精确端口 19010/16)
	wlTCPRule := makeRuleKey(ifIdx, addrID1, protoTCP, dirIngress, listWhite, 19010, 16)
	if err := putRule(&objs, wlTCPRule); err != nil {
		return err
	}

	// 启用白名单模式，masklen=24 (bit 23) 与 masklen=16 (bit 15)
	maskBmp := uint32((1 << 23) | (1 << 15))
	if err := putNicState(&objs, ifIdx, modeWhitelist, maskBmp); err != nil {
		return err
	}

	// 准备 nsA 与 nsB UDP 监听连接
	connA19001, err := listenUDPInNS(nsA, origNS, net.ParseIP("10.200.200.1"), 19001)
	if err != nil {
		return err
	}
	defer connA19001.Close()

	connA19002, err := listenUDPInNS(nsA, origNS, net.ParseIP("10.200.200.1"), 19002)
	if err != nil {
		return err
	}
	defer connA19002.Close()

	connA19005, err := listenUDPInNS(nsA, origNS, net.ParseIP("10.200.200.1"), 19005)
	if err != nil {
		return err
	}
	defer connA19005.Close()

	connB, err := listenUDPInNS(nsB, origNS, net.ParseIP("10.200.200.2"), 29000)
	if err != nil {
		return err
	}
	defer connB.Close()

	// Case 1: 白名单端口区间放行 + 连接表回程放行（无 Egress 规则）
	if err := sendAndExpectUDP(connB, connA19001, "10.200.200.1", 19001, "hello-wl", true); err != nil {
		return fmt.Errorf("case 1a (whitelist allow): %w", err)
	}
	if err := sendAndExpectUDP(connA19001, connB, "10.200.200.2", 29000, "reply-ct", true); err != nil {
		return fmt.Errorf("case 1b (conntrack return): %w", err)
	}
	if cnt, err := getRuleCount(&objs, wlUDPRule); err != nil || cnt != 1 {
		return fmt.Errorf("case 1 count mismatch: got %d err=%v, want 1", cnt, err)
	}
	fmt.Println("[PASS] Case 1: Whitelist port prefix range allowed & Egress reply passed via conntrack (hit_count=1).")

	// Case 2: 短掩码(/16)黑名单覆盖长掩码(/24)白名单，且不误记白名单计数
	if err := sendAndExpectUDP(connB, connA19002, "10.200.200.1", 19002, "drop-bl", false); err != nil {
		return fmt.Errorf("case 2 (blacklist override): %w", err)
	}
	if blCnt, err := getRuleCount(&objs, blUDPRule); err != nil || blCnt != 1 {
		return fmt.Errorf("case 2 blacklist count mismatch: got %d err=%v, want 1", blCnt, err)
	}
	if wlCnt, err := getRuleCount(&objs, wlUDPRule); err != nil || wlCnt != 1 {
		return fmt.Errorf("case 2 whitelist false count: got %d err=%v, want 1", wlCnt, err)
	}
	fmt.Println("[PASS] Case 2: Short-mask /16 Blacklist overrode /24 Whitelist without false Whitelist count.")

	// Case 3: 白名单模式兜底丢包
	if err := sendAndExpectUDP(connB, connA19005, "10.200.200.1", 19005, "drop-fb", false); err != nil {
		return fmt.Errorf("case 3 (whitelist fallback drop): %w", err)
	}
	fmt.Println("[PASS] Case 3: Whitelist unmatched fallback dropped packet cleanly.")

	// Case 4: 切换黑名单测试模式 + Perf Buffer 捕获阻断日志
	if err := putNicState(&objs, ifIdx, modeBlacklistTest, maskBmp); err != nil {
		return err
	}
	rd, err := perf.NewReader(objs.BlockLogEvents, os.Getpagesize()*16)
	if err != nil {
		return fmt.Errorf("create perf reader: %w", err)
	}
	defer rd.Close()

	if err := sendAndExpectUDP(connB, connA19002, "10.200.200.1", 19002, "test-log-pass", true); err != nil {
		return fmt.Errorf("case 4 (blacklist test mode pass): %w", err)
	}
	ev, err := readBlockEvent(rd)
	if err != nil {
		return fmt.Errorf("case 4 read perf event: %w", err)
	}
	if ev.Reason != reasonBlacklist || ev.Ifindex != ifIdx || ev.Proto != protoUDP || ntohs(ev.DstPort) != 19002 {
		return fmt.Errorf("case 4 unexpected perf event: %+v", ev)
	}
	fmt.Printf("[PASS] Case 4: Blacklist-test allowed packet & emitted Perf event (reason=%d ifindex=%d dport=%d).\n",
		ev.Reason, ev.Ifindex, ntohs(ev.DstPort))

	// Case 5: TCP FIN 触发连接状态切换为 CT_FLAG_CLOSING (10s 短超时)
	if err := putNicState(&objs, ifIdx, modeWhitelist, maskBmp); err != nil {
		return err
	}
	clientPort, err := exerciseTCPClose(nsA, nsB, origNS, "10.200.200.1:19010")
	if err != nil {
		return fmt.Errorf("case 5 TCP exchange: %w", err)
	}
	ctKey := makeCTKey(ifIdx, "10.200.200.2", clientPort, "10.200.200.1", 19010, protoTCP)
	var ctVal firewallProtoConntrackVal
	if err := objs.ConntrackMap.Lookup(ctKey, &ctVal); err != nil {
		return fmt.Errorf("case 5 lookup conntrack after FIN: %w", err)
	}
	if ctVal.Flags != ctFlagClosing {
		return fmt.Errorf("case 5 expected conntrack flags=%d (CLOSING), got %d", ctFlagClosing, ctVal.Flags)
	}
	fmt.Printf("[PASS] Case 5: TCP FIN switched conntrack entry to CT_FLAG_CLOSING (flags=%d).\n", ctVal.Flags)

	fmt.Println("ALL PROTOTYPE CHECKS PASSED.")
	return nil
}

func putNicState(objs *firewallProtoObjects, ifIdx uint32, mode uint8, maskBmp uint32) error {
	val := firewallProtoNicStateVal{
		Mode:       mode,
		MaskBitmap: maskBmp,
	}
	return objs.NicStateMap.Put(ifIdx, val)
}

func putAddrID(objs *firewallProtoObjects, cidrIP string, masklen uint8, addrID uint32) error {
	key := firewallProtoAddrIdKey{
		Ip:      ip4ToNetU32(cidrIP),
		Masklen: masklen,
	}
	return objs.AddrIdMap.Put(key, addrID)
}

func makeRuleKey(ifIdx, addrID uint32, proto, dir, listType uint8, port uint16, portMaskLen uint32) firewallProtoRuleLpmKey {
	return firewallProtoRuleLpmKey{
		Prefixlen: ruleHeadBits + portMaskLen,
		Ifindex:   ifIdx,
		AddrId:    addrID,
		Proto:     proto,
		Meta:      (dir & 1) | ((listType & 1) << 1),
		DstPort:   htons(port),
	}
}

func putRule(objs *firewallProtoObjects, key firewallProtoRuleLpmKey) error {
	return objs.RuleLpmMap.Put(key, firewallProtoRuleLpmVal{HitCount: 0})
}

func getRuleCount(objs *firewallProtoObjects, key firewallProtoRuleLpmKey) (uint64, error) {
	var val firewallProtoRuleLpmVal
	if err := objs.RuleLpmMap.Lookup(key, &val); err != nil {
		return 0, err
	}
	return val.HitCount, nil
}

func makeCTKey(ifIdx uint32, srcIP string, srcPort uint16, dstIP string, dstPort uint16, proto uint8) firewallProtoConntrackKey {
	sHostIP := binary.BigEndian.Uint32(net.ParseIP(srcIP).To4())
	dHostIP := binary.BigEndian.Uint32(net.ParseIP(dstIP).To4())
	sNetIP := ip4ToNetU32(srcIP)
	dNetIP := ip4ToNetU32(dstIP)
	sNetPort := htons(srcPort)
	dNetPort := htons(dstPort)

	if proto == protoICMP {
		sNetPort, dNetPort = 0, 0
		srcPort, dstPort = 0, 0
	}

	k := firewallProtoConntrackKey{
		Ifindex: ifIdx,
		Proto:   proto,
	}
	if sHostIP < dHostIP || (sHostIP == dHostIP && srcPort <= dstPort) {
		k.IpA, k.IpB = sNetIP, dNetIP
		k.PortA, k.PortB = sNetPort, dNetPort
	} else {
		k.IpA, k.IpB = dNetIP, sNetIP
		k.PortA, k.PortB = dNetPort, sNetPort
	}
	return k
}

func readBlockEvent(rd *perf.Reader) (blockLogEvent, error) {
	rd.SetDeadline(time.Now().Add(2 * time.Second))
	rec, err := rd.Read()
	if err != nil {
		return blockLogEvent{}, err
	}
	if len(rec.RawSample) < 32 {
		return blockLogEvent{}, fmt.Errorf("short perf sample: %d bytes", len(rec.RawSample))
	}
	var ev blockLogEvent
	if err := binary.Read(bytes.NewReader(rec.RawSample[:32]), binary.NativeEndian, &ev); err != nil {
		return blockLogEvent{}, err
	}
	return ev, nil
}

func exerciseTCPClose(nsA, nsB, origNS netns.NsHandle, srvAddr string) (uint16, error) {
	if err := netns.Set(nsA); err != nil {
		return 0, err
	}
	ln, err := net.Listen("tcp4", srvAddr)
	_ = netns.Set(origNS)
	if err != nil {
		return 0, err
	}
	defer ln.Close()

	srvDone := make(chan error, 1)
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			srvDone <- aErr
			return
		}
		buf := make([]byte, 16)
		_, _ = conn.Read(buf)
		_ = conn.Close()
		srvDone <- nil
	}()

	if err := netns.Set(nsB); err != nil {
		return 0, err
	}
	c, err := net.DialTimeout("tcp4", srvAddr, 2*time.Second)
	_ = netns.Set(origNS)
	if err != nil {
		return 0, err
	}
	clientPort := uint16(c.LocalAddr().(*net.TCPAddr).Port)
	_, _ = c.Write([]byte("hello"))
	_ = c.Close()

	if err := <-srvDone; err != nil {
		return 0, err
	}
	time.Sleep(50 * time.Millisecond)
	return clientPort, nil
}

func sendAndExpectUDP(sender, receiver *net.UDPConn, dstIP string, dstPort int, payload string, expectReceive bool) error {
	dst := &net.UDPAddr{IP: net.ParseIP(dstIP), Port: dstPort}
	if _, err := sender.WriteToUDP([]byte(payload), dst); err != nil {
		return fmt.Errorf("write udp: %w", err)
	}
	timeout := 1500 * time.Millisecond
	if !expectReceive {
		timeout = 200 * time.Millisecond
	}
	if err := receiver.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	buf := make([]byte, 128)
	n, _, err := receiver.ReadFromUDP(buf)
	if expectReceive {
		if err != nil {
			return fmt.Errorf("expected packet but read failed: %w", err)
		}
		if string(buf[:n]) != payload {
			return fmt.Errorf("payload %q != %q", string(buf[:n]), payload)
		}
		return nil
	}
	if err == nil {
		return fmt.Errorf("expected packet drop, but received %q", string(buf[:n]))
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return nil
	}
	return fmt.Errorf("unexpected read error: %w", err)
}

func listenUDPInNS(targetNS, origNS netns.NsHandle, ip net.IP, port int) (*net.UDPConn, error) {
	if err := netns.Set(targetNS); err != nil {
		return nil, err
	}
	defer func() {
		_ = netns.Set(origNS)
	}()
	return net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: port})
}

func setupLink(nl *netlink.Handle, name, cidr string) error {
	link, err := nl.LinkByName(name)
	if err != nil {
		return fmt.Errorf("lookup link %s: %w", name, err)
	}
	if cidr != "" {
		addr, err := netlink.ParseAddr(cidr)
		if err != nil {
			return fmt.Errorf("parse addr %s: %w", cidr, err)
		}
		if err := nl.AddrAdd(link, addr); err != nil {
			return fmt.Errorf("add addr %s on %s: %w", cidr, name, err)
		}
	}
	if err := nl.LinkSetUp(link); err != nil {
		return fmt.Errorf("set link %s up: %w", name, err)
	}
	return nil
}

func waitLinkRunning(nl *netlink.Handle, name string) error {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		link, err := nl.LinkByName(name)
		if err != nil {
			return fmt.Errorf("poll link %s: %w", name, err)
		}
		if link.Attrs().Flags&net.FlagRunning != 0 || link.Attrs().OperState == netlink.OperUp {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("timeout waiting for link %s to become running", name)
}

func ip4ToNetU32(s string) uint32 {
	return binary.NativeEndian.Uint32(net.ParseIP(s).To4())
}

func htons(v uint16) uint16 {
	return (v >> 8) | (v << 8)
}

func ntohs(v uint16) uint16 {
	return htons(v)
}
