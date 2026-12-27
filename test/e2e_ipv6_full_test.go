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
	"math/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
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

func addIPv6AddrWithDAD(t *testing.T, nl *netlink.Handle, linkName, cidr string) {
	t.Helper()
	l, err := nl.LinkByName(linkName)
	if err != nil {
		t.Fatalf("LinkByName %s: %v", linkName, err)
	}
	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		t.Fatalf("ParseAddr %s: %v", cidr, err)
	}
	if err := nl.AddrAdd(l, addr); err != nil {
		t.Fatalf("AddrAdd %s on %s: %v", cidr, linkName, err)
	}
}

func waitIPv6DADComplete(t *testing.T, nl *netlink.Handle, linkName, ipStr string) {
	t.Helper()
	want := net.ParseIP(ipStr)
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		l, err := nl.LinkByName(linkName)
		if err != nil {
			t.Fatalf("LinkByName %s: %v", linkName, err)
		}
		addrs, err := nl.AddrList(l, netlink.FAMILY_V6)
		if err != nil {
			t.Fatalf("AddrList %s: %v", linkName, err)
		}
		for _, a := range addrs {
			if !a.IP.Equal(want) {
				continue
			}
			if a.Flags&unix.IFA_F_DADFAILED != 0 {
				t.Fatalf("IPv6 DAD failed for %s on %s (flags=%#x)", ipStr, linkName, a.Flags)
			}
			if a.Flags&unix.IFA_F_TENTATIVE == 0 {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for IPv6 DAD completion for %s on %s", ipStr, linkName)
}

func addIPv6AddrNoDADE2E(t *testing.T, nl *netlink.Handle, linkName, cidr string) {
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

func listenUDP6E2E(ns, orig netns.NsHandle, ipStr string, port int) (*net.UDPConn, error) {
	var conn *net.UDPConn
	err := runInNS(ns, orig, func() error {
		var err error
		conn, err = net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP(ipStr), Port: port})
		return err
	})
	return conn, err
}

func sendAndExpectUDP6(srcConn, dstConn *net.UDPConn, dstIP string, dstPort int, payload string, expectPass bool) error {
	const negativeWindow = 750 * time.Millisecond
	if err := dstConn.SetReadDeadline(time.Now().Add(negativeWindow)); err != nil {
		return err
	}
	if _, err := srcConn.WriteToUDP([]byte(payload), &net.UDPAddr{IP: net.ParseIP(dstIP), Port: dstPort}); err != nil {
		return err
	}
	buf := make([]byte, 256)
	n, _, err := dstConn.ReadFromUDP(buf)
	if expectPass {
		if err != nil {
			return fmt.Errorf("expected IPv6 UDP pass, got error: %w", err)
		}
		if string(buf[:n]) != payload {
			return fmt.Errorf("IPv6 UDP payload mismatch: got %q want %q", string(buf[:n]), payload)
		}
		return nil
	}
	if err == nil {
		return fmt.Errorf("expected IPv6 UDP drop, received %q", string(buf[:n]))
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return nil
	}
	return fmt.Errorf("unexpected IPv6 UDP error: %w", err)
}

func buildEthIPv6ICMPFrame(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP string, hopLimit uint8, icmpPayload []byte) []byte {
	var buf bytes.Buffer
	buf.Write(dstMAC)
	buf.Write(srcMAC)
	_ = binary.Write(&buf, binary.BigEndian, uint16(0x86DD))

	var hdr [40]byte
	hdr[0] = 0x60
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(icmpPayload)))
	hdr[6] = uint8(model.ProtoICMPv6)
	hdr[7] = hopLimit
	src16 := net.ParseIP(srcIP).To16()
	dst16 := net.ParseIP(dstIP).To16()
	copy(hdr[8:24], src16)
	copy(hdr[24:40], dst16)
	buf.Write(hdr[:])

	icmpCopy := append([]byte(nil), icmpPayload...)
	if len(icmpCopy) >= 4 {
		icmpCopy[2] = 0
		icmpCopy[3] = 0
		csum := icmpv6Checksum(src16, dst16, icmpCopy)
		binary.BigEndian.PutUint16(icmpCopy[2:4], csum)
	}
	buf.Write(icmpCopy)
	return buf.Bytes()
}

func icmpv6Checksum(src, dst, payload []byte) uint16 {
	var sum uint32
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(src[i : i+2]))
		sum += uint32(binary.BigEndian.Uint16(dst[i : i+2]))
	}
	l := uint32(len(payload))
	sum += l >> 16
	sum += l & 0xFFFF
	sum += uint32(model.ProtoICMPv6)
	for i := 0; i+1 < len(payload); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(payload[i : i+2]))
	}
	if len(payload)%2 == 1 {
		sum += uint32(payload[len(payload)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func openRawICMPv6Socket(t *testing.T, ns, orig netns.NsHandle, bindIP string) int {
	t.Helper()
	var fd int
	if err := runInNS(ns, orig, func() error {
		var err error
		fd, err = unix.Socket(unix.AF_INET6, unix.SOCK_RAW, unix.IPPROTO_ICMPV6)
		if err != nil {
			return err
		}
		var sa unix.SockaddrInet6
		copy(sa.Addr[:], net.ParseIP(bindIP).To16())
		if err := unix.Bind(fd, &sa); err != nil {
			_ = unix.Close(fd)
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("openRawICMPv6Socket(%s): %v", bindIP, err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}

func expectRawICMPv6(t *testing.T, fd int, wantType uint8, marker []byte, timeout time.Duration, expectPass bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	buf := make([]byte, 512)
	for time.Now().Before(deadline) {
		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		tv := unix.NsecToTimeval(rem.Nanoseconds())
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			t.Fatalf("SO_RCVTIMEO: %v", err)
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
				if errors.Is(err, unix.EINTR) {
					continue
				}
				break
			}
			t.Fatalf("raw icmp6 recv: %v", err)
		}
		if n < 8 {
			continue
		}
		if buf[0] == wantType && (len(marker) == 0 || bytes.Contains(buf[:n], marker)) {
			if !expectPass {
				t.Fatalf("expected ICMPv6 type=%d marker=%q to be blocked, but received %d bytes", wantType, marker, n)
			}
			return
		}
	}
	if expectPass {
		t.Fatalf("expected ICMPv6 type=%d marker=%q to pass within %s, but timed out", wantType, marker, timeout)
	}
}

// TestIPv6WhitelistRealVethNDPAndPMTUE2E 在真实 veth + netns 且保留内核 DAD 的白名单环境下，
// 验证未放行 ICMPv6 时业务不可通，以及精确放行 RS/RA/NS/NA/PTB 后 DAD 完成、双向 TCP/UDP
// 通信、邻居解析、PMTU/RS/RA 透传与 Redirect/Echo/低跳数 NDP 阻断均符合预期。
func TestIPv6WhitelistRealVethNDPAndPMTUE2E(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	pair := setupIsolatedVethPair(t, "", "")
	const (
		ipA = "fd00:210:1::1"
		ipB = "fd00:210:1::2"
	)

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

	tcMgr, err := tc.NewManagerAt(pair.nsA, 1)
	if err != nil {
		t.Fatalf("NewManagerAt: %v", err)
	}
	defer tcMgr.Close()

	eng := engine.New(cfg, "e2e-v6-wl", engine.NewBPFMapStore(objs), tcMgr, nil, objs.IngressProg.FD(), objs.EgressProg.FD(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer eng.Close()

	ctx := context.Background()
	ifIdx := uint32(pair.linkA.Attrs().Index)
	if _, err := eng.AttachNic(ctx, ifIdx, model.ModeWhitelist); err != nil {
		t.Fatalf("AttachNic whitelist: %v", err)
	}

	// 1. 不关闭 DAD 添加双端 IPv6 地址，此时白名单未放行任何 ICMPv6。
	addIPv6AddrWithDAD(t, pair.nlA, "veth-a", ipA+"/64")
	addIPv6AddrWithDAD(t, pair.nlB, "veth-b", ipB+"/64")
	waitIPv6DADComplete(t, pair.nlA, "veth-a", ipA)
	waitIPv6DADComplete(t, pair.nlB, "veth-b", ipB)

	// 白名单空规则时，即使放行前的地址已完成 DAD，来自 nsB 的 UDP 也应被阻断。
	// 使用独立端口 19603（后续不加入白名单），避免 Linux 邻居待解析队列在放行 NS/NA 后冲刷出该包干扰 19602 断言。
	udpBlocked, err := listenUDP6E2E(pair.nsA, pair.origNS, ipA, 19603)
	if err != nil {
		t.Fatalf("listenUDP6E2E blocked nsA: %v", err)
	}
	defer udpBlocked.Close()
	udpDst, err := listenUDP6E2E(pair.nsA, pair.origNS, ipA, 19602)
	if err != nil {
		t.Fatalf("listenUDP6E2E nsA: %v", err)
	}
	defer udpDst.Close()
	udpSrc, err := listenUDP6E2E(pair.nsB, pair.origNS, ipB, 0)
	if err != nil {
		t.Fatalf("listenUDP6E2E nsB: %v", err)
	}
	defer udpSrc.Close()
	if err := sendAndExpectUDP6(udpSrc, udpBlocked, ipA, 19603, "blocked-no-icmpv6", false); err != nil {
		t.Fatalf("expected initial whitelist block: %v", err)
	}

	// 2. 精确放行 RS(133)/RA(134)/NS(135)/NA(136)/PTB(2) 及业务 TCP:19601 / UDP:19602，
	// 故意不放行 Redirect(137) 与 Echo(128)。
	var rules []model.Rule
	nextID := uint64(1)
	for _, dir := range []model.Direction{model.DirIngress, model.DirEgress} {
		for _, icmpType := range []uint8{133, 134, 135, 136, 2} {
			rules = append(rules, model.Rule{
				RuleID:      nextID,
				Ifindex:     ifIdx,
				ListType:    model.ListWhitelist,
				Direction:   dir,
				Family:      model.FamilyIPv6,
				PrefixLen:   0,
				Protocol:    model.ProtoICMPv6,
				HasICMPType: true,
				ICMPType:    icmpType,
			})
			nextID++
		}
	}
	peerPrefix := mustIPv6Bytes(t, "fd00:210:1::")
	rules = append(rules,
		model.Rule{
			RuleID:       nextID,
			Ifindex:      ifIdx,
			ListType:     model.ListWhitelist,
			Direction:    model.DirIngress,
			Family:       model.FamilyIPv6,
			PeerIPv6:     peerPrefix,
			PrefixLen:    64,
			Protocol:     model.ProtoTCP,
			DstPortStart: 19601,
			DstPortEnd:   19601,
		},
		model.Rule{
			RuleID:       nextID + 1,
			Ifindex:      ifIdx,
			ListType:     model.ListWhitelist,
			Direction:    model.DirIngress,
			Family:       model.FamilyIPv6,
			PeerIPv6:     peerPrefix,
			PrefixLen:    64,
			Protocol:     model.ProtoUDP,
			DstPortStart: 19602,
			DstPortEnd:   19602,
		},
	)
	if _, err := eng.BatchApplyRules(ctx, ifIdx, rules, nil); err != nil {
		t.Fatalf("BatchApplyRules whitelist NDP/PMTU: %v", err)
	}

	// 3. 验证真实双向 UDP 与 TCP 通信（触发真实内核 NS/NA 邻居解析）。
	if err := sendAndExpectUDP6(udpSrc, udpDst, ipA, 19602, "wl-udp-ok", true); err != nil {
		t.Fatalf("whitelist IPv6 UDP failed: %v", err)
	}
	if _, err := udpDst.WriteToUDP([]byte("wl-udp-reply"), udpSrc.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("reply UDP6: %v", err)
	}
	if err := udpSrc.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set reply deadline: %v", err)
	}
	replyBuf := make([]byte, 64)
	n, _, err := udpSrc.ReadFromUDP(replyBuf)
	if err != nil || string(replyBuf[:n]) != "wl-udp-reply" {
		t.Fatalf("expected reverse UDP6 reply via conntrack6_map, got (%q, %v)", string(replyBuf[:n]), err)
	}

	var ln net.Listener
	if err := runInNS(pair.nsA, pair.origNS, func() error {
		var err error
		ln, err = net.Listen("tcp6", net.JoinHostPort(ipA, "19601"))
		return err
	}); err != nil {
		t.Fatalf("listen tcp6: %v", err)
	}
	defer ln.Close()

	tcpDone := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			tcpDone <- err
			return
		}
		defer conn.Close()
		buf := make([]byte, 32)
		n, err := conn.Read(buf)
		if err != nil {
			tcpDone <- err
			return
		}
		_, err = conn.Write([]byte("echo:" + string(buf[:n])))
		tcpDone <- err
	}()
	if err := runInNS(pair.nsB, pair.origNS, func() error {
		c, err := net.DialTimeout("tcp6", net.JoinHostPort(ipA, "19601"), 3*time.Second)
		if err != nil {
			return err
		}
		defer c.Close()
		if _, err := c.Write([]byte("ping")); err != nil {
			return err
		}
		buf := make([]byte, 32)
		n, err := c.Read(buf)
		if err != nil {
			return err
		}
		if string(buf[:n]) != "echo:ping" {
			return fmt.Errorf("tcp6 echo mismatch: %q", string(buf[:n]))
		}
		return nil
	}); err != nil {
		t.Fatalf("whitelist IPv6 TCP failed: %v", err)
	}
	if err := <-tcpDone; err != nil {
		t.Fatalf("tcp6 server error: %v", err)
	}

	// 4. 校验内核邻居表确实完成了真实 NDP 解析。
	neighs, err := pair.nlB.NeighList(pair.linkB.Attrs().Index, netlink.FAMILY_V6)
	if err != nil {
		t.Fatalf("NeighList nsB: %v", err)
	}
	foundPeerNeigh := false
	wantPeer := net.ParseIP(ipA)
	for _, ng := range neighs {
		if ng.IP.Equal(wantPeer) && ng.State&(netlink.NUD_REACHABLE|netlink.NUD_STALE|netlink.NUD_DELAY|netlink.NUD_PROBE) != 0 {
			foundPeerNeigh = true
			break
		}
	}
	if !foundPeerNeigh {
		t.Fatalf("expected valid IPv6 neighbor entry for %s on veth-b, got %+v", ipA, neighs)
	}

	// 5. 校验 conntrack6_map 有 TCP/UDP 条目但绝无 ICMPv6 条目。
	if ctTCP, err := eng.DebugListConntrack(ifIdx, uint8(model.ProtoTCP), model.FamilyIPv6, 10); err != nil || len(ctTCP) == 0 {
		t.Fatalf("expected IPv6 TCP conntrack6 entry, got (%+v, %v)", ctTCP, err)
	}
	if ctUDP, err := eng.DebugListConntrack(ifIdx, uint8(model.ProtoUDP), model.FamilyIPv6, 10); err != nil || len(ctUDP) == 0 {
		t.Fatalf("expected IPv6 UDP conntrack6 entry, got (%+v, %v)", ctUDP, err)
	}
	if ctICMP6, err := eng.DebugListConntrack(ifIdx, uint8(model.ProtoICMPv6), model.FamilyIPv6, 10); err != nil || len(ctICMP6) != 0 {
		t.Fatalf("expected zero ICMPv6 conntrack6 entries, got (%+v, %v)", ctICMP6, err)
	}

	// 6. 实测 RS(133)/RA(134)/PTB(2) 穿透以及低跳数 NS(135)/Redirect(137)/Echo(128) 阻断。
	rawFD := openRawICMPv6Socket(t, pair.nsA, pair.origNS, ipA)
	linkA, err := pair.nlA.LinkByName("veth-a")
	if err != nil {
		t.Fatalf("LinkByName veth-a: %v", err)
	}
	linkB, err := pair.nlB.LinkByName("veth-b")
	if err != nil {
		t.Fatalf("LinkByName veth-b: %v", err)
	}
	srcMAC := linkB.Attrs().HardwareAddr
	dstMAC := linkA.Attrs().HardwareAddr
	ifIdxB := linkB.Attrs().Index

	makeMarkedICMP := func(typ uint8, tag string, minLen int) ([]byte, []byte) {
		marker := []byte(tag)
		sz := minLen
		if 8+len(marker) > sz {
			sz = 8 + len(marker)
		}
		p := make([]byte, sz)
		p[0] = typ
		copy(p[8:], marker)
		return p, marker
	}

	for _, tc := range []struct {
		name       string
		typ        uint8
		hopLimit   uint8
		minLen     int
		expectPass bool
	}{
		{"ptb_2_hl64_pass", 2, 64, 16, true},
		{"rs_133_hl255_pass", 133, 255, 16, true},
		{"ra_134_hl255_pass", 134, 255, 16, true},
		{"ns_135_hl64_drop", 135, 64, 24, false},
		{"redirect_137_hl255_drop", 137, 255, 40, false},
		{"echo_128_hl64_drop", 128, 64, 16, false},
	} {
		payload, marker := makeMarkedICMP(tc.typ, tc.name, tc.minLen)
		frame := buildEthIPv6ICMPFrame(srcMAC, dstMAC, ipB, ipA, tc.hopLimit, payload)
		if err := sendRawEthInNS(pair.nsB, pair.origNS, ifIdxB, frame); err != nil {
			t.Fatalf("%s sendRawEthInNS: %v", tc.name, err)
		}
		timeout := 450 * time.Millisecond
		if tc.expectPass {
			timeout = 2 * time.Second
		}
		expectRawICMPv6(t, rawFD, tc.typ, marker, timeout, tc.expectPass)
	}

	// 7. 补放行 Echo(128) 后确认真实 ICMPv6 到达且依然不建 conntrack6。
	if _, err := eng.BatchApplyRules(ctx, ifIdx, []model.Rule{
		{
			RuleID:      nextID + 10,
			Ifindex:     ifIdx,
			ListType:    model.ListWhitelist,
			Direction:   model.DirIngress,
			Family:      model.FamilyIPv6,
			PrefixLen:   0,
			Protocol:    model.ProtoICMPv6,
			HasICMPType: true,
			ICMPType:    128,
		},
	}, nil); err != nil {
		t.Fatalf("allow icmpv6 echo 128: %v", err)
	}
	echoPayload, echoMarker := makeMarkedICMP(128, "echo_128_allowed", 16)
	if err := sendRawEthInNS(pair.nsB, pair.origNS, ifIdxB, buildEthIPv6ICMPFrame(srcMAC, dstMAC, ipB, ipA, 64, echoPayload)); err != nil {
		t.Fatalf("send allowed echo: %v", err)
	}
	expectRawICMPv6(t, rawFD, 128, echoMarker, 2*time.Second, true)
	if ctICMP6, err := eng.DebugListConntrack(ifIdx, uint8(model.ProtoICMPv6), model.FamilyIPv6, 10); err != nil || len(ctICMP6) != 0 {
		t.Fatalf("expected still zero ICMPv6 conntrack6 entries, got (%+v, %v)", ctICMP6, err)
	}
}

// TestIPv6DaemonLifecycleAndCLIE2E 验证真实独立 efd 与 efctl 二进制在 IPv6 双栈场景下的
// 全命令链路：规则下发、mapped 地址规范化、ICMPv6 Type/Code、测试模式日志实时订阅、
// 正式拦截、kernel-rules/conntrack --family v6 调试视图、删除与优雅清理。
func TestIPv6DaemonLifecycleAndCLIE2E(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	pair := setupIsolatedVethPair(t, "10.211.2.1/24", "10.211.2.2/24")
	const (
		ipA = "fd00:211:1::1"
		ipB = "fd00:211:1::2"
	)
	addIPv6AddrNoDADE2E(t, pair.nlA, "veth-a", ipA+"/64")
	addIPv6AddrNoDADE2E(t, pair.nlB, "veth-b", ipB+"/64")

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

	runDir, err := os.MkdirTemp("/tmp", "efd-v6-cli-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(runDir)

	sock := filepath.Join(runDir, "daemon.sock")
	lock := filepath.Join(runDir, "daemon.lock")
	logFile := filepath.Join(runDir, "daemon.log")

	var daemonCmd *exec.Cmd
	if err := runInNS(pair.nsA, pair.origNS, func() error {
		daemonCmd = exec.Command(efdBin,
			"--socket", sock,
			"--lock-file", lock,
			"--log-file", logFile,
			"--nic-map-size", "16",
			"--ct-map-size", "1024",
			"--ct6-map-size", "1024",
			"--addr-map-size", "1024",
			"--addr6-map-size", "1024",
			"--rule-map-size", "2048",
			"--shutdown-timeout", "3s",
		)
		return daemonCmd.Start()
	}); err != nil {
		t.Fatalf("start efd: %v", err)
	}
	defer func() {
		if daemonCmd != nil && daemonCmd.Process != nil {
			_ = daemonCmd.Process.Signal(syscall.SIGKILL)
			_, _ = daemonCmd.Process.Wait()
		}
	}()

	runCLI := func(args ...string) (string, int) {
		var out []byte
		var code int
		if err := runInNS(pair.nsA, pair.origNS, func() error {
			c := exec.Command(efctlBin, append([]string{"--socket", sock}, args...)...)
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
			t.Fatalf("runCLI: %v", err)
		}
		return string(out), code
	}

	deadline := time.Now().Add(5 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		if _, code := runCLI("status"); code == 0 {
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		raw, _ := os.ReadFile(logFile)
		t.Fatalf("efd not ready; log:\n%s", raw)
	}

	if out, code := runCLI("nic", "attach", "--nic", "veth-a", "--mode", "blacklist-test"); code != 0 {
		t.Fatalf("nic attach failed (%d): %s", code, out)
	}
	// 下发 IPv6 规则、::ffff: 映射地址（应自动转为 IPv4）与 ICMPv6 精确规则。
	if out, code := runCLI("rule", "set", "--nic", "veth-a", "--id", "101", "--list", "black", "--dir", "ingress", "--cidr", ipB+"/128", "--proto", "udp", "--dport", "19701"); code != 0 {
		t.Fatalf("rule set ipv6 failed (%d): %s", code, out)
	}
	if out, code := runCLI("rule", "set", "--nic", "veth-a", "--id", "102", "--list", "black", "--dir", "ingress", "--cidr", "::ffff:10.211.2.2/128", "--proto", "udp", "--dport", "19703"); code != 0 {
		t.Fatalf("rule set mapped ipv4 failed (%d): %s", code, out)
	}
	if out, code := runCLI("rule", "set", "--nic", "veth-a", "--id", "103", "--list", "white", "--dir", "ingress", "--cidr", "::/0", "--proto", "icmpv6", "--icmp-type", "135", "--icmp-code", "0"); code != 0 {
		t.Fatalf("rule set icmpv6 failed (%d): %s", code, out)
	}
	// 非法组合（--icmp-type 与 --dport 互斥、非 ICMP 协议传 --icmp-type）应返回参数错误退出码 2。
	if _, code := runCLI("rule", "set", "--nic", "veth-a", "--id", "104", "--list", "black", "--dir", "ingress", "--cidr", "::/0", "--proto", "icmpv6", "--icmp-type", "135", "--dport", "53"); code != 2 {
		t.Fatalf("expected exit code 2 for icmpv6 with --icmp-type and --dport, got %d", code)
	}
	if _, code := runCLI("rule", "set", "--nic", "veth-a", "--id", "105", "--list", "black", "--dir", "ingress", "--cidr", "::/0", "--proto", "tcp", "--dport", "443", "--icmp-type", "135"); code != 2 {
		t.Fatalf("expected exit code 2 for tcp with --icmp-type, got %d", code)
	}

	ruleList, code := runCLI("rule", "list", "--nic", "veth-a")
	if code != 0 || !strings.Contains(ruleList, ipB+"/128") || !strings.Contains(ruleList, "10.211.2.2/32") || !strings.Contains(ruleList, "type=135,code=0") {
		t.Fatalf("unexpected rule list (%d):\n%s", code, ruleList)
	}

	// 在 blacklist-test 模式下启动 efctl log watch，验证测试模式不丢包且收到 IPv6 阻断日志。
	watchCtx, cancelWatch := context.WithCancel(context.Background())
	defer cancelWatch()
	var watchBuf bytes.Buffer
	var watchCmd *exec.Cmd
	if err := runInNS(pair.nsA, pair.origNS, func() error {
		watchCmd = exec.CommandContext(watchCtx, efctlBin, "--socket", sock, "log", "watch", "--nic", "veth-a")
		watchCmd.Stdout = &watchBuf
		watchCmd.Stderr = &watchBuf
		return watchCmd.Start()
	}); err != nil {
		t.Fatalf("start log watch: %v", err)
	}
	time.Sleep(250 * time.Millisecond)

	dstBlocked, err := listenUDP6E2E(pair.nsA, pair.origNS, ipA, 19701)
	if err != nil {
		t.Fatalf("listen dstBlocked: %v", err)
	}
	defer dstBlocked.Close()
	dstAllowed, err := listenUDP6E2E(pair.nsA, pair.origNS, ipA, 19702)
	if err != nil {
		t.Fatalf("listen dstAllowed: %v", err)
	}
	defer dstAllowed.Close()
	src, err := listenUDP6E2E(pair.nsB, pair.origNS, ipB, 0)
	if err != nil {
		t.Fatalf("listen src: %v", err)
	}
	defer src.Close()

	if err := sendAndExpectUDP6(src, dstBlocked, ipA, 19701, "test-mode-pass", true); err != nil {
		t.Fatalf("blacklist-test should pass packet: %v", err)
	}
	time.Sleep(300 * time.Millisecond)
	cancelWatch()
	_ = watchCmd.Wait()
	if !strings.Contains(watchBuf.String(), ipB) || !strings.Contains(watchBuf.String(), "19701") {
		t.Fatalf("expected IPv6 block log from efctl log watch, got:\n%s", watchBuf.String())
	}

	// 切到正式 blacklist：19701 被拦截，19702 正常放行并写入 conntrack6_map。
	if out, code := runCLI("nic", "mode", "--nic", "veth-a", "--mode", "blacklist"); code != 0 {
		t.Fatalf("nic mode blacklist failed (%d): %s", code, out)
	}
	if err := sendAndExpectUDP6(src, dstBlocked, ipA, 19701, "formal-drop", false); err != nil {
		t.Fatalf("blacklist should drop 19701: %v", err)
	}
	if err := sendAndExpectUDP6(src, dstAllowed, ipA, 19702, "formal-allow", true); err != nil {
		t.Fatalf("blacklist should allow 19702: %v", err)
	}

	kRules, code := runCLI("debug", "kernel-rules", "--nic", "veth-a", "--limit", "100")
	if code != 0 || !strings.Contains(kRules, ipB+"/128") || !strings.Contains(kRules, "10.211.2.2/32") {
		t.Fatalf("unexpected debug kernel-rules (%d):\n%s", code, kRules)
	}
	ct6Out, code := runCLI("debug", "conntrack", "--nic", "veth-a", "--family", "v6", "--limit", "100")
	if code != 0 || !strings.Contains(ct6Out, ipB) || !strings.Contains(ct6Out, "19702") {
		t.Fatalf("unexpected debug conntrack --family v6 (%d):\n%s", code, ct6Out)
	}

	// 删除 IPv6 拦截规则后恢复放行，随后卸载网卡并优雅停机。
	if out, code := runCLI("rule", "del", "--nic", "veth-a", "--id", "101"); code != 0 {
		t.Fatalf("rule del 101 failed (%d): %s", code, out)
	}
	if err := sendAndExpectUDP6(src, dstBlocked, ipA, 19701, "after-del-pass", true); err != nil {
		t.Fatalf("expected 19701 allowed after rule del: %v", err)
	}
	if out, code := runCLI("nic", "detach", "--nic", "veth-a"); code != 0 {
		t.Fatalf("nic detach failed (%d): %s", code, out)
	}
	if err := daemonCmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM efd: %v", err)
	}
	if err := daemonCmd.Wait(); err != nil {
		t.Fatalf("efd graceful exit failed: %v", err)
	}
	daemonCmd = nil
}

// TestIPv6ExtHeaderRandomizedFuzzE2E 针对内核 parse_ipv6_slow 执行确定性随机扩展头链 Fuzz 回归，
// 独立 Oracle 严格校验 6 层穿透、非首层 HBH、实验头 253/254、分片 44、截断与越界判定。
func TestIPv6ExtHeaderRandomizedFuzzE2E(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}

	cfg := config.DefaultDaemonConfig()
	cfg.NicMapSize = 16
	cfg.CTMapSize = 1024
	cfg.CT6MapSize = 1024
	cfg.AddrMapSize = 1024
	cfg.Addr6MapSize = 1024
	cfg.RuleMapSize = 1024
	cfg.CTGCInterval = 0

	objs, err := bpf.Load(cfg.ToBPFOptions())
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	defer objs.Close()

	perfSrc, err := engine.NewBPFPerfSource(objs, 128*1024)
	if err != nil {
		t.Fatalf("NewBPFPerfSource: %v", err)
	}
	eng := engine.New(cfg, "e2e-v6-ext-fuzz", engine.NewBPFMapStore(objs), noopTC{}, perfSrc, objs.IngressProg.FD(), objs.EgressProg.FD(), nil)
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

	isSkipExt := func(nh uint8) bool {
		switch nh {
		case 0, 43, 51, 60, 135, 139, 140:
			return true
		default:
			return false
		}
	}
	isExpExt := func(nh uint8) bool { return nh == 253 || nh == 254 }
	hasPorts := func(p uint8) bool { return p == 6 || p == 17 || p == 132 || p == 33 || p == 136 }
	minL4Len := func(p uint8) int {
		switch p {
		case 6:
			return 20
		case 17, 136:
			return 8
		case 132, 33:
			return 12
		case 58:
			return 8
		default:
			return 0
		}
	}

	type oracleResult struct {
		reason model.BlockReason
		proto  model.Protocol
	}
	oracle := func(pkt []byte) oracleResult {
		// pkt 恒为无 VLAN 以太网头(14B) + 固定 IPv6 头(40B) + ext/L4
		if len(pkt) < 54 {
			return oracleResult{reason: model.ReasonMalformed, proto: 0}
		}
		payloadLen := int(binary.BigEndian.Uint16(pkt[14+4 : 14+6]))
		nh := pkt[14+6]
		hopLimit := pkt[14+7]
		off := 54
		consumed := 0
		for i := 0; i < 6; i++ {
			if nh == 0 && i > 0 {
				return oracleResult{reason: model.ReasonMalformed, proto: 0}
			}
			if nh == 44 {
				return oracleResult{reason: model.ReasonFragment, proto: 44}
			}
			if isExpExt(nh) {
				return oracleResult{reason: model.ReasonMalformed, proto: 0}
			}
			if !isSkipExt(nh) {
				break
			}
			if off+2 > len(pkt) {
				return oracleResult{reason: model.ReasonMalformed, proto: 0}
			}
			extNext := pkt[off]
			hdrLen := int(pkt[off+1])
			extLen := (hdrLen + 1) * 8
			if nh == 51 {
				extLen = (hdrLen + 2) * 4
			}
			if off+extLen > len(pkt) {
				return oracleResult{reason: model.ReasonMalformed, proto: 0}
			}
			if payloadLen != 0 && consumed+extLen > payloadLen {
				return oracleResult{reason: model.ReasonMalformed, proto: 0}
			}
			nh = extNext
			off += extLen
			consumed += extLen
		}
		if nh == 44 {
			return oracleResult{reason: model.ReasonFragment, proto: 44}
		}
		if isExpExt(nh) || isSkipExt(nh) {
			return oracleResult{reason: model.ReasonMalformed, proto: 0}
		}
		if hasPorts(nh) || nh == 58 {
			need := minL4Len(nh)
			if off+need > len(pkt) {
				return oracleResult{reason: model.ReasonMalformed, proto: model.Protocol(nh)}
			}
			if payloadLen != 0 && consumed+need > payloadLen {
				return oracleResult{reason: model.ReasonMalformed, proto: model.Protocol(nh)}
			}
		}
		if nh == 58 {
			typ := pkt[off]
			if typ >= 133 && typ <= 137 && hopLimit != 255 {
				return oracleResult{reason: model.ReasonMalformed, proto: model.ProtoICMPv6}
			}
		}
		return oracleResult{}
	}

	rng := rand.New(rand.NewSource(20261227))
	extChoices := []uint8{0, 43, 51, 60, 135, 139, 140, 44, 253, 254}
	upperChoices := []uint8{6, 17, 58, 50, 59, 200}
	src := mustIPv6Bytes(t, "2001:db8:f00::1")
	dst := mustIPv6Bytes(t, "fd00::1")

	const iterations = 400
	checkedEvents := 0
	for iter := 0; iter < iterations; iter++ {
		layers := rng.Intn(9) // 0 ~ 8 层
		upper := upperChoices[rng.Intn(len(upperChoices))]
		var chain []uint8
		for l := 0; l < layers; l++ {
			if rng.Intn(10) < 7 {
				// 70% 选可穿透头，提高走到深层与边界的概率
				skip := []uint8{0, 43, 51, 60, 135, 139, 140}
				chain = append(chain, skip[rng.Intn(len(skip))])
			} else {
				chain = append(chain, extChoices[rng.Intn(len(extChoices))])
			}
		}

		firstNH := upper
		if len(chain) > 0 {
			firstNH = chain[0]
		}
		var extBuf bytes.Buffer
		for idx, typ := range chain {
			next := upper
			if idx+1 < len(chain) {
				next = chain[idx+1]
			}
			var hdrLen uint8
			var size int
			if typ == 51 {
				hdrLen = uint8(1 + rng.Intn(2)) // 12B or 16B
				size = (int(hdrLen) + 2) * 4
			} else {
				hdrLen = uint8(rng.Intn(2)) // 8B or 16B
				size = (int(hdrLen) + 1) * 8
			}
			h := make([]byte, size)
			h[0] = next
			h[1] = hdrLen
			extBuf.Write(h)
		}

		var l4 []byte
		hopLimit := uint8(64)
		switch upper {
		case 6:
			l4 = makeTCPHdr(uint16(1000+iter), 443, 0x02)
		case 17:
			l4 = makeUDPHdr(uint16(1000+iter), 53)
		case 58:
			types := []uint8{2, 128, 133, 135, 136, 137}
			typ := types[rng.Intn(len(types))]
			if rng.Intn(2) == 0 {
				hopLimit = 255
			}
			l4 = makeICMPv6Hdr(typ, 0, 16)
		case 59:
			l4 = nil
		default:
			l4 = make([]byte, 8)
		}

		pkt := buildEthIPv6PktWithHopLimit(nil, firstNH, hopLimit, src, dst, extBuf.Bytes(), l4)
		// 20% 概率人为制造包尾截断或 payload_len 变短
		switch rng.Intn(10) {
		case 0:
			cut := 1 + rng.Intn(len(pkt)-54+1)
			if len(pkt)-cut >= 54 {
				pkt = pkt[:len(pkt)-cut]
			}
		case 1:
			curLen := int(binary.BigEndian.Uint16(pkt[18:20]))
			if curLen > 4 {
				binary.BigEndian.PutUint16(pkt[18:20], uint16(rng.Intn(curLen-1)+1))
			}
		}

		want := oracle(pkt)
		if got := runTCProg(t, objs.IngressProg, pkt, e2eIfindex); got != e2eTCActOK {
			t.Fatalf("iter=%d: blacklist-test must return TC_ACT_OK, got %d (chain=%v upper=%d len=%d)",
				iter, got, chain, upper, len(pkt))
		}
		if want.reason != 0 {
			ev := waitIPv6Log(t, subCh)
			if ev.Family != model.FamilyIPv6 || ev.Reason != want.reason || ev.Protocol != want.proto {
				t.Fatalf("iter=%d: got event {fam=%v reason=%v proto=%d}, want {fam=IPv6 reason=%v proto=%d} (chain=%v upper=%d hop=%d len=%d payloadLen=%d)",
					iter, ev.Family, ev.Reason, ev.Protocol, want.reason, want.proto, chain, upper, hopLimit, len(pkt), binary.BigEndian.Uint16(pkt[18:20]))
			}
			checkedEvents++
		}
	}

	// 确认测试末尾没有多余的意外阻断事件。
	select {
	case extra := <-subCh:
		t.Fatalf("unexpected extra block log event after fuzz run: %+v", extra)
	case <-time.After(150 * time.Millisecond):
	}
	t.Logf("IPv6 ext header fuzz passed: iterations=%d verified_events=%d", iterations, checkedEvents)
}
