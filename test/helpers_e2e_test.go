//go:build e2e || scale

package test

import (
	"encoding/binary"
	"fmt"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

type isolatedNetNS struct {
	origNS netns.NsHandle
	nsA    netns.NsHandle
	nsB    netns.NsHandle
	nlA    *netlink.Handle
	nlB    *netlink.Handle
	linkA  netlink.Link
	linkB  netlink.Link
}

func setupIsolatedVethPair(t *testing.T, cidrA, cidrB string) *isolatedNetNS {
	t.Helper()

	runtime.LockOSThread()
	origNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatalf("get orig netns: %v", err)
	}

	nsA, err := netns.New()
	if err != nil {
		_ = origNS.Close()
		runtime.UnlockOSThread()
		t.Fatalf("create nsA: %v", err)
	}
	_ = netns.Set(origNS)

	nsB, err := netns.New()
	if err != nil {
		_ = nsA.Close()
		_ = origNS.Close()
		runtime.UnlockOSThread()
		t.Fatalf("create nsB: %v", err)
	}
	_ = netns.Set(origNS)
	runtime.UnlockOSThread()

	nlA, err := netlink.NewHandleAt(nsA)
	if err != nil {
		_ = nsB.Close()
		_ = nsA.Close()
		_ = origNS.Close()
		t.Fatalf("NewHandleAt nsA: %v", err)
	}
	nlB, err := netlink.NewHandleAt(nsB)
	if err != nil {
		nlA.Close()
		_ = nsB.Close()
		_ = nsA.Close()
		_ = origNS.Close()
		t.Fatalf("NewHandleAt nsB: %v", err)
	}

	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "veth-a"},
		PeerName:  "veth-b",
	}
	if err := nlA.LinkAdd(veth); err != nil {
		nlB.Close()
		nlA.Close()
		_ = nsB.Close()
		_ = nsA.Close()
		_ = origNS.Close()
		t.Fatalf("LinkAdd veth pair: %v", err)
	}

	linkA, err := nlA.LinkByName("veth-a")
	if err != nil {
		t.Fatalf("LinkByName veth-a: %v", err)
	}
	linkB, err := nlA.LinkByName("veth-b")
	if err != nil {
		t.Fatalf("LinkByName veth-b: %v", err)
	}
	if err := nlA.LinkSetNsFd(linkB, int(nsB)); err != nil {
		t.Fatalf("LinkSetNsFd veth-b: %v", err)
	}

	setupAddr := func(nl *netlink.Handle, name, cidr string) {
		l, err := nl.LinkByName(name)
		if err != nil {
			t.Fatalf("LinkByName %s: %v", name, err)
		}
		if cidr != "" {
			addr, err := netlink.ParseAddr(cidr)
			if err != nil {
				t.Fatalf("ParseAddr %s: %v", cidr, err)
			}
			if err := nl.AddrAdd(l, addr); err != nil {
				t.Fatalf("AddrAdd %s on %s: %v", cidr, name, err)
			}
		}
		if err := nl.LinkSetUp(l); err != nil {
			t.Fatalf("LinkSetUp %s: %v", name, err)
		}
	}

	setupAddr(nlA, "lo", "")
	setupAddr(nlA, "veth-a", cidrA)
	setupAddr(nlB, "lo", "")
	setupAddr(nlB, "veth-b", cidrB)

	linkA, _ = nlA.LinkByName("veth-a")
	linkB, _ = nlB.LinkByName("veth-b")
	waitCarrier(t, nlA, "veth-a")
	waitCarrier(t, nlB, "veth-b")

	pair := &isolatedNetNS{
		origNS: origNS,
		nsA:    nsA,
		nsB:    nsB,
		nlA:    nlA,
		nlB:    nlB,
		linkA:  linkA,
		linkB:  linkB,
	}
	t.Cleanup(pair.close)
	return pair
}

func (p *isolatedNetNS) close() {
	if p.nlA != nil {
		if l, err := p.nlA.LinkByName("veth-a"); err == nil {
			_ = p.nlA.LinkDel(l)
		}
		p.nlA.Close()
	}
	if p.nlB != nil {
		p.nlB.Close()
	}
	_ = p.nsB.Close()
	_ = p.nsA.Close()
	_ = p.origNS.Close()
}

func waitCarrier(t *testing.T, nl *netlink.Handle, name string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		l, err := nl.LinkByName(name)
		if err == nil && (l.Attrs().OperState == netlink.OperUp || l.Attrs().Flags&net.FlagUp != 0) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("link %s did not come up in time", name)
}

func runInNS(ns, orig netns.NsHandle, fn func() error) (err error) {
	runtime.LockOSThread()
	defer func() {
		if restoreErr := netns.Set(orig); err == nil && restoreErr != nil {
			err = fmt.Errorf("restore original netns: %w", restoreErr)
		}
		runtime.UnlockOSThread()
	}()

	if err := netns.Set(ns); err != nil {
		return fmt.Errorf("enter test netns: %w", err)
	}
	return fn()
}

func listenUDPInNS(ns, orig netns.NsHandle, ipStr string, port int) (*net.UDPConn, error) {
	var conn *net.UDPConn
	err := runInNS(ns, orig, func() error {
		var err error
		conn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ipStr), Port: port})
		return err
	})
	return conn, err
}

func sendAndExpectUDP(srcConn, dstConn *net.UDPConn, dstIP string, dstPort int, payload string, expectPass bool) error {
	const negativeResultWindow = 750 * time.Millisecond

	if err := dstConn.SetReadDeadline(time.Now().Add(negativeResultWindow)); err != nil {
		return err
	}
	if _, err := srcConn.WriteToUDP([]byte(payload), &net.UDPAddr{IP: net.ParseIP(dstIP), Port: dstPort}); err != nil {
		return err
	}

	buf := make([]byte, 128)
	n, _, err := dstConn.ReadFromUDP(buf)
	if expectPass {
		if err != nil {
			return fmt.Errorf("expected packet to pass, read error: %w", err)
		}
		if string(buf[:n]) != payload {
			return fmt.Errorf("payload mismatch: got %q, want %q", string(buf[:n]), payload)
		}
		return nil
	}
	if err == nil {
		return fmt.Errorf("expected packet to be dropped, but received %q", string(buf[:n]))
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return nil
	}
	return fmt.Errorf("unexpected error while waiting for drop: %w", err)
}

// sendRawEthInNS 从指定 netns 发出自定义原始以太网帧（用于精准构造 802.1Q VLAN 与 IPv4 分片报文）。
func sendRawEthInNS(ns, orig netns.NsHandle, ifindex int, frame []byte) error {
	return runInNS(ns, orig, func() error {
		var protoBytes [2]byte
		binary.BigEndian.PutUint16(protoBytes[:], unix.ETH_P_ALL)
		proto := int(binary.NativeEndian.Uint16(protoBytes[:]))

		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, proto)
		if err != nil {
			return fmt.Errorf("AF_PACKET socket: %w", err)
		}
		defer unix.Close(fd)

		if err := unix.Bind(fd, &unix.SockaddrLinklayer{
			Ifindex:  ifindex,
			Protocol: uint16(proto),
		}); err != nil {
			return fmt.Errorf("bind AF_PACKET: %w", err)
		}
		_, err = unix.Write(fd, frame)
		return err
	})
}

func buildEthIPv4UDPFrame(srcMAC, dstMAC net.HardwareAddr, vlanID uint16, srcIP, dstIP string, srcPort, dstPort uint16, fragFlags uint16) []byte {
	var buf []byte
	buf = append(buf, dstMAC...)
	buf = append(buf, srcMAC...)

	if vlanID > 0 {
		buf = binary.BigEndian.AppendUint16(buf, 0x8100)
		buf = binary.BigEndian.AppendUint16(buf, vlanID&0x0FFF)
	}
	buf = binary.BigEndian.AppendUint16(buf, 0x0800) // ETH_P_IP

	ipStart := len(buf)
	ipHdr := make([]byte, 20)
	ipHdr[0] = 0x45 // IPv4, IHL=5
	binary.BigEndian.PutUint16(ipHdr[2:4], 20+8+4)
	binary.BigEndian.PutUint16(ipHdr[4:6], 0x1234)
	binary.BigEndian.PutUint16(ipHdr[6:8], fragFlags)
	ipHdr[8] = 64
	ipHdr[9] = 17 // IPPROTO_UDP
	copy(ipHdr[12:16], net.ParseIP(srcIP).To4())
	copy(ipHdr[16:20], net.ParseIP(dstIP).To4())
	binary.BigEndian.PutUint16(ipHdr[10:12], ipChecksum(ipHdr))
	buf = append(buf, ipHdr...)
	_ = ipStart

	udpHdr := make([]byte, 8)
	binary.BigEndian.PutUint16(udpHdr[0:2], srcPort)
	binary.BigEndian.PutUint16(udpHdr[2:4], dstPort)
	binary.BigEndian.PutUint16(udpHdr[4:6], 8+4)
	buf = append(buf, udpHdr...)
	buf = append(buf, []byte("test")...)
	return buf
}

func ipChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}
