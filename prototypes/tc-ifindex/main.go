package main

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -target bpfel -cflags "-O2 -g -Wall -Werror -I/usr/include/x86_64-linux-gnu" -type tc_ifindex_record tcIfindex bpf/tc_ifindex.c

const (
	dirIngress = uint32(0)
	dirEgress  = uint32(1)
	testPort   = 19999
)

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
	if err := setupLink(nlA, "veth-a", "10.200.199.1/24"); err != nil {
		return err
	}
	if err := setupLink(nlB, "lo", ""); err != nil {
		return err
	}
	if err := setupLink(nlB, "veth-b", "10.200.199.2/24"); err != nil {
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

	objs := tcIfindexObjects{}
	if err := loadTcIfindexObjects(&objs, nil); err != nil {
		return fmt.Errorf("load eBPF objects: %w", err)
	}
	defer objs.Close()

	qdisc := &netlink.Clsact{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: linkA.Attrs().Index,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
	}
	if err := nlA.QdiscAdd(qdisc); err != nil {
		return fmt.Errorf("add clsact qdisc on veth-a: %w", err)
	}
	defer func() {
		_ = nlA.QdiscDel(qdisc)
	}()

	ingressFilter := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: linkA.Attrs().Index,
			Parent:    netlink.HANDLE_MIN_INGRESS,
			Handle:    netlink.MakeHandle(0, 1),
			Priority:  1,
			Protocol:  unix.ETH_P_ALL,
		},
		Name:         "demo_tc_ingress",
		DirectAction: true,
		Fd:           objs.TcIngressCheck.FD(),
	}
	if err := nlA.FilterAdd(ingressFilter); err != nil {
		return fmt.Errorf("attach ingress filter: %w", err)
	}
	defer func() {
		_ = nlA.FilterDel(ingressFilter)
	}()

	egressFilter := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: linkA.Attrs().Index,
			Parent:    netlink.HANDLE_MIN_EGRESS,
			Handle:    netlink.MakeHandle(0, 1),
			Priority:  1,
			Protocol:  unix.ETH_P_ALL,
		},
		Name:         "demo_tc_egress",
		DirectAction: true,
		Fd:           objs.TcEgressCheck.FD(),
	}
	if err := nlA.FilterAdd(egressFilter); err != nil {
		return fmt.Errorf("attach egress filter: %w", err)
	}
	defer func() {
		_ = nlA.FilterDel(egressFilter)
	}()

	connA, err := listenUDPInNS(nsA, origNS, net.ParseIP("10.200.199.1"), testPort)
	if err != nil {
		return fmt.Errorf("listen UDP in nsA: %w", err)
	}
	defer connA.Close()

	connB, err := listenUDPInNS(nsB, origNS, net.ParseIP("10.200.199.2"), testPort)
	if err != nil {
		return fmt.Errorf("listen UDP in nsB: %w", err)
	}
	defer connB.Close()

	if err := sendAndRecvUDP(connA, connB, "10.200.199.2", "egress-check"); err != nil {
		return fmt.Errorf("egress packet exchange: %w", err)
	}
	if err := sendAndRecvUDP(connB, connA, "10.200.199.1", "ingress-check"); err != nil {
		return fmt.Errorf("ingress packet exchange: %w", err)
	}

	var ingRec, egrRec tcIfindexTcIfindexRecord
	if err := objs.TcRecords.Lookup(dirIngress, &ingRec); err != nil {
		return fmt.Errorf("lookup ingress record: %w", err)
	}
	if err := objs.TcRecords.Lookup(dirEgress, &egrRec); err != nil {
		return fmt.Errorf("lookup egress record: %w", err)
	}

	expectedIfindex := uint32(linkA.Attrs().Index)
	fmt.Printf("Target NIC veth-a (ns-a) expected ifindex = %d\n", expectedIfindex)
	fmt.Printf("TC Ingress: skb->ifindex=%d, skb->ingress_ifindex=%d, pkt_count=%d, proto=%d\n",
		ingRec.Ifindex, ingRec.IngressIfindex, ingRec.PktCount, ingRec.Protocol)
	fmt.Printf("TC Egress : skb->ifindex=%d, skb->ingress_ifindex=%d, pkt_count=%d, proto=%d\n",
		egrRec.Ifindex, egrRec.IngressIfindex, egrRec.PktCount, egrRec.Protocol)

	if ingRec.PktCount != 1 || ingRec.Ifindex != expectedIfindex {
		return fmt.Errorf("ingress verification failed: got ifindex=%d count=%d, want ifindex=%d count=1",
			ingRec.Ifindex, ingRec.PktCount, expectedIfindex)
	}
	if egrRec.PktCount != 1 || egrRec.Ifindex != expectedIfindex {
		return fmt.Errorf("egress verification failed: got ifindex=%d count=%d, want ifindex=%d count=1",
			egrRec.Ifindex, egrRec.PktCount, expectedIfindex)
	}

	fmt.Println("PASS: Both TC Ingress and TC Egress retrieved exact skb->ifindex.")
	return nil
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

func listenUDPInNS(targetNS, origNS netns.NsHandle, ip net.IP, port int) (*net.UDPConn, error) {
	if err := netns.Set(targetNS); err != nil {
		return nil, err
	}
	defer func() {
		_ = netns.Set(origNS)
	}()

	return net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: port})
}

func sendAndRecvUDP(sender, receiver *net.UDPConn, dstIP, payload string) error {
	dst := &net.UDPAddr{IP: net.ParseIP(dstIP), Port: testPort}
	if _, err := sender.WriteToUDP([]byte(payload), dst); err != nil {
		return fmt.Errorf("write udp: %w", err)
	}
	if err := receiver.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	buf := make([]byte, 128)
	n, _, err := receiver.ReadFromUDP(buf)
	if err != nil {
		return fmt.Errorf("read udp: %w", err)
	}
	if string(buf[:n]) != payload {
		return fmt.Errorf("unexpected payload %q, want %q", string(buf[:n]), payload)
	}
	return nil
}
