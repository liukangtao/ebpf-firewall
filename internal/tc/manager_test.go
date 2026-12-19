package tc

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

type fakeBackend struct {
	links         map[int]netlink.Link
	qdiscs        map[int][]netlink.Qdisc
	filters       map[int]map[uint32][]netlink.Filter
	qdiscAdded    int
	failFilter    string
	failFilterDel bool
	failLinkByIdx error
	failLinkList  error
	failQdiscList error
	failQdiscAdd  error
	failFList     error
	filterDels    int
	closedCount   int
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		links:   make(map[int]netlink.Link),
		qdiscs:  make(map[int][]netlink.Qdisc),
		filters: make(map[int]map[uint32][]netlink.Filter),
	}
}

func (f *fakeBackend) addLink(idx int, name string) {
	f.links[idx] = &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: idx, Name: name}}
	if f.filters[idx] == nil {
		f.filters[idx] = make(map[uint32][]netlink.Filter)
	}
}

func (f *fakeBackend) LinkByIndex(index int) (netlink.Link, error) {
	if f.failLinkByIdx != nil {
		return nil, f.failLinkByIdx
	}
	l, ok := f.links[index]
	if !ok {
		return nil, netlink.LinkNotFoundError{}
	}
	return l, nil
}

func (f *fakeBackend) LinkList() ([]netlink.Link, error) {
	if f.failLinkList != nil {
		return nil, f.failLinkList
	}
	out := make([]netlink.Link, 0, len(f.links))
	for _, l := range f.links {
		out = append(out, l)
	}
	return out, nil
}

func (f *fakeBackend) QdiscList(link netlink.Link) ([]netlink.Qdisc, error) {
	if f.failQdiscList != nil {
		return nil, f.failQdiscList
	}
	return append([]netlink.Qdisc(nil), f.qdiscs[link.Attrs().Index]...), nil
}

func (f *fakeBackend) QdiscAdd(qdisc netlink.Qdisc) error {
	if f.failQdiscAdd != nil {
		return f.failQdiscAdd
	}
	idx := qdisc.Attrs().LinkIndex
	for _, q := range f.qdiscs[idx] {
		if q.Type() == qdisc.Type() {
			return unix.EEXIST
		}
	}
	f.qdiscs[idx] = append(f.qdiscs[idx], qdisc)
	f.qdiscAdded++
	return nil
}

func (f *fakeBackend) FilterList(link netlink.Link, parent uint32) ([]netlink.Filter, error) {
	if f.failFList != nil {
		return nil, f.failFList
	}
	idx := link.Attrs().Index
	return append([]netlink.Filter(nil), f.filters[idx][parent]...), nil
}

func (f *fakeBackend) FilterAdd(filter netlink.Filter) error {
	bf, ok := filter.(*netlink.BpfFilter)
	if ok && f.failFilter != "" && bf.Name == f.failFilter {
		return errors.New("injected filter add failure")
	}
	idx := filter.Attrs().LinkIndex
	parent := filter.Attrs().Parent
	for _, existing := range f.filters[idx][parent] {
		if existing.Attrs().Priority == filter.Attrs().Priority && existing.Attrs().Handle == filter.Attrs().Handle {
			return unix.EEXIST
		}
	}
	if f.filters[idx] == nil {
		f.filters[idx] = make(map[uint32][]netlink.Filter)
	}
	f.filters[idx][parent] = append(f.filters[idx][parent], filter)
	return nil
}

func (f *fakeBackend) FilterDel(filter netlink.Filter) error {
	if f.failFilterDel {
		return errors.New("injected filter del failure")
	}
	idx := filter.Attrs().LinkIndex
	parent := filter.Attrs().Parent
	list := f.filters[idx][parent]
	kept := list[:0]
	for _, existing := range list {
		if existing.Attrs().Priority == filter.Attrs().Priority && existing.Attrs().Handle == filter.Attrs().Handle {
			f.filterDels++
			continue
		}
		kept = append(kept, existing)
	}
	f.filters[idx][parent] = kept
	return nil
}

func (f *fakeBackend) Close() error {
	f.closedCount++
	return nil
}

func TestAttachPreservesClsactAndStepsHandle(t *testing.T) {
	fb := newFakeBackend()
	fb.addLink(5, "eth0")

	// 预先存在其他组件的 clsact 队列，并占用 Priority=1 Handle=1。
	fb.qdiscs[5] = []netlink.Qdisc{
		&netlink.Clsact{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: 5, Parent: netlink.HANDLE_CLSACT}},
	}
	thirdParty := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: 5,
			Parent:    netlink.HANDLE_MIN_INGRESS,
			Handle:    netlink.MakeHandle(0, 1),
			Priority:  1,
		},
		Name: "cni_third_party",
	}
	fb.filters[5][netlink.HANDLE_MIN_INGRESS] = []netlink.Filter{thirdParty}

	mgr := newManagerWithBackend(fb, 1)
	if err := mgr.Attach(5, 11, 12); err != nil {
		t.Fatalf("Attach failed: %v", err)
	}

	if fb.qdiscAdded != 0 {
		t.Fatalf("expected existing clsact reuse, got qdiscAdded=%d", fb.qdiscAdded)
	}

	ingList := fb.filters[5][netlink.HANDLE_MIN_INGRESS]
	if len(ingList) != 2 {
		t.Fatalf("expected 2 ingress filters (third party + ours), got %d", len(ingList))
	}
	ours := ingList[1].(*netlink.BpfFilter)
	if ours.Name != IngressFilterName || ours.Handle != netlink.MakeHandle(0, 2) {
		t.Fatalf("unexpected our ingress filter: name=%s handle=%#x", ours.Name, ours.Handle)
	}

	// Detach 仅删除本程序专属 Filter，必须保留第三方 Filter 与 clsact 队列。
	if err := mgr.Detach(5); err != nil {
		t.Fatalf("Detach failed: %v", err)
	}
	if len(fb.qdiscs[5]) != 1 {
		t.Fatalf("expected clsact qdisc preserved, got %d qdiscs", len(fb.qdiscs[5]))
	}
	if len(fb.filters[5][netlink.HANDLE_MIN_INGRESS]) != 1 ||
		fb.filters[5][netlink.HANDLE_MIN_INGRESS][0].(*netlink.BpfFilter).Name != "cni_third_party" {
		t.Fatalf("third-party filter was damaged during Detach: %+v", fb.filters[5][netlink.HANDLE_MIN_INGRESS])
	}
	if len(fb.filters[5][netlink.HANDLE_MIN_EGRESS]) != 0 {
		t.Fatalf("expected egress filter deleted, got %d", len(fb.filters[5][netlink.HANDLE_MIN_EGRESS]))
	}
}

func TestAttachRollbackOnEgressFailure(t *testing.T) {
	fb := newFakeBackend()
	fb.addLink(3, "eth1")
	fb.failFilter = EgressFilterName

	mgr := newManagerWithBackend(fb, 1)
	if err := mgr.Attach(3, 10, 20); err == nil {
		t.Fatal("expected Attach error when egress filter fails")
	}
	if len(fb.filters[3][netlink.HANDLE_MIN_INGRESS]) != 0 {
		t.Fatal("expected ingress filter rolled back when egress attach fails")
	}
}

func TestSweepAllCleansOnlyOwnedFilters(t *testing.T) {
	fb := newFakeBackend()
	fb.addLink(2, "eth0")
	fb.addLink(7, "veth0")

	fb.filters[2][netlink.HANDLE_MIN_INGRESS] = []netlink.Filter{
		&netlink.BpfFilter{FilterAttrs: netlink.FilterAttrs{LinkIndex: 2, Parent: netlink.HANDLE_MIN_INGRESS, Handle: 1, Priority: 1}, Name: IngressFilterName},
		&netlink.BpfFilter{FilterAttrs: netlink.FilterAttrs{LinkIndex: 2, Parent: netlink.HANDLE_MIN_INGRESS, Handle: 2, Priority: 1}, Name: "other_app"},
	}
	fb.filters[7][netlink.HANDLE_MIN_EGRESS] = []netlink.Filter{
		&netlink.BpfFilter{FilterAttrs: netlink.FilterAttrs{LinkIndex: 7, Parent: netlink.HANDLE_MIN_EGRESS, Handle: 1, Priority: 1}, Name: EgressFilterName},
	}

	mgr := newManagerWithBackend(fb, 1)
	cleaned, err := mgr.SweepAll()
	if err != nil {
		t.Fatalf("SweepAll failed: %v", err)
	}
	if cleaned != 2 {
		t.Fatalf("SweepAll cleaned=%d, want 2", cleaned)
	}
	if len(fb.filters[2][netlink.HANDLE_MIN_INGRESS]) != 1 ||
		fb.filters[2][netlink.HANDLE_MIN_INGRESS][0].(*netlink.BpfFilter).Name != "other_app" {
		t.Fatal("SweepAll removed non-owned filter")
	}
	if len(fb.filters[7][netlink.HANDLE_MIN_EGRESS]) != 0 {
		t.Fatal("SweepAll missed residual egress filter")
	}
}

func TestLinkExistsAndMissingDetach(t *testing.T) {
	fb := newFakeBackend()
	fb.addLink(9, "eth2")
	mgr := newManagerWithBackend(fb, 1)

	exists, err := mgr.LinkExists(9)
	if err != nil || !exists {
		t.Fatalf("LinkExists(9) = (%v, %v), want (true, nil)", exists, err)
	}
	exists, err = mgr.LinkExists(99)
	if err != nil || exists {
		t.Fatalf("LinkExists(99) = (%v, %v), want (false, nil)", exists, err)
	}
	if err := mgr.Detach(99); err != nil {
		t.Fatalf("Detach missing link should succeed, got %v", err)
	}
	if err := mgr.Attach(99, 1, 2); !errors.Is(err, ErrLinkNotFound) {
		t.Fatalf("Attach missing link err = %v, want ErrLinkNotFound", err)
	}
}

func TestWatchLinkDeleteRapidCancelSafe(t *testing.T) {
	mgr, err := NewManager(1)
	if err != nil {
		t.Skipf("netlink handle unavailable: %v", err)
	}
	defer mgr.Close()

	for i := 0; i < 5; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		delCh, errCh := mgr.WatchLinkDelete(ctx)
		time.Sleep(5 * time.Millisecond)
		cancel()
		for range delCh {
		}
		for range errCh {
		}
	}
}

func TestManagerEdgeCasesAndErrorPaths(t *testing.T) {
	// nil / normal Close 与 default priority=1。
	var nilMgr *Manager
	if err := nilMgr.Close(); err != nil {
		t.Fatalf("nil Close: %v", err)
	}
	if m, err := NewManagerAt(netns.None(), 0); err != nil {
		t.Fatalf("NewManagerAt(None): %v", err)
	} else {
		if m.priority != 1 {
			t.Fatalf("NewManagerAt default priority = %d, want 1", m.priority)
		}
		_ = m.Close()
	}
	if _, err := NewManagerAt(netns.NsHandle(999999), 0); err == nil {
		t.Fatal("expected NewManagerAt invalid handle error")
	}

	fb := newFakeBackend()
	fb.addLink(5, "eth0")
	mgr := newManagerWithBackend(fb, 0)
	if mgr.priority != 1 {
		t.Fatalf("expected default priority=1, got %d", mgr.priority)
	}

	// LinkExists 参数与错误分支。
	if exists, err := mgr.LinkExists(0); err != nil || exists {
		t.Fatalf("LinkExists(0) = (%v, %v)", exists, err)
	}
	fb.failLinkByIdx = errors.New("netlink io err")
	if _, err := mgr.LinkExists(5); err == nil {
		t.Fatal("expected LinkExists error")
	}
	if err := mgr.Detach(5); err == nil {
		t.Fatal("expected Detach LinkByIndex error")
	}
	if err := mgr.Attach(5, 1, 2); err == nil {
		t.Fatal("expected Attach LinkByIndex error")
	}
	fb.failLinkByIdx = nil

	// Attach 参数校验及各阶段注入错误。
	if err := mgr.Attach(0, 1, 2); err == nil {
		t.Fatal("expected Attach(0) error")
	}
	if err := mgr.Attach(5, -1, 2); err == nil {
		t.Fatal("expected invalid fd error")
	}
	fb.failQdiscList = errors.New("qdisc list err")
	if err := mgr.Attach(5, 1, 2); err == nil {
		t.Fatal("expected QdiscList error")
	}
	fb.failQdiscList = nil

	fb.failQdiscAdd = errors.New("qdisc add err")
	if err := mgr.Attach(5, 1, 2); err == nil {
		t.Fatal("expected QdiscAdd error")
	}
	fb.failQdiscAdd = nil

	fb.failFList = errors.New("filter list err")
	if err := mgr.Attach(5, 1, 2); err == nil {
		t.Fatal("expected FilterList error")
	}
	fb.failFList = nil

	fb.failFilter = IngressFilterName
	if err := mgr.Attach(5, 1, 2); err == nil {
		t.Fatal("expected ingress FilterAdd error")
	}
	fb.failFilter = ""

	// 预置陈旧同名 Filter 后重挂应先清理再干净挂入。
	fb.filters[5][netlink.HANDLE_MIN_INGRESS] = []netlink.Filter{
		&netlink.BpfFilter{FilterAttrs: netlink.FilterAttrs{LinkIndex: 5, Parent: netlink.HANDLE_MIN_INGRESS, Handle: 1, Priority: 1}, Name: IngressFilterName},
	}
	if err := mgr.Attach(5, 10, 11); err != nil {
		t.Fatalf("Attach re-attach failed: %v", err)
	}
	if len(fb.filters[5][netlink.HANDLE_MIN_INGRESS]) != 1 || fb.filterDels == 0 {
		t.Fatalf("expected stale filter replaced cleanly, dels=%d", fb.filterDels)
	}

	// Detach(0) 与 FilterDel 错误传播。
	if err := mgr.Detach(0); err != nil {
		t.Fatalf("Detach(0) error: %v", err)
	}
	fb.failFilterDel = true
	if err := mgr.Detach(5); err == nil {
		t.Fatal("expected Detach FilterDel error")
	}
	if _, err := mgr.SweepAll(); err == nil {
		t.Fatal("expected SweepAll FilterDel error")
	}
	fb.failFilterDel = false

	fb.failLinkList = errors.New("link list err")
	if _, err := mgr.SweepAll(); err == nil {
		t.Fatal("expected SweepAll LinkList error")
	}
	fb.failLinkList = nil

	// isLinkNotFound & allocateFreeHandle。
	if isLinkNotFound(nil) || isLinkNotFound(errors.New("other")) {
		t.Fatal("isLinkNotFound returned true unexpectedly")
	}
	if !isLinkNotFound(netlink.LinkNotFoundError{}) ||
		!isLinkNotFound(&net.OpError{Err: unix.ENODEV}) ||
		!isLinkNotFound(unix.ENOENT) {
		t.Fatal("isLinkNotFound missed expected error")
	}

	fullHandles := make(map[uint32]struct{}, 0xFFFF)
	for minor := uint32(1); minor <= 0xFFFF; minor++ {
		fullHandles[netlink.MakeHandle(0, uint16(minor))] = struct{}{}
	}
	if _, err := allocateFreeHandle(fullHandles); err == nil {
		t.Fatal("expected allocateFreeHandle exhaustion error")
	}

	if err := mgr.Close(); err != nil || fb.closedCount != 1 {
		t.Fatalf("mgr.Close = %v, closedCount=%d", err, fb.closedCount)
	}
}
