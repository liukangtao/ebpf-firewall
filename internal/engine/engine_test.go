package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"ebpf-firewall/internal/bpf"
	"ebpf-firewall/internal/config"
	"ebpf-firewall/internal/model"
)

type fakeMapStore struct {
	mu         sync.Mutex
	nicStates  map[uint32]bpf.NicStateVal
	addrIDs    map[bpf.AddrIdKey]uint32
	addr6IDs   map[bpf.Addr6IdKey]uint32
	rules      map[bpf.RuleLpmKey]bpf.RuleLpmVal
	conntrack  map[bpf.ConntrackKey]bpf.ConntrackVal
	conntrack6 map[bpf.Conntrack6Key]bpf.ConntrackVal

	failPutAddrAt  int
	putAddrCalls   int
	failPutAddr6At int
	putAddr6Calls  int
	failPutRuleAt  int
	putRuleCalls   int
	failPutNicAt   int
	putNicCalls    int
	failDelRuleAt  int
	delRuleCalls   int
	failDelAddrAt  int
	delAddrCalls   int
	failIterNic    error
	failIterAddr   error
	failIterAddr6  error
	failIterRules  error
	failIterCT     error
	failIterCT6    error
	countCTCalls   int
}

func newFakeMapStore() *fakeMapStore {
	return &fakeMapStore{
		nicStates:  make(map[uint32]bpf.NicStateVal),
		addrIDs:    make(map[bpf.AddrIdKey]uint32),
		addr6IDs:   make(map[bpf.Addr6IdKey]uint32),
		rules:      make(map[bpf.RuleLpmKey]bpf.RuleLpmVal),
		conntrack:  make(map[bpf.ConntrackKey]bpf.ConntrackVal),
		conntrack6: make(map[bpf.Conntrack6Key]bpf.ConntrackVal),
	}
}

func (f *fakeMapStore) PutNicState(ifindex uint32, val bpf.NicStateVal) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.putNicCalls++
	if f.failPutNicAt > 0 && f.putNicCalls == f.failPutNicAt {
		return errors.New("injected PutNicState failure")
	}
	f.nicStates[ifindex] = val
	return nil
}

func (f *fakeMapStore) DelNicState(ifindex uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.nicStates, ifindex)
	return nil
}

func (f *fakeMapStore) IterNicStates(fn func(uint32, bpf.NicStateVal) bool) error {
	f.mu.Lock()
	if f.failIterNic != nil {
		err := f.failIterNic
		f.mu.Unlock()
		return err
	}
	cp := make(map[uint32]bpf.NicStateVal, len(f.nicStates))
	for k, v := range f.nicStates {
		cp[k] = v
	}
	f.mu.Unlock()
	for k, v := range cp {
		if !fn(k, v) {
			break
		}
	}
	return nil
}

func (f *fakeMapStore) PutAddrID(key bpf.AddrIdKey, addrID uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.putAddrCalls++
	if f.failPutAddrAt > 0 && f.putAddrCalls == f.failPutAddrAt {
		return errors.New("injected PutAddrID failure")
	}
	f.addrIDs[key] = addrID
	return nil
}

func (f *fakeMapStore) DelAddrID(key bpf.AddrIdKey) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.delAddrCalls++
	if f.failDelAddrAt > 0 && f.delAddrCalls == f.failDelAddrAt {
		return errors.New("injected DelAddrID failure")
	}
	delete(f.addrIDs, key)
	return nil
}

func (f *fakeMapStore) IterAddrIDs(fn func(bpf.AddrIdKey, uint32) bool) error {
	f.mu.Lock()
	if f.failIterAddr != nil {
		err := f.failIterAddr
		f.mu.Unlock()
		return err
	}
	cp := make(map[bpf.AddrIdKey]uint32, len(f.addrIDs))
	for k, v := range f.addrIDs {
		cp[k] = v
	}
	f.mu.Unlock()
	for k, v := range cp {
		if !fn(k, v) {
			break
		}
	}
	return nil
}

func (f *fakeMapStore) PutAddr6ID(key bpf.Addr6IdKey, addrID uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.putAddr6Calls++
	if f.failPutAddr6At > 0 && f.putAddr6Calls == f.failPutAddr6At {
		return errors.New("injected PutAddr6ID failure")
	}
	f.addr6IDs[key] = addrID
	return nil
}

func (f *fakeMapStore) DelAddr6ID(key bpf.Addr6IdKey) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.addr6IDs, key)
	return nil
}

func (f *fakeMapStore) IterAddr6IDs(fn func(bpf.Addr6IdKey, uint32) bool) error {
	f.mu.Lock()
	if f.failIterAddr6 != nil {
		err := f.failIterAddr6
		f.mu.Unlock()
		return err
	}
	cp := make(map[bpf.Addr6IdKey]uint32, len(f.addr6IDs))
	for k, v := range f.addr6IDs {
		cp[k] = v
	}
	f.mu.Unlock()
	for k, v := range cp {
		if !fn(k, v) {
			break
		}
	}
	return nil
}

func (f *fakeMapStore) PutRule(key bpf.RuleLpmKey, val bpf.RuleLpmVal) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.putRuleCalls++
	if f.failPutRuleAt > 0 && f.putRuleCalls == f.failPutRuleAt {
		return errors.New("injected PutRule failure")
	}
	f.rules[key] = val
	return nil
}

func (f *fakeMapStore) DelRule(key bpf.RuleLpmKey) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.delRuleCalls++
	if f.failDelRuleAt > 0 && f.delRuleCalls == f.failDelRuleAt {
		return errors.New("injected DelRule failure")
	}
	delete(f.rules, key)
	return nil
}

func (f *fakeMapStore) LookupRule(key bpf.RuleLpmKey) (bpf.RuleLpmVal, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	val, ok := f.rules[key]
	return val, ok, nil
}

func (f *fakeMapStore) IterRules(fn func(bpf.RuleLpmKey, bpf.RuleLpmVal) bool) error {
	f.mu.Lock()
	if f.failIterRules != nil {
		err := f.failIterRules
		f.mu.Unlock()
		return err
	}
	cp := make(map[bpf.RuleLpmKey]bpf.RuleLpmVal, len(f.rules))
	for k, v := range f.rules {
		cp[k] = v
	}
	f.mu.Unlock()
	for k, v := range cp {
		if !fn(k, v) {
			break
		}
	}
	return nil
}

func (f *fakeMapStore) IterConntrack(fn func(bpf.ConntrackKey, bpf.ConntrackVal) bool) error {
	f.mu.Lock()
	if f.failIterCT != nil {
		err := f.failIterCT
		f.mu.Unlock()
		return err
	}
	cp := make(map[bpf.ConntrackKey]bpf.ConntrackVal, len(f.conntrack))
	for k, v := range f.conntrack {
		cp[k] = v
	}
	f.mu.Unlock()
	for k, v := range cp {
		if !fn(k, v) {
			break
		}
	}
	return nil
}

func (f *fakeMapStore) DelConntrack(key bpf.ConntrackKey) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.conntrack, key)
	return nil
}

func (f *fakeMapStore) CountConntrack() (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.countCTCalls++
	return uint64(len(f.conntrack)), nil
}

func (f *fakeMapStore) IterConntrack6(fn func(bpf.Conntrack6Key, bpf.ConntrackVal) bool) error {
	f.mu.Lock()
	if f.failIterCT6 != nil {
		err := f.failIterCT6
		f.mu.Unlock()
		return err
	}
	cp := make(map[bpf.Conntrack6Key]bpf.ConntrackVal, len(f.conntrack6))
	for k, v := range f.conntrack6 {
		cp[k] = v
	}
	f.mu.Unlock()
	for k, v := range cp {
		if !fn(k, v) {
			break
		}
	}
	return nil
}

func (f *fakeMapStore) DelConntrack6(key bpf.Conntrack6Key) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.conntrack6, key)
	return nil
}

func (f *fakeMapStore) CountConntrack6() (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return uint64(len(f.conntrack6)), nil
}

type fakeTC struct {
	mu            sync.Mutex
	attached      map[uint32]bool
	failAttach    bool
	failDetach    bool
	lastIngressFD int
	lastEgressFD  int
	delCh         chan uint32
	errCh         chan error
}

func newFakeTC() *fakeTC {
	return &fakeTC{
		attached: make(map[uint32]bool),
		delCh:    make(chan uint32, 8),
		errCh:    make(chan error, 4),
	}
}

func (t *fakeTC) Attach(ifindex uint32, ingressFD, egressFD int) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.failAttach {
		return errors.New("injected tc attach failure")
	}
	t.attached[ifindex] = true
	t.lastIngressFD = ingressFD
	t.lastEgressFD = egressFD
	return nil
}

func (t *fakeTC) Detach(ifindex uint32) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.failDetach {
		return errors.New("injected tc detach failure")
	}
	delete(t.attached, ifindex)
	return nil
}

func (t *fakeTC) LinkExists(ifindex uint32) (bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.attached[ifindex], nil
}

func (t *fakeTC) WatchLinkDelete(ctx context.Context) (<-chan uint32, <-chan error) {
	go func() {
		<-ctx.Done()
	}()
	return t.delCh, t.errCh
}

func newTestEngine(cfgOverrides ...func(*config.DaemonConfig)) (*Engine, *fakeMapStore, *fakeTC) {
	cfg := config.DefaultDaemonConfig()
	for _, fn := range cfgOverrides {
		fn(&cfg)
	}
	maps := newFakeMapStore()
	tcMgr := newFakeTC()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng := New(cfg, "test", maps, tcMgr, nil, 10, 11, logger)
	return eng, maps, tcMgr
}

func TestSetupModeHoldsRulesAndTransitionsCleanly(t *testing.T) {
	eng, maps, _ := newTestEngine()
	ctx := context.Background()

	// 1. 默认挂载为建设模式，下发含 0.0.0.0/0 与端口范围的规则仅存内存、不写内核 Map。
	nic, err := eng.AttachNic(ctx, 2, 0)
	if err != nil || nic.Mode != model.ModeSetup {
		t.Fatalf("AttachNic = (%+v, %v)", nic, err)
	}

	res, err := eng.BatchApplyRules(ctx, 2, []model.Rule{
		{
			RuleID:       100,
			Ifindex:      2,
			ListType:     model.ListBlacklist,
			Direction:    model.DirIngress,
			PeerIP:       0x00000000,
			PrefixLen:    0, // 切出后应拆为 0.0.0.0/1 + 128.0.0.0/1
			Protocol:     model.ProtoUDP,
			DstPortStart: 19000,
			DstPortEnd:   19003, // 19000/14
		},
	}, nil)
	if err != nil {
		t.Fatalf("BatchApplyRules in setup failed: %v", err)
	}
	if res.Nic.BlacklistCount != 1 || len(maps.rules) != 0 || len(maps.addrIDs) != 0 {
		t.Fatalf("setup mode wrote kernel maps unexpectedly: rules=%d addrs=%d", len(maps.rules), len(maps.addrIDs))
	}

	raw, err := eng.ListRules(2, 0, 0)
	if err != nil || len(raw) != 1 || raw[0].RuleID != 100 {
		t.Fatalf("ListRules in setup = (%+v, %v)", raw, err)
	}

	dbg, err := eng.DebugListKernelRules(2)
	if err != nil || len(dbg.Entries) != 0 || len(dbg.NicStates) != 1 || dbg.NicStates[0].MaskBitmap != 0 {
		t.Fatalf("DebugListKernelRules in setup = %+v, err=%v", dbg, err)
	}

	// 2. 从建设模式切出到黑名单模式：自动预编译下发 2 条规则与 2 个 AddrID。
	nic, err = eng.SetNicMode(ctx, 2, model.ModeBlacklist)
	if err != nil || nic.Mode != model.ModeBlacklist {
		t.Fatalf("SetNicMode(blacklist) = (%+v, %v)", nic, err)
	}
	if len(maps.addrIDs) != 2 || len(maps.rules) != 2 {
		t.Fatalf("expected 2 addrIDs and 2 rules in kernel, got (%d, %d)", len(maps.addrIDs), len(maps.rules))
	}
	if maps.nicStates[2].MaskBitmap != 1 {
		t.Fatalf("expected bit 0 (/1) set in mask_bitmap, got %#x", maps.nicStates[2].MaskBitmap)
	}

	dbg, err = eng.DebugListKernelRules(2)
	if err != nil || len(dbg.Entries) != 2 {
		t.Fatalf("DebugListKernelRules after compile = %+v, err=%v", dbg, err)
	}

	// 3. 切回建设模式：仅清空内核 Map 条目，守护进程内存原始规则继续保留。
	nic, err = eng.SetNicMode(ctx, 2, model.ModeSetup)
	if err != nil || nic.Mode != model.ModeSetup || nic.BlacklistCount != 1 {
		t.Fatalf("SetNicMode(setup) = (%+v, %v)", nic, err)
	}
	if len(maps.rules) != 0 || len(maps.addrIDs) != 0 || maps.nicStates[2].MaskBitmap != 0 {
		t.Fatalf("expected kernel maps cleared on setup return, got rules=%d addrs=%d bmp=%#x",
			len(maps.rules), len(maps.addrIDs), maps.nicStates[2].MaskBitmap)
	}
	raw, err = eng.ListRules(2, 0, 0)
	if err != nil || len(raw) != 1 {
		t.Fatalf("raw rules should remain in memory after switching back to setup: %+v", raw)
	}
}

func TestUpsertOverlapRefCountAndCrossNicSharing(t *testing.T) {
	eng, maps, _ := newTestEngine()
	ctx := context.Background()

	if _, err := eng.AttachNic(ctx, 2, model.ModeWhitelist); err != nil {
		t.Fatalf("AttachNic 2: %v", err)
	}
	if _, err := eng.AttachNic(ctx, 3, model.ModeBlacklist); err != nil {
		t.Fatalf("AttachNic 3: %v", err)
	}

	// eth(2) 与 eth(3) 共享同一个网段 10.200.200.0/24；eth(2) 上配两条端口完全重叠的规则。
	_, err := eng.BatchApplyRules(ctx, 2, []model.Rule{
		{RuleID: 1, Ifindex: 2, ListType: model.ListWhitelist, Direction: model.DirIngress, PeerIP: 0x0AC8C800, PrefixLen: 24, Protocol: model.ProtoTCP, DstPortStart: 80, DstPortEnd: 80},
		{RuleID: 2, Ifindex: 2, ListType: model.ListWhitelist, Direction: model.DirIngress, PeerIP: 0x0AC8C800, PrefixLen: 24, Protocol: model.ProtoTCP, DstPortStart: 80, DstPortEnd: 80},
	}, nil)
	if err != nil {
		t.Fatalf("BatchApplyRules nic 2: %v", err)
	}
	_, err = eng.BatchApplyRules(ctx, 3, []model.Rule{
		{RuleID: 1, Ifindex: 3, ListType: model.ListBlacklist, Direction: model.DirIngress, PeerIP: 0x0AC8C800, PrefixLen: 24, Protocol: model.ProtoUDP, DstPortStart: 53, DstPortEnd: 53},
	}, nil)
	if err != nil {
		t.Fatalf("BatchApplyRules nic 3: %v", err)
	}

	// 全局共用 1 个 AddrID，2 条内核 rule_lpm_map（ifindex 2 一条去重，ifindex 3 一条）。
	if len(maps.addrIDs) != 1 || len(maps.rules) != 2 {
		t.Fatalf("expected 1 shared addrID and 2 kernel rules, got addrs=%d rules=%d", len(maps.addrIDs), len(maps.rules))
	}

	// 删除 ifindex=2 上的 Rule 1：由于 Rule 2 重叠，内核规则仍保留。
	if _, err := eng.BatchApplyRules(ctx, 2, nil, []uint64{1}); err != nil {
		t.Fatalf("delete rule 1: %v", err)
	}
	if len(maps.rules) != 2 || len(maps.addrIDs) != 1 {
		t.Fatalf("overlapping kernel rule was removed prematurely: rules=%d addrs=%d", len(maps.rules), len(maps.addrIDs))
	}

	// 用相同 Rule ID=2 覆盖成新网段 10.1.0.0/16：旧 10.200.200.0/24 在 nic 2 的规则应移除，但因 nic 3 还在用，AddrID 仍保留。
	if _, err := eng.BatchApplyRules(ctx, 2, []model.Rule{
		{RuleID: 2, Ifindex: 2, ListType: model.ListWhitelist, Direction: model.DirIngress, PeerIP: 0x0A010000, PrefixLen: 16, Protocol: model.ProtoTCP, DstPortStart: 443, DstPortEnd: 443},
	}, nil); err != nil {
		t.Fatalf("upsert rule 2: %v", err)
	}
	if len(maps.addrIDs) != 2 || len(maps.rules) != 2 {
		t.Fatalf("expected 2 addrIDs and 2 rules after upsert, got addrs=%d rules=%d", len(maps.addrIDs), len(maps.rules))
	}
	if maps.nicStates[2].MaskBitmap != (1 << 15) {
		t.Fatalf("expected only /16 bit (1<<15) on nic 2, got %#x", maps.nicStates[2].MaskBitmap)
	}

	// 卸载 nic 3 后，10.200.200.0/24 全局引用归零并自动从 addr_id_map 摘除。
	if err := eng.DetachNic(ctx, 3); err != nil {
		t.Fatalf("DetachNic 3: %v", err)
	}
	if len(maps.addrIDs) != 1 || len(maps.rules) != 1 {
		t.Fatalf("expected 1 addrID and 1 rule after detach nic 3, got addrs=%d rules=%d", len(maps.addrIDs), len(maps.rules))
	}
}

func TestTransactionRollbackOnKernelFailureAndCapacity(t *testing.T) {
	eng, maps, _ := newTestEngine(func(c *config.DaemonConfig) {
		c.RuleMapSize = 3
	})
	ctx := context.Background()

	if _, err := eng.AttachNic(ctx, 2, model.ModeBlacklist); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}
	if _, err := eng.BatchApplyRules(ctx, 2, []model.Rule{
		{RuleID: 10, Ifindex: 2, ListType: model.ListBlacklist, Direction: model.DirIngress, PeerIP: 0x0A000001, PrefixLen: 32, Protocol: model.ProtoTCP, DstPortStart: 80, DstPortEnd: 80},
	}, nil); err != nil {
		t.Fatalf("seed rule failed: %v", err)
	}

	// 1. 容量超限检查应在写内核前直接拒绝。
	_, err := eng.BatchApplyRules(ctx, 2, []model.Rule{
		{RuleID: 11, Ifindex: 2, ListType: model.ListBlacklist, Direction: model.DirIngress, PeerIP: 0x0A000002, PrefixLen: 32, Protocol: model.ProtoTCP, DstPortStart: 1000, DstPortEnd: 1003},
		{RuleID: 12, Ifindex: 2, ListType: model.ListBlacklist, Direction: model.DirIngress, PeerIP: 0x0A000003, PrefixLen: 32, Protocol: model.ProtoTCP, DstPortStart: 2000, DstPortEnd: 2002},
	}, nil)
	if !errors.Is(err, ErrResourceExhausted) {
		t.Fatalf("expected ErrResourceExhausted, got %v", err)
	}
	if len(maps.rules) != 1 || len(maps.addrIDs) != 1 {
		t.Fatalf("capacity error mutated maps: rules=%d addrs=%d", len(maps.rules), len(maps.addrIDs))
	}

	// 2. 注入第 2 次 PutRule 失败，验证 Undo Log 回滚第 1 次新增规则、地址及位图，保持内存旧规则不变。
	maps.putRuleCalls = 0
	maps.failPutRuleAt = 2
	_, err = eng.SyncRules(ctx, 2, []model.Rule{
		{RuleID: 20, Ifindex: 2, ListType: model.ListBlacklist, Direction: model.DirIngress, PeerIP: 0x0A000100, PrefixLen: 24, Protocol: model.ProtoTCP, DstPortStart: 80, DstPortEnd: 80},
		{RuleID: 21, Ifindex: 2, ListType: model.ListBlacklist, Direction: model.DirIngress, PeerIP: 0x0A000200, PrefixLen: 24, Protocol: model.ProtoTCP, DstPortStart: 443, DstPortEnd: 443},
	})
	if err == nil {
		t.Fatal("expected SyncRules error on injected PutRule failure")
	}
	if len(maps.rules) != 1 || len(maps.addrIDs) != 1 || maps.nicStates[2].MaskBitmap != (1<<31) {
		t.Fatalf("undo rollback incomplete: rules=%d addrs=%d bmp=%#x", len(maps.rules), len(maps.addrIDs), maps.nicStates[2].MaskBitmap)
	}
	raw, _ := eng.ListRules(2, 0, 0)
	if len(raw) != 1 || raw[0].RuleID != 10 {
		t.Fatalf("raw rules mutated after rollback: %+v", raw)
	}
}

func TestConntrackGCAndLinkDeleteAndPerfLog(t *testing.T) {
	eng, maps, tcMgr := newTestEngine()
	now := uint64(2000 * time.Second)
	eng.nowMonotonic = func() uint64 { return now }

	// 写入 1 条已过期 TCP CLOSING(>10s)、1 条有效 TCP ACTIVE(<1800s)、1 条已过期 UDP(>60s)。
	kExpiredTCP := bpf.ConntrackKey{Ifindex: 2, Proto: 6, IpA: 1}
	kActiveTCP := bpf.ConntrackKey{Ifindex: 2, Proto: 6, IpA: 2}
	kExpiredUDP := bpf.ConntrackKey{Ifindex: 2, Proto: 17, IpA: 3}
	maps.conntrack[kExpiredTCP] = bpf.ConntrackVal{LastSeenNs: now - uint64(11*time.Second), Flags: bpf.CTFlagClosing}
	maps.conntrack[kActiveTCP] = bpf.ConntrackVal{LastSeenNs: now - uint64(100*time.Second), Flags: bpf.CTFlagActive}
	maps.conntrack[kExpiredUDP] = bpf.ConntrackVal{LastSeenNs: now - uint64(61*time.Second), Flags: bpf.CTFlagActive}

	deleted, total, err := eng.GCConntrackOnce()
	if err != nil || deleted != 2 || total != 3 {
		t.Fatalf("GCConntrackOnce = (%d, %d, %v), want (2, 3, nil)", deleted, total, err)
	}
	if len(maps.conntrack) != 1 {
		t.Fatalf("expected 1 active conntrack left, got %d", len(maps.conntrack))
	}

	// 测试运行期网卡销毁自动回收。
	ctx := context.Background()
	if _, err := eng.AttachNic(ctx, 5, model.ModeBlacklist); err != nil {
		t.Fatalf("AttachNic 5: %v", err)
	}
	if _, err := eng.BatchApplyRules(ctx, 5, []model.Rule{
		{RuleID: 1, Ifindex: 5, ListType: model.ListBlacklist, Direction: model.DirIngress, PeerIP: 0x01020304, PrefixLen: 32, Protocol: model.ProtoICMP},
	}, nil); err != nil {
		t.Fatalf("BatchApplyRules 5: %v", err)
	}
	if err := eng.HandleLinkDeleted(ctx, 5); err != nil {
		t.Fatalf("HandleLinkDeleted: %v", err)
	}
	if len(maps.rules) != 0 || len(maps.addrIDs) != 0 || len(maps.nicStates) != 0 || tcMgr.attached[5] {
		t.Fatal("vanished nic cleanup left residue")
	}

	// 测试 Perf 阻断日志解码与订阅过滤。
	subCtx, subCancel := context.WithCancel(ctx)
	defer subCancel()
	ch, err := eng.SubscribeBlockLogs(subCtx, 7)
	if err != nil {
		t.Fatalf("SubscribeBlockLogs: %v", err)
	}

	var srcIP, dstIP [16]byte
	binary.BigEndian.PutUint32(srcIP[:4], 0x0A000001)
	binary.BigEndian.PutUint32(dstIP[:4], 0x0A000002)
	rawEvt := bpf.BlockLogEvent{
		TimestampNs: 999,
		Ifindex:     7,
		SrcPort:     model.Htons(12345),
		DstPort:     model.Htons(443),
		SrcIP:       srcIP,
		DstIP:       dstIP,
		Proto:       6,
		Direction:   bpf.DirIngress,
		Mode:        bpf.ModeBlacklistTest,
		Reason:      bpf.ReasonBlacklist,
		Family:      bpf.FamilyIPv4,
	}
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.NativeEndian, rawEvt); err != nil {
		t.Fatalf("encode sample: %v", err)
	}
	ev, ok := decodeBlockLogSample(buf.Bytes())
	if !ok {
		t.Fatal("decodeBlockLogSample returned false")
	}
	eng.publishBlockLog(ev)

	got := <-ch
	if got.Ifindex != 7 || got.SrcIP != 0x0A000001 || got.DstPort != 443 || got.Reason != model.ReasonBlacklist {
		t.Fatalf("unexpected decoded block log: %+v", got)
	}
}

func TestWriteLockTimeout(t *testing.T) {
	eng, _, _ := newTestEngine(func(c *config.DaemonConfig) {
		c.WriteLockTimeout = 30 * time.Millisecond
	})

	// 模拟另一个写事务正在持有锁。
	<-eng.writeSem
	defer eng.releaseWriteLock()

	_, err := eng.AttachNic(context.Background(), 2, model.ModeSetup)
	if !errors.Is(err, ErrWriteLockTimeout) {
		t.Fatalf("expected ErrWriteLockTimeout, got %v", err)
	}
}

type fakeEnginePerf struct {
	ch   chan []byte
	done chan struct{}
	once sync.Once
}

func newFakeEnginePerf() *fakeEnginePerf {
	return &fakeEnginePerf{
		ch:   make(chan []byte, 8),
		done: make(chan struct{}),
	}
}

func (f *fakeEnginePerf) ReadSample() ([]byte, error) {
	select {
	case <-f.done:
		return nil, errors.New("closed")
	case b := <-f.ch:
		return b, nil
	}
}

func (f *fakeEnginePerf) Close() error {
	f.once.Do(func() { close(f.done) })
	return nil
}

func encodePerfEvent(t *testing.T, ev bpf.BlockLogEvent) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.NativeEndian, ev); err != nil {
		t.Fatalf("binary.Write: %v", err)
	}
	return buf.Bytes()
}

func TestEngineLifecycleBackgroundWorkersAndClose(t *testing.T) {
	cfg := config.DefaultDaemonConfig()
	cfg.CTGCInterval = 15 * time.Millisecond
	maps := newFakeMapStore()
	tcMgr := newFakeTC()
	perf := newFakeEnginePerf()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	eng := New(cfg, "v-bg", maps, tcMgr, perf, 10, 11, logger)
	now := uint64(1000 * time.Second)
	eng.nowMonotonic = func() uint64 { return now }

	// 注入一条已过期 ICMP conntrack，验证后台定时 GC 自动清理。
	maps.conntrack[bpf.ConntrackKey{Ifindex: 3, Proto: 1, IpA: 7}] = bpf.ConntrackVal{
		LastSeenNs: now - uint64(60*time.Second),
		Flags:      bpf.CTFlagActive,
	}

	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()
	eng.StartBackground(bgCtx)

	ctx := context.Background()
	if _, err := eng.AttachNic(ctx, 2, model.ModeBlacklist); err != nil {
		t.Fatalf("AttachNic 2: %v", err)
	}
	if _, err := eng.AttachNic(ctx, 3, model.ModeWhitelist); err != nil {
		t.Fatalf("AttachNic 3: %v", err)
	}
	if _, err := eng.AttachNic(ctx, 4, model.ModeBlacklistTest); err != nil {
		t.Fatalf("AttachNic 4: %v", err)
	}

	// 验证 GetStatus 汇总（6 张核心数据 Map）。
	st, err := eng.GetStatus(ctx)
	if err != nil || !st.Ready || st.Version != "v-bg" || len(st.Nics) != 3 || len(st.MapUsages) != 6 {
		t.Fatalf("GetStatus = (%+v, %v)", st, err)
	}

	// 验证订阅 Perf 事件（含无效包跳过 + Valid Proto=0 包分发）。
	subCh, err := eng.SubscribeBlockLogs(ctx, 0)
	if err != nil {
		t.Fatalf("SubscribeBlockLogs: %v", err)
	}
	perf.ch <- []byte{1, 2, 3} // 长度不足 < 56，应跳过
	perf.ch <- encodePerfEvent(t, bpf.BlockLogEvent{
		TimestampNs: 777,
		Ifindex:     4,
		Proto:       0, // malformed 无协议场景允许 Proto=0
		Direction:   bpf.DirEgress,
		Mode:        bpf.ModeBlacklistTest,
		Reason:      bpf.ReasonMalformed,
	})
	select {
	case ev := <-subCh:
		if ev.Ifindex != 4 || ev.Reason != model.ReasonMalformed || ev.Direction != model.DirEgress {
			t.Fatalf("unexpected block log: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for perf block log")
	}

	// 验证 WatchLinkDelete 删卡事件与非致命 error 通道。
	tcMgr.errCh <- errors.New("transient netlink error")
	tcMgr.delCh <- 2
	deadline := time.Now().Add(time.Second)
	for {
		stNow, _ := eng.GetStatus(ctx)
		if len(stNow.Nics) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected nic 2 cleaned via delCh, nics=%+v", stNow.Nics)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 验证 reconcileMissingLinks：模拟底层网卡 3 消失但未发 Netlink 广播。
	tcMgr.mu.Lock()
	delete(tcMgr.attached, 3)
	tcMgr.mu.Unlock()
	eng.reconcileMissingLinks(ctx)
	stAfterReconcile, _ := eng.GetStatus(ctx)
	if len(stAfterReconcile.Nics) != 1 || stAfterReconcile.Nics[0].Ifindex != 4 {
		t.Fatalf("expected only nic 4 remaining after reconcile, got %+v", stAfterReconcile.Nics)
	}

	// 等待至少一轮 GC 清理掉过期 ICMP conntrack。
	deadline = time.Now().Add(time.Second)
	for {
		maps.mu.Lock()
		ctLen := len(maps.conntrack)
		maps.mu.Unlock()
		if ctLen == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected expired ICMP conntrack swept by background GC, left=%d", ctLen)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Close 应卸载残留网卡 4 并关闭全部订阅者通道。
	if err := eng.Close(); err != nil {
		t.Fatalf("Engine.Close: %v", err)
	}
	if _, ok := <-subCh; ok {
		t.Fatal("expected subscriber channel closed on Engine.Close")
	}
	if _, err := eng.AttachNic(ctx, 9, model.ModeSetup); !errors.Is(err, ErrNotReady) {
		t.Fatalf("expected ErrNotReady after Close, got %v", err)
	}
	stClosed, err := eng.GetStatus(ctx)
	if err != nil || stClosed.Ready {
		t.Fatalf("expected Ready=false after Close, got %+v, err=%v", stClosed, err)
	}
}

func TestEngineModeTransitionsValidationAndErrors(t *testing.T) {
	eng, maps, tcMgr := newTestEngine(func(c *config.DaemonConfig) {
		c.NicMapSize = 1
	})
	ctx := context.Background()

	// AttachNic 参数校验与 TC 失败回滚。
	if _, err := eng.AttachNic(ctx, 0, model.ModeSetup); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("AttachNic(0) err=%v", err)
	}
	if _, err := eng.AttachNic(ctx, 2, model.NicMode(99)); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("AttachNic bad mode err=%v", err)
	}
	tcMgr.failAttach = true
	if _, err := eng.AttachNic(ctx, 2, model.ModeSetup); err == nil {
		t.Fatal("expected tc attach error")
	}
	if len(maps.nicStates) != 0 {
		t.Fatal("expected nic_state rolled back when tc.Attach failed")
	}
	tcMgr.failAttach = false

	// 正常挂载并触发 NicMapSize=1 容量上限与重复挂载报错。
	if _, err := eng.AttachNic(ctx, 2, model.ModeBlacklist); err != nil {
		t.Fatalf("AttachNic 2: %v", err)
	}
	if _, err := eng.AttachNic(ctx, 2, model.ModeBlacklist); !errors.Is(err, ErrNicAlreadyAttached) {
		t.Fatalf("duplicate attach err=%v", err)
	}
	if _, err := eng.AttachNic(ctx, 3, model.ModeBlacklist); !errors.Is(err, ErrResourceExhausted) {
		t.Fatalf("nic capacity err=%v", err)
	}

	// SetNicMode 校验、同模式幂等、非建设模式间切换、PutNicState 失败、transitionToSetup 回滚。
	if _, err := eng.SetNicMode(ctx, 0, model.ModeWhitelist); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("SetNicMode(0) err=%v", err)
	}
	if _, err := eng.SetNicMode(ctx, 2, model.NicMode(99)); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("SetNicMode bad mode err=%v", err)
	}
	if _, err := eng.SetNicMode(ctx, 99, model.ModeWhitelist); !errors.Is(err, ErrNicNotAttached) {
		t.Fatalf("SetNicMode missing nic err=%v", err)
	}
	same, err := eng.SetNicMode(ctx, 2, model.ModeBlacklist)
	if err != nil || same.Mode != model.ModeBlacklist {
		t.Fatalf("same-mode SetNicMode = (%+v, %v)", same, err)
	}

	// 下发两条不同列表/方向的规则用于测试过滤、SyncRules 及 transitionToSetup 回滚。
	if _, err := eng.BatchApplyRules(ctx, 2, []model.Rule{
		{RuleID: 2, Ifindex: 2, ListType: model.ListBlacklist, Direction: model.DirIngress, PeerIP: 0x0A000002, PrefixLen: 32, Protocol: model.ProtoTCP, DstPortStart: 80, DstPortEnd: 80},
		{RuleID: 1, Ifindex: 2, ListType: model.ListWhitelist, Direction: model.DirEgress, PeerIP: 0x0A000001, PrefixLen: 32, Protocol: model.ProtoUDP, DstPortStart: 53, DstPortEnd: 53},
	}, nil); err != nil {
		t.Fatalf("BatchApplyRules: %v", err)
	}

	// 非建设模式间互切：Blacklist -> WhitelistTest -> Whitelist。
	if nic, err := eng.SetNicMode(ctx, 2, model.ModeWhitelistTest); err != nil || nic.Mode != model.ModeWhitelistTest {
		t.Fatalf("SetNicMode(whitelist-test) = (%+v, %v)", nic, err)
	}
	maps.putNicCalls = 0
	maps.failPutNicAt = 1
	if _, err := eng.SetNicMode(ctx, 2, model.ModeWhitelist); err == nil {
		t.Fatal("expected PutNicState error on active mode switch")
	}
	maps.failPutNicAt = 0

	// 注入 DelRule 失败验证 transitionToSetup 回滚。
	maps.delRuleCalls = 0
	maps.failDelRuleAt = 1
	if _, err := eng.SetNicMode(ctx, 2, model.ModeSetup); err == nil {
		t.Fatal("expected transitionToSetup error on injected DelRule failure")
	}
	maps.failDelRuleAt = 0
	if len(maps.rules) != 2 || maps.nicStates[2].Mode != bpf.ModeWhitelistTest {
		t.Fatalf("expected setup transition rolled back, rules=%d state=%+v", len(maps.rules), maps.nicStates[2])
	}

	// SyncRules 参数校验与正常覆盖/删除统计。
	if _, err := eng.SyncRules(ctx, 0, nil); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("SyncRules(0) err=%v", err)
	}
	if _, err := eng.SyncRules(ctx, 2, []model.Rule{{RuleID: 1, Ifindex: 99}}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("SyncRules mismatch err=%v", err)
	}
	if _, err := eng.SyncRules(ctx, 2, []model.Rule{{RuleID: 0, Ifindex: 2}}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("SyncRules invalid rule err=%v", err)
	}
	if _, err := eng.SyncRules(ctx, 99, nil); !errors.Is(err, ErrNicNotAttached) {
		t.Fatalf("SyncRules missing nic err=%v", err)
	}
	syncRes, err := eng.SyncRules(ctx, 2, []model.Rule{
		{RuleID: 1, ListType: model.ListWhitelist, Direction: model.DirEgress, PeerIP: 0x0A000001, PrefixLen: 32, Protocol: model.ProtoUDP, DstPortStart: 54, DstPortEnd: 54},
		{RuleID: 3, ListType: model.ListBlacklist, Direction: model.DirIngress, PeerIP: 0x0A000003, PrefixLen: 32, Protocol: model.ProtoICMP},
	})
	if err != nil || syncRes.AddedCount != 1 || syncRes.UpdatedCount != 1 || syncRes.DeletedCount != 1 {
		t.Fatalf("unexpected SyncRules result: %+v, err=%v", syncRes, err)
	}

	// ListRules 过滤、排序及错误分支。
	if _, err := eng.ListRules(0, 0, 0); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("ListRules(0) err=%v", err)
	}
	if _, err := eng.ListRules(99, 0, 0); !errors.Is(err, ErrNicNotAttached) {
		t.Fatalf("ListRules(99) err=%v", err)
	}
	filtered, err := eng.ListRules(2, model.ListWhitelist, model.DirEgress)
	if err != nil || len(filtered) != 1 || filtered[0].RuleID != 1 {
		t.Fatalf("filtered ListRules = (%+v, %v)", filtered, err)
	}
	allSorted, err := eng.ListRules(2, 0, 0)
	if err != nil || len(allSorted) != 2 || allSorted[0].RuleID != 1 || allSorted[1].RuleID != 3 {
		t.Fatalf("sorted ListRules = (%+v, %v)", allSorted, err)
	}

	// DebugListKernelRules 全局、未挂载、迭代错误。
	if _, err := eng.DebugListKernelRules(99); !errors.Is(err, ErrNicNotAttached) {
		t.Fatalf("DebugListKernelRules(99) err=%v", err)
	}
	if snap, err := eng.DebugListKernelRules(0); err != nil || len(snap.Entries) != 2 {
		t.Fatalf("DebugListKernelRules(0) = (%+v, %v)", snap, err)
	}
	maps.failIterNic = errors.New("iter nic fail")
	if _, err := eng.DebugListKernelRules(0); err == nil {
		t.Fatal("expected IterNicStates error")
	}
	maps.failIterNic = nil
	maps.failIterAddr = errors.New("iter addr fail")
	if _, err := eng.DebugListKernelRules(0); err == nil {
		t.Fatal("expected IterAddrIDs error")
	}
	maps.failIterAddr = nil
	maps.failIterRules = errors.New("iter rule fail")
	if _, err := eng.DebugListKernelRules(0); err == nil {
		t.Fatal("expected IterRules error")
	}
	maps.failIterRules = nil

	// DetachNic 错误校验。
	if err := eng.DetachNic(ctx, 0); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("DetachNic(0) err=%v", err)
	}
	if err := eng.DetachNic(ctx, 99); !errors.Is(err, ErrNicNotAttached) {
		t.Fatalf("DetachNic(99) err=%v", err)
	}
	if err := eng.DetachNic(ctx, 2); err != nil {
		t.Fatalf("DetachNic(2) err=%v", err)
	}

	// decodeBlockLogSample 全部非法分片分支。
	if _, ok := decodeBlockLogSample([]byte{1, 2}); ok {
		t.Fatal("expected false for short perf sample")
	}
	if _, ok := decodeBlockLogSample(encodePerfEvent(t, bpf.BlockLogEvent{Direction: 99, Mode: bpf.ModeBlacklist, Proto: 6})); ok {
		t.Fatal("expected false for invalid direction")
	}
	if _, ok := decodeBlockLogSample(encodePerfEvent(t, bpf.BlockLogEvent{Direction: bpf.DirIngress, Mode: 99, Proto: 6})); ok {
		t.Fatal("expected false for invalid mode")
	}
	if ev, ok := decodeBlockLogSample(encodePerfEvent(t, bpf.BlockLogEvent{Direction: bpf.DirIngress, Mode: bpf.ModeBlacklist, Proto: 99})); !ok || ev.Protocol != 99 {
		t.Fatalf("expected proto 99 preserved, got (%+v, %v)", ev, ok)
	}
	if ev, ok := decodeBlockLogSample(encodePerfEvent(t, bpf.BlockLogEvent{Direction: bpf.DirIngress, Mode: bpf.ModeBlacklistTest, Reason: bpf.ReasonBlacklist, Proto: 47})); !ok || ev.Protocol != 47 {
		t.Fatalf("expected GRE blacklist event preserved with proto=47, got (%+v, %v)", ev, ok)
	}
	for _, r := range []uint8{bpf.ReasonFragment, bpf.ReasonMalformed} {
		ev, ok := decodeBlockLogSample(encodePerfEvent(t, bpf.BlockLogEvent{Direction: bpf.DirIngress, Mode: bpf.ModeBlacklistTest, Reason: r, Proto: 47}))
		if !ok || ev.Protocol != 47 || ev.Reason != model.BlockReasonFromBPF(r) {
			t.Fatalf("expected fragment/malformed GRE log preserved with proto=47, got (%+v, %v)", ev, ok)
		}
	}
}

func TestGetStatusUsesCachedConntrackCount(t *testing.T) {
	eng, maps, _ := newTestEngine()
	defer eng.Close()

	maps.mu.Lock()
	maps.conntrack[bpf.ConntrackKey{Ifindex: 2, Proto: 6}] = bpf.ConntrackVal{LastSeenNs: eng.nowMonotonic()}
	maps.mu.Unlock()

	st, err := eng.GetStatus(context.Background())
	if err != nil {
		t.Fatalf("GetStatus: %v", err)
	}
	if maps.countCTCalls != 0 {
		t.Fatalf("GetStatus should not full-scan conntrack_map, countCTCalls=%d", maps.countCTCalls)
	}
	for _, u := range st.MapUsages {
		if u.Name == "conntrack_map" && u.Used != 0 {
			t.Fatalf("expected cached ctUsed=0 before GC, got %d", u.Used)
		}
	}

	if _, _, err := eng.GCConntrackOnce(); err != nil {
		t.Fatalf("GCConntrackOnce: %v", err)
	}
	st2, err := eng.GetStatus(context.Background())
	if err != nil {
		t.Fatalf("GetStatus after GC: %v", err)
	}
	if maps.countCTCalls != 0 {
		t.Fatalf("GetStatus after GC should still not full-scan conntrack_map, countCTCalls=%d", maps.countCTCalls)
	}
	for _, u := range st2.MapUsages {
		if u.Name == "conntrack_map" && u.Used != 1 {
			t.Fatalf("expected cached ctUsed=1 after GC, got %d", u.Used)
		}
	}
}

type resubscribeTC struct {
	mu       sync.Mutex
	calls    int
	ch1      chan uint32
	ch2      chan uint32
	attached map[uint32]bool
}

func (r *resubscribeTC) Attach(ifindex uint32, _, _ int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.attached[ifindex] = true
	return nil
}

func (r *resubscribeTC) Detach(ifindex uint32) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.attached, ifindex)
	return nil
}

func (r *resubscribeTC) LinkExists(ifindex uint32) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.attached[ifindex], nil
}

func (r *resubscribeTC) WatchLinkDelete(ctx context.Context) (<-chan uint32, <-chan error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	errCh := make(chan error)
	if r.calls == 1 {
		return r.ch1, errCh
	}
	go func() {
		<-ctx.Done()
	}()
	return r.ch2, errCh
}

func TestDebugSkipsOrphanAddrAndLinkWatcherResubscribes(t *testing.T) {
	eng, maps, _ := newTestEngine()
	defer eng.Close()

	ctx := context.Background()
	if _, err := eng.AttachNic(ctx, 2, model.ModeBlacklist); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}
	// 注入一条缺少对应 addr_id_map 条目的瞬态规则，确保 DebugListKernelRules 不伪造 0.0.0.0/0。
	orphanKey := bpf.RuleLpmKey{
		Prefixlen: bpf.RulePrefixHeadBits + 16,
		Ifindex:   2,
		AddrId:    9999,
		Proto:     6,
		Meta:      0,
		DstPort:   model.Htons(80),
	}
	_ = maps.PutRule(orphanKey, bpf.RuleLpmVal{HitCount: 3})
	snap, err := eng.DebugListKernelRules(2)
	if err != nil {
		t.Fatalf("DebugListKernelRules: %v", err)
	}
	if len(snap.Entries) != 0 {
		t.Fatalf("expected orphan rule skipped, got %+v", snap.Entries)
	}

	// 验证 WatchLinkDelete 通道关闭后，巡检周期能自动重订阅并处理新删卡事件。
	rtc := &resubscribeTC{
		ch1:      make(chan uint32),
		ch2:      make(chan uint32, 1),
		attached: make(map[uint32]bool),
	}
	cfg := config.DefaultDaemonConfig()
	cfg.CTGCInterval = 0
	eng2 := New(cfg, "test", newFakeMapStore(), rtc, nil, 10, 11, slog.New(slog.NewTextHandler(io.Discard, nil)))
	eng2.linkReconcileInterval = 20 * time.Millisecond
	if _, err := eng2.AttachNic(ctx, 7, model.ModeSetup); err != nil {
		t.Fatalf("AttachNic(7): %v", err)
	}
	bgCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng2.StartBackground(bgCtx)
	defer eng2.Close()

	close(rtc.ch1)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rtc.mu.Lock()
		calls := rtc.calls
		rtc.mu.Unlock()
		if calls >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	rtc.mu.Lock()
	calls := rtc.calls
	rtc.mu.Unlock()
	if calls < 2 {
		t.Fatalf("expected WatchLinkDelete resubscribed >= 2 times, got %d", calls)
	}

	rtc.ch2 <- 7
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st, err := eng2.GetStatus(ctx)
		if err == nil && len(st.Nics) == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("expected vanished nic 7 cleaned after resubscription")
}

func TestDetachFailureRetainsStateAndRollbackPreservesHitCount(t *testing.T) {
	ctx := context.Background()

	// 1. 回滚时应保留内部 hit_count 而非清零。
	eng, maps, _ := newTestEngine()
	defer eng.Close()
	if _, err := eng.AttachNic(ctx, 2, model.ModeBlacklist); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}
	r1 := model.Rule{RuleID: 1, Ifindex: 2, ListType: model.ListBlacklist, Direction: model.DirIngress, PeerIP: 0x0A000001, PrefixLen: 32, Protocol: model.ProtoTCP, DstPortStart: 80, DstPortEnd: 80}
	r2 := model.Rule{RuleID: 2, Ifindex: 2, ListType: model.ListBlacklist, Direction: model.DirIngress, PeerIP: 0x0A000002, PrefixLen: 32, Protocol: model.ProtoTCP, DstPortStart: 443, DstPortEnd: 443}
	if _, err := eng.BatchApplyRules(ctx, 2, []model.Rule{r1, r2}, nil); err != nil {
		t.Fatalf("BatchApplyRules: %v", err)
	}
	maps.mu.Lock()
	for k := range maps.rules {
		maps.rules[k] = bpf.RuleLpmVal{HitCount: 7}
	}
	maps.mu.Unlock()

	maps.delRuleCalls = 0
	maps.failDelRuleAt = 2
	if _, err := eng.SetNicMode(ctx, 2, model.ModeSetup); err == nil {
		t.Fatal("expected SetNicMode(setup) failure")
	}
	maps.failDelRuleAt = 0

	maps.mu.Lock()
	for k, v := range maps.rules {
		if v.HitCount != 7 {
			maps.mu.Unlock()
			t.Fatalf("rule %+v hit_count = %d after rollback, want 7", k, v.HitCount)
		}
	}
	maps.mu.Unlock()

	// 2. 卸载时 DelRule 失败应保留网卡记录与引用，重试后彻底清零。
	maps.delRuleCalls = 0
	maps.failDelRuleAt = 1
	if err := eng.DetachNic(ctx, 2); err == nil {
		t.Fatal("expected DetachNic failure on DelRule error")
	}
	maps.failDelRuleAt = 0
	if st, err := eng.GetStatus(ctx); err != nil || len(st.Nics) != 1 {
		t.Fatalf("expected nic retained after failed detach, got %+v (err=%v)", st.Nics, err)
	}
	if err := eng.DetachNic(ctx, 2); err != nil {
		t.Fatalf("retry DetachNic: %v", err)
	}
	if st, err := eng.GetStatus(ctx); err != nil || len(st.Nics) != 0 {
		t.Fatalf("expected nic cleared after retry detach, got %+v (err=%v)", st.Nics, err)
	}
	if len(maps.rules) != 0 || len(maps.addrIDs) != 0 {
		t.Fatalf("expected empty kernel maps after retry detach, rules=%d addrs=%d", len(maps.rules), len(maps.addrIDs))
	}

	// 3. 卸载时 DelAddrID 失败同样应回退清理标记、不失账，重试后彻底清零。
	if _, err := eng.AttachNic(ctx, 3, model.ModeBlacklist); err != nil {
		t.Fatalf("AttachNic(3): %v", err)
	}
	r3 := model.Rule{RuleID: 1, Ifindex: 3, ListType: model.ListBlacklist, Direction: model.DirIngress, PeerIP: 0x0A000003, PrefixLen: 32, Protocol: model.ProtoUDP, DstPortStart: 53, DstPortEnd: 53}
	if _, err := eng.BatchApplyRules(ctx, 3, []model.Rule{r3}, nil); err != nil {
		t.Fatalf("BatchApplyRules(3): %v", err)
	}
	maps.delAddrCalls = 0
	maps.failDelAddrAt = 1
	if err := eng.DetachNic(ctx, 3); err == nil {
		t.Fatal("expected DetachNic failure on DelAddrID error")
	}
	maps.failDelAddrAt = 0
	if st, err := eng.GetStatus(ctx); err != nil || len(st.Nics) != 1 || len(eng.addrs.byKey) != 1 {
		t.Fatalf("expected nic and addr ref retained after DelAddrID error, nics=%d addrs=%d", len(st.Nics), len(eng.addrs.byKey))
	}
	if err := eng.DetachNic(ctx, 3); err != nil {
		t.Fatalf("retry DetachNic(3): %v", err)
	}
	if len(maps.rules) != 0 || len(maps.addrIDs) != 0 || len(eng.addrs.byKey) != 0 || eng.compiledAll != 0 {
		t.Fatalf("expected clean state after retry detach(3), rules=%d addrs=%d byKey=%d compiled=%d",
			len(maps.rules), len(maps.addrIDs), len(eng.addrs.byKey), eng.compiledAll)
	}
}

func TestAttachNicSwapDirection(t *testing.T) {
	eng, _, tcMgr := newTestEngine()
	defer eng.Close()

	ctx := context.Background()
	sum, err := eng.AttachNicWithOptions(ctx, 8, model.ModeSetup, true)
	if err != nil {
		t.Fatalf("AttachNicWithOptions: %v", err)
	}
	if !sum.SwapDirection {
		t.Fatal("expected NicSummary.SwapDirection=true")
	}
	// newTestEngine 中默认 ingressFD=10, egressFD=11，开启互换后传入 TC 应为 (11, 10)。
	if tcMgr.lastIngressFD != 11 || tcMgr.lastEgressFD != 10 {
		t.Fatalf("expected swapped FDs (11, 10), got (%d, %d)", tcMgr.lastIngressFD, tcMgr.lastEgressFD)
	}
	st, err := eng.GetStatus(ctx)
	if err != nil || len(st.Nics) != 1 || !st.Nics[0].SwapDirection {
		t.Fatalf("GetStatus expected SwapDirection=true, got (%+v, %v)", st.Nics, err)
	}
}

func TestDebugListConntrackFilterLimitAndEndian(t *testing.T) {
	eng, maps, _ := newTestEngine()
	defer eng.Close()

	ctx := context.Background()
	if _, err := eng.AttachNic(ctx, 2, model.ModeBlacklist); err != nil {
		t.Fatalf("AttachNic(2): %v", err)
	}
	if _, err := eng.AttachNic(ctx, 3, model.ModeBlacklist); err != nil {
		t.Fatalf("AttachNic(3): %v", err)
	}

	const fixedNow = uint64(2000 * 1e9)
	eng.nowMonotonic = func() uint64 { return fixedNow }

	maps.mu.Lock()
	maps.conntrack[bpf.ConntrackKey{
		Ifindex: 2,
		IpA:     model.HostU32ToNetU32(0x0A000001),
		IpB:     model.HostU32ToNetU32(0x0A000002),
		PortA:   model.Htons(12345),
		PortB:   model.Htons(443),
		Proto:   uint8(model.ProtoTCP),
	}] = bpf.ConntrackVal{LastSeenNs: fixedNow - 2*1e9, Flags: bpf.CTFlagClosing}
	maps.conntrack[bpf.ConntrackKey{
		Ifindex: 2,
		IpA:     model.HostU32ToNetU32(0x0A000001),
		IpB:     model.HostU32ToNetU32(0x0A000003),
		Proto:   uint8(model.ProtoGRE),
	}] = bpf.ConntrackVal{LastSeenNs: fixedNow - 30*1e9, Flags: bpf.CTFlagActive}
	maps.conntrack[bpf.ConntrackKey{
		Ifindex: 3,
		IpA:     model.HostU32ToNetU32(0x0A000004),
		IpB:     model.HostU32ToNetU32(0x0A000005),
		PortA:   model.Htons(5353),
		PortB:   model.Htons(53),
		Proto:   uint8(model.ProtoUDP),
	}] = bpf.ConntrackVal{LastSeenNs: fixedNow - 5*1e9, Flags: bpf.CTFlagActive}
	maps.mu.Unlock()

	// 未挂载网卡应报 ErrNicNotAttached。
	if _, err := eng.DebugListConntrack(99, 0, 0, 10); !errors.Is(err, ErrNicNotAttached) {
		t.Fatalf("expected ErrNicNotAttached, got %v", err)
	}

	// 按网卡 2 + TCP 过滤并核对端序还原与 closing 短超时 TTL（10s - 2s = 8s）。
	tcpEntries, err := eng.DebugListConntrack(2, uint8(model.ProtoTCP), model.FamilyIPv4, 10)
	if err != nil || len(tcpEntries) != 1 {
		t.Fatalf("tcp entries = (%+v, %v)", tcpEntries, err)
	}
	got := tcpEntries[0]
	if got.IPA != 0x0A000001 || got.IPB != 0x0A000002 || got.PortA != 12345 || got.PortB != 443 ||
		got.Flags != bpf.CTFlagClosing || got.IdleMs != 2000 || got.TTLMs != 8000 {
		t.Fatalf("unexpected TCP conntrack entry: %+v", got)
	}

	// GRE 沿用 ICMP 15s 超时，空闲 30s 应判定 TTLMs=0（expired）。
	greEntries, err := eng.DebugListConntrack(2, uint8(model.ProtoGRE), model.FamilyIPv4, 10)
	if err != nil || len(greEntries) != 1 || greEntries[0].TTLMs != 0 || greEntries[0].IdleMs != 30000 {
		t.Fatalf("unexpected GRE conntrack entry: (%+v, %v)", greEntries, err)
	}

	// limit=1 时服务端应最多返回 limit+1=2 条用于截断探测，而不是全量 3 条。
	limited, err := eng.DebugListConntrack(0, 0, 0, 1)
	if err != nil || len(limited) != 2 {
		t.Fatalf("expected limit+1=2 entries, got %d (err=%v)", len(limited), err)
	}

	// IPv6 连接条目过滤、端序与双栈先后扫描顺序。
	var ip6A, ip6B [16]byte
	ip6A[0], ip6A[1], ip6A[15] = 0x20, 0x01, 0x01
	ip6B[0], ip6B[1], ip6B[15] = 0x20, 0x01, 0x02
	maps.mu.Lock()
	maps.conntrack6[bpf.Conntrack6Key{
		Ifindex: 2,
		IpA:     ip6A,
		IpB:     ip6B,
		Proto:   uint8(model.ProtoICMPv6),
	}] = bpf.ConntrackVal{LastSeenNs: fixedNow - 20*1e9, Flags: bpf.CTFlagActive}
	maps.mu.Unlock()

	v6Entries, err := eng.DebugListConntrack(2, uint8(model.ProtoICMPv6), model.FamilyIPv6, 10)
	if err != nil || len(v6Entries) != 1 || v6Entries[0].Family != model.FamilyIPv6 || v6Entries[0].IPAv6 != ip6A || v6Entries[0].TTLMs != 0 {
		t.Fatalf("unexpected IPv6 conntrack entries: (%+v, %v)", v6Entries, err)
	}
	allEntries, err := eng.DebugListConntrack(0, 0, 0, 10)
	if err != nil || len(allEntries) != 4 || allEntries[3].Family != model.FamilyIPv6 {
		t.Fatalf("expected 3 IPv4 followed by 1 IPv6, got (%d, %v)", len(allEntries), err)
	}
	if _, err := eng.DebugListConntrack(0, 0, model.IpFamily(99), 10); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for invalid family, got %v", err)
	}
}

func TestIPv6DualStackRulesCrossFamilyReplaceAndRollback(t *testing.T) {
	eng, maps, _ := newTestEngine(func(c *config.DaemonConfig) {
		c.Addr6MapSize = 4
	})
	defer eng.Close()

	ctx := context.Background()
	if _, err := eng.AttachNic(ctx, 2, model.ModeBlacklist); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}

	// ::/0 应拆成 ::/1 和 8000::/1 写入 addr6_id_map 并置位 mask6_bitmap[0] bit 0。
	_, err := eng.BatchApplyRules(ctx, 2, []model.Rule{
		{
			RuleID: 1, Ifindex: 2, ListType: model.ListBlacklist, Direction: model.DirIngress,
			Family: model.FamilyIPv6, PrefixLen: 0, Protocol: model.ProtoICMPv6,
		},
	}, nil)
	if err != nil {
		t.Fatalf("apply ::/0 ipv6 rule: %v", err)
	}
	if len(maps.addr6IDs) != 2 || len(maps.addrIDs) != 0 || maps.nicStates[2].Mask6Bitmap[0] != 1 {
		t.Fatalf("unexpected v6 kernel state: addr6=%d addr4=%d bm6=%#v", len(maps.addr6IDs), len(maps.addrIDs), maps.nicStates[2].Mask6Bitmap)
	}

	// 同 Rule ID=1 从 IPv6 覆盖为 IPv4：应自动清理 addr6_id_map 并写入 addr_id_map，且 mask6_bitmap 归零。
	_, err = eng.BatchApplyRules(ctx, 2, []model.Rule{
		{
			RuleID: 1, Ifindex: 2, ListType: model.ListBlacklist, Direction: model.DirIngress,
			Family: model.FamilyIPv4, PeerIP: 0x0A000001, PrefixLen: 32, Protocol: model.ProtoTCP, DstPortStart: 443, DstPortEnd: 443,
		},
	}, nil)
	if err != nil {
		t.Fatalf("cross-family replace v6->v4: %v", err)
	}
	if len(maps.addr6IDs) != 0 || len(maps.addrIDs) != 1 || maps.nicStates[2].Mask6Bitmap != ([4]uint32{}) || maps.nicStates[2].MaskBitmap != (1<<31) {
		t.Fatalf("unexpected state after v6->v4 replace: addr6=%d addr4=%d st=%#v", len(maps.addr6IDs), len(maps.addrIDs), maps.nicStates[2])
	}

	// 注入 addr6_id_map 写入失败，验证跨族覆盖 v4->v6 完整回滚。
	maps.mu.Lock()
	maps.failPutAddr6At = maps.putAddr6Calls + 1
	maps.mu.Unlock()
	var p6 [16]byte
	p6[0], p6[1], p6[2], p6[3] = 0x20, 0x01, 0x0d, 0xb8
	_, err = eng.BatchApplyRules(ctx, 2, []model.Rule{
		{
			RuleID: 1, Ifindex: 2, ListType: model.ListBlacklist, Direction: model.DirIngress,
			Family: model.FamilyIPv6, PeerIPv6: p6, PrefixLen: 64, Protocol: model.ProtoTCP, DstPortStart: 80, DstPortEnd: 80,
		},
	}, nil)
	if err == nil {
		t.Fatal("expected injected PutAddr6ID failure")
	}
	if len(maps.addr6IDs) != 0 || len(maps.addrIDs) != 1 || maps.nicStates[2].MaskBitmap != (1<<31) {
		t.Fatalf("rollback failed after v4->v6 failure: addr6=%d addr4=%d st=%#v", len(maps.addr6IDs), len(maps.addrIDs), maps.nicStates[2])
	}

	// 验证 addr6_id_map 容量超限保护（上限=4，写入 5 条不同 /64 应报 ErrResourceExhausted）。
	maps.mu.Lock()
	maps.failPutAddr6At = 0
	maps.mu.Unlock()
	var batch []model.Rule
	for i := 0; i < 5; i++ {
		var ip [16]byte
		ip[0], ip[1], ip[2], ip[3], ip[7] = 0x20, 0x01, 0x0d, 0xb8, byte(i+1)
		batch = append(batch, model.Rule{
			RuleID: uint64(10 + i), Ifindex: 2, ListType: model.ListBlacklist, Direction: model.DirIngress,
			Family: model.FamilyIPv6, PeerIPv6: ip, PrefixLen: 64, Protocol: model.ProtoUDP, DstPortStart: 53, DstPortEnd: 53,
		})
	}
	if _, err := eng.BatchApplyRules(ctx, 2, batch, nil); !errors.Is(err, ErrResourceExhausted) {
		t.Fatalf("expected ErrResourceExhausted for addr6_id_map overflow, got %v", err)
	}

	// 正常写入 1 条 IPv6 并验证 DebugListKernelRules 双栈还原与 IPv6 日志解码。
	if _, err := eng.BatchApplyRules(ctx, 2, batch[:1], nil); err != nil {
		t.Fatalf("apply single v6 rule: %v", err)
	}
	snap, err := eng.DebugListKernelRules(2)
	if err != nil || len(snap.Entries) != 2 || snap.NicStates[0].Mask6Bitmap[1] != (1<<31) {
		t.Fatalf("unexpected dual-stack debug snapshot: (%+v, %v)", snap, err)
	}
	if st, err := eng.GetStatus(ctx); err != nil || len(st.MapUsages) != 6 {
		t.Fatalf("expected 6 core data maps in GetStatus, got (%+v, %v)", st.MapUsages, err)
	}

	// 验证 56B IPv6 BlockLogEvent 解码。
	rawV6 := encodePerfEvent(t, bpf.BlockLogEvent{
		TimestampNs: 888, Ifindex: 2, SrcPort: model.Htons(1111), DstPort: model.Htons(443),
		SrcIP: batch[0].PeerIPv6, DstIP: p6, Proto: uint8(model.ProtoTCP),
		Direction: bpf.DirIngress, Mode: bpf.ModeBlacklistTest, Reason: bpf.ReasonBlacklist, Family: bpf.FamilyIPv6,
	})
	ev, ok := decodeBlockLogSample(rawV6)
	if !ok || ev.Family != model.FamilyIPv6 || ev.SrcIPv6 != batch[0].PeerIPv6 || ev.DstIPv6 != p6 {
		t.Fatalf("unexpected decoded IPv6 log event: (%+v, %v)", ev, ok)
	}

	// 验证 GC 同时清理过期 IPv6 连接条目。
	eng.nowMonotonic = func() uint64 { return uint64(2000 * 1e9) }
	maps.mu.Lock()
	maps.conntrack6[bpf.Conntrack6Key{Ifindex: 2, IpA: p6, IpB: batch[0].PeerIPv6, Proto: uint8(model.ProtoICMPv6)}] =
		bpf.ConntrackVal{LastSeenNs: uint64(1900 * 1e9), Flags: bpf.CTFlagActive}
	maps.mu.Unlock()
	del, tot, err := eng.GCConntrackOnce()
	if err != nil || del != 1 || tot != 1 || len(maps.conntrack6) != 0 {
		t.Fatalf("GCConntrackOnce failed for v6: del=%d tot=%d err=%v left=%d", del, tot, err, len(maps.conntrack6))
	}
}

func TestICMPTypeCodeCompileOverlapAndDebug(t *testing.T) {
	eng, _, _ := newTestEngine()
	defer eng.Close()

	ctx := context.Background()
	if _, err := eng.AttachNic(ctx, 2, model.ModeWhitelist); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}
	_, err := eng.BatchApplyRules(ctx, 2, []model.Rule{
		{
			RuleID: 1, Ifindex: 2, ListType: model.ListWhitelist, Direction: model.DirIngress,
			Family: model.FamilyIPv6, PrefixLen: 0, Protocol: model.ProtoICMPv6,
			HasICMPType: true, ICMPType: 135,
		},
		{
			RuleID: 2, Ifindex: 2, ListType: model.ListWhitelist, Direction: model.DirIngress,
			Family: model.FamilyIPv6, PrefixLen: 0, Protocol: model.ProtoICMPv6,
			HasICMPType: true, ICMPType: 3, HasICMPCode: true, ICMPCode: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("BatchApplyRules icmpv6 type/code: %v", err)
	}
	snap, err := eng.DebugListKernelRules(2)
	if err != nil || len(snap.Entries) != 4 {
		t.Fatalf("expected 4 kernel entries (2x ::/1 for each rule), got (%+v, %v)", snap, err)
	}
	var gotType8, gotTC16 bool
	for _, e := range snap.Entries {
		if e.Protocol == model.ProtoICMPv6 && e.PortMasklen == 8 && e.DstPort == (135<<8) {
			gotType8 = true
		}
		if e.Protocol == model.ProtoICMPv6 && e.PortMasklen == 16 && e.DstPort == ((3<<8)|1) {
			gotTC16 = true
		}
	}
	if !gotType8 || !gotTC16 {
		t.Fatalf("missing expected ICMPv6 kernel prefixes: gotType8=%v gotTC16=%v entries=%+v", gotType8, gotTC16, snap.Entries)
	}
}

func TestAnyProtocolFlagsRollbackAndDebug(t *testing.T) {
	eng, maps, _ := newTestEngine()
	defer eng.Close()

	ctx := context.Background()
	if _, err := eng.AttachNic(ctx, 2, model.ModeBlacklist); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}
	ip6 := [16]byte{0x20, 0x01, 0x0d, 0xb8}

	// 1. 添加 v4 黑通配 + v6 白通配 + v4 TCP 具体规则，核验 flags 与 DebugListKernelRules。
	_, err := eng.BatchApplyRules(ctx, 2, []model.Rule{
		{
			RuleID: 1, Ifindex: 2, ListType: model.ListBlacklist, Direction: model.DirIngress,
			Family: model.FamilyIPv4, PeerIP: 0x0A000000, PrefixLen: 24, AnyProtocol: true,
		},
		{
			RuleID: 2, Ifindex: 2, ListType: model.ListWhitelist, Direction: model.DirIngress,
			Family: model.FamilyIPv6, PeerIPv6: ip6, PrefixLen: 32, AnyProtocol: true,
		},
		{
			RuleID: 3, Ifindex: 2, ListType: model.ListBlacklist, Direction: model.DirIngress,
			Family: model.FamilyIPv4, PeerIP: 0x0A000001, PrefixLen: 32, Protocol: model.ProtoTCP,
			DstPortStart: 80, DstPortEnd: 80,
		},
	}, nil)
	if err != nil {
		t.Fatalf("BatchApplyRules any: %v", err)
	}

	wantFlags := bpf.NicFlagAnyV4Black | bpf.NicFlagAnyV6White
	if st := maps.nicStates[2]; st.Flags != wantFlags {
		t.Fatalf("nic_state_val.Flags = %#x, want %#x", st.Flags, wantFlags)
	}
	snap, err := eng.DebugListKernelRules(2)
	if err != nil || len(snap.NicStates) != 1 || snap.NicStates[0].Flags != wantFlags {
		t.Fatalf("DebugListKernelRules nic state mismatch: snap=%+v err=%v", snap.NicStates, err)
	}
	var gotAnyV4, gotAnyV6 bool
	for _, e := range snap.Entries {
		if e.AnyProtocol && e.Family == model.FamilyIPv4 && e.Protocol == 0 && e.PortMasklen == 0 && e.DstPort == 0 {
			gotAnyV4 = true
		}
		if e.AnyProtocol && e.Family == model.FamilyIPv6 && e.Protocol == 0 && e.PortMasklen == 0 && e.DstPort == 0 {
			gotAnyV6 = true
		}
	}
	if !gotAnyV4 || !gotAnyV6 {
		t.Fatalf("missing any-protocol kernel entries: v4=%v v6=%v entries=%+v", gotAnyV4, gotAnyV6, snap.Entries)
	}

	// 2. 删除最后一条 v4 any 规则时注入 DelRule 失败，验证 flags 完整回滚。
	maps.mu.Lock()
	maps.failDelRuleAt = maps.delRuleCalls + 1
	maps.mu.Unlock()
	if _, err := eng.BatchApplyRules(ctx, 2, nil, []uint64{1}); err == nil {
		t.Fatal("expected injected DelRule failure")
	}
	maps.mu.Lock()
	maps.failDelRuleAt = 0
	maps.mu.Unlock()
	if st := maps.nicStates[2]; st.Flags != wantFlags {
		t.Fatalf("Flags after rollback = %#x, want %#x", st.Flags, wantFlags)
	}

	// 3. 模式切换到 whitelist 时应保留 Flags。
	if _, err := eng.SetNicMode(ctx, 2, model.ModeWhitelist); err != nil {
		t.Fatalf("SetNicMode whitelist: %v", err)
	}
	if st := maps.nicStates[2]; st.Flags != wantFlags || st.Mode != bpf.ModeWhitelist {
		t.Fatalf("Flags/Mode lost on mode switch: %+v", st)
	}

	// 4. 正常删除 v4 any 后仅清 v4-black，保留 v6-white 与 IPv4 /32 具体规则掩码位。
	if _, err := eng.BatchApplyRules(ctx, 2, nil, []uint64{1}); err != nil {
		t.Fatalf("delete rule 1: %v", err)
	}
	if st := maps.nicStates[2]; st.Flags != bpf.NicFlagAnyV6White || st.MaskBitmap != (1<<31) {
		t.Fatalf("unexpected nic state after deleting v4 any: %+v", st)
	}

	// 5. 切回 setup 应清零全部 Flags（保留原始规则）。
	if _, err := eng.SetNicMode(ctx, 2, model.ModeSetup); err != nil {
		t.Fatalf("SetNicMode setup: %v", err)
	}
	if st := maps.nicStates[2]; st.Flags != 0 || st.MaskBitmap != 0 {
		t.Fatalf("expected Flags/MaskBitmap cleared in setup, got %+v", st)
	}
	raw, err := eng.ListRules(2, 0, 0)
	if err != nil || len(raw) != 2 {
		t.Fatalf("expected 2 retained raw rules in setup, got (%d, %v)", len(raw), err)
	}

	// 6. 从 setup 重新激活时应恢复 v6-white flag。
	if _, err := eng.SetNicMode(ctx, 2, model.ModeBlacklist); err != nil {
		t.Fatalf("SetNicMode blacklist: %v", err)
	}
	if st := maps.nicStates[2]; st.Flags != bpf.NicFlagAnyV6White {
		t.Fatalf("expected v6-white flag restored from setup, got %+v", st)
	}
}

func TestAnyProtocolPutNicStateFailureRollback(t *testing.T) {
	eng, maps, _ := newTestEngine()
	defer eng.Close()

	ctx := context.Background()
	if _, err := eng.AttachNic(ctx, 2, model.ModeBlacklist); err != nil {
		t.Fatalf("AttachNic: %v", err)
	}
	// 先写入一条具体 IPv4 TCP 规则作为基线。
	baseRule := model.Rule{
		RuleID: 1, Ifindex: 2, ListType: model.ListBlacklist, Direction: model.DirIngress,
		Family: model.FamilyIPv4, PeerIP: 0x0A000001, PrefixLen: 32, Protocol: model.ProtoTCP,
		DstPortStart: 80, DstPortEnd: 80,
	}
	if _, err := eng.BatchApplyRules(ctx, 2, []model.Rule{baseRule}, nil); err != nil {
		t.Fatalf("BatchApplyRules baseline: %v", err)
	}
	baseState := maps.nicStates[2]
	baseRulesLen := len(maps.rules)
	baseAddrsLen := len(maps.addrIDs)

	// 1. 首次启用通配规则（v4 黑 + v6 白）时注入 PutNicState 失败，验证 flags、位图、规则表、地址表与内存均零残留回滚。
	ip6 := [16]byte{0x20, 0x01, 0x0d, 0xb8}
	maps.mu.Lock()
	maps.failPutNicAt = maps.putNicCalls + 1
	maps.mu.Unlock()
	_, err := eng.BatchApplyRules(ctx, 2, []model.Rule{
		{
			RuleID: 2, Ifindex: 2, ListType: model.ListBlacklist, Direction: model.DirIngress,
			Family: model.FamilyIPv4, PeerIP: 0x0A000100, PrefixLen: 24, AnyProtocol: true,
		},
		{
			RuleID: 3, Ifindex: 2, ListType: model.ListWhitelist, Direction: model.DirEgress,
			Family: model.FamilyIPv6, PeerIPv6: ip6, PrefixLen: 32, AnyProtocol: true,
		},
	}, nil)
	if err == nil {
		t.Fatal("expected injected PutNicState failure when enabling any_protocol flags")
	}
	maps.mu.Lock()
	maps.failPutNicAt = 0
	maps.mu.Unlock()

	if st := maps.nicStates[2]; st != baseState {
		t.Fatalf("nic_state_val mismatch after enable failure rollback: got %+v, want %+v", st, baseState)
	}
	if len(maps.rules) != baseRulesLen || len(maps.addrIDs) != baseAddrsLen || len(maps.addr6IDs) != 0 {
		t.Fatalf("map residue after enable failure rollback: rules=%d(want %d) addr4=%d(want %d) addr6=%d(want 0)",
			len(maps.rules), baseRulesLen, len(maps.addrIDs), baseAddrsLen, len(maps.addr6IDs))
	}
	if raw, err := eng.ListRules(2, 0, 0); err != nil || len(raw) != 1 || raw[0].RuleID != 1 {
		t.Fatalf("raw rules mutated after rollback: (%+v, %v)", raw, err)
	}

	// 2. 撤除失败注入后重试应成功置位 flags。
	if _, err := eng.BatchApplyRules(ctx, 2, []model.Rule{
		{
			RuleID: 2, Ifindex: 2, ListType: model.ListBlacklist, Direction: model.DirIngress,
			Family: model.FamilyIPv4, PeerIP: 0x0A000100, PrefixLen: 24, AnyProtocol: true,
		},
		{
			RuleID: 3, Ifindex: 2, ListType: model.ListWhitelist, Direction: model.DirEgress,
			Family: model.FamilyIPv6, PeerIPv6: ip6, PrefixLen: 32, AnyProtocol: true,
		},
	}, nil); err != nil {
		t.Fatalf("retry enabling any_protocol failed: %v", err)
	}
	wantFlags := bpf.NicFlagAnyV4Black | bpf.NicFlagAnyV6White
	if st := maps.nicStates[2]; st.Flags != wantFlags {
		t.Fatalf("Flags after retry = %#x, want %#x", st.Flags, wantFlags)
	}

	// 3. 删除最后一条 v4 any 触发清除 flag 时注入 PutNicState 失败，验证仍保留原 flags 与全部规则/地址。
	rulesBeforeDel := len(maps.rules)
	addr4BeforeDel := len(maps.addrIDs)
	maps.mu.Lock()
	maps.failPutNicAt = maps.putNicCalls + 1
	maps.mu.Unlock()
	if _, err := eng.BatchApplyRules(ctx, 2, nil, []uint64{2}); err == nil {
		t.Fatal("expected injected PutNicState failure when clearing any_protocol flag")
	}
	maps.mu.Lock()
	maps.failPutNicAt = 0
	maps.mu.Unlock()

	if st := maps.nicStates[2]; st.Flags != wantFlags {
		t.Fatalf("Flags after clear failure rollback = %#x, want %#x", st.Flags, wantFlags)
	}
	if len(maps.rules) != rulesBeforeDel || len(maps.addrIDs) != addr4BeforeDel {
		t.Fatalf("map residue after clear failure rollback: rules=%d(want %d) addr4=%d(want %d)",
			len(maps.rules), rulesBeforeDel, len(maps.addrIDs), addr4BeforeDel)
	}
}
