package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"ebpf-firewall/internal/bpf"
	"ebpf-firewall/internal/config"
	"ebpf-firewall/internal/model"
)

// NicSummary 描述单张已挂载网卡的控制面摘要信息。
type NicSummary struct {
	Ifindex        uint32
	Mode           model.NicMode
	BlacklistCount uint64
	WhitelistCount uint64
	SwapDirection  bool
}

// MapUsageInfo 描述内核核心 Map 的使用量与配置上限。
type MapUsageInfo struct {
	Name     string
	Used     uint64
	Capacity uint64
}

// DaemonStatus 描述 GetStatus 返回的系统全局运行状态。
type DaemonStatus struct {
	Ready           bool
	Version         string
	StartedAtUnixNs int64
	Nics            []NicSummary
	MapUsages       []MapUsageInfo
}

// BatchResult 描述单次 BatchApplyRules 事务的结果统计。
type BatchResult struct {
	UpsertedCount uint64
	DeletedCount  uint64
	Nic           NicSummary
}

// SyncResult 描述单次 SyncRules 全量同步事务的结果统计。
type SyncResult struct {
	AddedCount   uint64
	UpdatedCount uint64
	DeletedCount uint64
	Nic          NicSummary
}

// BlockLog 描述解码后的实时阻断日志事件（不含 Rule ID）。
type BlockLog struct {
	TimestampNs uint64
	Ifindex     uint32
	Direction   model.Direction
	Mode        model.NicMode
	Reason      model.BlockReason
	Protocol    model.Protocol
	Family      model.IpFamily
	SrcIP       uint32
	DstIP       uint32
	SrcIPv6     [16]byte
	DstIPv6     [16]byte
	SrcPort     uint16
	DstPort     uint16
}

// KernelNicState 描述直读 nic_state_map 的网卡状态。
type KernelNicState struct {
	Ifindex     uint32
	Mode        model.NicMode
	Flags       uint8
	MaskBitmap  uint32
	Mask6Bitmap [4]uint32
}

// KernelRuleEntry 描述直读 rule_lpm_map 与 addr_id_map/addr6_id_map 还原的内核拆编条目。
type KernelRuleEntry struct {
	Ifindex     uint32
	ListType    model.ListType
	Direction   model.Direction
	Protocol    model.Protocol
	AnyProtocol bool
	AddrID      uint32
	Family      model.IpFamily
	PeerIP      uint32
	PeerIPv6    [16]byte
	IPMasklen   uint32
	DstPort     uint32
	PortMasklen uint32
	HitCount    uint64
}

// KernelDebugSnapshot 描述 DebugListKernelRules 返回的内核态数据快照。
type KernelDebugSnapshot struct {
	NicStates []KernelNicState
	Entries   []KernelRuleEntry
}

// ConntrackEntry 描述直读 conntrack_map/conntrack6_map 并还原字节序后的归一化连接条目。
type ConntrackEntry struct {
	Ifindex    uint32
	Family     model.IpFamily
	IPA        uint32
	IPB        uint32
	IPAv6      [16]byte
	IPBv6      [16]byte
	PortA      uint16
	PortB      uint16
	Protocol   model.Protocol
	LastSeenNs uint64
	Flags      uint32
	IdleMs     int64
	TTLMs      int64
}

type nicState struct {
	ifindex        uint32
	mode           model.NicMode
	swapDirection  bool
	rawRules       map[uint64]model.Rule
	compiledRefs   map[model.CompiledKey]uint64
	maskCounts     [33]uint64
	bitmap         uint32
	mask6Counts    [129]uint64
	bitmap6        [4]uint32
	flags          uint8
	blacklistCount uint64
	whitelistCount uint64
}

func (n *nicState) summary() NicSummary {
	return NicSummary{
		Ifindex:        n.ifindex,
		Mode:           n.mode,
		BlacklistCount: n.blacklistCount,
		WhitelistCount: n.whitelistCount,
		SwapDirection:  n.swapDirection,
	}
}

type logSubscriber struct {
	ifindex uint32
	ch      chan BlockLog
}

// Engine 是守护进程的控制面核心，负责串行协调挂载、模式、规则事务、回滚、老化与日志分发。
type Engine struct {
	cfg       config.DaemonConfig
	version   string
	startedAt time.Time
	logger    *slog.Logger

	maps      MapStore
	tc        TCController
	perf      PerfEventSource
	ingressFD int
	egressFD  int

	// writeSem 串行化全部控制面写操作，支持等待超时与 Context 取消。
	writeSem chan struct{}

	// stateMu 仅保护内存状态快照的原子提交与无锁读。
	stateMu               sync.RWMutex
	ready                 bool
	closed                bool
	nics                  map[uint32]*nicState
	addrs                 *addrTable
	compiledAll           uint64
	lastCTCount           uint64
	lastCT6Count          uint64
	nowMonotonic          func() uint64
	linkReconcileInterval time.Duration

	subMu     sync.RWMutex
	nextSubID uint64
	subs      map[uint64]logSubscriber

	bgCancel context.CancelFunc
	bgWG     sync.WaitGroup
}

// New 创建控制面引擎实例（需在调用 StartBackground 之前或之后保持对象生命周期）。
func New(
	cfg config.DaemonConfig,
	versionStr string,
	maps MapStore,
	tcMgr TCController,
	perfSrc PerfEventSource,
	ingressFD, egressFD int,
	logger *slog.Logger,
) *Engine {
	if logger == nil {
		logger = slog.Default()
	}
	sem := make(chan struct{}, 1)
	sem <- struct{}{}

	return &Engine{
		cfg:                   cfg,
		version:               versionStr,
		startedAt:             time.Now(),
		logger:                logger,
		maps:                  maps,
		tc:                    tcMgr,
		perf:                  perfSrc,
		ingressFD:             ingressFD,
		egressFD:              egressFD,
		writeSem:              sem,
		ready:                 true,
		nics:                  make(map[uint32]*nicState),
		addrs:                 newAddrTable(),
		subs:                  make(map[uint64]logSubscriber),
		nowMonotonic:          systemMonotonicNs,
		linkReconcileInterval: 10 * time.Second,
	}
}

func systemMonotonicNs() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return uint64(ts.Sec)*1e9 + uint64(ts.Nsec)
}

// StartBackground 启动连接表巡检、Perf 阻断日志分发与运行期网卡销毁监听协程。
func (e *Engine) StartBackground(parent context.Context) {
	ctx, cancel := context.WithCancel(parent)
	e.bgCancel = cancel

	if e.cfg.CTGCInterval > 0 {
		e.bgWG.Add(1)
		go func() {
			defer e.bgWG.Done()
			e.runConntrackGC(ctx)
		}()
	}

	if e.perf != nil {
		e.bgWG.Add(1)
		go func() {
			defer e.bgWG.Done()
			e.runPerfReader(ctx)
		}()
	}

	if e.tc != nil {
		e.bgWG.Add(1)
		go func() {
			defer e.bgWG.Done()
			e.runLinkDeleteWatcher(ctx)
		}()
	}
}

// Close 停止后台协程并按专属标识精准卸载全部已挂载网卡，不触发宿主机 clsact 误伤。
func (e *Engine) Close() error {
	if e.bgCancel != nil {
		e.bgCancel()
	}
	if e.perf != nil {
		_ = e.perf.Close()
	}
	e.bgWG.Wait()

	e.closeAllSubscribers()

	ctx, cancel := context.WithTimeout(context.Background(), e.cfg.ShutdownTimeout)
	defer cancel()

	var errs []error
	if err := e.acquireWriteLock(ctx); err != nil {
		errs = append(errs, fmt.Errorf("acquire write lock on shutdown: %w", err))
	} else {
		defer e.releaseWriteLock()

		e.stateMu.Lock()
		e.ready = false
		e.closed = true
		ifindexes := make([]uint32, 0, len(e.nics))
		for idx := range e.nics {
			ifindexes = append(ifindexes, idx)
		}
		e.stateMu.Unlock()

		for _, idx := range ifindexes {
			if err := e.detachNicLocked(idx); err != nil {
				errs = append(errs, fmt.Errorf("detach ifindex %d on shutdown: %w", idx, err))
			}
		}
	}
	return errors.Join(errs...)
}

func (e *Engine) acquireWriteLock(ctx context.Context) error {
	timeout := e.cfg.WriteLockTimeout
	if timeout <= 0 {
		timeout = config.DefaultWriteLockTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-e.writeSem:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ErrWriteLockTimeout
	}
}

func (e *Engine) releaseWriteLock() {
	e.writeSem <- struct{}{}
}

func (e *Engine) ensureReadyLocked() error {
	e.stateMu.RLock()
	defer e.stateMu.RUnlock()
	if e.closed || !e.ready {
		return ErrNotReady
	}
	return nil
}

// AttachNic 按 ifindex 挂载指定网卡并初始化运行模式（默认建设模式、正常出入方向视角）。
func (e *Engine) AttachNic(ctx context.Context, ifindex uint32, mode model.NicMode) (NicSummary, error) {
	return e.AttachNicWithOptions(ctx, ifindex, mode, false)
}

// AttachNicWithOptions 按 ifindex 挂载指定网卡并初始化运行模式；
// 当 swapDirection 为 true 时仅互换传入 TC 的 ingress/egress 入口 FD（TC 挂点 Filter 名称仍按挂点固定）。
func (e *Engine) AttachNicWithOptions(
	ctx context.Context,
	ifindex uint32,
	mode model.NicMode,
	swapDirection bool,
) (NicSummary, error) {
	if ifindex == 0 {
		return NicSummary{}, fmt.Errorf("%w: ifindex must be > 0", ErrInvalidArgument)
	}
	if mode == 0 {
		mode = model.ModeSetup
	}
	if !mode.Valid() {
		return NicSummary{}, fmt.Errorf("%w: invalid mode %d", ErrInvalidArgument, mode)
	}

	if err := e.acquireWriteLock(ctx); err != nil {
		return NicSummary{}, err
	}
	defer e.releaseWriteLock()

	if err := e.ensureReadyLocked(); err != nil {
		return NicSummary{}, err
	}

	e.stateMu.RLock()
	_, exists := e.nics[ifindex]
	nicCount := uint32(len(e.nics))
	e.stateMu.RUnlock()

	if exists {
		return NicSummary{}, fmt.Errorf("%w: ifindex %d", ErrNicAlreadyAttached, ifindex)
	}
	if nicCount >= e.cfg.NicMapSize {
		return NicSummary{}, fmt.Errorf("%w: nic_state_map capacity (%d) reached", ErrResourceExhausted, e.cfg.NicMapSize)
	}

	bpfMode, err := mode.ToBPF()
	if err != nil {
		return NicSummary{}, err
	}
	if err := e.maps.PutNicState(ifindex, bpf.NicStateVal{Mode: bpfMode, MaskBitmap: 0}); err != nil {
		return NicSummary{}, fmt.Errorf("write nic_state_map for ifindex %d: %w", ifindex, err)
	}

	ingFD, egFD := e.ingressFD, e.egressFD
	if swapDirection {
		ingFD, egFD = egFD, ingFD
	}
	if err := e.tc.Attach(ifindex, ingFD, egFD); err != nil {
		_ = e.maps.DelNicState(ifindex)
		return NicSummary{}, err
	}

	ns := &nicState{
		ifindex:       ifindex,
		mode:          mode,
		swapDirection: swapDirection,
		rawRules:      make(map[uint64]model.Rule),
		compiledRefs:  make(map[model.CompiledKey]uint64),
	}

	e.stateMu.Lock()
	e.nics[ifindex] = ns
	summary := ns.summary()
	e.stateMu.Unlock()

	e.logger.Info("nic attached", "ifindex", ifindex, "mode", mode.String(), "swap_direction", swapDirection)
	return summary, nil
}

// DetachNic 卸载指定网卡并清理该网卡全部内存与内核规则。
func (e *Engine) DetachNic(ctx context.Context, ifindex uint32) error {
	if ifindex == 0 {
		return fmt.Errorf("%w: ifindex must be > 0", ErrInvalidArgument)
	}
	if err := e.acquireWriteLock(ctx); err != nil {
		return err
	}
	defer e.releaseWriteLock()

	if err := e.ensureReadyLocked(); err != nil {
		return err
	}
	return e.detachNicLocked(ifindex)
}

// HandleLinkDeleted 响应运行期网卡被宿主机直接销毁事件，自动清理内存、内核残留与挂载名额。
func (e *Engine) HandleLinkDeleted(ctx context.Context, ifindex uint32) error {
	if ifindex == 0 {
		return nil
	}
	if err := e.acquireWriteLock(ctx); err != nil {
		return err
	}
	defer e.releaseWriteLock()

	e.stateMu.RLock()
	_, exists := e.nics[ifindex]
	closed := e.closed
	e.stateMu.RUnlock()

	if closed || !exists {
		return nil
	}
	err := e.detachNicLocked(ifindex)
	if err == nil {
		e.logger.Warn("auto cleaned vanished nic", "ifindex", ifindex)
	}
	return err
}

func (e *Engine) detachNicLocked(ifindex uint32) error {
	e.stateMu.RLock()
	nic, exists := e.nics[ifindex]
	e.stateMu.RUnlock()
	if !exists {
		return fmt.Errorf("%w: ifindex %d", ErrNicNotAttached, ifindex)
	}

	var errs []error
	if err := e.tc.Detach(ifindex); err != nil {
		errs = append(errs, err)
	}
	if err := e.maps.DelNicState(ifindex); err != nil {
		errs = append(errs, err)
	}

	if err := e.purgeCompiledRulesLocked(nic); err != nil {
		errs = append(errs, err)
	}

	if len(errs) > 0 {
		// 若卸载或内核清理存在失败，保留网卡记录以便后续重试或停机扫尾，避免状态失账。
		return errors.Join(errs...)
	}

	e.stateMu.Lock()
	delete(e.nics, ifindex)
	e.stateMu.Unlock()

	e.logger.Info("nic detached", "ifindex", ifindex)
	return nil
}

func (e *Engine) purgeCompiledRulesLocked(nic *nicState) error {
	if len(nic.compiledRefs) == 0 {
		return nil
	}

	var errs []error
	deletedByAddr := make(map[addrKey][]model.CompiledKey)
	deletedRules := make(map[model.CompiledKey]struct{}, len(nic.compiledRefs))
	addrDec := make(map[addrKey]uint64)

	// 步骤 1：在 stateMu 锁外删除 rule_lpm_map；删除失败的条目保留在待清理集合，不扣减引用。
	for ck := range nic.compiledRefs {
		ak := cidrAddrKey(ck.CIDR)
		if aid, ok := e.addrs.lookupID(ak); ok {
			rk, err := toBPFRuleKey(ck, aid)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if err := e.maps.DelRule(rk); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		deletedRules[ck] = struct{}{}
		deletedByAddr[ak] = append(deletedByAddr[ak], ck)
		addrDec[ak]++
	}

	// 步骤 2：在 stateMu 锁外摘除引用归零的 AddrID；失败时回退该地址对应规则的清理标记，保持引用不变量可幂等重试。
	type addrPatch struct {
		key      addrKey
		id       uint32
		newCount uint64
		deleted  bool
	}
	var patches []addrPatch
	for ak, dec := range addrDec {
		ent, ok := e.addrs.byKey[ak]
		if !ok {
			continue
		}
		if ent.refCount <= dec {
			if err := delAddrID(e.maps, ak); err != nil {
				errs = append(errs, err)
				for _, ck := range deletedByAddr[ak] {
					delete(deletedRules, ck)
				}
				continue
			}
			patches = append(patches, addrPatch{key: ak, id: ent.id, deleted: true})
		} else {
			patches = append(patches, addrPatch{key: ak, id: ent.id, newCount: ent.refCount - dec})
		}
	}

	// 步骤 3：仅在纯内存状态提交阶段短暂持锁（零内核 I/O）。
	e.stateMu.Lock()
	e.compiledAll -= uint64(len(deletedRules))
	for _, p := range patches {
		if p.deleted {
			delete(e.addrs.byKey, p.key)
			delete(e.addrs.usedID, p.id)
			e.addrs.decFamily(p.key.family)
		} else {
			e.addrs.byKey[p.key] = addrEntry{id: p.id, refCount: p.newCount}
		}
	}
	if len(deletedRules) == len(nic.compiledRefs) {
		nic.compiledRefs = make(map[model.CompiledKey]uint64)
		nic.maskCounts = [33]uint64{}
		nic.bitmap = 0
		nic.mask6Counts = [129]uint64{}
		nic.bitmap6 = [4]uint32{}
		nic.flags = 0
	} else {
		for ck := range deletedRules {
			delete(nic.compiledRefs, ck)
		}
		var maskCounts [33]uint64
		var bitmap uint32
		var mask6Counts [129]uint64
		var bitmap6 [4]uint32
		var flags uint8
		for ck := range nic.compiledRefs {
			flags |= anyProtocolFlagFor(ck)
			ml := ck.CIDR.MaskLen
			if ck.CIDR.Family == model.FamilyIPv6 {
				mask6Counts[ml]++
				bitmap6[(ml-1)/32] |= uint32(1) << ((ml - 1) % 32)
			} else {
				maskCounts[ml]++
				bitmap |= uint32(1) << (ml - 1)
			}
		}
		nic.maskCounts = maskCounts
		nic.bitmap = bitmap
		nic.mask6Counts = mask6Counts
		nic.bitmap6 = bitmap6
		nic.flags = flags
	}
	e.stateMu.Unlock()

	return errors.Join(errs...)
}

func (e *Engine) snapshotRuleVal(key bpf.RuleLpmKey) bpf.RuleLpmVal {
	ls, ok := e.maps.(RuleLookupStore)
	if !ok {
		return bpf.RuleLpmVal{}
	}
	val, exists, err := ls.LookupRule(key)
	if err != nil || !exists {
		return bpf.RuleLpmVal{}
	}
	return val
}

// SetNicMode 切换指定网卡运行模式，并在切入/切出建设模式时触发内核 Map 清理或预编译下发。
func (e *Engine) SetNicMode(ctx context.Context, ifindex uint32, targetMode model.NicMode) (NicSummary, error) {
	if ifindex == 0 {
		return NicSummary{}, fmt.Errorf("%w: ifindex must be > 0", ErrInvalidArgument)
	}
	if !targetMode.Valid() {
		return NicSummary{}, fmt.Errorf("%w: invalid mode %d", ErrInvalidArgument, targetMode)
	}

	if err := e.acquireWriteLock(ctx); err != nil {
		return NicSummary{}, err
	}
	defer e.releaseWriteLock()

	if err := e.ensureReadyLocked(); err != nil {
		return NicSummary{}, err
	}

	e.stateMu.RLock()
	nic, exists := e.nics[ifindex]
	e.stateMu.RUnlock()
	if !exists {
		return NicSummary{}, fmt.Errorf("%w: ifindex %d", ErrNicNotAttached, ifindex)
	}
	if nic.mode == targetMode {
		return nic.summary(), nil
	}

	// 场景 1：非建设模式 -> 建设模式：先切内核模式与清位图，再清内核规则与归零地址；内存原始规则保留。
	if nic.mode != model.ModeSetup && targetMode == model.ModeSetup {
		if err := e.transitionToSetup(nic); err != nil {
			return NicSummary{}, err
		}
		e.logger.Info("nic mode switched to setup (kernel rules cleared, raw rules retained)",
			"ifindex", ifindex, "raw_rules", len(nic.rawRules))
		return nic.summary(), nil
	}

	// 场景 2：建设模式 -> 非建设模式：将内存中持有的原始规则一次性编译事务写入内核 Map。
	if nic.mode == model.ModeSetup && targetMode != model.ModeSetup {
		if err := e.applyCompiledTransaction(nic, nic.rawRules, targetMode); err != nil {
			return NicSummary{}, err
		}
		e.logger.Info("nic mode switched from setup to active (rules compiled into kernel)",
			"ifindex", ifindex, "mode", targetMode.String(), "raw_rules", len(nic.rawRules))
		return nic.summary(), nil
	}

	// 场景 3：非建设模式间切换：仅原子切换 nic_state_map 中的运行模式，不改动连接表与内核规则。
	bpfMode, err := targetMode.ToBPF()
	if err != nil {
		return NicSummary{}, err
	}
	if err := e.maps.PutNicState(ifindex, bpf.NicStateVal{Mode: bpfMode, Flags: nic.flags, MaskBitmap: nic.bitmap, Mask6Bitmap: nic.bitmap6}); err != nil {
		return NicSummary{}, fmt.Errorf("update nic_state_map mode: %w", err)
	}

	e.stateMu.Lock()
	nic.mode = targetMode
	summary := nic.summary()
	e.stateMu.Unlock()

	e.logger.Info("nic mode switched", "ifindex", ifindex, "mode", targetMode.String())
	return summary, nil
}

func (e *Engine) transitionToSetup(nic *nicState) error {
	oldMode := nic.mode
	oldBPFMode, err := oldMode.ToBPF()
	if err != nil {
		return err
	}

	var undo []func()
	rollback := func() {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
	}

	// 1. 先在内核置为建设模式（双栈位图清零），立即放行流量。
	if err := e.maps.PutNicState(nic.ifindex, bpf.NicStateVal{Mode: bpf.ModeSetup}); err != nil {
		return fmt.Errorf("set setup mode in kernel: %w", err)
	}
	undo = append(undo, func() {
		_ = e.maps.PutNicState(nic.ifindex, bpf.NicStateVal{Mode: oldBPFMode, Flags: nic.flags, MaskBitmap: nic.bitmap, Mask6Bitmap: nic.bitmap6})
	})

	// 2. 删除该网卡全部已编译内核规则条目并准备地址引用释放。
	addrDec := make(map[addrKey]uint64)
	for ck := range nic.compiledRefs {
		ak := cidrAddrKey(ck.CIDR)
		aid, ok := e.addrs.lookupID(ak)
		if !ok {
			continue
		}
		rk, err := toBPFRuleKey(ck, aid)
		if err != nil {
			rollback()
			return err
		}
		prevRuleVal := e.snapshotRuleVal(rk)
		if err := e.maps.DelRule(rk); err != nil {
			rollback()
			return fmt.Errorf("delete kernel rule during setup transition: %w", err)
		}
		ruleKeyCopy := rk
		undo = append(undo, func() {
			_ = e.maps.PutRule(ruleKeyCopy, prevRuleVal)
		})
		addrDec[ak]++
	}

	// 3. 删除全局引用归零的 AddrID（IPv4/IPv6 分表）。
	type addrPatch struct {
		key      addrKey
		prev     addrEntry
		newCount uint64
		deleted  bool
	}
	var patches []addrPatch
	for ak, dec := range addrDec {
		ent, ok := e.addrs.byKey[ak]
		if !ok {
			continue
		}
		if ent.refCount <= dec {
			if err := delAddrID(e.maps, ak); err != nil {
				rollback()
				return fmt.Errorf("delete %s during setup transition: %w", addrMapName(ak), err)
			}
			akCopy := ak
			idCopy := ent.id
			undo = append(undo, func() {
				_ = putAddrID(e.maps, akCopy, idCopy)
			})
			patches = append(patches, addrPatch{key: ak, prev: ent, deleted: true})
		} else {
			patches = append(patches, addrPatch{key: ak, prev: ent, newCount: ent.refCount - dec})
		}
	}

	e.stateMu.Lock()
	e.compiledAll -= uint64(len(nic.compiledRefs))
	for _, p := range patches {
		if p.deleted {
			delete(e.addrs.byKey, p.key)
			delete(e.addrs.usedID, p.prev.id)
			e.addrs.decFamily(p.key.family)
		} else {
			p.prev.refCount = p.newCount
			e.addrs.byKey[p.key] = p.prev
		}
	}
	nic.compiledRefs = make(map[model.CompiledKey]uint64)
	nic.maskCounts = [33]uint64{}
	nic.bitmap = 0
	nic.mask6Counts = [129]uint64{}
	nic.bitmap6 = [4]uint32{}
	nic.flags = 0
	nic.mode = model.ModeSetup
	e.stateMu.Unlock()

	return nil
}

// BatchApplyRules 增量批量新增/覆盖及按 Rule ID 删除规则（单网卡内严格事务语义）。
func (e *Engine) BatchApplyRules(
	ctx context.Context,
	ifindex uint32,
	upserts []model.Rule,
	deleteIDs []uint64,
) (BatchResult, error) {
	if ifindex == 0 {
		return BatchResult{}, fmt.Errorf("%w: ifindex must be > 0", ErrInvalidArgument)
	}

	normUpserts := make([]model.Rule, 0, len(upserts))
	for _, r := range upserts {
		if r.Ifindex == 0 {
			r.Ifindex = ifindex
		} else if r.Ifindex != ifindex {
			return BatchResult{}, fmt.Errorf("%w: rule %d ifindex %d != target %d",
				ErrInvalidArgument, r.RuleID, r.Ifindex, ifindex)
		}
		nr, err := r.NormalizeAndValidate()
		if err != nil {
			return BatchResult{}, fmt.Errorf("%w: %v", ErrInvalidArgument, err)
		}
		normUpserts = append(normUpserts, nr)
	}
	for _, id := range deleteIDs {
		if id == 0 {
			return BatchResult{}, fmt.Errorf("%w: delete rule_id must be > 0", ErrInvalidArgument)
		}
	}

	if err := e.acquireWriteLock(ctx); err != nil {
		return BatchResult{}, err
	}
	defer e.releaseWriteLock()

	if err := e.ensureReadyLocked(); err != nil {
		return BatchResult{}, err
	}

	e.stateMu.RLock()
	nic, exists := e.nics[ifindex]
	e.stateMu.RUnlock()
	if !exists {
		return BatchResult{}, fmt.Errorf("%w: ifindex %d", ErrNicNotAttached, ifindex)
	}

	targetRaw := make(map[uint64]model.Rule, len(nic.rawRules)+len(normUpserts))
	for id, r := range nic.rawRules {
		targetRaw[id] = r
	}
	var upserted, deleted uint64
	for _, r := range normUpserts {
		targetRaw[r.RuleID] = r
		upserted++
	}
	for _, id := range deleteIDs {
		if _, ok := targetRaw[id]; ok {
			delete(targetRaw, id)
			deleted++
		}
	}

	if err := e.commitRawAndKernelLocked(nic, targetRaw); err != nil {
		return BatchResult{}, err
	}
	return BatchResult{
		UpsertedCount: upserted,
		DeletedCount:  deleted,
		Nic:           nic.summary(),
	}, nil
}

// SyncRules 使用完整期望规则集对指定网卡做差量对账并原子提交（同 ID 后发覆盖先发）。
func (e *Engine) SyncRules(ctx context.Context, ifindex uint32, desired []model.Rule) (SyncResult, error) {
	if ifindex == 0 {
		return SyncResult{}, fmt.Errorf("%w: ifindex must be > 0", ErrInvalidArgument)
	}

	targetRaw := make(map[uint64]model.Rule, len(desired))
	for _, r := range desired {
		if r.Ifindex == 0 {
			r.Ifindex = ifindex
		} else if r.Ifindex != ifindex {
			return SyncResult{}, fmt.Errorf("%w: rule %d ifindex %d != target %d",
				ErrInvalidArgument, r.RuleID, r.Ifindex, ifindex)
		}
		nr, err := r.NormalizeAndValidate()
		if err != nil {
			return SyncResult{}, fmt.Errorf("%w: %v", ErrInvalidArgument, err)
		}
		targetRaw[nr.RuleID] = nr
	}

	if err := e.acquireWriteLock(ctx); err != nil {
		return SyncResult{}, err
	}
	defer e.releaseWriteLock()

	if err := e.ensureReadyLocked(); err != nil {
		return SyncResult{}, err
	}

	e.stateMu.RLock()
	nic, exists := e.nics[ifindex]
	e.stateMu.RUnlock()
	if !exists {
		return SyncResult{}, fmt.Errorf("%w: ifindex %d", ErrNicNotAttached, ifindex)
	}

	var added, updated, deleted uint64
	for id, newR := range targetRaw {
		oldR, ok := nic.rawRules[id]
		if !ok {
			added++
		} else if oldR != newR {
			updated++
		}
	}
	for id := range nic.rawRules {
		if _, ok := targetRaw[id]; !ok {
			deleted++
		}
	}

	if err := e.commitRawAndKernelLocked(nic, targetRaw); err != nil {
		return SyncResult{}, err
	}
	return SyncResult{
		AddedCount:   added,
		UpdatedCount: updated,
		DeletedCount: deleted,
		Nic:          nic.summary(),
	}, nil
}

func (e *Engine) commitRawAndKernelLocked(nic *nicState, targetRaw map[uint64]model.Rule) error {
	if nic.mode == model.ModeSetup {
		bl, wl := countRawByList(targetRaw)
		e.stateMu.Lock()
		nic.rawRules = targetRaw
		nic.blacklistCount = bl
		nic.whitelistCount = wl
		e.stateMu.Unlock()
		return nil
	}
	return e.applyCompiledTransaction(nic, targetRaw, nic.mode)
}

func (e *Engine) applyCompiledTransaction(nic *nicState, targetRaw map[uint64]model.Rule, targetMode model.NicMode) error {
	newRefs, newMaskCounts, newBitmap, newMask6Counts, newBitmap6, newFlags, err := compileRulesMap(targetRaw)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidArgument, err)
	}

	var toAdd []model.CompiledKey
	var toDel []model.CompiledKey
	for ck := range newRefs {
		if _, exists := nic.compiledRefs[ck]; !exists {
			toAdd = append(toAdd, ck)
		}
	}
	for ck := range nic.compiledRefs {
		if _, exists := newRefs[ck]; !exists {
			toDel = append(toDel, ck)
		}
	}

	// 计算全局 AddrID 引用变更（IPv4/IPv6 共用 ID 池，分表计数）。
	addrDelta := make(map[addrKey]int64)
	for _, ck := range toAdd {
		addrDelta[cidrAddrKey(ck.CIDR)]++
	}
	for _, ck := range toDel {
		addrDelta[cidrAddrKey(ck.CIDR)]--
	}

	// 预先为所有新激活地址分配 ID 并分别核验 addr_id_map / addr6_id_map 峰值容量。
	pendingAddrs := make(map[addrKey]uint32)
	reservedIDs := make(map[uint32]struct{})
	var needAddV4, needAddV6 uint64
	for ak, delta := range addrDelta {
		if delta <= 0 {
			continue
		}
		if _, exists := e.addrs.lookupID(ak); exists {
			continue
		}
		id, err := e.allocUniqueID(reservedIDs)
		if err != nil {
			return err
		}
		reservedIDs[id] = struct{}{}
		pendingAddrs[ak] = id
		if ak.family == model.FamilyIPv6 {
			needAddV6++
		} else {
			needAddV4++
		}
	}

	curV4 := e.addrs.countByFamily(model.FamilyIPv4)
	curV6 := e.addrs.countByFamily(model.FamilyIPv6)
	if curV4+needAddV4 > uint64(e.cfg.AddrMapSize) {
		return fmt.Errorf("%w: addr_id_map capacity (%d) exceeded (current=%d, need_add=%d)",
			ErrResourceExhausted, e.cfg.AddrMapSize, curV4, needAddV4)
	}
	if curV6+needAddV6 > uint64(e.cfg.Addr6MapSize) {
		return fmt.Errorf("%w: addr6_id_map capacity (%d) exceeded (current=%d, need_add=%d)",
			ErrResourceExhausted, e.cfg.Addr6MapSize, curV6, needAddV6)
	}
	if e.compiledAll+uint64(len(toAdd)) > uint64(e.cfg.RuleMapSize) {
		return fmt.Errorf("%w: rule_lpm_map capacity (%d) exceeded (current=%d, need_add=%d)",
			ErrResourceExhausted, e.cfg.RuleMapSize, e.compiledAll, len(toAdd))
	}

	resolveAddrID := func(ak addrKey) (uint32, bool) {
		if id, ok := e.addrs.lookupID(ak); ok {
			return id, true
		}
		id, ok := pendingAddrs[ak]
		return id, ok
	}

	var undo []func()
	rollback := func() {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
	}

	oldMode := nic.mode
	oldBPFMode, err := oldMode.ToBPF()
	if err != nil {
		return err
	}
	targetBPFMode, err := targetMode.ToBPF()
	if err != nil {
		return err
	}
	oldBitmap := nic.bitmap
	oldBitmap6 := nic.bitmap6
	oldFlags := nic.flags

	// 步骤 1：先写入新增的地址 ID 到 addr_id_map / addr6_id_map。
	for ak, id := range pendingAddrs {
		if err := putAddrID(e.maps, ak, id); err != nil {
			rollback()
			return fmt.Errorf("put %s: %w", addrMapName(ak), err)
		}
		akCopy := ak
		undo = append(undo, func() {
			_ = delAddrID(e.maps, akCopy)
		})
	}

	// 步骤 2：写入新增规则前缀到共享 rule_lpm_map。
	for _, ck := range toAdd {
		ak := cidrAddrKey(ck.CIDR)
		aid, ok := resolveAddrID(ak)
		if !ok {
			rollback()
			return fmt.Errorf("internal error: missing addr_id for %+v", ak)
		}
		rk, err := toBPFRuleKey(ck, aid)
		if err != nil {
			rollback()
			return err
		}
		if err := e.maps.PutRule(rk, bpf.RuleLpmVal{}); err != nil {
			rollback()
			return fmt.Errorf("put rule_lpm_map: %w", err)
		}
		rkCopy := rk
		undo = append(undo, func() {
			_ = e.maps.DelRule(rkCopy)
		})
	}

	// 步骤 3：置位双栈新增掩码位图、通配协议开关或切换目标模式（保证旧规则摘除前新规则已就绪）。
	unionBitmap := oldBitmap | newBitmap
	unionBitmap6 := [4]uint32{
		oldBitmap6[0] | newBitmap6[0],
		oldBitmap6[1] | newBitmap6[1],
		oldBitmap6[2] | newBitmap6[2],
		oldBitmap6[3] | newBitmap6[3],
	}
	unionFlags := oldFlags | newFlags
	curKernelBitmap := oldBitmap
	curKernelBitmap6 := oldBitmap6
	curKernelFlags := oldFlags
	curKernelMode := oldBPFMode
	if unionBitmap != oldBitmap || unionBitmap6 != oldBitmap6 || unionFlags != oldFlags || targetBPFMode != oldBPFMode {
		if err := e.maps.PutNicState(nic.ifindex, bpf.NicStateVal{Mode: targetBPFMode, Flags: unionFlags, MaskBitmap: unionBitmap, Mask6Bitmap: unionBitmap6}); err != nil {
			rollback()
			return fmt.Errorf("update nic_state_map (enable new bits): %w", err)
		}
		prevMode := curKernelMode
		prevFlags := curKernelFlags
		prevBmp := curKernelBitmap
		prevBmp6 := curKernelBitmap6
		undo = append(undo, func() {
			_ = e.maps.PutNicState(nic.ifindex, bpf.NicStateVal{Mode: prevMode, Flags: prevFlags, MaskBitmap: prevBmp, Mask6Bitmap: prevBmp6})
		})
		curKernelMode = targetBPFMode
		curKernelFlags = unionFlags
		curKernelBitmap = unionBitmap
		curKernelBitmap6 = unionBitmap6
	}

	// 步骤 4：若需清除不再使用的掩码 bit 或通配开关，先更新 nic_state_map 清除，再删下游规则。
	if newBitmap != curKernelBitmap || newBitmap6 != curKernelBitmap6 || newFlags != curKernelFlags {
		if err := e.maps.PutNicState(nic.ifindex, bpf.NicStateVal{Mode: curKernelMode, Flags: newFlags, MaskBitmap: newBitmap, Mask6Bitmap: newBitmap6}); err != nil {
			rollback()
			return fmt.Errorf("update nic_state_map (clear old bits): %w", err)
		}
		prevMode := curKernelMode
		prevFlags := curKernelFlags
		prevBmp := curKernelBitmap
		prevBmp6 := curKernelBitmap6
		undo = append(undo, func() {
			_ = e.maps.PutNicState(nic.ifindex, bpf.NicStateVal{Mode: prevMode, Flags: prevFlags, MaskBitmap: prevBmp, Mask6Bitmap: prevBmp6})
		})
	}

	for _, ck := range toDel {
		ak := cidrAddrKey(ck.CIDR)
		aid, ok := e.addrs.lookupID(ak)
		if !ok {
			continue
		}
		rk, err := toBPFRuleKey(ck, aid)
		if err != nil {
			rollback()
			return err
		}
		prevRuleVal := e.snapshotRuleVal(rk)
		if err := e.maps.DelRule(rk); err != nil {
			rollback()
			return fmt.Errorf("delete obsolete rule_lpm_map: %w", err)
		}
		rkCopy := rk
		undo = append(undo, func() {
			_ = e.maps.PutRule(rkCopy, prevRuleVal)
		})
	}

	// 步骤 5：最后摘除全局引用计数归零的 AddrID（IPv4/IPv6 分表）。
	type addrMutation struct {
		key       addrKey
		newEntry  addrEntry
		isNew     bool
		isDeleted bool
	}
	var addrMutations []addrMutation
	for ak, delta := range addrDelta {
		if delta == 0 {
			continue
		}
		if id, isNew := pendingAddrs[ak]; isNew {
			addrMutations = append(addrMutations, addrMutation{
				key:      ak,
				newEntry: addrEntry{id: id, refCount: uint64(delta)},
				isNew:    true,
			})
			continue
		}
		ent, ok := e.addrs.byKey[ak]
		if !ok {
			continue
		}
		newCount := int64(ent.refCount) + delta
		if newCount <= 0 {
			if err := delAddrID(e.maps, ak); err != nil {
				rollback()
				return fmt.Errorf("delete obsolete %s: %w", addrMapName(ak), err)
			}
			akCopy := ak
			idCopy := ent.id
			undo = append(undo, func() {
				_ = putAddrID(e.maps, akCopy, idCopy)
			})
			addrMutations = append(addrMutations, addrMutation{
				key:       ak,
				newEntry:  ent,
				isDeleted: true,
			})
		} else {
			ent.refCount = uint64(newCount)
			addrMutations = append(addrMutations, addrMutation{
				key:      ak,
				newEntry: ent,
			})
		}
	}

	// 内核全部成功：原子提交用户态内存状态。
	bl, wl := countRawByList(targetRaw)
	e.stateMu.Lock()
	for _, m := range addrMutations {
		if m.isDeleted {
			delete(e.addrs.byKey, m.key)
			delete(e.addrs.usedID, m.newEntry.id)
			e.addrs.decFamily(m.key.family)
		} else {
			e.addrs.byKey[m.key] = m.newEntry
			if m.isNew {
				e.addrs.usedID[m.newEntry.id] = struct{}{}
				e.addrs.incFamily(m.key.family)
			}
		}
	}
	e.compiledAll = e.compiledAll + uint64(len(toAdd)) - uint64(len(toDel))
	nic.rawRules = targetRaw
	nic.compiledRefs = newRefs
	nic.maskCounts = newMaskCounts
	nic.bitmap = newBitmap
	nic.mask6Counts = newMask6Counts
	nic.bitmap6 = newBitmap6
	nic.flags = newFlags
	nic.mode = targetMode
	nic.blacklistCount = bl
	nic.whitelistCount = wl
	e.stateMu.Unlock()

	return nil
}

func (e *Engine) allocUniqueID(extraReserved map[uint32]struct{}) (uint32, error) {
	for {
		id, err := e.addrs.allocID()
		if err != nil {
			return 0, err
		}
		if _, busy := extraReserved[id]; !busy {
			return id, nil
		}
	}
}

func countRawByList(raw map[uint64]model.Rule) (bl, wl uint64) {
	for _, r := range raw {
		switch r.ListType {
		case model.ListBlacklist:
			bl++
		case model.ListWhitelist:
			wl++
		}
	}
	return bl, wl
}

// GetStatus 返回守护进程健康态、已挂载网卡概要及 6 张核心数据 Map 当前占用。
func (e *Engine) GetStatus(ctx context.Context) (DaemonStatus, error) {
	e.stateMu.RLock()
	ready := e.ready && !e.closed
	nics := make([]NicSummary, 0, len(e.nics))
	for _, n := range e.nics {
		nics = append(nics, n.summary())
	}
	addrUsed := e.addrs.countByFamily(model.FamilyIPv4)
	addr6Used := e.addrs.countByFamily(model.FamilyIPv6)
	ruleUsed := e.compiledAll
	ctUsed := e.lastCTCount
	ct6Used := e.lastCT6Count
	e.stateMu.RUnlock()

	sort.Slice(nics, func(i, j int) bool {
		return nics[i].Ifindex < nics[j].Ifindex
	})

	return DaemonStatus{
		Ready:           ready,
		Version:         e.version,
		StartedAtUnixNs: e.startedAt.UnixNano(),
		Nics:            nics,
		MapUsages: []MapUsageInfo{
			{Name: "nic_state_map", Used: uint64(len(nics)), Capacity: uint64(e.cfg.NicMapSize)},
			{Name: "conntrack_map", Used: ctUsed, Capacity: uint64(e.cfg.CTMapSize)},
			{Name: "conntrack6_map", Used: ct6Used, Capacity: uint64(e.cfg.CT6MapSize)},
			{Name: "addr_id_map", Used: addrUsed, Capacity: uint64(e.cfg.AddrMapSize)},
			{Name: "addr6_id_map", Used: addr6Used, Capacity: uint64(e.cfg.Addr6MapSize)},
			{Name: "rule_lpm_map", Used: ruleUsed, Capacity: uint64(e.cfg.RuleMapSize)},
		},
	}, nil
}

// ListRules 读取守护进程持有的原始规则快照（按 RuleID 升序返回）。
func (e *Engine) ListRules(
	ifindex uint32,
	listFilter model.ListType,
	dirFilter model.Direction,
) ([]model.Rule, error) {
	if ifindex == 0 {
		return nil, fmt.Errorf("%w: ifindex must be > 0", ErrInvalidArgument)
	}

	e.stateMu.RLock()
	defer e.stateMu.RUnlock()

	if e.closed || !e.ready {
		return nil, ErrNotReady
	}
	nic, exists := e.nics[ifindex]
	if !exists {
		return nil, fmt.Errorf("%w: ifindex %d", ErrNicNotAttached, ifindex)
	}

	out := make([]model.Rule, 0, len(nic.rawRules))
	for _, r := range nic.rawRules {
		if listFilter != 0 && r.ListType != listFilter {
			continue
		}
		if dirFilter != 0 && r.Direction != dirFilter {
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].RuleID < out[j].RuleID
	})
	return out, nil
}

// DebugListKernelRules 直读内核 eBPF Map，还原网卡内核状态与拆编后实际规则条目。
func (e *Engine) DebugListKernelRules(ifindexFilter uint32) (KernelDebugSnapshot, error) {
	if err := e.ensureReadyLocked(); err != nil {
		return KernelDebugSnapshot{}, err
	}

	if ifindexFilter != 0 {
		e.stateMu.RLock()
		_, attached := e.nics[ifindexFilter]
		e.stateMu.RUnlock()
		if !attached {
			return KernelDebugSnapshot{}, fmt.Errorf("%w: ifindex %d", ErrNicNotAttached, ifindexFilter)
		}
	}

	var snap KernelDebugSnapshot
	if err := e.maps.IterNicStates(func(ifindex uint32, val bpf.NicStateVal) bool {
		if ifindexFilter != 0 && ifindex != ifindexFilter {
			return true
		}
		mode, err := model.NicModeFromBPF(val.Mode)
		if err != nil {
			return true
		}
		snap.NicStates = append(snap.NicStates, KernelNicState{
			Ifindex:     ifindex,
			Mode:        mode,
			Flags:       val.Flags,
			MaskBitmap:  val.MaskBitmap,
			Mask6Bitmap: val.Mask6Bitmap,
		})
		return true
	}); err != nil {
		return KernelDebugSnapshot{}, fmt.Errorf("iterate nic_state_map: %w", err)
	}

	type rawRuleItem struct {
		key         bpf.RuleLpmKey
		dir         model.Direction
		listType    model.ListType
		proto       model.Protocol
		anyProtocol bool
		hitCount    uint64
		portMask    uint32
	}
	var rawRules []rawRuleItem
	if err := e.maps.IterRules(func(key bpf.RuleLpmKey, val bpf.RuleLpmVal) bool {
		if ifindexFilter != 0 && key.Ifindex != ifindexFilter {
			return true
		}
		dir, err := model.DirectionFromBPF(key.Meta & 1)
		if err != nil {
			return true
		}
		lt, err := model.ListTypeFromBPF((key.Meta >> 1) & 1)
		if err != nil {
			return true
		}
		var proto model.Protocol
		var anyProtocol bool
		if key.Proto == bpf.ProtoAnyRule {
			anyProtocol = true
		} else {
			proto, err = model.ProtocolFromBPF(key.Proto)
			if err != nil {
				return true
			}
		}
		portMasklen := uint32(0)
		if key.Prefixlen > bpf.RulePrefixHeadBits {
			portMasklen = key.Prefixlen - bpf.RulePrefixHeadBits
		}
		rawRules = append(rawRules, rawRuleItem{
			key:         key,
			dir:         dir,
			listType:    lt,
			proto:       proto,
			anyProtocol: anyProtocol,
			hitCount:    val.HitCount,
			portMask:    portMasklen,
		})
		return true
	}); err != nil {
		return KernelDebugSnapshot{}, fmt.Errorf("iterate rule_lpm_map: %w", err)
	}

	// 与写入“先 addr_id 再 rule_lpm”及删除“先 rule_lpm 再 addr_id”顺序对齐，先读规则再读双栈地址表。
	type addrRev struct {
		family  model.IpFamily
		hostIP  uint32
		ip6     [16]byte
		masklen uint32
	}
	addrByID := make(map[uint32]addrRev)
	if err := e.maps.IterAddrIDs(func(key bpf.AddrIdKey, addrID uint32) bool {
		addrByID[addrID] = addrRev{
			family:  model.FamilyIPv4,
			hostIP:  model.NetU32ToHostU32(key.Ip),
			masklen: uint32(key.Masklen),
		}
		return true
	}); err != nil {
		return KernelDebugSnapshot{}, fmt.Errorf("iterate addr_id_map: %w", err)
	}
	if err := e.maps.IterAddr6IDs(func(key bpf.Addr6IdKey, addrID uint32) bool {
		addrByID[addrID] = addrRev{
			family:  model.FamilyIPv6,
			ip6:     key.Ip,
			masklen: uint32(key.Masklen),
		}
		return true
	}); err != nil {
		return KernelDebugSnapshot{}, fmt.Errorf("iterate addr6_id_map: %w", err)
	}

	for _, item := range rawRules {
		rev, ok := addrByID[item.key.AddrId]
		if !ok {
			// 并发跨事务删除时地址 ID 可能已摘除，跳过瞬态孤儿条目，避免误报 0.0.0.0/0。
			continue
		}
		snap.Entries = append(snap.Entries, KernelRuleEntry{
			Ifindex:     item.key.Ifindex,
			ListType:    item.listType,
			Direction:   item.dir,
			Protocol:    item.proto,
			AnyProtocol: item.anyProtocol,
			AddrID:      item.key.AddrId,
			Family:      rev.family,
			PeerIP:      rev.hostIP,
			PeerIPv6:    rev.ip6,
			IPMasklen:   rev.masklen,
			DstPort:     uint32(model.Ntohs(item.key.DstPort)),
			PortMasklen: item.portMask,
			HitCount:    item.hitCount,
		})
	}

	sort.Slice(snap.NicStates, func(i, j int) bool {
		return snap.NicStates[i].Ifindex < snap.NicStates[j].Ifindex
	})
	sort.Slice(snap.Entries, func(i, j int) bool {
		a, b := snap.Entries[i], snap.Entries[j]
		if a.Ifindex != b.Ifindex {
			return a.Ifindex < b.Ifindex
		}
		if a.ListType != b.ListType {
			return a.ListType < b.ListType
		}
		if a.Direction != b.Direction {
			return a.Direction < b.Direction
		}
		if a.Family != b.Family {
			return a.Family < b.Family
		}
		if a.IPMasklen != b.IPMasklen {
			return a.IPMasklen > b.IPMasklen
		}
		if a.Family == model.FamilyIPv6 {
			if cmp := bytes.Compare(a.PeerIPv6[:], b.PeerIPv6[:]); cmp != 0 {
				return cmp < 0
			}
		} else if a.PeerIP != b.PeerIP {
			return a.PeerIP < b.PeerIP
		}
		if a.Protocol != b.Protocol {
			return a.Protocol < b.Protocol
		}
		return a.DstPort < b.DstPort
	})

	return snap, nil
}

// DebugListConntrack 直读内核 conntrack_map / conntrack6_map 归一化连接条目。
// familyFilter 为 0 时先扫 conntrack_map，未满 limit+1 再扫 conntrack6_map；
// 当 limit > 0 时最多收集 limit+1 条即停扫，以便调用方探测是否截断并避免大容量表全量扫描。
func (e *Engine) DebugListConntrack(
	ifindexFilter uint32,
	protoFilter uint8,
	familyFilter model.IpFamily,
	limit uint32,
) ([]ConntrackEntry, error) {
	if err := e.ensureReadyLocked(); err != nil {
		return nil, err
	}
	if familyFilter != 0 && !familyFilter.Valid() {
		return nil, fmt.Errorf("%w: invalid ip family %d", ErrInvalidArgument, familyFilter)
	}
	if ifindexFilter != 0 {
		e.stateMu.RLock()
		_, attached := e.nics[ifindexFilter]
		e.stateMu.RUnlock()
		if !attached {
			return nil, fmt.Errorf("%w: ifindex %d", ErrNicNotAttached, ifindexFilter)
		}
	}

	nowNs := e.nowMonotonic()
	var stopAfter uint64
	if limit > 0 {
		stopAfter = uint64(limit) + 1
	}

	calcTimers := func(proto uint8, flags uint32, lastSeenNs uint64) (idleMs, ttlMs int64) {
		var idleNs uint64
		if nowNs > 0 && nowNs > lastSeenNs {
			idleNs = nowNs - lastSeenNs
		}
		timeoutNs := uint64(e.conntrackTimeoutFor(proto, flags).Nanoseconds())
		if idleNs < timeoutNs {
			ttlMs = int64((timeoutNs - idleNs) / 1e6)
		}
		return int64(idleNs / 1e6), ttlMs
	}

	var out []ConntrackEntry
	if familyFilter == 0 || familyFilter == model.FamilyIPv4 {
		if err := e.maps.IterConntrack(func(key bpf.ConntrackKey, val bpf.ConntrackVal) bool {
			if ifindexFilter != 0 && key.Ifindex != ifindexFilter {
				return true
			}
			if protoFilter != 0 && key.Proto != protoFilter {
				return true
			}
			idleMs, ttlMs := calcTimers(key.Proto, val.Flags, val.LastSeenNs)
			out = append(out, ConntrackEntry{
				Ifindex:    key.Ifindex,
				Family:     model.FamilyIPv4,
				IPA:        model.NetU32ToHostU32(key.IpA),
				IPB:        model.NetU32ToHostU32(key.IpB),
				PortA:      model.Ntohs(key.PortA),
				PortB:      model.Ntohs(key.PortB),
				Protocol:   model.Protocol(key.Proto),
				LastSeenNs: val.LastSeenNs,
				Flags:      val.Flags,
				IdleMs:     idleMs,
				TTLMs:      ttlMs,
			})
			if stopAfter > 0 && uint64(len(out)) >= stopAfter {
				return false
			}
			return true
		}); err != nil {
			return nil, fmt.Errorf("iterate conntrack_map: %w", err)
		}
	}

	if (familyFilter == 0 || familyFilter == model.FamilyIPv6) && (stopAfter == 0 || uint64(len(out)) < stopAfter) {
		if err := e.maps.IterConntrack6(func(key bpf.Conntrack6Key, val bpf.ConntrackVal) bool {
			if ifindexFilter != 0 && key.Ifindex != ifindexFilter {
				return true
			}
			if protoFilter != 0 && key.Proto != protoFilter {
				return true
			}
			idleMs, ttlMs := calcTimers(key.Proto, val.Flags, val.LastSeenNs)
			out = append(out, ConntrackEntry{
				Ifindex:    key.Ifindex,
				Family:     model.FamilyIPv6,
				IPAv6:      key.IpA,
				IPBv6:      key.IpB,
				PortA:      model.Ntohs(key.PortA),
				PortB:      model.Ntohs(key.PortB),
				Protocol:   model.Protocol(key.Proto),
				LastSeenNs: val.LastSeenNs,
				Flags:      val.Flags,
				IdleMs:     idleMs,
				TTLMs:      ttlMs,
			})
			if stopAfter > 0 && uint64(len(out)) >= stopAfter {
				return false
			}
			return true
		}); err != nil {
			return nil, fmt.Errorf("iterate conntrack6_map: %w", err)
		}
	}
	return out, nil
}

// GCConntrackOnce 执行一轮双栈连接状态表过期清理并返回删除数与清理前总数。
func (e *Engine) GCConntrackOnce() (deleted int, total int, err error) {
	nowNs := e.nowMonotonic()
	if nowNs == 0 {
		return 0, 0, nil
	}

	var expired4 []bpf.ConntrackKey
	var total4, del4 int
	if err := e.maps.IterConntrack(func(key bpf.ConntrackKey, val bpf.ConntrackVal) bool {
		total4++
		timeout := e.conntrackTimeoutFor(key.Proto, val.Flags)
		if nowNs > val.LastSeenNs && (nowNs-val.LastSeenNs) > uint64(timeout.Nanoseconds()) {
			expired4 = append(expired4, key)
		}
		return true
	}); err != nil {
		return 0, total4, fmt.Errorf("iterate conntrack_map: %w", err)
	}
	for _, k := range expired4 {
		if delErr := e.maps.DelConntrack(k); delErr == nil {
			del4++
		}
	}

	var expired6 []bpf.Conntrack6Key
	var total6, del6 int
	if err := e.maps.IterConntrack6(func(key bpf.Conntrack6Key, val bpf.ConntrackVal) bool {
		total6++
		timeout := e.conntrackTimeoutFor(key.Proto, val.Flags)
		if nowNs > val.LastSeenNs && (nowNs-val.LastSeenNs) > uint64(timeout.Nanoseconds()) {
			expired6 = append(expired6, key)
		}
		return true
	}); err != nil {
		return del4, total4 + total6, fmt.Errorf("iterate conntrack6_map: %w", err)
	}
	for _, k := range expired6 {
		if delErr := e.maps.DelConntrack6(k); delErr == nil {
			del6++
		}
	}

	e.stateMu.Lock()
	if total4 >= del4 {
		e.lastCTCount = uint64(total4 - del4)
	}
	if total6 >= del6 {
		e.lastCT6Count = uint64(total6 - del6)
	}
	e.stateMu.Unlock()

	return del4 + del6, total4 + total6, nil
}

func (e *Engine) conntrackTimeoutFor(ipProto uint8, flags uint32) time.Duration {
	switch ipProto {
	case 6: // TCP
		if flags == bpf.CTFlagClosing {
			return e.cfg.TCPCloseTimeout
		}
		return e.cfg.TCPTimeout
	case 17: // UDP
		return e.cfg.UDPTimeout
	default: // 其他无端口协议（ICMP/ICMPv6 已跳过连接表）
		return e.cfg.ICMPTimeout
	}
}

// SubscribeBlockLogs 注册测试模式阻断日志订阅通道；取消 ctx 时自动清理释放。
func (e *Engine) SubscribeBlockLogs(ctx context.Context, ifindex uint32) (<-chan BlockLog, error) {
	if err := e.ensureReadyLocked(); err != nil {
		return nil, err
	}

	ch := make(chan BlockLog, 256)
	e.subMu.Lock()
	e.nextSubID++
	id := e.nextSubID
	e.subs[id] = logSubscriber{ifindex: ifindex, ch: ch}
	e.subMu.Unlock()

	go func() {
		<-ctx.Done()
		e.subMu.Lock()
		if sub, ok := e.subs[id]; ok {
			delete(e.subs, id)
			close(sub.ch)
		}
		e.subMu.Unlock()
	}()

	return ch, nil
}

func (e *Engine) publishBlockLog(ev BlockLog) {
	e.subMu.RLock()
	defer e.subMu.RUnlock()
	if len(e.subs) == 0 {
		return
	}
	for _, sub := range e.subs {
		if sub.ifindex != 0 && sub.ifindex != ev.Ifindex {
			continue
		}
		// 慢消费者直接丢弃，不阻塞 Perf 读取与内核数据面。
		select {
		case sub.ch <- ev:
		default:
		}
	}
}

func (e *Engine) closeAllSubscribers() {
	e.subMu.Lock()
	defer e.subMu.Unlock()
	for id, sub := range e.subs {
		delete(e.subs, id)
		close(sub.ch)
	}
}

func (e *Engine) runConntrackGC(ctx context.Context) {
	ticker := time.NewTicker(e.cfg.CTGCInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			deleted, total, err := e.GCConntrackOnce()
			if err != nil {
				e.logger.Warn("conntrack gc failed", "err", err)
			} else if deleted > 0 {
				e.logger.Debug("conntrack gc swept expired entries", "deleted", deleted, "total_before", total)
			}
		}
	}
}

func (e *Engine) runPerfReader(ctx context.Context) {
	for {
		sample, err := e.perf.ReadSample()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			e.logger.Debug("perf reader stopped", "err", err)
			return
		}
		ev, ok := decodeBlockLogSample(sample)
		if !ok {
			continue
		}
		e.publishBlockLog(ev)
	}
}

func decodeBlockLogSample(raw []byte) (BlockLog, bool) {
	if len(raw) < 56 {
		return BlockLog{}, false
	}
	var kev bpf.BlockLogEvent
	if err := binary.Read(bytes.NewReader(raw[:56]), binary.NativeEndian, &kev); err != nil {
		return BlockLog{}, false
	}
	dir, err := model.DirectionFromBPF(kev.Direction)
	if err != nil {
		return BlockLog{}, false
	}
	mode, err := model.NicModeFromBPF(kev.Mode)
	if err != nil {
		return BlockLog{}, false
	}
	reason := model.BlockReasonFromBPF(kev.Reason)
	fam := model.FamilyIPv4
	if kev.Family == bpf.FamilyIPv6 {
		fam = model.FamilyIPv6
	}
	ev := BlockLog{
		TimestampNs: kev.TimestampNs,
		Ifindex:     kev.Ifindex,
		Direction:   dir,
		Mode:        mode,
		Reason:      reason,
		// 直接透传内核 IANA 协议号（IPv6 分片头填 44；0 表示未解析出 L4 协议的早期畸形包）。
		Protocol: model.Protocol(kev.Proto),
		Family:   fam,
		SrcPort:  model.Ntohs(kev.SrcPort),
		DstPort:  model.Ntohs(kev.DstPort),
	}
	if fam == model.FamilyIPv6 {
		ev.SrcIPv6 = kev.SrcIP
		ev.DstIPv6 = kev.DstIP
	} else {
		ev.SrcIP = binary.BigEndian.Uint32(kev.SrcIP[:4])
		ev.DstIP = binary.BigEndian.Uint32(kev.DstIP[:4])
	}
	return ev, true
}

func (e *Engine) runLinkDeleteWatcher(ctx context.Context) {
	delCh, errCh := e.tc.WatchLinkDelete(ctx)
	interval := e.linkReconcileInterval
	if interval <= 0 {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case idx, ok := <-delCh:
			if !ok {
				delCh = nil
				errCh = nil
				if ctx.Err() == nil {
					e.logger.Warn("netlink link delete channel closed; falling back to polling until resubscribed")
				}
				continue
			}
			if err := e.HandleLinkDeleted(ctx, idx); err != nil {
				e.logger.Warn("handle deleted nic failed", "ifindex", idx, "err", err)
			}
		case err, ok := <-errCh:
			if !ok {
				errCh = nil
				continue
			}
			if err != nil && ctx.Err() == nil {
				e.logger.Warn("netlink link watcher error", "err", err)
			}
		case <-ticker.C:
			// 兜底核对：防止 Netlink 广播丢包时出现残留，并在订阅中断后自动恢复监听。
			e.reconcileMissingLinks(ctx)
			if delCh == nil && ctx.Err() == nil {
				delCh, errCh = e.tc.WatchLinkDelete(ctx)
				e.logger.Info("resubscribed netlink link delete watcher")
			}
		}
	}
}

func (e *Engine) reconcileMissingLinks(ctx context.Context) {
	e.stateMu.RLock()
	ifindexes := make([]uint32, 0, len(e.nics))
	for idx := range e.nics {
		ifindexes = append(ifindexes, idx)
	}
	e.stateMu.RUnlock()

	for _, idx := range ifindexes {
		exists, err := e.tc.LinkExists(idx)
		if err == nil && !exists {
			if cleanErr := e.HandleLinkDeleted(ctx, idx); cleanErr != nil {
				e.logger.Warn("reconcile missing nic failed", "ifindex", idx, "err", cleanErr)
			}
		}
	}
}
