package engine

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math/rand"
	"reflect"
	"testing"

	"ebpf-firewall/internal/bpf"
	"ebpf-firewall/internal/config"
	"ebpf-firewall/internal/model"
)

func TestRandomizedRuleReconciliation(t *testing.T) {
	const (
		nicA = uint32(2)
		nicB = uint32(3)
	)

	eng, maps, _ := newTestEngine()
	t.Cleanup(func() { _ = eng.Close() })

	ctx := context.Background()
	modes := map[uint32]model.NicMode{
		nicA: model.ModeBlacklist,
		nicB: model.ModeWhitelist,
	}
	for _, ifindex := range []uint32{nicA, nicB} {
		if _, err := eng.AttachNic(ctx, ifindex, modes[ifindex]); err != nil {
			t.Fatalf("AttachNic(%d): %v", ifindex, err)
		}
	}

	reference := map[uint32]map[uint64]model.Rule{
		nicA: {},
		nicB: {},
	}
	nicIDs := []uint32{nicA, nicB}
	allModes := []model.NicMode{
		model.ModeSetup,
		model.ModeBlacklistTest,
		model.ModeWhitelistTest,
		model.ModeBlacklist,
		model.ModeWhitelist,
	}
	rng := rand.New(rand.NewSource(20261215))

	for step := 0; step < 120; step++ {
		ifindex := nicIDs[rng.Intn(len(nicIDs))]
		switch rng.Intn(4) {
		case 0:
			upserts := randomRules(t, rng, ifindex, 1+rng.Intn(3), 1, 16)
			deletes := randomRuleIDs(rng, 1+rng.Intn(2), 17, 32)
			if _, err := eng.BatchApplyRules(ctx, ifindex, upserts, deletes); err != nil {
				t.Fatalf("step %d: BatchApplyRules(%d): %v", step, ifindex, err)
			}
			for _, rule := range upserts {
				reference[ifindex][rule.RuleID] = rule
			}
			for _, id := range deletes {
				delete(reference[ifindex], id)
			}
		case 1:
			deletes := randomRuleIDs(rng, rng.Intn(3), 17, 32)
			if _, err := eng.BatchApplyRules(ctx, ifindex, nil, deletes); err != nil {
				t.Fatalf("step %d: delete rules on %d: %v", step, ifindex, err)
			}
			for _, id := range deletes {
				delete(reference[ifindex], id)
			}
		case 2:
			rules := randomRules(t, rng, ifindex, rng.Intn(10), 1, 32)
			if _, err := eng.SyncRules(ctx, ifindex, rules); err != nil {
				t.Fatalf("step %d: SyncRules(%d): %v", step, ifindex, err)
			}
			reference[ifindex] = make(map[uint64]model.Rule, len(rules))
			for _, rule := range rules {
				reference[ifindex][rule.RuleID] = rule
			}
		case 3:
			nextMode := allModes[rng.Intn(len(allModes))]
			if _, err := eng.SetNicMode(ctx, ifindex, nextMode); err != nil {
				t.Fatalf("step %d: SetNicMode(%d, %s): %v", step, ifindex, nextMode, err)
			}
			modes[ifindex] = nextMode
		}

		assertEngineMatchesReference(t, eng, maps, reference, modes)
	}

	for _, ifindex := range nicIDs {
		if _, err := eng.SyncRules(ctx, ifindex, nil); err != nil {
			t.Fatalf("clear rules on %d: %v", ifindex, err)
		}
		reference[ifindex] = map[uint64]model.Rule{}
	}
	assertEngineMatchesReference(t, eng, maps, reference, modes)
}

func randomRules(
	t *testing.T,
	rng *rand.Rand,
	ifindex uint32,
	count int,
	minID uint64,
	maxID uint64,
) []model.Rule {
	t.Helper()

	seen := make(map[uint64]bool, count)
	rules := make([]model.Rule, 0, count)
	for len(rules) < count {
		id := minID + uint64(rng.Int63n(int64(maxID-minID+1)))
		if seen[id] {
			continue
		}
		seen[id] = true

		protocols := []model.Protocol{model.ProtoTCP, model.ProtoUDP, model.ProtoICMP}
		protocol := protocols[rng.Intn(len(protocols))]
		lists := []model.ListType{model.ListBlacklist, model.ListWhitelist}
		directions := []model.Direction{model.DirIngress, model.DirEgress}

		start, end := uint16(0), uint16(0)
		if protocol != model.ProtoICMP {
			base := rng.Intn(65536)
			width := rng.Intn(8)
			if base+width > 65535 {
				width = 65535 - base
			}
			start = uint16(base)
			end = uint16(base + width)
		}

		rule := model.Rule{
			RuleID:       id,
			Ifindex:      ifindex,
			ListType:     lists[rng.Intn(len(lists))],
			Direction:    directions[rng.Intn(len(directions))],
			PeerIP:       rng.Uint32(),
			PrefixLen:    uint8(rng.Intn(33)),
			Protocol:     protocol,
			DstPortStart: start,
			DstPortEnd:   end,
		}
		normalized, err := rule.NormalizeAndValidate()
		if err != nil {
			t.Fatalf("generated invalid rule %+v: %v", rule, err)
		}
		rules = append(rules, normalized)
	}
	return rules
}

func randomRuleIDs(rng *rand.Rand, count int, minID uint64, maxID uint64) []uint64 {
	seen := make(map[uint64]bool, count)
	ids := make([]uint64, 0, count)
	for len(ids) < count {
		id := minID + uint64(rng.Int63n(int64(maxID-minID+1)))
		if seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	return ids
}

func assertEngineMatchesReference(
	t *testing.T,
	eng *Engine,
	maps *fakeMapStore,
	reference map[uint32]map[uint64]model.Rule,
	modes map[uint32]model.NicMode,
) {
	t.Helper()

	for ifindex, wantRules := range reference {
		rules, err := eng.ListRules(ifindex, 0, 0)
		if err != nil {
			t.Fatalf("ListRules(%d): %v", ifindex, err)
		}
		gotRules := make(map[uint64]model.Rule, len(rules))
		for _, rule := range rules {
			if _, exists := gotRules[rule.RuleID]; exists {
				t.Fatalf("ListRules(%d) returned duplicate rule ID %d", ifindex, rule.RuleID)
			}
			gotRules[rule.RuleID] = rule
		}
		if !reflect.DeepEqual(gotRules, wantRules) {
			t.Fatalf("ListRules(%d) mismatch:\n got: %#v\nwant: %#v", ifindex, gotRules, wantRules)
		}
	}

	logicalRefs := make(map[model.CompiledKey]struct{})
	for ifindex, rules := range reference {
		if modes[ifindex] == model.ModeSetup {
			continue
		}
		for _, rule := range rules {
			expanded, err := model.ExpandRule(rule)
			if err != nil {
				t.Fatalf("ExpandRule(%+v): %v", rule, err)
			}
			for _, key := range expanded {
				logicalRefs[key] = struct{}{}
			}
		}
	}

	snapshot := takeKernelMapSnapshot(maps)
	expectedAddrKeys := make(map[bpf.AddrIdKey]struct{})
	expectedRules := make(map[bpf.RuleLpmKey]struct{}, len(logicalRefs))
	seenAddressIDs := make(map[uint32]bpf.AddrIdKey, len(logicalRefs))
	expectedStates := make(map[uint32]bpf.NicStateVal, len(modes))
	for ifindex, mode := range modes {
		encodedMode, err := mode.ToBPF()
		if err != nil {
			t.Fatalf("encode mode %s: %v", mode, err)
		}
		expectedStates[ifindex] = bpf.NicStateVal{Mode: encodedMode}
	}

	for key := range logicalRefs {
		addrKey := bpf.AddrIdKey{Ip: key.CIDR.NetIP, Masklen: key.CIDR.MaskLen}
		expectedAddrKeys[addrKey] = struct{}{}
		addressID, ok := snapshot.addrIDs[addrKey]
		if !ok || addressID == 0 {
			t.Fatalf("compiled rule address is missing from kernel state: %+v", addrKey)
		}
		if previous, exists := seenAddressIDs[addressID]; exists && previous != addrKey {
			t.Fatalf("address ID %d is shared by %+v and %+v", addressID, previous, addrKey)
		}
		seenAddressIDs[addressID] = addrKey

		direction, err := key.Direction.ToBPF()
		if err != nil {
			t.Fatalf("encode direction: %v", err)
		}
		listType, err := key.ListType.ToBPF()
		if err != nil {
			t.Fatalf("encode list type: %v", err)
		}
		protocol, err := key.Protocol.ToBPF()
		if err != nil {
			t.Fatalf("encode protocol: %v", err)
		}
		ruleKey := bpf.RuleLpmKey{
			Prefixlen: bpf.RulePrefixHeadBits + uint32(key.Port.MaskLen),
			Ifindex:   key.Ifindex,
			AddrId:    addressID,
			Proto:     protocol,
			Meta:      (direction & 1) | ((listType & 1) << 1),
			DstPort:   key.Port.NetPort,
		}
		expectedRules[ruleKey] = struct{}{}

		state := expectedStates[key.Ifindex]
		state.MaskBitmap |= uint32(1) << (key.CIDR.MaskLen - 1)
		expectedStates[key.Ifindex] = state
	}

	if len(snapshot.addrIDs) != len(expectedAddrKeys) {
		t.Fatalf("kernel address count = %d, want %d", len(snapshot.addrIDs), len(expectedAddrKeys))
	}
	for key := range expectedAddrKeys {
		if _, ok := snapshot.addrIDs[key]; !ok {
			t.Fatalf("unexpected address state: missing %+v", key)
		}
	}
	if len(snapshot.rules) != len(expectedRules) {
		t.Fatalf("kernel rule count = %d, want %d", len(snapshot.rules), len(expectedRules))
	}
	for key := range expectedRules {
		if _, ok := snapshot.rules[key]; !ok {
			t.Fatalf("unexpected kernel rule state: missing %+v", key)
		}
	}
	for key := range snapshot.rules {
		if _, ok := expectedRules[key]; !ok {
			t.Fatalf("kernel rule state contains unreferenced entry: %+v", key)
		}
	}
	if !reflect.DeepEqual(snapshot.nicStates, expectedStates) {
		t.Fatalf("nic states mismatch:\n got: %#v\nwant: %#v", snapshot.nicStates, expectedStates)
	}
}

type kernelMapSnapshot struct {
	nicStates map[uint32]bpf.NicStateVal
	addrIDs   map[bpf.AddrIdKey]uint32
	rules     map[bpf.RuleLpmKey]bpf.RuleLpmVal
}

func takeKernelMapSnapshot(maps *fakeMapStore) kernelMapSnapshot {
	maps.mu.Lock()
	defer maps.mu.Unlock()

	snapshot := kernelMapSnapshot{
		nicStates: make(map[uint32]bpf.NicStateVal, len(maps.nicStates)),
		addrIDs:   make(map[bpf.AddrIdKey]uint32, len(maps.addrIDs)),
		rules:     make(map[bpf.RuleLpmKey]bpf.RuleLpmVal, len(maps.rules)),
	}
	for key, value := range maps.nicStates {
		snapshot.nicStates[key] = value
	}
	for key, value := range maps.addrIDs {
		snapshot.addrIDs[key] = value
	}
	for key, value := range maps.rules {
		snapshot.rules[key] = value
	}
	return snapshot
}

type failingDeleteAddressStore struct {
	*fakeMapStore
	failAt int
	calls  int
}

func (s *failingDeleteAddressStore) DelAddrID(key bpf.AddrIdKey) error {
	s.calls++
	if s.calls == s.failAt {
		return errors.New("injected DelAddrID failure")
	}
	return s.fakeMapStore.DelAddrID(key)
}

func TestTransactionRollsBackAtEveryWriteStage(t *testing.T) {
	type testCase struct {
		name      string
		wrap      func(*fakeMapStore) MapStore
		configure func(*fakeMapStore)
	}

	testCases := []testCase{
		{
			name:      "adding address",
			configure: func(maps *fakeMapStore) { maps.failPutAddrAt = 1 },
		},
		{
			name:      "adding rule",
			configure: func(maps *fakeMapStore) { maps.failPutRuleAt = 1 },
		},
		{
			name:      "enabling new mask",
			configure: func(maps *fakeMapStore) { maps.failPutNicAt = 1 },
		},
		{
			name:      "clearing obsolete mask",
			configure: func(maps *fakeMapStore) { maps.failPutNicAt = 2 },
		},
		{
			name:      "removing obsolete rule",
			configure: func(maps *fakeMapStore) { maps.failDelRuleAt = 1 },
		},
		{
			name: "removing obsolete address",
			wrap: func(maps *fakeMapStore) MapStore {
				return &failingDeleteAddressStore{fakeMapStore: maps, failAt: 1}
			},
		},
	}

	baselineRule := testRule(1, 2, model.ListBlacklist, model.DirIngress, 0x0A000000, 24, model.ProtoTCP, 80, 80)
	targetRule := testRule(2, 2, model.ListBlacklist, model.DirIngress, 0x0A010000, 16, model.ProtoTCP, 443, 443)
	baseline := map[uint32]map[uint64]model.Rule{
		2: {baselineRule.RuleID: baselineRule},
	}
	target := map[uint32]map[uint64]model.Rule{
		2: {targetRule.RuleID: targetRule},
	}
	modes := map[uint32]model.NicMode{2: model.ModeBlacklist}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			baseMaps := newFakeMapStore()
			var store MapStore = baseMaps
			if tc.wrap != nil {
				store = tc.wrap(baseMaps)
			}
			cfg := config.DefaultDaemonConfig()
			eng := New(
				cfg,
				"test",
				store,
				newFakeTC(),
				nil,
				10,
				11,
				slog.New(slog.NewTextHandler(io.Discard, nil)),
			)
			t.Cleanup(func() { _ = eng.Close() })

			ctx := context.Background()
			if _, err := eng.AttachNic(ctx, 2, model.ModeBlacklist); err != nil {
				t.Fatalf("AttachNic: %v", err)
			}
			if _, err := eng.SyncRules(ctx, 2, []model.Rule{baselineRule}); err != nil {
				t.Fatalf("seed baseline rule: %v", err)
			}
			before := takeKernelMapSnapshot(baseMaps)
			baseMaps.putAddrCalls = 0
			baseMaps.putRuleCalls = 0
			baseMaps.putNicCalls = 0
			baseMaps.delRuleCalls = 0
			if tc.configure != nil {
				tc.configure(baseMaps)
			}

			if _, err := eng.SyncRules(ctx, 2, []model.Rule{targetRule}); err == nil {
				t.Fatal("SyncRules succeeded despite injected kernel failure")
			}
			if got := takeKernelMapSnapshot(baseMaps); !reflect.DeepEqual(got, before) {
				t.Fatalf("kernel state was not restored:\n got: %#v\nwant: %#v", got, before)
			}
			assertEngineMatchesReference(t, eng, baseMaps, baseline, modes)

			// 失败后的服务必须仍能正常提交同一变更，证明回滚没有遗留不可复用的状态。
			if _, err := eng.SyncRules(ctx, 2, []model.Rule{targetRule}); err != nil {
				t.Fatalf("retry after rollback: %v", err)
			}
			assertEngineMatchesReference(t, eng, baseMaps, target, modes)
		})
	}
}

func testRule(
	id uint64,
	ifindex uint32,
	listType model.ListType,
	direction model.Direction,
	peerIP uint32,
	prefixLen uint8,
	protocol model.Protocol,
	portStart uint16,
	portEnd uint16,
) model.Rule {
	return model.Rule{
		RuleID:       id,
		Ifindex:      ifindex,
		ListType:     listType,
		Direction:    direction,
		Family:       model.FamilyIPv4,
		PeerIP:       peerIP,
		PrefixLen:    prefixLen,
		Protocol:     protocol,
		DstPortStart: portStart,
		DstPortEnd:   portEnd,
	}
}
