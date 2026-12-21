package engine

import (
	"errors"
	"fmt"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/perf"

	"ebpf-firewall/internal/bpf"
)

type bpfMapStore struct {
	objs *bpf.Objects
}

// NewBPFMapStore 基于已加载到内核的共享 eBPF 对象创建 MapStore。
func NewBPFMapStore(objs *bpf.Objects) MapStore {
	return &bpfMapStore{objs: objs}
}

func (s *bpfMapStore) PutNicState(ifindex uint32, val bpf.NicStateVal) error {
	return s.objs.NicStateMap.Put(ifindex, val)
}

func (s *bpfMapStore) DelNicState(ifindex uint32) error {
	err := s.objs.NicStateMap.Delete(ifindex)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

func (s *bpfMapStore) IterNicStates(fn func(ifindex uint32, val bpf.NicStateVal) bool) error {
	iter := s.objs.NicStateMap.Iterate()
	var k uint32
	var v bpf.NicStateVal
	for iter.Next(&k, &v) {
		if !fn(k, v) {
			break
		}
	}
	return iter.Err()
}

func (s *bpfMapStore) PutAddrID(key bpf.AddrIdKey, addrID uint32) error {
	return s.objs.AddrIdMap.Put(key, addrID)
}

func (s *bpfMapStore) DelAddrID(key bpf.AddrIdKey) error {
	err := s.objs.AddrIdMap.Delete(key)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

func (s *bpfMapStore) IterAddrIDs(fn func(key bpf.AddrIdKey, addrID uint32) bool) error {
	iter := s.objs.AddrIdMap.Iterate()
	var k bpf.AddrIdKey
	var v uint32
	for iter.Next(&k, &v) {
		if !fn(k, v) {
			break
		}
	}
	return iter.Err()
}

func (s *bpfMapStore) PutAddr6ID(key bpf.Addr6IdKey, addrID uint32) error {
	return s.objs.Addr6IdMap.Put(key, addrID)
}

func (s *bpfMapStore) DelAddr6ID(key bpf.Addr6IdKey) error {
	err := s.objs.Addr6IdMap.Delete(key)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

func (s *bpfMapStore) IterAddr6IDs(fn func(key bpf.Addr6IdKey, addrID uint32) bool) error {
	iter := s.objs.Addr6IdMap.Iterate()
	var k bpf.Addr6IdKey
	var v uint32
	for iter.Next(&k, &v) {
		if !fn(k, v) {
			break
		}
	}
	return iter.Err()
}

func (s *bpfMapStore) PutRule(key bpf.RuleLpmKey, val bpf.RuleLpmVal) error {
	return s.objs.RuleLpmMap.Put(key, val)
}

func (s *bpfMapStore) DelRule(key bpf.RuleLpmKey) error {
	err := s.objs.RuleLpmMap.Delete(key)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

func (s *bpfMapStore) LookupRule(key bpf.RuleLpmKey) (bpf.RuleLpmVal, bool, error) {
	var val bpf.RuleLpmVal
	if err := s.objs.RuleLpmMap.Lookup(key, &val); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return bpf.RuleLpmVal{}, false, nil
		}
		return bpf.RuleLpmVal{}, false, err
	}
	return val, true, nil
}

func (s *bpfMapStore) IterRules(fn func(key bpf.RuleLpmKey, val bpf.RuleLpmVal) bool) error {
	iter := s.objs.RuleLpmMap.Iterate()
	var k bpf.RuleLpmKey
	var v bpf.RuleLpmVal
	for iter.Next(&k, &v) {
		if !fn(k, v) {
			break
		}
	}
	return iter.Err()
}

func (s *bpfMapStore) IterConntrack(fn func(key bpf.ConntrackKey, val bpf.ConntrackVal) bool) error {
	iter := s.objs.ConntrackMap.Iterate()
	var k bpf.ConntrackKey
	var v bpf.ConntrackVal
	for iter.Next(&k, &v) {
		if !fn(k, v) {
			break
		}
	}
	return iter.Err()
}

func (s *bpfMapStore) DelConntrack(key bpf.ConntrackKey) error {
	err := s.objs.ConntrackMap.Delete(key)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

func (s *bpfMapStore) CountConntrack() (uint64, error) {
	iter := s.objs.ConntrackMap.Iterate()
	var k bpf.ConntrackKey
	var v bpf.ConntrackVal
	var count uint64
	for iter.Next(&k, &v) {
		count++
	}
	return count, iter.Err()
}

func (s *bpfMapStore) IterConntrack6(fn func(key bpf.Conntrack6Key, val bpf.ConntrackVal) bool) error {
	iter := s.objs.Conntrack6Map.Iterate()
	var k bpf.Conntrack6Key
	var v bpf.ConntrackVal
	for iter.Next(&k, &v) {
		if !fn(k, v) {
			break
		}
	}
	return iter.Err()
}

func (s *bpfMapStore) DelConntrack6(key bpf.Conntrack6Key) error {
	err := s.objs.Conntrack6Map.Delete(key)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

func (s *bpfMapStore) CountConntrack6() (uint64, error) {
	iter := s.objs.Conntrack6Map.Iterate()
	var k bpf.Conntrack6Key
	var v bpf.ConntrackVal
	var count uint64
	for iter.Next(&k, &v) {
		count++
	}
	return count, iter.Err()
}

type bpfPerfSource struct {
	reader *perf.Reader
}

// NewBPFPerfSource 创建阻塞日志 Perf Buffer 读取器（每核缓冲默认为 128KB，与设计基线对齐）。
func NewBPFPerfSource(objs *bpf.Objects, perCPUBufferBytes int) (PerfEventSource, error) {
	if perCPUBufferBytes <= 0 {
		perCPUBufferBytes = 128 * 1024
	}
	rd, err := perf.NewReader(objs.BlockLogEvents, perCPUBufferBytes)
	if err != nil {
		return nil, fmt.Errorf("create perf reader: %w", err)
	}
	return &bpfPerfSource{reader: rd}, nil
}

func (p *bpfPerfSource) ReadSample() ([]byte, error) {
	rec, err := p.reader.Read()
	if err != nil {
		if errors.Is(err, perf.ErrClosed) || errors.Is(err, os.ErrClosed) {
			return nil, perf.ErrClosed
		}
		return nil, err
	}
	return rec.RawSample, nil
}

func (p *bpfPerfSource) Close() error {
	if p == nil || p.reader == nil {
		return nil
	}
	return p.reader.Close()
}
