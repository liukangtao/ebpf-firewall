package tc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// 本防火墙专属 TC Filter 名称标识（全机扫残、卸载及退出清理仅匹配这两个名称，绝不误删他方规则或 clsact 队列）。
const (
	IngressFilterName = "ebpf_fw_ingress"
	EgressFilterName  = "ebpf_fw_egress"
)

// ErrLinkNotFound 表示目标 ifindex 在当前网络命名空间中不存在。
var ErrLinkNotFound = errors.New("network interface not found")

type backend interface {
	LinkByIndex(index int) (netlink.Link, error)
	LinkList() ([]netlink.Link, error)
	QdiscList(link netlink.Link) ([]netlink.Qdisc, error)
	QdiscAdd(qdisc netlink.Qdisc) error
	FilterList(link netlink.Link, parent uint32) ([]netlink.Filter, error)
	FilterAdd(filter netlink.Filter) error
	FilterDel(filter netlink.Filter) error
	Close() error
}

// Manager 管理 TC clsact 上本防火墙专属 BPF Filter 的挂载、扫残、卸载与删卡监听。
type Manager struct {
	backend  backend
	priority uint16
	ns       *netns.NsHandle
}

// NewManager 创建面向宿主机默认网络命名空间的 TC 管理器。
func NewManager(priority uint16) (*Manager, error) {
	if priority == 0 {
		priority = 1
	}
	h, err := netlink.NewHandle()
	if err != nil {
		return nil, fmt.Errorf("create netlink handle: %w", err)
	}
	return &Manager{
		backend:  &netlinkBackend{handle: h, ownsHandle: true},
		priority: priority,
	}, nil
}

// NewManagerAt 创建面向指定网络命名空间的 TC 管理器（供隔离测试使用）。
func NewManagerAt(ns netns.NsHandle, priority uint16) (*Manager, error) {
	if priority == 0 {
		priority = 1
	}
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		return nil, fmt.Errorf("create netlink handle in netns: %w", err)
	}
	nsCopy := ns
	return &Manager{
		backend:  &netlinkBackend{handle: h, ownsHandle: true},
		priority: priority,
		ns:       &nsCopy,
	}, nil
}

func newManagerWithBackend(b backend, priority uint16) *Manager {
	if priority == 0 {
		priority = 1
	}
	return &Manager{backend: b, priority: priority}
}

// Close 释放管理器持有的底层 Netlink 句柄。
func (m *Manager) Close() error {
	if m == nil || m.backend == nil {
		return nil
	}
	return m.backend.Close()
}

// LinkExists 检查指定 ifindex 的网卡当前是否仍在宿主机中存在。
func (m *Manager) LinkExists(ifindex uint32) (bool, error) {
	if ifindex == 0 {
		return false, nil
	}
	_, err := m.backend.LinkByIndex(int(ifindex))
	if err == nil {
		return true, nil
	}
	if isLinkNotFound(err) {
		return false, nil
	}
	return false, fmt.Errorf("check link %d: %w", ifindex, err)
}

// Attach 在指定网卡的 clsact（Ingress 与 Egress）挂载本程序专属 BPF Filter。
// 若挂载中途失败会回滚已挂上的单侧 Filter，绝不破坏已有 clsact 或其他组件的 Filter。
func (m *Manager) Attach(ifindex uint32, ingressFD, egressFD int) error {
	if ifindex == 0 {
		return errors.New("ifindex must be > 0")
	}
	if ingressFD < 0 || egressFD < 0 {
		return errors.New("invalid eBPF program fd")
	}

	link, err := m.backend.LinkByIndex(int(ifindex))
	if err != nil {
		if isLinkNotFound(err) {
			return fmt.Errorf("ifindex %d: %w", ifindex, ErrLinkNotFound)
		}
		return fmt.Errorf("lookup link %d: %w", ifindex, err)
	}

	if err := m.ensureClsact(link); err != nil {
		return fmt.Errorf("ensure clsact on ifindex %d: %w", ifindex, err)
	}

	ingFilter, err := m.attachDirection(link, netlink.HANDLE_MIN_INGRESS, IngressFilterName, ingressFD)
	if err != nil {
		return fmt.Errorf("attach ingress filter on ifindex %d: %w", ifindex, err)
	}

	if _, err := m.attachDirection(link, netlink.HANDLE_MIN_EGRESS, EgressFilterName, egressFD); err != nil {
		_ = m.backend.FilterDel(ingFilter)
		return fmt.Errorf("attach egress filter on ifindex %d: %w", ifindex, err)
	}
	return nil
}

// Detach 精准卸载指定网卡上本程序专属的 Ingress 与 Egress Filter，保留 clsact 及其他组件规则。
// 若网卡本身已不存在则视为已清理完成返回 nil。
func (m *Manager) Detach(ifindex uint32) error {
	if ifindex == 0 {
		return nil
	}
	link, err := m.backend.LinkByIndex(int(ifindex))
	if err != nil {
		if isLinkNotFound(err) {
			return nil
		}
		return fmt.Errorf("lookup link %d for detach: %w", ifindex, err)
	}

	var errs []error
	for _, spec := range []struct {
		parent uint32
		name   string
	}{
		{netlink.HANDLE_MIN_INGRESS, IngressFilterName},
		{netlink.HANDLE_MIN_EGRESS, EgressFilterName},
	} {
		if _, err := m.deleteNamedFilters(link, spec.parent, spec.name); err != nil && !isLinkNotFound(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// SweepAll 扫描当前命名空间内所有网卡并清理历史残留的本程序专属 Filter，返回清理总数。
func (m *Manager) SweepAll() (int, error) {
	links, err := m.backend.LinkList()
	if err != nil {
		return 0, fmt.Errorf("list links for sweep: %w", err)
	}

	cleaned := 0
	var errs []error
	for _, link := range links {
		for _, spec := range []struct {
			parent uint32
			name   string
		}{
			{netlink.HANDLE_MIN_INGRESS, IngressFilterName},
			{netlink.HANDLE_MIN_EGRESS, EgressFilterName},
		} {
			n, delErr := m.deleteNamedFilters(link, spec.parent, spec.name)
			cleaned += n
			if delErr != nil && !isLinkNotFound(delErr) {
				errs = append(errs, fmt.Errorf("sweep ifindex %d (%s): %w", link.Attrs().Index, spec.name, delErr))
			}
		}
	}
	return cleaned, errors.Join(errs...)
}

// WatchLinkDelete 订阅内核 Netlink RTM_DELLINK 事件并在网卡被销毁时发送其 ifindex。
func (m *Manager) WatchLinkDelete(ctx context.Context) (<-chan uint32, <-chan error) {
	delCh := make(chan uint32, 32)
	errCh := make(chan error, 1)

	updates := make(chan netlink.LinkUpdate, 64)
	done := make(chan struct{})

	var (
		errMu     sync.Mutex
		errClosed bool
		sentErr   bool
	)
	opts := netlink.LinkSubscribeOptions{
		Namespace:    m.ns,
		ListExisting: false,
		ErrorCallback: func(err error) {
			if err == nil || ctx.Err() != nil {
				return
			}
			errMu.Lock()
			defer errMu.Unlock()
			if errClosed || sentErr {
				return
			}
			sentErr = true
			select {
			case errCh <- err:
			default:
			}
		},
	}

	if err := netlink.LinkSubscribeWithOptions(updates, done, opts); err != nil {
		errCh <- fmt.Errorf("subscribe link events: %w", err)
		close(delCh)
		close(errCh)
		return delCh, errCh
	}

	go func() {
		defer close(delCh)
		defer func() {
			errMu.Lock()
			errClosed = true
			close(errCh)
			errMu.Unlock()
		}()
		defer close(done)

		for {
			select {
			case <-ctx.Done():
				return
			case upd, ok := <-updates:
				if !ok {
					return
				}
				if upd.Header.Type == unix.RTM_DELLINK {
					idx := uint32(upd.Index)
					if idx == 0 && upd.Link != nil {
						idx = uint32(upd.Link.Attrs().Index)
					}
					if idx > 0 {
						select {
						case delCh <- idx:
						case <-ctx.Done():
							return
						}
					}
				}
			}
		}
	}()

	return delCh, errCh
}

func (m *Manager) ensureClsact(link netlink.Link) error {
	qdiscs, err := m.backend.QdiscList(link)
	if err != nil {
		return err
	}
	for _, q := range qdiscs {
		if q.Type() == "clsact" {
			return nil
		}
	}

	qdisc := &netlink.Clsact{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: link.Attrs().Index,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
	}
	if err := m.backend.QdiscAdd(qdisc); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	return nil
}

func (m *Manager) attachDirection(link netlink.Link, parent uint32, name string, progFD int) (*netlink.BpfFilter, error) {
	// 若同网卡上已残留同名专属 Filter，先摘除后再按空闲 Handle 干净挂入。
	if _, err := m.deleteNamedFilters(link, parent, name); err != nil {
		return nil, err
	}

	filters, err := m.backend.FilterList(link, parent)
	if err != nil {
		return nil, err
	}

	usedHandles := make(map[uint32]struct{}, len(filters))
	for _, f := range filters {
		attrs := f.Attrs()
		if attrs.Priority == m.priority {
			usedHandles[attrs.Handle] = struct{}{}
		}
	}

	handle, err := allocateFreeHandle(usedHandles)
	if err != nil {
		return nil, err
	}

	filter := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: link.Attrs().Index,
			Parent:    parent,
			Handle:    handle,
			Priority:  m.priority,
			Protocol:  unix.ETH_P_ALL,
		},
		Name:         name,
		DirectAction: true,
		Fd:           progFD,
	}
	if err := m.backend.FilterAdd(filter); err != nil {
		return nil, err
	}
	return filter, nil
}

func (m *Manager) deleteNamedFilters(link netlink.Link, parent uint32, targetName string) (int, error) {
	filters, err := m.backend.FilterList(link, parent)
	if err != nil {
		return 0, err
	}

	deleted := 0
	for _, f := range filters {
		bf, ok := f.(*netlink.BpfFilter)
		if !ok || bf.Name != targetName {
			continue
		}
		if err := m.backend.FilterDel(bf); err != nil {
			if isLinkNotFound(err) {
				return deleted, err
			}
			return deleted, err
		}
		deleted++
	}
	return deleted, nil
}

func allocateFreeHandle(used map[uint32]struct{}) (uint32, error) {
	for minor := uint32(1); minor <= 0xFFFF; minor++ {
		h := netlink.MakeHandle(0, uint16(minor))
		if _, exists := used[h]; !exists {
			return h, nil
		}
	}
	return 0, errors.New("no available TC filter handle under target priority")
}

func isLinkNotFound(err error) bool {
	if err == nil {
		return false
	}
	var notFound netlink.LinkNotFoundError
	if errors.As(err, &notFound) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && errors.Is(opErr.Err, unix.ENODEV) {
		return true
	}
	return errors.Is(err, unix.ENODEV) || errors.Is(err, unix.ENOENT)
}
