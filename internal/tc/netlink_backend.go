package tc

import "github.com/vishvananda/netlink"

type netlinkBackend struct {
	handle     *netlink.Handle
	ownsHandle bool
}

func (b *netlinkBackend) LinkByIndex(index int) (netlink.Link, error) {
	return b.handle.LinkByIndex(index)
}

func (b *netlinkBackend) LinkList() ([]netlink.Link, error) {
	return b.handle.LinkList()
}

func (b *netlinkBackend) QdiscList(link netlink.Link) ([]netlink.Qdisc, error) {
	return b.handle.QdiscList(link)
}

func (b *netlinkBackend) QdiscAdd(qdisc netlink.Qdisc) error {
	return b.handle.QdiscAdd(qdisc)
}

func (b *netlinkBackend) FilterList(link netlink.Link, parent uint32) ([]netlink.Filter, error) {
	return b.handle.FilterList(link, parent)
}

func (b *netlinkBackend) FilterAdd(filter netlink.Filter) error {
	return b.handle.FilterAdd(filter)
}

func (b *netlinkBackend) FilterDel(filter netlink.Filter) error {
	return b.handle.FilterDel(filter)
}

func (b *netlinkBackend) Close() error {
	if b.ownsHandle && b.handle != nil {
		b.handle.Close()
		b.handle = nil
	}
	return nil
}
