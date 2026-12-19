//go:build ignore

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define TEST_UDP_PORT 19999
#define DIR_INGRESS 0
#define DIR_EGRESS 1

struct tc_ifindex_record {
	__u32 ifindex;
	__u32 ingress_ifindex;
	__u32 pkt_count;
	__u32 protocol;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct tc_ifindex_record);
} tc_records SEC(".maps");

static __always_inline int record_ifindex(struct __sk_buff *skb, __u32 dir)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end) {
		return TC_ACT_OK;
	}
	if (eth->h_proto != bpf_htons(ETH_P_IP)) {
		return TC_ACT_OK;
	}

	struct iphdr *ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end) {
		return TC_ACT_OK;
	}
	if (ip->ihl < 5 || ip->protocol != IPPROTO_UDP) {
		return TC_ACT_OK;
	}

	__u32 ip_hdr_len = (__u32)ip->ihl * 4;
	if (ip_hdr_len < sizeof(*ip) || ip_hdr_len > 60) {
		return TC_ACT_OK;
	}

	struct udphdr *udp = (void *)ip + ip_hdr_len;
	if ((void *)(udp + 1) > data_end) {
		return TC_ACT_OK;
	}
	if (udp->dest != bpf_htons(TEST_UDP_PORT)) {
		return TC_ACT_OK;
	}

	struct tc_ifindex_record *rec = bpf_map_lookup_elem(&tc_records, &dir);
	if (!rec) {
		return TC_ACT_OK;
	}

	rec->ifindex = skb->ifindex;
	rec->ingress_ifindex = skb->ingress_ifindex;
	rec->protocol = ip->protocol;
	__sync_fetch_and_add(&rec->pkt_count, 1);

	return TC_ACT_OK;
}

SEC("classifier/ingress")
int tc_ingress_check(struct __sk_buff *skb)
{
	return record_ifindex(skb, DIR_INGRESS);
}

SEC("classifier/egress")
int tc_egress_check(struct __sk_buff *skb)
{
	return record_ifindex(skb, DIR_EGRESS);
}

char LICENSE[] SEC("license") = "GPL";
