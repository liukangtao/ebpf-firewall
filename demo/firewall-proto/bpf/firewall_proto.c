//go:build ignore

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/icmp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define ETH_P_8021AD_CUSTOM 0x88A8
#define IP_MF_OFFSET_MASK 0x3FFF

#define DIR_INGRESS 0
#define DIR_EGRESS  1

#define MODE_SETUP          0
#define MODE_BLACKLIST_TEST 1
#define MODE_WHITELIST_TEST 2
#define MODE_BLACKLIST      3
#define MODE_WHITELIST      4

#define LIST_BLACK 0
#define LIST_WHITE 1

#define CT_FLAG_ACTIVE    0
#define CT_FLAG_CLOSING   1

#define REASON_BLACKLIST      1
#define REASON_WHITELIST_DROP 2
#define REASON_FRAGMENT       3
#define REASON_MALFORMED      4

#define RULE_META(dir, list_type) (((__u8)(dir) & 1U) | (((__u8)(list_type) & 1U) << 1))
#define RULE_PREFIX_HEAD_BITS 80
#define RULE_LOOKUP_PREFIXLEN (RULE_PREFIX_HEAD_BITS + 16)

/* .rodata 超时常量（支持加载期由 Go 覆写） */
volatile const __u64 cfg_tcp_timeout_ns       = 1800ULL * 1000000000ULL;
volatile const __u64 cfg_tcp_close_timeout_ns = 10ULL * 1000000000ULL;
volatile const __u64 cfg_udp_timeout_ns       = 60ULL * 1000000000ULL;
volatile const __u64 cfg_icmp_timeout_ns      = 15ULL * 1000000000ULL;

struct vlan_hdr_uapi {
	__be16 h_vlan_TCI;
	__be16 h_vlan_encapsulated_proto;
};

/* 1. nic_state_map (4B + 8B) */
struct nic_state_val {
	__u8 mode;
	__u8 pad[3];
	__u32 mask_bitmap;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, struct nic_state_val);
} nic_state_map SEC(".maps");

/* 2. conntrack_map (20B + 16B) */
struct conntrack_key {
	__u32 ifindex;
	__u32 ip_a;
	__u32 ip_b;
	__u16 port_a;
	__u16 port_b;
	__u8 proto;
	__u8 pad[3];
};

struct conntrack_val {
	__u64 last_seen_ns;
	__u32 flags;
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 524288);
	__type(key, struct conntrack_key);
	__type(value, struct conntrack_val);
} conntrack_map SEC(".maps");

/* 3. addr_id_map (8B + 4B) */
struct addr_id_key {
	__u32 ip;
	__u8 masklen;
	__u8 pad[3];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1048576);
	__type(key, struct addr_id_key);
	__type(value, __u32);
} addr_id_map SEC(".maps");

/* 4. rule_lpm_map (16B + 8B) */
struct rule_lpm_key {
	__u32 prefixlen;
	__u32 ifindex;
	__u32 addr_id;
	__u8 proto;
	__u8 meta;
	__be16 dst_port;
};

struct rule_lpm_val {
	__u64 hit_count;
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 4194304);
	__type(key, struct rule_lpm_key);
	__type(value, struct rule_lpm_val);
} rule_lpm_map SEC(".maps");

/* 5. block_log_events (32B) */
struct block_log_event {
	__u64 timestamp_ns;
	__u32 ifindex;
	__u32 src_ip;
	__u32 dst_ip;
	__be16 src_port;
	__be16 dst_port;
	__u8 proto;
	__u8 direction;
	__u8 mode;
	__u8 reason;
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} block_log_events SEC(".maps");

struct pkt_ctx {
	__u32 ifindex;
	__u32 src_ip;
	__u32 dst_ip;
	__u32 peer_ip;
	__be16 src_port;
	__be16 dst_port;
	__u8 proto;
	__u8 dir;
	__u8 mode;
	__u8 tcp_closing;
	__u32 wl_addr_id;
};

static __always_inline int is_test_mode(__u8 mode)
{
	return mode == MODE_BLACKLIST_TEST || mode == MODE_WHITELIST_TEST;
}

static __always_inline void emit_block_log(struct __sk_buff *skb, const struct pkt_ctx *ctx, __u8 reason)
{
	struct block_log_event ev = {
		.timestamp_ns = bpf_ktime_get_ns(),
		.ifindex      = ctx->ifindex,
		.src_ip       = ctx->src_ip,
		.dst_ip       = ctx->dst_ip,
		.src_port     = ctx->src_port,
		.dst_port     = ctx->dst_port,
		.proto        = ctx->proto,
		.direction    = ctx->dir,
		.mode         = ctx->mode,
		.reason       = reason,
		.pad          = 0,
	};
	bpf_perf_event_output(skb, &block_log_events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
}

static __always_inline void build_ct_key(const struct pkt_ctx *ctx, struct conntrack_key *k)
{
	__u32 s_ip = bpf_ntohl(ctx->src_ip);
	__u32 d_ip = bpf_ntohl(ctx->dst_ip);
	__u16 s_port = (ctx->proto == IPPROTO_ICMP) ? 0 : bpf_ntohs(ctx->src_port);
	__u16 d_port = (ctx->proto == IPPROTO_ICMP) ? 0 : bpf_ntohs(ctx->dst_port);

	k->ifindex = ctx->ifindex;
	k->proto   = ctx->proto;
	k->pad[0]  = 0;
	k->pad[1]  = 0;
	k->pad[2]  = 0;

	if (s_ip < d_ip || (s_ip == d_ip && s_port <= d_port)) {
		k->ip_a   = ctx->src_ip;
		k->ip_b   = ctx->dst_ip;
		k->port_a = (ctx->proto == IPPROTO_ICMP) ? 0 : ctx->src_port;
		k->port_b = (ctx->proto == IPPROTO_ICMP) ? 0 : ctx->dst_port;
	} else {
		k->ip_a   = ctx->dst_ip;
		k->ip_b   = ctx->src_ip;
		k->port_a = (ctx->proto == IPPROTO_ICMP) ? 0 : ctx->dst_port;
		k->port_b = (ctx->proto == IPPROTO_ICMP) ? 0 : ctx->src_port;
	}
}

static __always_inline __u64 get_proto_timeout(__u8 proto, __u32 flags)
{
	if (proto == IPPROTO_TCP) {
		return (flags == CT_FLAG_CLOSING) ? cfg_tcp_close_timeout_ns : cfg_tcp_timeout_ns;
	}
	if (proto == IPPROTO_UDP) {
		return cfg_udp_timeout_ns;
	}
	return cfg_icmp_timeout_ns;
}

static __always_inline void create_conntrack(const struct pkt_ctx *ctx)
{
	struct conntrack_key ck = {};
	build_ct_key(ctx, &ck);

	struct conntrack_val cv = {
		.last_seen_ns = bpf_ktime_get_ns(),
		.flags        = ctx->tcp_closing ? CT_FLAG_CLOSING : CT_FLAG_ACTIVE,
		.pad          = 0,
	};
	bpf_map_update_elem(&conntrack_map, &ck, &cv, BPF_ANY);
}

/* __noinline BPF-to-BPF 子函数：验证 32 轮查表不触发 Verifier 爆炸 */
static __noinline int check_masklen_rules(struct pkt_ctx *ctx, __u32 masklen, __u8 check_wl)
{
	if (masklen == 0 || masklen > 32) {
		return 0;
	}

	__u32 host_mask = 0xFFFFFFFFU << (32 - masklen);
	struct addr_id_key ak = {
		.ip      = ctx->peer_ip & bpf_htonl(host_mask),
		.masklen = (__u8)masklen,
		.pad     = {0, 0, 0},
	};

	__u32 *addr_id = bpf_map_lookup_elem(&addr_id_map, &ak);
	if (!addr_id) {
		return 0;
	}

	struct rule_lpm_key rk = {
		.prefixlen = RULE_LOOKUP_PREFIXLEN,
		.ifindex   = ctx->ifindex,
		.addr_id   = *addr_id,
		.proto     = ctx->proto,
		.meta      = RULE_META(ctx->dir, LIST_BLACK),
		.dst_port  = (ctx->proto == IPPROTO_ICMP) ? 0 : ctx->dst_port,
	};

	struct rule_lpm_val *bl_val = bpf_map_lookup_elem(&rule_lpm_map, &rk);
	if (bl_val) {
		__sync_fetch_and_add(&bl_val->hit_count, 1);
		return 1; /* Blacklist hit */
	}

	if (check_wl) {
		rk.meta = RULE_META(ctx->dir, LIST_WHITE);
		struct rule_lpm_val *wl_val = bpf_map_lookup_elem(&rule_lpm_map, &rk);
		if (wl_val) {
			ctx->wl_addr_id = *addr_id;
			return 2; /* Whitelist hit (deferred count until loop ends) */
		}
	}

	return 0;
}

static __always_inline int process_packet(struct __sk_buff *skb, __u8 dir)
{
	__u32 ifindex = skb->ifindex;
	struct nic_state_val *nic = bpf_map_lookup_elem(&nic_state_map, &ifindex);
	if (!nic || nic->mode == MODE_SETUP) {
		return TC_ACT_OK;
	}

	struct pkt_ctx ctx = {
		.ifindex     = ifindex,
		.dir         = dir,
		.mode        = nic->mode,
		.wl_addr_id  = 0,
	};
	__u32 mask_bitmap = nic->mask_bitmap;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	/* L2 + 至多 2 层 VLAN 标签解析 */
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end) {
		goto handle_malformed;
	}

	__be16 h_proto = eth->h_proto;
	void *nh = (void *)(eth + 1);

	if (h_proto == bpf_htons(ETH_P_8021Q) || h_proto == bpf_htons(ETH_P_8021AD_CUSTOM)) {
		struct vlan_hdr_uapi *vh = nh;
		if ((void *)(vh + 1) > data_end) {
			goto handle_malformed;
		}
		h_proto = vh->h_vlan_encapsulated_proto;
		nh = (void *)(vh + 1);

		if (h_proto == bpf_htons(ETH_P_8021Q) || h_proto == bpf_htons(ETH_P_8021AD_CUSTOM)) {
			struct vlan_hdr_uapi *vh2 = nh;
			if ((void *)(vh2 + 1) > data_end) {
				goto handle_malformed;
			}
			h_proto = vh2->h_vlan_encapsulated_proto;
			nh = (void *)(vh2 + 1);
		}
	}

	if (h_proto != bpf_htons(ETH_P_IP)) {
		return TC_ACT_OK;
	}

	/* L3 IPv4 解析与分片检查 */
	struct iphdr *ip = nh;
	if ((void *)(ip + 1) > data_end) {
		goto handle_malformed;
	}
	if (ip->version != 4 || ip->ihl < 5) {
		goto handle_malformed;
	}

	ctx.src_ip  = ip->saddr;
	ctx.dst_ip  = ip->daddr;
	ctx.peer_ip = (dir == DIR_INGRESS) ? ip->saddr : ip->daddr;
	ctx.proto   = ip->protocol;

	if (ip->frag_off & bpf_htons(IP_MF_OFFSET_MASK)) {
		if (is_test_mode(ctx.mode)) {
			emit_block_log(skb, &ctx, REASON_FRAGMENT);
			return TC_ACT_OK;
		}
		return TC_ACT_SHOT;
	}

	if (ctx.proto != IPPROTO_TCP && ctx.proto != IPPROTO_UDP && ctx.proto != IPPROTO_ICMP) {
		return TC_ACT_OK;
	}

	__u32 ip_hdr_len = (__u32)ip->ihl * 4;
	if (ip_hdr_len < sizeof(*ip) || ip_hdr_len > 60) {
		goto handle_malformed;
	}
	void *l4 = (void *)ip + ip_hdr_len;

	if (ctx.proto == IPPROTO_TCP) {
		struct tcphdr *tcp = l4;
		if ((void *)(tcp + 1) > data_end) {
			goto handle_malformed;
		}
		ctx.src_port    = tcp->source;
		ctx.dst_port    = tcp->dest;
		ctx.tcp_closing = (tcp->fin || tcp->rst) ? 1 : 0;
	} else if (ctx.proto == IPPROTO_UDP) {
		struct udphdr *udp = l4;
		if ((void *)(udp + 1) > data_end) {
			goto handle_malformed;
		}
		ctx.src_port = udp->source;
		ctx.dst_port = udp->dest;
	} else {
		struct icmphdr *icmp = l4;
		if ((void *)(icmp + 1) > data_end) {
			goto handle_malformed;
		}
		ctx.src_port = 0;
		ctx.dst_port = 0;
	}

	/* 阶段二：连接状态表快速路径 */
	struct conntrack_key ck = {};
	build_ct_key(&ctx, &ck);
	struct conntrack_val *cv = bpf_map_lookup_elem(&conntrack_map, &ck);
	if (cv) {
		__u64 now_ns = bpf_ktime_get_ns();
		__u64 timeout_ns = get_proto_timeout(ctx.proto, cv->flags);
		if (now_ns >= cv->last_seen_ns && (now_ns - cv->last_seen_ns) <= timeout_ns) {
			if (ctx.tcp_closing && cv->flags != CT_FLAG_CLOSING) {
				cv->flags = CT_FLAG_CLOSING;
			}
			cv->last_seen_ns = now_ns;
			return TC_ACT_OK;
		}
	}

	/* 阶段三：32 轮掩码位图 + addr_id_map + rule_lpm_map */
	__u8 hit_wl = 0;

#pragma unroll
	for (int bit = 31; bit >= 0; bit--) {
		if (mask_bitmap & (1U << bit)) {
			int ret = check_masklen_rules(&ctx, (__u32)(bit + 1), !hit_wl);
			if (ret == 1) {
				goto hit_blacklist;
			}
			if (ret == 2) {
				hit_wl = 1;
			}
		}
	}

	if (hit_wl) {
		struct rule_lpm_key wl_rk = {
			.prefixlen = RULE_LOOKUP_PREFIXLEN,
			.ifindex   = ctx.ifindex,
			.addr_id   = ctx.wl_addr_id,
			.proto     = ctx.proto,
			.meta      = RULE_META(ctx.dir, LIST_WHITE),
			.dst_port  = (ctx.proto == IPPROTO_ICMP) ? 0 : ctx.dst_port,
		};
		struct rule_lpm_val *wl_val = bpf_map_lookup_elem(&rule_lpm_map, &wl_rk);
		if (wl_val) {
			__sync_fetch_and_add(&wl_val->hit_count, 1);
		}
		create_conntrack(&ctx);
		return TC_ACT_OK;
	}

	/* 均未命中：按运行模式兜底 */
	if (ctx.mode == MODE_BLACKLIST || ctx.mode == MODE_BLACKLIST_TEST) {
		create_conntrack(&ctx);
		return TC_ACT_OK;
	}

	if (is_test_mode(ctx.mode)) {
		emit_block_log(skb, &ctx, REASON_WHITELIST_DROP);
		return TC_ACT_OK;
	}
	return TC_ACT_SHOT;

hit_blacklist:
	if (is_test_mode(ctx.mode)) {
		emit_block_log(skb, &ctx, REASON_BLACKLIST);
		return TC_ACT_OK;
	}
	return TC_ACT_SHOT;

handle_malformed:
	if (is_test_mode(ctx.mode)) {
		emit_block_log(skb, &ctx, REASON_MALFORMED);
		return TC_ACT_OK;
	}
	return TC_ACT_SHOT;
}

SEC("classifier/ingress")
int tc_fw_ingress(struct __sk_buff *skb)
{
	return process_packet(skb, DIR_INGRESS);
}

SEC("classifier/egress")
int tc_fw_egress(struct __sk_buff *skb)
{
	return process_packet(skb, DIR_EGRESS);
}

char LICENSE[] SEC("license") = "GPL";
