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

#include "firewall_common.h"

#define PARSE_OK        0
#define PARSE_PASS      1
#define PARSE_FRAGMENT  2
#define PARSE_MALFORMED 3
#define PARSE_NEED_PULL 4

/* .rodata 超时常量（守护进程加载期可按启动参数覆写） */
volatile const __u64 cfg_tcp_timeout_ns       = 1800ULL * 1000000000ULL;
volatile const __u64 cfg_tcp_close_timeout_ns = 10ULL * 1000000000ULL;
volatile const __u64 cfg_udp_timeout_ns       = 60ULL * 1000000000ULL;
volatile const __u64 cfg_icmp_timeout_ns      = 15ULL * 1000000000ULL;
/* 剥离 2 层 VLAN 后仍为 802.1Q/802.1AD 时的动作：0=放行（默认），非 0=按畸形包处理（正式丢弃/测试记日志）。 */
volatile const __u32 cfg_drop_excess_vlan     = 0;

/* 1. nic_state_map：以系统 ifindex 为键合并存储运行模式与双栈掩码位图（24B） */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, struct nic_state_val);
} nic_state_map SEC(".maps");

/* 2. conntrack_map：全局共享 IPv4 有状态连接表（LRU 自动淘汰） */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 524288);
	__type(key, struct conntrack_key);
	__type(value, struct conntrack_val);
} conntrack_map SEC(".maps");

/* 3. conntrack6_map：全局共享 IPv6 有状态连接表（LRU 自动淘汰，默认 IPv4 一半） */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 262144);
	__type(key, struct conntrack6_key);
	__type(value, struct conntrack_val);
} conntrack6_map SEC(".maps");

/* 4. addr_id_map：全局 IPv4 IP+masklen 到 AddrID 哈希表 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1048576);
	__type(key, struct addr_id_key);
	__type(value, __u32);
} addr_id_map SEC(".maps");

/* 5. addr6_id_map：全局 IPv6 IP+masklen 到 AddrID 哈希表（与 IPv4 共用 AddrID 池） */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1048576);
	__type(key, struct addr6_id_key);
	__type(value, __u32);
} addr6_id_map SEC(".maps");

/* 6. rule_lpm_map：80 位精确前缀头 + 16 位大端目的端口前缀树（IPv4/IPv6 复用） */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 4194304);
	__type(key, struct rule_lpm_key);
	__type(value, struct rule_lpm_val);
} rule_lpm_map SEC(".maps");

/* 7. block_log_events：测试模式双栈统一阻断事件 Perf Buffer（56B） */
struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} block_log_events SEC(".maps");

struct pkt_ctx {
	__u32  ifindex;
	__u32  src_ip;
	__u32  dst_ip;
	__u32  peer_ip;
	__u32  src_ip6_w[4];
	__u32  dst_ip6_w[4];
	__u32  peer_ip6_w[4];
	__be16 src_port;
	__be16 dst_port;
	__be16 rule_l4_key;
	__u8   proto;
	__u8   dir;
	__u8   mode;
	__u8   nic_flags;
	__u8   tcp_closing;
	__u8   family;
	__u8   ip6_hop_limit;
	__u8   wl_hit;
};

static __always_inline int is_test_mode(__u8 mode)
{
	return mode == MODE_BLACKLIST_TEST || mode == MODE_WHITELIST_TEST;
}

static __always_inline int is_port_proto(__u8 proto)
{
	return proto == IPPROTO_TCP ||
	       proto == IPPROTO_UDP ||
	       proto == IPPROTO_SCTP ||
	       proto == IPPROTO_DCCP_UAPI ||
	       proto == IPPROTO_UDPLITE_UAPI;
}

static __always_inline int is_icmp_proto(__u8 proto)
{
	return proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6_UAPI;
}

static __always_inline int is_ndp_icmpv6_type(__u8 type)
{
	return type >= 133 && type <= 137;
}

static __always_inline int is_ipv6_skip_ext_hdr(__u8 nexthdr)
{
	return nexthdr == IPPROTO_HOPOPTS_UAPI ||
	       nexthdr == IPPROTO_ROUTING_UAPI ||
	       nexthdr == IPPROTO_AH_UAPI ||
	       nexthdr == IPPROTO_DSTOPTS_UAPI ||
	       nexthdr == IPPROTO_MH_UAPI ||
	       nexthdr == IPPROTO_HIP_UAPI ||
	       nexthdr == IPPROTO_SHIM6_UAPI;
}

static __always_inline int is_ipv6_exp_ext_hdr(__u8 nexthdr)
{
	return nexthdr == IPPROTO_EXP1_UAPI || nexthdr == IPPROTO_EXP2_UAPI;
}

static __always_inline void emit_block_log(struct __sk_buff *skb, const struct pkt_ctx *ctx, __u8 reason)
{
	struct block_log_event ev = {};
	ev.timestamp_ns = bpf_ktime_get_ns();
	ev.ifindex      = ctx->ifindex;
	ev.src_port     = ctx->src_port;
	ev.dst_port     = ctx->dst_port;
	ev.proto        = ctx->proto;
	ev.direction    = ctx->dir;
	ev.mode         = ctx->mode;
	ev.reason       = reason;
	ev.family       = ctx->family;

	if (ctx->family == FAMILY_IPV6) {
		__builtin_memcpy(ev.src_ip, ctx->src_ip6_w, 16);
		__builtin_memcpy(ev.dst_ip, ctx->dst_ip6_w, 16);
	} else {
		__builtin_memcpy(ev.src_ip, &ctx->src_ip, 4);
		__builtin_memcpy(ev.dst_ip, &ctx->dst_ip, 4);
	}
	bpf_perf_event_output(skb, &block_log_events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
}

static __always_inline void build_ct_key(const struct pkt_ctx *ctx, struct conntrack_key *k)
{
	int has_ports = is_port_proto(ctx->proto);
	__u32 s_ip = bpf_ntohl(ctx->src_ip);
	__u32 d_ip = bpf_ntohl(ctx->dst_ip);
	__u16 s_port = has_ports ? bpf_ntohs(ctx->src_port) : 0;
	__u16 d_port = has_ports ? bpf_ntohs(ctx->dst_port) : 0;

	k->ifindex = ctx->ifindex;
	k->proto   = ctx->proto;
	k->pad[0]  = 0;
	k->pad[1]  = 0;
	k->pad[2]  = 0;

	/* (IP, Port) 成对按主机序大小归一化，确保双向报文命中同一连接键 */
	if (s_ip < d_ip || (s_ip == d_ip && s_port <= d_port)) {
		k->ip_a   = ctx->src_ip;
		k->ip_b   = ctx->dst_ip;
		k->port_a = has_ports ? ctx->src_port : 0;
		k->port_b = has_ports ? ctx->dst_port : 0;
	} else {
		k->ip_a   = ctx->dst_ip;
		k->ip_b   = ctx->src_ip;
		k->port_a = has_ports ? ctx->dst_port : 0;
		k->port_b = has_ports ? ctx->src_port : 0;
	}
}

static __always_inline int cmp_ip6_words(const __u32 a[4], const __u32 b[4])
{
#pragma unroll
	for (int i = 0; i < 4; i++) {
		__u32 ha = bpf_ntohl(a[i]);
		__u32 hb = bpf_ntohl(b[i]);
		if (ha < hb)
			return -1;
		if (ha > hb)
			return 1;
	}
	return 0;
}

static __always_inline void build_ct6_key(const struct pkt_ctx *ctx, struct conntrack6_key *k)
{
	int has_ports = is_port_proto(ctx->proto);
	int cmp = cmp_ip6_words(ctx->src_ip6_w, ctx->dst_ip6_w);
	__u16 s_port = has_ports ? bpf_ntohs(ctx->src_port) : 0;
	__u16 d_port = has_ports ? bpf_ntohs(ctx->dst_port) : 0;

	k->ifindex = ctx->ifindex;
	k->proto   = ctx->proto;
	k->pad[0]  = 0;
	k->pad[1]  = 0;
	k->pad[2]  = 0;

	if (cmp < 0 || (cmp == 0 && s_port <= d_port)) {
		__builtin_memcpy(k->ip_a, ctx->src_ip6_w, 16);
		__builtin_memcpy(k->ip_b, ctx->dst_ip6_w, 16);
		k->port_a = has_ports ? ctx->src_port : 0;
		k->port_b = has_ports ? ctx->dst_port : 0;
	} else {
		__builtin_memcpy(k->ip_a, ctx->dst_ip6_w, 16);
		__builtin_memcpy(k->ip_b, ctx->src_ip6_w, 16);
		k->port_a = has_ports ? ctx->dst_port : 0;
		k->port_b = has_ports ? ctx->src_port : 0;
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

/* __noinline 连接表查询子函数：隔离双栈/超时/ICMP 跳过分支，防止与阶段三位图循环状态相乘爆 Verifier。 */
static __noinline int conntrack_fast_pass(const struct pkt_ctx *ctx)
{
	if (is_icmp_proto(ctx->proto)) {
		return 0;
	}
	struct conntrack_val *cv = NULL;
	if (ctx->family == FAMILY_IPV6) {
		struct conntrack6_key ck6 = {};
		build_ct6_key(ctx, &ck6);
		cv = bpf_map_lookup_elem(&conntrack6_map, &ck6);
	} else {
		struct conntrack_key ck = {};
		build_ct_key(ctx, &ck);
		cv = bpf_map_lookup_elem(&conntrack_map, &ck);
	}
	if (!cv) {
		return 0;
	}
	__u64 now_ns = bpf_ktime_get_ns();
	__u64 last_seen = *(volatile __u64 *)&cv->last_seen_ns;
	__u32 flags = *(volatile __u32 *)&cv->flags;
	__u64 timeout_ns = get_proto_timeout(ctx->proto, flags);
	if (now_ns < last_seen || (now_ns - last_seen) > timeout_ns) {
		return 0;
	}
	if (flags == CT_FLAG_CLOSING) {
		/* 关闭态连接不再续期，确保在短超时窗口内如期老化回收。 */
		return 1;
	}
	if (ctx->tcp_closing) {
		*(volatile __u32 *)&cv->flags = CT_FLAG_CLOSING;
	}
	*(volatile __u64 *)&cv->last_seen_ns = now_ns;
	return 1;
}

/* __noinline 建链子函数：隔离 ICMP 跳过与双栈 Map 写入分支。 */
static __noinline void create_conntrack(const struct pkt_ctx *ctx)
{
	if (is_icmp_proto(ctx->proto)) {
		return;
	}
	struct conntrack_val cv = {
		.last_seen_ns = bpf_ktime_get_ns(),
		.flags        = ctx->tcp_closing ? CT_FLAG_CLOSING : CT_FLAG_ACTIVE,
		.pad          = 0,
	};
	if (ctx->family == FAMILY_IPV6) {
		struct conntrack6_key ck6 = {};
		build_ct6_key(ctx, &ck6);
		bpf_map_update_elem(&conntrack6_map, &ck6, &cv, BPF_ANY);
		return;
	}
	struct conntrack_key ck = {};
	build_ct_key(ctx, &ck);
	bpf_map_update_elem(&conntrack_map, &ck, &cv, BPF_ANY);
}

static __always_inline void mask_ip6_words(__u8 dst[16], const __u32 src[4], __u32 masklen)
{
	__u32 out[4];
#pragma unroll
	for (int i = 0; i < 4; i++) {
		__u32 lo = (__u32)i * 32U;
		__u32 hi = lo + 32U;
		if (masklen >= hi) {
			out[i] = src[i];
		} else if (masklen <= lo) {
			out[i] = 0;
		} else {
			__u32 bits = masklen - lo;
			out[i] = src[i] & bpf_htonl(0xFFFFFFFFU << (32U - bits));
		}
	}
	__builtin_memcpy(dst, out, 16);
}

/*
 * IPv6 慢路径解析（__noinline 子函数）：隔离扩展头分支状态，避免与后续双栈位图循环相乘导致 Verifier 爆炸。
 * 通过 bpf_skb_load_bytes 按整数偏移最多跳跃 MAX_IPV6_EXT_HDRS(6) 层（对齐 RFC 8200 4.1）。
 */
static __noinline int parse_ipv6_slow(
	struct __sk_buff *skb,
	__u32 off,
	__u16 payload_len,
	__u8 nexthdr,
	struct pkt_ctx *ctx)
{
	__u32 skb_len = skb->len;
	__u32 ext_consumed = 0;

#pragma unroll
	for (int i = 0; i < (int)MAX_IPV6_EXT_HDRS; i++) {
		if (nexthdr == IPPROTO_HOPOPTS_UAPI && i > 0) {
			ctx->proto = 0;
			return PARSE_MALFORMED;
		}
		if (nexthdr == IPPROTO_FRAGMENT_UAPI) {
			ctx->proto = IPPROTO_FRAGMENT_UAPI;
			return PARSE_FRAGMENT;
		}
		if (is_ipv6_exp_ext_hdr(nexthdr)) {
			ctx->proto = 0;
			return PARSE_MALFORMED;
		}
		if (!is_ipv6_skip_ext_hdr(nexthdr)) {
			break;
		}
		if (skb_len < 2U || off > skb_len - 2U) {
			ctx->proto = 0;
			return PARSE_MALFORMED;
		}
		__u8 opt[2] = {0, 0};
		if (bpf_skb_load_bytes(skb, off, opt, sizeof(opt)) < 0) {
			ctx->proto = 0;
			return PARSE_MALFORMED;
		}
		__u32 ext_len = (nexthdr == IPPROTO_AH_UAPI)
			? (((__u32)opt[1] + 2U) * 4U)
			: (((__u32)opt[1] + 1U) * 8U);
		if (ext_len > skb_len || off > skb_len - ext_len) {
			ctx->proto = 0;
			return PARSE_MALFORMED;
		}
		if (payload_len != 0 && ext_consumed + ext_len > (__u32)payload_len) {
			ctx->proto = 0;
			return PARSE_MALFORMED;
		}
		nexthdr = opt[0];
		off += ext_len;
		ext_consumed += ext_len;
	}

	if (nexthdr == IPPROTO_FRAGMENT_UAPI) {
		ctx->proto = IPPROTO_FRAGMENT_UAPI;
		return PARSE_FRAGMENT;
	}
	if (is_ipv6_exp_ext_hdr(nexthdr) || is_ipv6_skip_ext_hdr(nexthdr)) {
		ctx->proto = 0;
		return PARSE_MALFORMED;
	}

	ctx->proto       = nexthdr;
	ctx->src_port    = 0;
	ctx->dst_port    = 0;
	ctx->rule_l4_key = 0;
	__u32 rem_len = (payload_len != 0) ? ((__u32)payload_len - ext_consumed) : 0;

	if (nexthdr == IPPROTO_TCP) {
		if (payload_len != 0 && rem_len < sizeof(struct tcphdr)) {
			return PARSE_MALFORMED;
		}
		if (skb_len < sizeof(struct tcphdr) || off > skb_len - sizeof(struct tcphdr)) {
			return PARSE_MALFORMED;
		}
		struct tcphdr tcp = {};
		if (bpf_skb_load_bytes(skb, off, &tcp, sizeof(tcp)) < 0) {
			return PARSE_MALFORMED;
		}
		if (tcp.doff < 5) {
			return PARSE_MALFORMED;
		}
		if (payload_len != 0 && (__u32)tcp.doff * 4U > rem_len) {
			return PARSE_MALFORMED;
		}
		ctx->src_port    = tcp.source;
		ctx->dst_port    = tcp.dest;
		ctx->rule_l4_key = tcp.dest;
		ctx->tcp_closing = (tcp.fin || tcp.rst) ? 1 : 0;
	} else if (nexthdr == IPPROTO_UDP) {
		if (payload_len != 0 && rem_len < sizeof(struct udphdr)) {
			return PARSE_MALFORMED;
		}
		if (skb_len < sizeof(struct udphdr) || off > skb_len - sizeof(struct udphdr)) {
			return PARSE_MALFORMED;
		}
		struct udphdr udp = {};
		if (bpf_skb_load_bytes(skb, off, &udp, sizeof(udp)) < 0) {
			return PARSE_MALFORMED;
		}
		__u16 udp_len = bpf_ntohs(udp.len);
		if (udp_len != 0 && (udp_len < sizeof(udp) || (payload_len != 0 && (__u32)udp_len > rem_len))) {
			return PARSE_MALFORMED;
		}
		ctx->src_port    = udp.source;
		ctx->dst_port    = udp.dest;
		ctx->rule_l4_key = udp.dest;
	} else if (nexthdr == IPPROTO_SCTP || nexthdr == IPPROTO_DCCP_UAPI) {
		if (payload_len != 0 && rem_len < 12U) {
			return PARSE_MALFORMED;
		}
		if (skb_len < 12U || off > skb_len - 12U) {
			return PARSE_MALFORMED;
		}
		struct l4_ports_hdr ph = {};
		if (bpf_skb_load_bytes(skb, off, &ph, sizeof(ph)) < 0) {
			return PARSE_MALFORMED;
		}
		ctx->src_port    = ph.source;
		ctx->dst_port    = ph.dest;
		ctx->rule_l4_key = ph.dest;
	} else if (nexthdr == IPPROTO_UDPLITE_UAPI) {
		if (payload_len != 0 && rem_len < 8U) {
			return PARSE_MALFORMED;
		}
		if (skb_len < 8U || off > skb_len - 8U) {
			return PARSE_MALFORMED;
		}
		struct l4_ports_hdr ph = {};
		if (bpf_skb_load_bytes(skb, off, &ph, sizeof(ph)) < 0) {
			return PARSE_MALFORMED;
		}
		ctx->src_port    = ph.source;
		ctx->dst_port    = ph.dest;
		ctx->rule_l4_key = ph.dest;
	} else if (nexthdr == IPPROTO_ICMPV6_UAPI) {
		if (payload_len != 0 && rem_len < 8U) {
			return PARSE_MALFORMED;
		}
		if (skb_len < 8U || off > skb_len - 8U) {
			return PARSE_MALFORMED;
		}
		__u8 icmp_tc[2] = {0, 0};
		if (bpf_skb_load_bytes(skb, off, icmp_tc, sizeof(icmp_tc)) < 0) {
			return PARSE_MALFORMED;
		}
		ctx->rule_l4_key = bpf_htons(((__u16)icmp_tc[0] << 8) | (__u16)icmp_tc[1]);
		/* RFC 4861: NDP (RS=133, RA=134, NS=135, NA=136, Redirect=137) Hop Limit 必须为 255。 */
		if (is_ndp_icmpv6_type(icmp_tc[0]) && ctx->ip6_hop_limit != 255) {
			return PARSE_MALFORMED;
		}
	}

	return PARSE_OK;
}

static __always_inline int parse_ipv6_headers(
	struct __sk_buff *skb,
	void *nh,
	void *data_end,
	__u32 l3_off,
	struct pkt_ctx *ctx)
{
	struct ipv6hdr_uapi *ip6 = nh;
	if ((void *)(ip6 + 1) > data_end) {
		return PARSE_NEED_PULL;
	}
	ctx->family = FAMILY_IPV6;
	ctx->proto  = 0;
	if ((ip6->ver_tc_fl[0] >> 4) != 6) {
		return PARSE_MALFORMED;
	}

	__builtin_memcpy(ctx->src_ip6_w, ip6->saddr, 16);
	__builtin_memcpy(ctx->dst_ip6_w, ip6->daddr, 16);
	if (ctx->dir == DIR_INGRESS) {
		__builtin_memcpy(ctx->peer_ip6_w, ip6->saddr, 16);
	} else {
		__builtin_memcpy(ctx->peer_ip6_w, ip6->daddr, 16);
	}

	__u16 payload_len = bpf_ntohs(ip6->payload_len);
	__u8 nexthdr = ip6->nexthdr;
	ctx->ip6_hop_limit = ip6->hop_limit;
	if (nexthdr == IPPROTO_FRAGMENT_UAPI) {
		ctx->proto = IPPROTO_FRAGMENT_UAPI;
		return PARSE_FRAGMENT;
	}
	if (is_ipv6_exp_ext_hdr(nexthdr)) {
		ctx->proto = 0;
		return PARSE_MALFORMED;
	}
	if (is_ipv6_skip_ext_hdr(nexthdr)) {
		return parse_ipv6_slow(skb, l3_off + sizeof(*ip6), payload_len, nexthdr, ctx);
	}

	/* 快路径：无扩展头时零拷贝直读 L4 头。 */
	void *l4 = (void *)(ip6 + 1);
	ctx->proto       = nexthdr;
	ctx->src_port    = 0;
	ctx->dst_port    = 0;
	ctx->rule_l4_key = 0;

	if (nexthdr == IPPROTO_TCP) {
		if (payload_len != 0 && (__u32)payload_len < sizeof(struct tcphdr)) {
			return PARSE_MALFORMED;
		}
		struct tcphdr *tcp = l4;
		if ((void *)(tcp + 1) > data_end) {
			return PARSE_NEED_PULL;
		}
		if (tcp->doff < 5) {
			return PARSE_MALFORMED;
		}
		if (payload_len != 0 && (__u32)tcp->doff * 4U > (__u32)payload_len) {
			return PARSE_MALFORMED;
		}
		ctx->src_port    = tcp->source;
		ctx->dst_port    = tcp->dest;
		ctx->rule_l4_key = tcp->dest;
		ctx->tcp_closing = (tcp->fin || tcp->rst) ? 1 : 0;
	} else if (nexthdr == IPPROTO_UDP) {
		if (payload_len != 0 && (__u32)payload_len < sizeof(struct udphdr)) {
			return PARSE_MALFORMED;
		}
		struct udphdr *udp = l4;
		if ((void *)(udp + 1) > data_end) {
			return PARSE_NEED_PULL;
		}
		__u16 udp_len = bpf_ntohs(udp->len);
		if (udp_len != 0 && (udp_len < sizeof(*udp) || (payload_len != 0 && udp_len > payload_len))) {
			return PARSE_MALFORMED;
		}
		ctx->src_port    = udp->source;
		ctx->dst_port    = udp->dest;
		ctx->rule_l4_key = udp->dest;
	} else if (nexthdr == IPPROTO_SCTP || nexthdr == IPPROTO_DCCP_UAPI) {
		if (payload_len != 0 && (__u32)payload_len < 12U) {
			return PARSE_MALFORMED;
		}
		if (l4 + 12 > data_end) {
			return PARSE_NEED_PULL;
		}
		struct l4_ports_hdr *ph = l4;
		ctx->src_port    = ph->source;
		ctx->dst_port    = ph->dest;
		ctx->rule_l4_key = ph->dest;
	} else if (nexthdr == IPPROTO_UDPLITE_UAPI) {
		if (payload_len != 0 && (__u32)payload_len < 8U) {
			return PARSE_MALFORMED;
		}
		if (l4 + 8 > data_end) {
			return PARSE_NEED_PULL;
		}
		struct l4_ports_hdr *ph = l4;
		ctx->src_port    = ph->source;
		ctx->dst_port    = ph->dest;
		ctx->rule_l4_key = ph->dest;
	} else if (nexthdr == IPPROTO_ICMPV6_UAPI) {
		if (payload_len != 0 && (__u32)payload_len < 8U) {
			return PARSE_MALFORMED;
		}
		if (l4 + 8 > data_end) {
			return PARSE_NEED_PULL;
		}
		__u8 *icmp_tc = l4;
		ctx->rule_l4_key = bpf_htons(((__u16)icmp_tc[0] << 8) | (__u16)icmp_tc[1]);
		/* RFC 4861: NDP (RS=133, RA=134, NS=135, NA=136, Redirect=137) Hop Limit 必须为 255。 */
		if (is_ndp_icmpv6_type(icmp_tc[0]) && ctx->ip6_hop_limit != 255) {
			return PARSE_MALFORMED;
		}
	}

	return PARSE_OK;
}

/*
 * 解析 L2（含硬件 VLAN 卸载与内嵌 802.1Q/802.1AD，合计最多 2 层）、L3 IPv4/IPv6 与 L4 协议头。
 * 硬件 VLAN 卸载场景下外层标签已剥离到 skb->vlan_*（计为第 1 层），eth->h_proto 即为后续 EtherType。
 */
static __always_inline int parse_packet_headers(struct __sk_buff *skb, struct pkt_ctx *ctx)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end) {
		return PARSE_NEED_PULL;
	}

	__be16 h_proto = eth->h_proto;
	void *nh = (void *)(eth + 1);
	__u32 l3_off = sizeof(*eth);
	__u32 vlan_count = skb->vlan_present ? 1 : 0;

	if (h_proto == bpf_htons(ETH_P_8021Q) || h_proto == bpf_htons(ETH_P_8021AD_CUSTOM)) {
		if (vlan_count >= 2) {
			return cfg_drop_excess_vlan ? PARSE_MALFORMED : PARSE_PASS;
		}
		struct vlan_hdr_uapi *vh = nh;
		if ((void *)(vh + 1) > data_end) {
			return PARSE_NEED_PULL;
		}
		vlan_count++;
		h_proto = vh->h_vlan_encapsulated_proto;
		nh = (void *)(vh + 1);
		l3_off += sizeof(*vh);

		if (h_proto == bpf_htons(ETH_P_8021Q) || h_proto == bpf_htons(ETH_P_8021AD_CUSTOM)) {
			if (vlan_count >= 2) {
				return cfg_drop_excess_vlan ? PARSE_MALFORMED : PARSE_PASS;
			}
			struct vlan_hdr_uapi *vh2 = nh;
			if ((void *)(vh2 + 1) > data_end) {
				return PARSE_NEED_PULL;
			}
			vlan_count++;
			h_proto = vh2->h_vlan_encapsulated_proto;
			nh = (void *)(vh2 + 1);
			l3_off += sizeof(*vh2);

			if (h_proto == bpf_htons(ETH_P_8021Q) || h_proto == bpf_htons(ETH_P_8021AD_CUSTOM)) {
				return cfg_drop_excess_vlan ? PARSE_MALFORMED : PARSE_PASS;
			}
		}
	}

	if (h_proto == bpf_htons(ETH_P_IPV6_UAPI)) {
		return parse_ipv6_headers(skb, nh, data_end, l3_off, ctx);
	}
	if (h_proto != bpf_htons(ETH_P_IP)) {
		return PARSE_PASS;
	}

	ctx->family = FAMILY_IPV4;
	struct iphdr *ip = nh;
	if ((void *)(ip + 1) > data_end) {
		return PARSE_NEED_PULL;
	}
	if (ip->version != 4 || ip->ihl < 5) {
		return PARSE_MALFORMED;
	}

	__u32 ip_hdr_len = (__u32)ip->ihl * 4;
	if (ip_hdr_len < sizeof(*ip) || ip_hdr_len > 60) {
		return PARSE_MALFORMED;
	}
	ctx->src_ip  = ip->saddr;
	ctx->dst_ip  = ip->daddr;
	ctx->peer_ip = (ctx->dir == DIR_INGRESS) ? ip->saddr : ip->daddr;
	ctx->proto   = ip->protocol;
	if (ctx->proto == IPPROTO_ANY_RULE) {
		return PARSE_MALFORMED;
	}

	if ((void *)ip + ip_hdr_len > data_end) {
		return PARSE_NEED_PULL;
	}
	__u16 ip_tot_len = bpf_ntohs(ip->tot_len);
	/* 兼容 GSO/TSO 卸载路径下未分段报文 tot_len 可能为 0 的情况。 */
	if (ip_tot_len != 0 && ip_tot_len < ip_hdr_len) {
		return PARSE_MALFORMED;
	}
	__u32 rem_len = (ip_tot_len != 0) ? ((__u32)ip_tot_len - ip_hdr_len) : 0;

	if (ip->frag_off & bpf_htons(IP_MF_OFFSET_MASK)) {
		return PARSE_FRAGMENT;
	}

	void *l4 = (void *)ip + ip_hdr_len;
	ctx->src_port    = 0;
	ctx->dst_port    = 0;
	ctx->rule_l4_key = 0;

	if (ctx->proto == IPPROTO_TCP) {
		if (ip_tot_len != 0 && rem_len < sizeof(struct tcphdr)) {
			return PARSE_MALFORMED;
		}
		struct tcphdr *tcp = l4;
		if ((void *)(tcp + 1) > data_end) {
			return PARSE_NEED_PULL;
		}
		if (tcp->doff < 5) {
			return PARSE_MALFORMED;
		}
		if (ip_tot_len != 0 && (__u32)tcp->doff * 4 > rem_len) {
			return PARSE_MALFORMED;
		}
		ctx->src_port    = tcp->source;
		ctx->dst_port    = tcp->dest;
		ctx->rule_l4_key = tcp->dest;
		ctx->tcp_closing = (tcp->fin || tcp->rst) ? 1 : 0;
	} else if (ctx->proto == IPPROTO_UDP) {
		if (ip_tot_len != 0 && rem_len < sizeof(struct udphdr)) {
			return PARSE_MALFORMED;
		}
		struct udphdr *udp = l4;
		if ((void *)(udp + 1) > data_end) {
			return PARSE_NEED_PULL;
		}
		__u16 udp_len = bpf_ntohs(udp->len);
		/* 兼容 UFO/UDP GSO 卸载路径下 udp->len 可能为 0 的情况。 */
		if (udp_len != 0 && (udp_len < sizeof(*udp) || (ip_tot_len != 0 && (__u32)udp_len > rem_len))) {
			return PARSE_MALFORMED;
		}
		ctx->src_port    = udp->source;
		ctx->dst_port    = udp->dest;
		ctx->rule_l4_key = udp->dest;
	} else if (ctx->proto == IPPROTO_SCTP || ctx->proto == IPPROTO_DCCP_UAPI) {
		/* SCTP 与 DCCP 最小公共头为 12 字节，前 4 字节为源/目的端口。 */
		if (ip_tot_len != 0 && rem_len < 12U) {
			return PARSE_MALFORMED;
		}
		if (l4 + 12 > data_end) {
			return PARSE_NEED_PULL;
		}
		struct l4_ports_hdr *ph = l4;
		ctx->src_port    = ph->source;
		ctx->dst_port    = ph->dest;
		ctx->rule_l4_key = ph->dest;
	} else if (ctx->proto == IPPROTO_UDPLITE_UAPI) {
		/* UDPLite 头部至少 8 字节，偏移 4~5 为校验覆盖长度而非包总长，不做 udp_len 上限校验。 */
		if (ip_tot_len != 0 && rem_len < 8U) {
			return PARSE_MALFORMED;
		}
		if (l4 + 8 > data_end) {
			return PARSE_NEED_PULL;
		}
		struct l4_ports_hdr *ph = l4;
		ctx->src_port    = ph->source;
		ctx->dst_port    = ph->dest;
		ctx->rule_l4_key = ph->dest;
	} else if (ctx->proto == IPPROTO_ICMP) {
		if (ip_tot_len != 0 && rem_len < sizeof(struct icmphdr)) {
			return PARSE_MALFORMED;
		}
		struct icmphdr *icmp = l4;
		if ((void *)(icmp + 1) > data_end) {
			return PARSE_NEED_PULL;
		}
		ctx->rule_l4_key = bpf_htons(((__u16)icmp->type << 8) | (__u16)icmp->code);
	}

	/* 其余全部 IPv4 协议（如 IGMP/GRE/ESP/AH/OSPF/VRRP 等）作为无端口协议进入规则裁决与连接状态表。 */
	return PARSE_OK;
}

/* __noinline BPF-to-BPF 子函数：单掩码轮次内查 addr_id_map + rule_lpm_map，抑制 Verifier 路径爆炸 */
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
		.dst_port  = ctx->rule_l4_key,
	};

	struct rule_lpm_val *bl_val = bpf_map_lookup_elem(&rule_lpm_map, &rk);
	if (bl_val) {
		__sync_fetch_and_add(&bl_val->hit_count, 1);
		return 1;
	}
	if (ctx->nic_flags & NIC_FLAG_ANY_V4_BLACK) {
		rk.proto    = IPPROTO_ANY_RULE;
		rk.dst_port = 0;
		struct rule_lpm_val *bl_any = bpf_map_lookup_elem(&rule_lpm_map, &rk);
		if (bl_any) {
			__sync_fetch_and_add(&bl_any->hit_count, 1);
			return 1;
		}
	}

	if (check_wl) {
		rk.proto    = ctx->proto;
		rk.meta     = RULE_META(ctx->dir, LIST_WHITE);
		rk.dst_port = ctx->rule_l4_key;
		struct rule_lpm_val *wl_val = bpf_map_lookup_elem(&rule_lpm_map, &rk);
		if (wl_val) {
			__sync_fetch_and_add(&wl_val->hit_count, 1);
			ctx->wl_hit = 1;
			return 2;
		}
		if (ctx->nic_flags & NIC_FLAG_ANY_V4_WHITE) {
			rk.proto    = IPPROTO_ANY_RULE;
			rk.dst_port = 0;
			struct rule_lpm_val *wl_any = bpf_map_lookup_elem(&rule_lpm_map, &rk);
			if (wl_any) {
				__sync_fetch_and_add(&wl_any->hit_count, 1);
				ctx->wl_hit = 1;
				return 2;
			}
		}
	}

	return 0;
}

/* __noinline BPF-to-BPF 子函数：IPv6 单掩码轮次内查 addr6_id_map + 复用 rule_lpm_map */
static __noinline int check_masklen_rules_v6(struct pkt_ctx *ctx, __u32 masklen, __u8 check_wl)
{
	if (masklen == 0 || masklen > 128) {
		return 0;
	}

	struct addr6_id_key ak = {};
	mask_ip6_words(ak.ip, ctx->peer_ip6_w, masklen);
	ak.masklen = (__u8)masklen;

	__u32 *addr_id = bpf_map_lookup_elem(&addr6_id_map, &ak);
	if (!addr_id) {
		return 0;
	}

	struct rule_lpm_key rk = {
		.prefixlen = RULE_LOOKUP_PREFIXLEN,
		.ifindex   = ctx->ifindex,
		.addr_id   = *addr_id,
		.proto     = ctx->proto,
		.meta      = RULE_META(ctx->dir, LIST_BLACK),
		.dst_port  = ctx->rule_l4_key,
	};

	struct rule_lpm_val *bl_val = bpf_map_lookup_elem(&rule_lpm_map, &rk);
	if (bl_val) {
		__sync_fetch_and_add(&bl_val->hit_count, 1);
		return 1;
	}
	if (ctx->nic_flags & NIC_FLAG_ANY_V6_BLACK) {
		rk.proto    = IPPROTO_ANY_RULE;
		rk.dst_port = 0;
		struct rule_lpm_val *bl_any = bpf_map_lookup_elem(&rule_lpm_map, &rk);
		if (bl_any) {
			__sync_fetch_and_add(&bl_any->hit_count, 1);
			return 1;
		}
	}

	if (check_wl) {
		rk.proto    = ctx->proto;
		rk.meta     = RULE_META(ctx->dir, LIST_WHITE);
		rk.dst_port = ctx->rule_l4_key;
		struct rule_lpm_val *wl_val = bpf_map_lookup_elem(&rule_lpm_map, &rk);
		if (wl_val) {
			__sync_fetch_and_add(&wl_val->hit_count, 1);
			ctx->wl_hit = 1;
			return 2;
		}
		if (ctx->nic_flags & NIC_FLAG_ANY_V6_WHITE) {
			rk.proto    = IPPROTO_ANY_RULE;
			rk.dst_port = 0;
			struct rule_lpm_val *wl_any = bpf_map_lookup_elem(&rule_lpm_map, &rk);
			if (wl_any) {
				__sync_fetch_and_add(&wl_any->hit_count, 1);
				ctx->wl_hit = 1;
				return 2;
			}
		}
	}

	return 0;
}

/* __noinline 块扫描子函数：将 32 轮 IPv4 位图探测收敛在独立栈帧与 Verifier 路径内 */
static __noinline int scan_v4_block(struct pkt_ctx *ctx, __u32 bm)
{
#pragma unroll
	for (int bit = 31; bit >= 0; bit--) {
		if (bm & (1U << bit)) {
			int ret = check_masklen_rules(ctx, (__u32)(bit + 1), !ctx->wl_hit);
			if (ret == 1) {
				return 1;
			}
		}
	}
	return 0;
}

/* __noinline 块扫描子函数：每次处理 IPv6 128 位位图中的 32 位段，避免 4 段展开与前序分支相乘 */
static __noinline int scan_v6_block(struct pkt_ctx *ctx, __u32 bm, __u32 base_masklen)
{
#pragma unroll
	for (int bit = 31; bit >= 0; bit--) {
		if (bm & (1U << bit)) {
			int ret = check_masklen_rules_v6(ctx, base_masklen + (__u32)bit, !ctx->wl_hit);
			if (ret == 1) {
				return 1;
			}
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
		.ifindex   = ifindex,
		.dir       = dir,
		.mode      = nic->mode,
		.nic_flags = nic->flags,
		.family    = FAMILY_IPV4,
		.wl_hit    = 0,
	};
	__u32 mask_bitmap = nic->mask_bitmap;
	__u32 mask6_bm0 = nic->mask6_bitmap[0];
	__u32 mask6_bm1 = nic->mask6_bitmap[1];
	__u32 mask6_bm2 = nic->mask6_bitmap[2];
	__u32 mask6_bm3 = nic->mask6_bitmap[3];

	/* 阶段一：L2/VLAN/L3/L4 报文解析，遇非线性分段按需拉取最多 MAX_HDR_PULL_LEN 字节一次重解析 */
	int parse_res = parse_packet_headers(skb, &ctx);
	if (parse_res == PARSE_NEED_PULL) {
		__u32 pull_len = skb->len;
		if (pull_len > MAX_HDR_PULL_LEN) {
			pull_len = MAX_HDR_PULL_LEN;
		}
		if (pull_len > 0 && bpf_skb_pull_data(skb, pull_len) < 0) {
			/* 内核瞬态拉取失败时避免误判为截断畸形包。 */
			return TC_ACT_OK;
		}
		parse_res = parse_packet_headers(skb, &ctx);
		if (parse_res == PARSE_NEED_PULL) {
			parse_res = PARSE_MALFORMED;
		}
	}

	if (parse_res == PARSE_PASS) {
		return TC_ACT_OK;
	}
	if (parse_res == PARSE_FRAGMENT) {
		if (is_test_mode(ctx.mode)) {
			emit_block_log(skb, &ctx, REASON_FRAGMENT);
			return TC_ACT_OK;
		}
		return TC_ACT_SHOT;
	}
	if (parse_res == PARSE_MALFORMED) {
		goto handle_malformed;
	}

	/* 阶段二：连接状态表快速路径（__noinline 隔离分支，ICMP/ICMPv6 内部跳过防串味） */
	if (conntrack_fast_pass(&ctx)) {
		return TC_ACT_OK;
	}

	/* 阶段三：掩码位图 + addr_id_map/addr6_id_map + 共享 rule_lpm_map（黑名单优先） */
	if (ctx.family == FAMILY_IPV6) {
		if (mask6_bm3 && scan_v6_block(&ctx, mask6_bm3, 97)) {
			goto hit_blacklist;
		}
		if (mask6_bm2 && scan_v6_block(&ctx, mask6_bm2, 65)) {
			goto hit_blacklist;
		}
		if (mask6_bm1 && scan_v6_block(&ctx, mask6_bm1, 33)) {
			goto hit_blacklist;
		}
		if (mask6_bm0 && scan_v6_block(&ctx, mask6_bm0, 1)) {
			goto hit_blacklist;
		}
	} else {
		if (mask_bitmap && scan_v4_block(&ctx, mask_bitmap)) {
			goto hit_blacklist;
		}
	}

	/* 首次命中白名单已在扫描阶段原地累加 hit_count（取消二次查表）；若更短掩码命中黑名单，该白名单同样计为一次尝试命中。 */
	if (ctx.wl_hit) {
		create_conntrack(&ctx);
		return TC_ACT_OK;
	}

	/* 均未命中：按网卡模式兜底 */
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
