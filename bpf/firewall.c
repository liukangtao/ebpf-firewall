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

/* 1. nic_state_map：以系统 ifindex 为键合并存储运行模式与 /1~/32 掩码位图 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, struct nic_state_val);
} nic_state_map SEC(".maps");

/* 2. conntrack_map：全局共享有状态连接表（LRU 自动淘汰） */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 524288);
	__type(key, struct conntrack_key);
	__type(value, struct conntrack_val);
} conntrack_map SEC(".maps");

/* 3. addr_id_map：全局 IP+masklen 到 AddrID 哈希表 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1048576);
	__type(key, struct addr_id_key);
	__type(value, __u32);
} addr_id_map SEC(".maps");

/* 4. rule_lpm_map：80 位精确前缀头 + 16 位大端目的端口前缀树 */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 4194304);
	__type(key, struct rule_lpm_key);
	__type(value, struct rule_lpm_val);
} rule_lpm_map SEC(".maps");

/* 5. block_log_events：测试模式阻断事件 Perf Buffer */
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
	__be16 src_port;
	__be16 dst_port;
	__u8   proto;
	__u8   dir;
	__u8   mode;
	__u8   tcp_closing;
	__u32  wl_addr_id;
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

/*
 * 解析 L2（含硬件 VLAN 卸载与内嵌 802.1Q/802.1AD，合计最多 2 层）、L3 IPv4 与 L4 TCP/UDP/ICMP。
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

			if (h_proto == bpf_htons(ETH_P_8021Q) || h_proto == bpf_htons(ETH_P_8021AD_CUSTOM)) {
				return cfg_drop_excess_vlan ? PARSE_MALFORMED : PARSE_PASS;
			}
		}
	}

	if (h_proto != bpf_htons(ETH_P_IP)) {
		return PARSE_PASS;
	}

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
	__u16 ip_tot_len = bpf_ntohs(ip->tot_len);
	/* 兼容 GSO/TSO 卸载路径下未分段报文 tot_len 可能为 0 的情况。 */
	if (ip_tot_len != 0 && ip_tot_len < ip_hdr_len) {
		return PARSE_MALFORMED;
	}

	ctx->src_ip  = ip->saddr;
	ctx->dst_ip  = ip->daddr;
	ctx->peer_ip = (ctx->dir == DIR_INGRESS) ? ip->saddr : ip->daddr;
	ctx->proto   = ip->protocol;

	if (ip->frag_off & bpf_htons(IP_MF_OFFSET_MASK)) {
		return PARSE_FRAGMENT;
	}

	void *l4 = (void *)ip + ip_hdr_len;
	ctx->src_port = 0;
	ctx->dst_port = 0;

	if (ctx->proto == IPPROTO_TCP) {
		struct tcphdr *tcp = l4;
		if ((void *)(tcp + 1) > data_end) {
			return PARSE_NEED_PULL;
		}
		if (tcp->doff < 5) {
			return PARSE_MALFORMED;
		}
		if (ip_tot_len != 0 && (__u32)tcp->doff * 4 > (__u32)ip_tot_len - ip_hdr_len) {
			return PARSE_MALFORMED;
		}
		ctx->src_port    = tcp->source;
		ctx->dst_port    = tcp->dest;
		ctx->tcp_closing = (tcp->fin || tcp->rst) ? 1 : 0;
	} else if (ctx->proto == IPPROTO_UDP) {
		struct udphdr *udp = l4;
		if ((void *)(udp + 1) > data_end) {
			return PARSE_NEED_PULL;
		}
		__u16 udp_len = bpf_ntohs(udp->len);
		/* 兼容 UFO/UDP GSO 卸载路径下 udp->len 可能为 0 的情况。 */
		if (udp_len != 0 && (udp_len < sizeof(*udp) || (ip_tot_len != 0 && udp_len > ip_tot_len - ip_hdr_len))) {
			return PARSE_MALFORMED;
		}
		ctx->src_port = udp->source;
		ctx->dst_port = udp->dest;
	} else if (ctx->proto == IPPROTO_SCTP || ctx->proto == IPPROTO_DCCP_UAPI) {
		/* SCTP 与 DCCP 最小公共头为 12 字节，前 4 字节为源/目的端口。 */
		if (l4 + 12 > data_end) {
			return PARSE_NEED_PULL;
		}
		struct l4_ports_hdr *ph = l4;
		ctx->src_port = ph->source;
		ctx->dst_port = ph->dest;
	} else if (ctx->proto == IPPROTO_UDPLITE_UAPI) {
		/* UDPLite 头部至少 8 字节，偏移 4~5 为校验覆盖长度而非包总长，不做 udp_len 上限校验。 */
		if (l4 + 8 > data_end) {
			return PARSE_NEED_PULL;
		}
		struct l4_ports_hdr *ph = l4;
		ctx->src_port = ph->source;
		ctx->dst_port = ph->dest;
	} else if (ctx->proto == IPPROTO_ICMP) {
		struct icmphdr *icmp = l4;
		if ((void *)(icmp + 1) > data_end) {
			return PARSE_NEED_PULL;
		}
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
		.dst_port  = is_port_proto(ctx->proto) ? ctx->dst_port : 0,
	};

	struct rule_lpm_val *bl_val = bpf_map_lookup_elem(&rule_lpm_map, &rk);
	if (bl_val) {
		__sync_fetch_and_add(&bl_val->hit_count, 1);
		return 1;
	}

	if (check_wl) {
		rk.meta = RULE_META(ctx->dir, LIST_WHITE);
		struct rule_lpm_val *wl_val = bpf_map_lookup_elem(&rule_lpm_map, &rk);
		if (wl_val) {
			ctx->wl_addr_id = *addr_id;
			return 2;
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
		.ifindex    = ifindex,
		.dir        = dir,
		.mode       = nic->mode,
		.wl_addr_id = 0,
	};
	__u32 mask_bitmap = nic->mask_bitmap;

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

	/* 阶段二：连接状态表快速路径 */
	struct conntrack_key ck = {};
	build_ct_key(&ctx, &ck);
	struct conntrack_val *cv = bpf_map_lookup_elem(&conntrack_map, &ck);
	if (cv) {
		__u64 now_ns = bpf_ktime_get_ns();
		__u64 last_seen = *(volatile __u64 *)&cv->last_seen_ns;
		__u32 flags = *(volatile __u32 *)&cv->flags;
		__u64 timeout_ns = get_proto_timeout(ctx.proto, flags);
		if (now_ns >= last_seen && (now_ns - last_seen) <= timeout_ns) {
			if (flags == CT_FLAG_CLOSING) {
				/* 关闭态连接不再续期，确保在短超时窗口内如期老化回收。 */
				return TC_ACT_OK;
			}
			if (ctx.tcp_closing) {
				*(volatile __u32 *)&cv->flags = CT_FLAG_CLOSING;
			}
			*(volatile __u64 *)&cv->last_seen_ns = now_ns;
			return TC_ACT_OK;
		}
	}

	/* 阶段三：32 轮掩码位图 + addr_id_map + rule_lpm_map（黑名单优先，确认无黑名单后再计白名单） */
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
			.dst_port  = is_port_proto(ctx.proto) ? ctx.dst_port : 0,
		};
		struct rule_lpm_val *wl_val = bpf_map_lookup_elem(&rule_lpm_map, &wl_rk);
		if (wl_val) {
			__sync_fetch_and_add(&wl_val->hit_count, 1);
		}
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
