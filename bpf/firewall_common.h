/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __EBPF_FIREWALL_COMMON_H__
#define __EBPF_FIREWALL_COMMON_H__

#include <linux/types.h>

#define ETH_P_8021AD_CUSTOM  0x88A8
#define ETH_P_IPV6_UAPI      0x86DD
#define IP_MF_OFFSET_MASK    0x3FFF
#define MAX_HDR_PULL_LEN     128U
#define MAX_IPV6_EXT_HDRS    6U

#define IPPROTO_HOPOPTS_UAPI  0
#define IPPROTO_DCCP_UAPI     33
#define IPPROTO_ROUTING_UAPI  43
#define IPPROTO_FRAGMENT_UAPI 44
#define IPPROTO_ESP_UAPI      50
#define IPPROTO_AH_UAPI       51
#define IPPROTO_ICMPV6_UAPI   58
#define IPPROTO_NONE_UAPI     59
#define IPPROTO_DSTOPTS_UAPI  60
#define IPPROTO_MH_UAPI       135
#define IPPROTO_UDPLITE_UAPI  136
#define IPPROTO_HIP_UAPI      139
#define IPPROTO_SHIM6_UAPI    140
#define IPPROTO_EXP1_UAPI     253
#define IPPROTO_EXP2_UAPI     254

#define FAMILY_IPV4 4
#define FAMILY_IPV6 6

/* 精简 IPv6 固定头（40B，零宿主机头文件依赖） */
struct ipv6hdr_uapi {
	__u8   ver_tc_fl[4];
	__be16 payload_len;
	__u8   nexthdr;
	__u8   hop_limit;
	__u8   saddr[16];
	__u8   daddr[16];
};

/* SCTP/DCCP/UDPLite 公共前 4 字节均为大端源/目的端口 */
struct l4_ports_hdr {
	__be16 source;
	__be16 dest;
};

#define DIR_INGRESS 0
#define DIR_EGRESS  1

#define MODE_SETUP          0
#define MODE_BLACKLIST_TEST 1
#define MODE_WHITELIST_TEST 2
#define MODE_BLACKLIST      3
#define MODE_WHITELIST      4

#define LIST_BLACK 0
#define LIST_WHITE 1

#define CT_FLAG_ACTIVE  0
#define CT_FLAG_CLOSING 1

#define REASON_BLACKLIST      1
#define REASON_WHITELIST_DROP 2
#define REASON_FRAGMENT       3
#define REASON_MALFORMED      4

#define RULE_META(dir, list_type) (((__u8)(dir) & 1U) | (((__u8)(list_type) & 1U) << 1))
#define RULE_PREFIX_HEAD_BITS 80U
#define RULE_LOOKUP_PREFIXLEN (RULE_PREFIX_HEAD_BITS + 16U)

#define IPPROTO_ANY_RULE 0U

#define NIC_FLAG_ANY_V4_BLACK (1U << 0)
#define NIC_FLAG_ANY_V4_WHITE (1U << 1)
#define NIC_FLAG_ANY_V6_BLACK (1U << 2)
#define NIC_FLAG_ANY_V6_WHITE (1U << 3)

/* 硬件/软件双形态 VLAN 头结构（不依赖宿主机 linux/if_vlan.h） */
struct vlan_hdr_uapi {
	__be16 h_vlan_TCI;
	__be16 h_vlan_encapsulated_proto;
};

/* 1. nic_state_map Value (24B: mode 1B + flags 1B + pad 2B + IPv4 掩码位图 4B + IPv6 128 位掩码位图 16B) */
struct nic_state_val {
	__u8  mode;
	__u8  flags;
	__u8  pad[2];
	__u32 mask_bitmap;
	__u32 mask6_bitmap[4];
};

/* 2. conntrack_map Key (20B) & Value (16B) */
struct conntrack_key {
	__u32 ifindex;
	__u32 ip_a;
	__u32 ip_b;
	__u16 port_a;
	__u16 port_b;
	__u8  proto;
	__u8  pad[3];
};

struct conntrack_val {
	__u64 last_seen_ns;
	__u32 flags;
	__u32 pad;
};

/* 3. conntrack6_map Key (44B)，复用 conntrack_val (16B) */
struct conntrack6_key {
	__u32 ifindex;
	__u8  ip_a[16];
	__u8  ip_b[16];
	__u16 port_a;
	__u16 port_b;
	__u8  proto;
	__u8  pad[3];
};

/* 4. addr_id_map Key (8B) */
struct addr_id_key {
	__u32 ip;
	__u8  masklen;
	__u8  pad[3];
};

/* 5. addr6_id_map Key (20B) */
struct addr6_id_key {
	__u8 ip[16];
	__u8 masklen;
	__u8 pad[3];
};

/* 6. rule_lpm_map Key (16B) & Value (8B) — IPv4/IPv6 复用 */
struct rule_lpm_key {
	__u32  prefixlen;
	__u32  ifindex;
	__u32  addr_id;
	__u8   proto;
	__u8   meta;
	__be16 dst_port;
};

struct rule_lpm_val {
	__u64 hit_count;
};

/* 7. block_log_events 双栈统一 Perf 事件 (56B，不含业务 Rule ID) */
struct block_log_event {
	__u64  timestamp_ns;
	__u32  ifindex;
	__be16 src_port;
	__be16 dst_port;
	__u8   src_ip[16];
	__u8   dst_ip[16];
	__u8   proto;
	__u8   direction;
	__u8   mode;
	__u8   reason;
	__u8   family;
	__u8   pad[3];
};

/* 编译期锁定内核/用户态共享结构体精确字节尺寸（零隐式填充空洞） */
_Static_assert(sizeof(struct ipv6hdr_uapi) == 40, "ipv6hdr_uapi size mismatch");
_Static_assert(sizeof(struct nic_state_val) == 24, "nic_state_val size mismatch");
_Static_assert(sizeof(struct conntrack_key) == 20, "conntrack_key size mismatch");
_Static_assert(sizeof(struct conntrack6_key) == 44, "conntrack6_key size mismatch");
_Static_assert(sizeof(struct conntrack_val) == 16, "conntrack_val size mismatch");
_Static_assert(sizeof(struct addr_id_key) == 8, "addr_id_key size mismatch");
_Static_assert(sizeof(struct addr6_id_key) == 20, "addr6_id_key size mismatch");
_Static_assert(sizeof(struct rule_lpm_key) == 16, "rule_lpm_key size mismatch");
_Static_assert(sizeof(struct rule_lpm_val) == 8, "rule_lpm_val size mismatch");
_Static_assert(sizeof(struct block_log_event) == 56, "block_log_event size mismatch");

#endif /* __EBPF_FIREWALL_COMMON_H__ */
