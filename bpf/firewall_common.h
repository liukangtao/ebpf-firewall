/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __EBPF_FIREWALL_COMMON_H__
#define __EBPF_FIREWALL_COMMON_H__

#include <linux/types.h>

#define ETH_P_8021AD_CUSTOM  0x88A8
#define IP_MF_OFFSET_MASK    0x3FFF
#define MAX_HDR_PULL_LEN     128U

#define IPPROTO_DCCP_UAPI    33
#define IPPROTO_UDPLITE_UAPI 136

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

/* 硬件/软件双形态 VLAN 头结构（不依赖宿主机 linux/if_vlan.h） */
struct vlan_hdr_uapi {
	__be16 h_vlan_TCI;
	__be16 h_vlan_encapsulated_proto;
};

/* 1. nic_state_map Value (8B) */
struct nic_state_val {
	__u8  mode;
	__u8  pad[3];
	__u32 mask_bitmap;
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

/* 3. addr_id_map Key (8B) */
struct addr_id_key {
	__u32 ip;
	__u8  masklen;
	__u8  pad[3];
};

/* 4. rule_lpm_map Key (16B) & Value (8B) */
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

/* 5. block_log_events Perf 事件 (32B，不含业务 Rule ID) */
struct block_log_event {
	__u64  timestamp_ns;
	__u32  ifindex;
	__u32  src_ip;
	__u32  dst_ip;
	__be16 src_port;
	__be16 dst_port;
	__u8   proto;
	__u8   direction;
	__u8   mode;
	__u8   reason;
	__u32  pad;
};

/* 编译期锁定内核/用户态共享结构体精确字节尺寸（零隐式填充空洞） */
_Static_assert(sizeof(struct nic_state_val) == 8, "nic_state_val size mismatch");
_Static_assert(sizeof(struct conntrack_key) == 20, "conntrack_key size mismatch");
_Static_assert(sizeof(struct conntrack_val) == 16, "conntrack_val size mismatch");
_Static_assert(sizeof(struct addr_id_key) == 8, "addr_id_key size mismatch");
_Static_assert(sizeof(struct rule_lpm_key) == 16, "rule_lpm_key size mismatch");
_Static_assert(sizeof(struct rule_lpm_val) == 8, "rule_lpm_val size mismatch");
_Static_assert(sizeof(struct block_log_event) == 32, "block_log_event size mismatch");

#endif /* __EBPF_FIREWALL_COMMON_H__ */
