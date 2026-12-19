/* SPDX-License-Identifier: GPL-2.0+ WITH Linux-syscall-note */
#ifndef _LINUX_ICMP_H
#define _LINUX_ICMP_H

#include <linux/types.h>

#define ICMP_ECHOREPLY       0
#define ICMP_DEST_UNREACH    3
#define ICMP_SOURCE_QUENCH   4
#define ICMP_REDIRECT        5
#define ICMP_ECHO            8
#define ICMP_TIME_EXCEEDED   11
#define ICMP_PARAMETERPROB   12
#define ICMP_TIMESTAMP       13
#define ICMP_TIMESTAMPREPLY  14
#define ICMP_INFO_REQUEST    15
#define ICMP_INFO_REPLY      16
#define ICMP_ADDRESS         17
#define ICMP_ADDRESSREPLY    18

struct icmphdr {
	__u8    type;
	__u8    code;
	__sum16 checksum;
	union {
		struct {
			__be16 id;
			__be16 sequence;
		} echo;
		__be32 gateway;
		struct {
			__be16 __unused;
			__be16 mtu;
		} frag;
		__u8 reserved[4];
	} un;
};

#endif /* _LINUX_ICMP_H */
