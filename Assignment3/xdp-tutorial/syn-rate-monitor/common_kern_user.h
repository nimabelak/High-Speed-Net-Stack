/* SPDX-License-Identifier: (GPL-2.0 OR BSD-2-Clause) */
/* Shared between the XDP program and the userspace monitor. */
#ifndef __SYN_RATE_MONITOR_COMMON_H
#define __SYN_RATE_MONITOR_COMMON_H

#include <linux/types.h>

#define SYN_MAP_MAX_ENTRIES 65536
#define SYN_FAMILY_IPV4 4
#define SYN_FAMILY_IPV6 6

/* One per-source key. IPv4 addresses use addr[0..3], IPv6 uses addr[0..15]. */
struct syn_key {
	__u8 family;
	__u8 pad[3];
	__u8 addr[16];
};

/* Per-CPU counter value stored in the map. */
struct syn_count {
	__u64 syn_packets;
};

#endif /* __SYN_RATE_MONITOR_COMMON_H */
