/* SPDX-License-Identifier: (GPL-2.0 OR BSD-2-Clause) */
/*
 * common_kern_user.h - ABI shared by the XDP program and syn_monitor.
 *
 * This file is included twice:
 *   - by xdp_prog_kern.c, where it defines the BPF map key/value types and
 *     the map's max_entries;
 *   - by syn_monitor.c, where the SAME key/value sizes and constants are used
 *     to validate the map metadata and to decode entries returned by the
 *     kernel.
 *
 * Keep these definitions binary-compatible between both sides. If you change
 * a field or constant here, rebuild both `xdp_prog_kern.o` and `syn_monitor`.
 */
#ifndef __SYN_RATE_MONITOR_COMMON_H
#define __SYN_RATE_MONITOR_COMMON_H

#include <linux/types.h>

/*
 * Capacity of syn_count_map: maximum number of distinct source IP addresses
 * tracked at once. The map is created in the kernel when the XDP program is
 * loaded; userspace verifies that its max_entries matches this value.
 *
 * EXPERIMENT: lower this to e.g. 16 and flood more than 16 spoofed sources to
 * observe the map reaching capacity. Existing entries keep counting; new
 * sources are simply not inserted.
 */
#define SYN_MAP_MAX_ENTRIES 65536

/*
 * Address-family tag stored in syn_key.family. These are our own small tags,
 * not AF_INET/AF_INET6 from libc, so both kernel and userspace interpret the
 * key identically. IPv4 uses 4, IPv6 uses 6; any other value is printable as
 * "unknown-family-..." by userspace.
 */
#define SYN_FAMILY_IPV4 4
#define SYN_FAMILY_IPV6 6

/*
 * SECTION: map key
 * ----------------
 * One tracked source address is identified by (address family, address).
 *
 * Layout on x86-64: 1 + 3 pad + 16 = 20 bytes.
 *   family : SYN_FAMILY_IPV4 or SYN_FAMILY_IPV6
 *   pad    : zero-filled by `struct syn_key key = {}` in the XDP program;
 *            kept so `addr` is aligned and the key size does not change if
 *            more tag bytes are added later.
 *   addr   : raw network-order address bytes.
 *              IPv4 copies 4 bytes into addr[0..3], leaving addr[4..15] zero.
 *              IPv6 copies all 16 bytes.
 *
 * The family byte is what prevents an IPv4 address and an IPv6 address that
 * happen to share the same first four bytes from colliding in the hash map.
 */
struct syn_key {
	__u8 family;
	__u8 pad[3];
	__u8 addr[16];
};

/*
 * SECTION: map value
 * ------------------
 * Counter value stored in syn_count_map. Because the map type is
 * BPF_MAP_TYPE_PERCPU_HASH, the kernel allocates one copy of this value per
 * possible CPU, per key. The XDP program sees and increments only the copy
 * belonging to the CPU that is running it; syn_monitor reads all CPU copies
 * and sums `syn_packets` into one total per source.
 *
 * The counter is cumulative (monotonic for a given running program instance).
 * syn_monitor computes per-interval rates from changes between snapshots, not
 * from this absolute value. A u64 is far too large to wrap in practice.
 */
struct syn_count {
	__u64 syn_packets;
};

#endif /* __SYN_RATE_MONITOR_COMMON_H */
