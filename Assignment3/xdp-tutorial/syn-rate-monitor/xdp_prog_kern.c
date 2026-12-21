// SPDX-License-Identifier: GPL-2.0
/*
 * xdp_prog_kern.c - XDP fast-path for the per-source TCP SYN rate monitor.
 *
 * BIG PICTURE
 * -----------
 * This program runs on packet ingress, before the Linux network stack sees a
 * frame. It does only the cheap, per-packet work:
 *
 *   1. Parse Ethernet (including up to two VLAN tags), IPv4/IPv6, and TCP.
 *   2. Keep only connection-opening SYNs: TCP SYN=1 and ACK=0.
 *   3. Build a key from the source IP address and its address family.
 *   4. Increment that source's counter in a per-CPU hash map.
 *   5. Always return XDP_PASS so the packet continues to the normal stack.
 *
 * Rate calculation, threshold comparison, sorting and printing all happen in
 * userspace (syn_monitor.c), which samples the map once per reporting window.
 * Keeping the rate math out of XDP keeps the fast path small and verifier-
 * friendly.
 *
 * IMPORTANT: this program observes traffic; it does not drop or redirect it.
 */
#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/*
 * The tutorial's parsing helpers provide bounds-checked header cursors.
 * `struct hdr_cursor` holds the current offset into the packet, and each
 * parse_* function advances it only after checking `data_end`.
 */
#include "../common/parsing_helpers.h"

/*
 * Shared key/value layout and SYN_MAP_MAX_ENTRIES. This header is included by
 * both the BPF program and userspace so both sides agree on the map ABI.
 */
#include "common_kern_user.h"

/*
 * SECTION: shared map definition
 * ------------------------------
 * WHAT
 *   `syn_count_map` is a per-CPU hash table:
 *     key   = struct syn_key   (address family + 16-byte address area)
 *     value = struct syn_count (one u64 counter per CPU, per key)
 *
 * WHY PERCPU_HASH
 *   XDP can run simultaneously on several CPUs for the same source IP. A normal
 *   hash value would need an atomic add on every packet. With a per-CPU map,
 *   each CPU updates its own copy of the value without locking or atomics.
 *   Userspace sums all CPU copies when it samples the map.
 *
 * MAX ENTRIES
 *   There are at most 65,536 distinct tracked source addresses. Entries are
 *   never deleted in the fast path, so a very large spoofed-source flood can
 *   fill the map; once full, new sources cannot be inserted and are skipped.
 *
 * EXPERIMENT IDEAS
 *   - Lower SYN_MAP_MAX_ENTRIES to a small value to observe the map filling.
 *   - Compare with BPF_MAP_TYPE_HASH plus an atomic add to see the trade-off.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__type(key, struct syn_key);
	__type(value, struct syn_count);
	__uint(max_entries, SYN_MAP_MAX_ENTRIES);
} syn_count_map SEC(".maps");

/*
 * SECTION: XDP entry point
 * ------------------------
 * `ctx` is the xdp_md context for the frame arriving on the interface. The
 * program section name "xdp" is what libxdp looks for when userspace loads it
 * with the default program name `xdp_syn_monitor`.
 *
 * The verifier requires every packet access to be bounded. The cursor helpers
 * check `data_end` before returning pointers, and all packet fields below are
 * read through those validated pointers.
 */
SEC("xdp")
int xdp_syn_monitor(struct xdp_md *ctx)
{
	/*
	 * Frame bounds: `data` is the first byte, `data_end` is one past the
	 * last byte. Cast via long because BPF registers are 64-bit integers.
	 */
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct hdr_cursor nh = { .pos = data };
	struct ethhdr *eth;
	struct iphdr *iphdr;
	struct ipv6hdr *ipv6hdr;
	struct tcphdr *tcphdr;

	/*
	 * `key` starts zeroed so unused padding and unused address bytes are
	 * deterministic. `zero` is the initial value used when inserting a
	 * new map entry. `cnt` receives a pointer to THIS CPU's value copy.
	 */
	struct syn_key key = {};
	struct syn_count zero = {};
	struct syn_count *cnt;
	int eth_type;
	int l4_proto;

	/*
	 * SECTION: Ethernet/VLAN parsing and address-family selection
	 * -----------------------------------------------------------
	 * parse_ethhdr() checks the Ethernet header, skips up to two VLAN
	 * tags, and returns the payload EtherType in network byte order.
	 * Other EtherTypes (ARP, VLAN-only, etc.) are passed untouched.
	 */
	eth_type = parse_ethhdr(&nh, data_end, &eth);
	if (eth_type == bpf_htons(ETH_P_IP)) {
		/*
		 * IPv4 path. parse_iphdr() validates the IPv4 header, uses
		 * ihl to skip IPv4 options, and returns the L4 protocol.
		 * A non-TCP IPv4 packet is not relevant to SYN counting.
		 */
		l4_proto = parse_iphdr(&nh, data_end, &iphdr);
		if (l4_proto != IPPROTO_TCP)
			return XDP_PASS;

		/*
		 * IPv4 key: family tells userspace to print as dotted quad.
		 * Only the first four bytes of `addr` are copied; the rest
		 * remain zero from key initialization.
		 */
		key.family = SYN_FAMILY_IPV4;
		__builtin_memcpy(key.addr, &iphdr->saddr,
				 sizeof(iphdr->saddr));
	} else if (eth_type == bpf_htons(ETH_P_IPV6)) {
		/*
		 * IPv6 path. parse_ip6hdr() validates the base IPv6 header
		 * and returns its `nexthdr`. This simple program does not
		 * walk IPv6 extension headers; only a directly following TCP
		 * header is recognized.
		 */
		l4_proto = parse_ip6hdr(&nh, data_end, &ipv6hdr);
		if (l4_proto != IPPROTO_TCP)
			return XDP_PASS;

		/* IPv6 key: family tells userspace to print as IPv6. */
		key.family = SYN_FAMILY_IPV6;
		__builtin_memcpy(key.addr, &ipv6hdr->saddr,
				 sizeof(ipv6hdr->saddr));
	} else {
		/* Not IPv4 or IPv6: leave it fully to the normal stack. */
		return XDP_PASS;
	}

	/*
	 * SECTION: TCP parsing and SYN-only filter
	 * ----------------------------------------
	 * parse_tcphdr() validates the TCP header, using the data offset to
	 * skip TCP options, and returns a negative value on malformed/truncated
	 * headers. The SYN and ACK bitfields in `struct tcphdr` are bitfields
	 * filled from the TCP flags byte.
	 */
	if (parse_tcphdr(&nh, data_end, &tcphdr) < 0)
		return XDP_PASS;

	/*
	 * Count only connection-opening SYNs:
	 *   SYN=1, ACK=0  -> a request to open a connection (count it)
	 *   SYN=1, ACK=1  -> SYN-ACK response (do not count)
	 *   SYN=0         -> any other TCP traffic (do not count)
	 *
	 * This also ignores the return direction of handshakes, so the report
	 * tracks who is sending SYN requests, not who is answering them.
	 */
	if (!tcphdr->syn || tcphdr->ack)
		return XDP_PASS;

	/*
	 * SECTION: per-source map lookup and creation
	 * --------------------------------------------
	 * Look up the source key. A hit returns a pointer to the current
	 * CPU's `struct syn_count` value. That pointer is valid only for the
	 * duration of this program invocation.
	 * Behavior for syn_count_map:

		The kernel hashes/searches key in the map.
		If found, it returns a pointer to the current CPU’s struct syn_count value.
		If not found, it returns NULL.
		The returned pointer is only valid while this BPF program invocation is running. You cannot save it for later.
	 */
	cnt = bpf_map_lookup_elem(&syn_count_map, &key);
	if (!cnt) {
		/*
		 * Miss: create the entry with a zero counter. For a per-CPU
		 * map, the kernel initializes every CPU's copy from `zero`.
		 *
		 * BPF_NOEXIST is important for races: if another CPU inserts
		 * the same key between our lookup and update, the update
		 * fails without overwriting the existing entry. We then look
		 * it up again and increment the existing value below.
		 *
		 * If the map is full, both the update and the second lookup
		 * can fail; in that case `cnt` stays NULL and this packet is
		 * passed without being counted.
		 *
		 * EXPERIMENT: try passing BPF_ANY here instead of BPF_NOEXIST
		 * and think about why that could reset another CPU's counter.
		 * Arguments:

			Argument			Meaning here
			&syn_count_map		Map to update
			&key				Key to insert or update
			&zero				Pointer to the value to copy in
			BPF_NOEXIST			Only insert if the key does not already exist
		 */
		bpf_map_update_elem(&syn_count_map, &key, &zero, BPF_NOEXIST);
		cnt = bpf_map_lookup_elem(&syn_count_map, &key);
		if (!cnt)
			return XDP_PASS;
	}

	/*
	 * SECTION: per-CPU counter increment
	 * ----------------------------------
	 * Because `cnt` points to THIS CPU's private copy of the value, a
	 * plain increment is sufficient. There is no cross-CPU read-modify-
	 * write here, so no atomic instruction is needed. Userspace sums
	 * every CPU's copy to obtain the total for the source.
	 */
	cnt->syn_packets++;

	/*
	 * Always pass the packet onward. The monitor must not alter network
	 * behaviour; dropping or redirecting would turn observation into
	 * mitigation and would require a separate policy decision.
	 */
	return XDP_PASS;
}

/* Required license for BPF helpers used by this program. */
char _license[] SEC("license") = "GPL";
