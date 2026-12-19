// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "../common/parsing_helpers.h"
#include "common_kern_user.h"

/*
 * Per-source TCP SYN counters. The XDP program does only the fast work:
 * parse the packet, identify a SYN, and update this per-CPU hash map.
 * Rate calculation and threshold checks are done in userspace.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__type(key, struct syn_key);
	__type(value, struct syn_count);
	__uint(max_entries, SYN_MAP_MAX_ENTRIES);
} syn_count_map SEC(".maps");

SEC("xdp")
int xdp_syn_monitor(struct xdp_md *ctx)
{
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct hdr_cursor nh = { .pos = data };
	struct ethhdr *eth;
	struct iphdr *iphdr;
	struct ipv6hdr *ipv6hdr;
	struct tcphdr *tcphdr;
	struct syn_key key = {};
	struct syn_count zero = {};
	struct syn_count *cnt;
	int eth_type;
	int l4_proto;

	eth_type = parse_ethhdr(&nh, data_end, &eth);
	if (eth_type == bpf_htons(ETH_P_IP)) {
		l4_proto = parse_iphdr(&nh, data_end, &iphdr);
		if (l4_proto != IPPROTO_TCP)
			return XDP_PASS;

		key.family = SYN_FAMILY_IPV4;
		__builtin_memcpy(key.addr, &iphdr->saddr,
				 sizeof(iphdr->saddr));
	} else if (eth_type == bpf_htons(ETH_P_IPV6)) {
		l4_proto = parse_ip6hdr(&nh, data_end, &ipv6hdr);
		if (l4_proto != IPPROTO_TCP)
			return XDP_PASS;

		key.family = SYN_FAMILY_IPV6;
		__builtin_memcpy(key.addr, &ipv6hdr->saddr,
				 sizeof(ipv6hdr->saddr));
	} else {
		return XDP_PASS;
	}

	if (parse_tcphdr(&nh, data_end, &tcphdr) < 0)
		return XDP_PASS;

	/* Count connection-opening SYNs, not SYN-ACK replies. */
	if (!tcphdr->syn || tcphdr->ack)
		return XDP_PASS;

	cnt = bpf_map_lookup_elem(&syn_count_map, &key);
	if (!cnt) {
		/* Create the entry; a concurrent insertion from another CPU is
		 * harmless because BPF_NOEXIST leaves the existing entry alone.
		 */
		bpf_map_update_elem(&syn_count_map, &key, &zero, BPF_NOEXIST);
		cnt = bpf_map_lookup_elem(&syn_count_map, &key);
		if (!cnt)
			return XDP_PASS;
	}

	/* The value is per-CPU, so no cross-CPU atomic operation is needed. */
	cnt->syn_packets++;

	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
