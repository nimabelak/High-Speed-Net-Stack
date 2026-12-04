# Assignment 3 --- Part 2: Packet03, Assignment 1 --- ICMP/ICMPv6 Echo Server with `XDP_TX`

**Lesson:** `packet03-redirecting`, Assignment 1 · **Interface:** `test` (host side of a veth pair)
**Targets:** `fc00:dead:cafe:2::1` (IPv6) and `10.11.2.1` (IPv4)
**Tools:** `clang -target bpf`, `libxdp` (`xdp-loader`), `xdp_stats`, `ping`

---

## Summary

This assignment asks for an echo server implemented in XDP: ICMP and ICMPv6
echo requests must be answered by rewriting the received frame and returning
`XDP_TX`, so that the request never enters the Linux network stack. I implemented
the three header-swap helpers, added the incremental checksum update, and fixed
the placement of the `SEC("xdp")` attribute. Both address families were answered
completely, and the statistics confirm that the reply path is the XDP program
and not the kernel stack.

| Traffic | Requests | Replies | Loss | Recorded action |
|---|---:|---:|---:|---|
| IPv6 ping to `fc00:dead:cafe:2::1` | 10 | 10 | 0 % | `XDP_TX` |
| IPv4 ping to `10.11.2.1` | 10 | 10 | 0 % | `XDP_TX` |
| **Total** | **20** | **20** | **0 %** | **`XDP_TX` = 20, all others 0** |

**Key findings**

1. **Every request was answered.** `XDP_TX` recorded exactly 20 packets for 20
   pings (10 per family), while `XDP_PASS`, `XDP_DROP`, `XDP_ABORTED` and
   `XDP_REDIRECT` stayed at zero.
2. **The two families differ only in constants.** The same code path swaps IPv4
   or IPv6 addresses and sets the type to `ICMP_ECHOREPLY` (0) or
   `ICMPV6_ECHO_REPLY` (129).
3. **The byte counter confirms the frame sizes.** 10 IPv6 frames of 118 B plus
   10 IPv4 frames of 98 B give 2,160 B, which is the `2 Kbytes` reported.
4. **The peer needs an XDP program.** Nothing is delivered back through `veth0`
   unless the dummy `xdp_pass_func` is attached on that side.
5. **Only the ICMP checksum needed repair.** Swapping the IP addresses leaves
   the ones-complement sum unchanged, so the IPv4 header checksum and the
   ICMPv6 pseudo-header remain valid; the type byte is handled incrementally
   with `bpf_csum_diff`, following RFC 1624.

---

## 1. Objective and test environment

`t setup -n test --legacy-ip` creates a veth pair: `test` on the host and
`veth0` in the `test` namespace.

| End | Where | IPv6 | IPv4 |
|---|---|---|---|
| `test` | host (XDP attached here) | `fc00:dead:cafe:2::1/64` | `10.11.2.1/24` |
| `veth0` | netns `test` | `fc00:dead:cafe:2::2/64` | `10.11.2.2/24` |

`t ping` runs inside the namespace and pings the host end, so the echo requests
arrive on `test`. Answering them there means the host's IP stack never sees them:

- `parse_ethhdr` → `ETH_P_IP` or `ETH_P_IPV6`;
- `parse_iphdr` / `parse_ip6hdr` → `IPPROTO_ICMP` or `IPPROTO_ICMPV6`;
- `parse_icmphdr_common` → the type decides between answering and `XDP_PASS`;
- on a request: swap L3 addresses, swap L2 addresses, change the type, fix the
  checksum, return `XDP_TX`.

`XDP_TX` transmits the frame back out of the **same** interface. There is no
routing lookup, no socket and no connection state — the reply is the request
with its headers reversed.

Because veth only delivers `XDP_TX`/`XDP_REDIRECT` frames when the receiving
side also has an XDP program, the dummy pass program is loaded on `veth0`:

```bash
t exec -n test -- ./xdp-loader load --prog-name xdp_pass_func veth0 xdp_prog_kern.o
t load -n test -- --prog-name xdp_icmp_echo_func xdp_prog_kern.o
```

Without the first command the `XDP_TX` counter still increases, but the reply is
dropped and ping fails.

---

## 2. Code changes

### 2.1 Address swaps

The three helpers reverse the MAC addresses and the IP addresses in place:

```c
static __always_inline void swap_src_dst_mac(struct ethhdr *eth)
{
	unsigned char tmp[ETH_ALEN];

	memcpy(tmp, eth->h_source, ETH_ALEN);
	memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
	memcpy(eth->h_dest, tmp, ETH_ALEN);
}

static __always_inline void swap_src_dst_ipv4(struct iphdr *iphdr)
{
	__be32 tmp = iphdr->saddr;

	iphdr->saddr = iphdr->daddr;
	iphdr->daddr = tmp;
}
```

`swap_src_dst_ipv6` is identical with `struct in6_addr`. The local `memcpy` is
defined as `__builtin_memcpy`, so clang emits fixed-size loads and stores that
the verifier accepts.

### 2.2 Type change and checksum

After the address swaps, the ICMP type is changed and the checksum patched:

```c
	old_csum = icmphdr->cksum;
	icmphdr->cksum = 0;
	icmphdr_old = *icmphdr;
	icmphdr->type = echo_reply;
	icmphdr->cksum = icmp_checksum_diff(~old_csum, icmphdr, &icmphdr_old);
```

with:

```c
static __always_inline __u16 csum_fold_helper(__u32 csum)
{
	__u32 sum = (csum >> 16) + (csum & 0xffff);

	sum += (sum >> 16);
	return ~sum;
}

static __always_inline __u16 icmp_checksum_diff(__u16 seed,
						struct icmphdr_common *new,
						struct icmphdr_common *old)
{
	__u32 size = sizeof(struct icmphdr_common);

	return csum_fold_helper(
		bpf_csum_diff((__be32 *)old, size, (__be32 *)new, size, seed));
}
```

The checksum field is zeroed **before** the snapshot so that it does not appear
in the difference; only `type`/`code` differ between the two 4-byte structures.

### 2.3 Section annotation

The helpers had initially been placed directly under `SEC("xdp")`. `SEC()` is a
section attribute that applies to the next declaration, so the attribute landed
on `csum_fold_helper` and the actual program had no section — `--prog-name`
would not have found it. Moving `SEC("xdp")` directly above
`xdp_icmp_echo_func` fixes this; `readelf` confirms that all five programs are in
section `xdp`.

---

## 3. Full code walkthrough

Section 2 showed only the lines I changed. This section walks the finished
program from top to bottom, because being able to explain the whole file is the
point of the exercise. Line numbers refer to
`packet03-redirecting/xdp_prog_kern.c`.

### 3.1 What was provided and what I wrote

| Element | Origin | Lines |
|---|---|---|
| Includes, `memcpy` macro, both maps, stats map | lesson skeleton / `common/` | 1--33 |
| Three address-swap helpers | **written by me** | 35--57 |
| `csum_fold_helper`, `icmp_checksum_diff` | **written by me** | 61--78 |
| `SEC("xdp")` position | **fixed by me** | 80 |
| Parsing and protocol branches | lesson skeleton | 83--135 |
| Type change, checksum call, `XDP_TX` | **written by me** | 137--146 |
| `xdp_stats_record_action()` | `common/xdp_stats_kern.h` | 149 |

Only the marked parts are mine; everything else is the skeleton or a shared
helper. That matters when explaining the program: the parsing logic is not
something I had to invent, but I do have to justify why every access to the
packet is safe.

### 3.2 Header files and the `memcpy` macro

```c
#include <linux/bpf.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "../common/parsing_helpers.h"

#include "../common/xdp_stats_kern_user.h"
#include "../common/xdp_stats_kern.h"
```

- `linux/bpf.h` provides `struct xdp_md`, the `XDP_*` action values and the map
  type constants.
- `bpf_helpers.h` provides `SEC()` and the map-definition macros (`__uint`,
  `__type`), and declares the helpers such as `bpf_csum_diff`.
- `bpf_endian.h` provides `bpf_htons` / `bpf_ntohs`. They compile to a byte swap
  on little-endian machines and to nothing on big-endian ones, which is why a
  network-order field is compared as `bpf_htons(ETH_P_IP)`.
- `parsing_helpers.h` contains `parse_ethhdr`, `parse_iphdr`, `parse_ip6hdr` and
  `parse_icmphdr_common`. They are `static __always_inline`, so they are not
  library calls: the compiler copies them into the program and they become
  ordinary BPF instructions.
- `xdp_stats_kern_user.h` defines `struct datarec` and `XDP_ACTION_MAX`;
  `xdp_stats_kern.h` defines the pinned `xdp_stats_map` and the
  `xdp_stats_record_action()` wrapper.

```c
#ifndef memcpy
#define memcpy(dest, src, n) __builtin_memcpy((dest), (src), (n))
#endif
```

A BPF program cannot call libc. `__builtin_memcpy` is recognised by clang and,
for a constant length such as `ETH_ALEN`, expands into a fixed number of loads
and stores. The verifier can then prove that every access is in bounds; a
generic byte-copy loop would not be accepted.

### 3.3 The two configuration maps

```c
struct {
	__uint(type, BPF_MAP_TYPE_DEVMAP);
	__type(key, int);
	__type(value, int);
	__uint(max_entries, 256);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} tx_port SEC(".maps");
```

`tx_port` is a device map: key 0 is a virtual port and the value is a real
ifindex. `bpf_redirect_map(&tx_port, 0, 0)` later means "send the frame out of
whatever ifindex userspace wrote at key 0". Assignments 2 and 3 use it;
Assignment 1 does not.

```c
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key,  unsigned char[ETH_ALEN]);
	__type(value, unsigned char[ETH_ALEN]);
	__uint(max_entries, 1);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} redirect_params SEC(".maps");
```

`redirect_params` maps a source MAC to the destination MAC that should replace
it. `max_entries = 1` is enough for the two-interface lab: each pinned instance
of the map belongs to one interface and holds the single pair for its direction,
and `t redirect` populates one instance per side. Assignment 3 fills it from
userspace. `LIBBPF_PIN_BY_NAME` puts both maps under `/sys/fs/bpf/<environment>/`,
which is how `xdp_prog_user` finds them later.

The statistics map is defined in the shared header as
`BPF_MAP_TYPE_PERCPU_ARRAY`, keyed by the action value. XDP runs in softirq
context on one CPU at a time, so a per-CPU record can be updated without
atomics.

### 3.4 Parsing: the `hdr_cursor` contract

All parsers have the same shape. `struct hdr_cursor` holds a single
`void *pos`. Each parser:

1. reads `nh->pos` as a pointer to its own header type;
2. checks `h + 1 > data_end` and returns `-1` if the header is truncated;
3. moves `nh->pos = h + 1`;
4. returns the field that identifies the next protocol.

| Call | Header consumed | Advances `nh->pos` by | Returns |
|---|---|---|---|
| `parse_ethhdr` | Ethernet, plus up to 2 VLAN tags | 14 B (+4 B per tag) | EtherType, network order |
| `parse_iphdr` | IPv4 | `ihl * 4` B (validated) | `protocol` |
| `parse_ip6hdr` | IPv6 | 40 B | `nexthdr` |
| `parse_icmphdr_common` | type, code, checksum | 4 B | `type` |

The order is therefore mandatory: Ethernet, then L3, then L4, because each call
starts where the previous one stopped. `parse_iphdr` also validates
`ihl * 4 >= sizeof(struct iphdr)` and that the whole variable-length header is
inside the packet. After a successful call, the returned pointer is safe to
dereference.

`parse_ethhdr` is VLAN-aware: it walks up to `VLAN_MAX_DEPTH` tags with an
unrolled loop. The ping lab has no VLANs, so the loop exits on the first
iteration, but the code is there for general traffic.

### 3.5 The complete program

```c
SEC("xdp")
int xdp_icmp_echo_func(struct xdp_md *ctx)
{
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct hdr_cursor nh;
	struct ethhdr *eth;
	int eth_type;
	int ip_type;
	int icmp_type;
	struct iphdr *iphdr;
	struct ipv6hdr *ipv6hdr;
	__u16 echo_reply, old_csum;
	struct icmphdr_common *icmphdr;
	struct icmphdr_common icmphdr_old;
	__u32 action = XDP_PASS;

	/* These keep track of the next header type and iterator pointer */
	nh.pos = data;

	/* Parse Ethernet and IP/IPv6 headers */
	eth_type = parse_ethhdr(&nh, data_end, &eth);
	if (eth_type == bpf_htons(ETH_P_IP)) {
		ip_type = parse_iphdr(&nh, data_end, &iphdr);
		if (ip_type != IPPROTO_ICMP)
			goto out;
	} else if (eth_type == bpf_htons(ETH_P_IPV6)) {
		ip_type = parse_ip6hdr(&nh, data_end, &ipv6hdr);
		if (ip_type != IPPROTO_ICMPV6)
			goto out;
	} else {
		goto out;
	}

	icmp_type = parse_icmphdr_common(&nh, data_end, &icmphdr);
	if (eth_type == bpf_htons(ETH_P_IP) && icmp_type == ICMP_ECHO) {
		swap_src_dst_ipv4(iphdr);
		echo_reply = ICMP_ECHOREPLY;
	} else if (eth_type == bpf_htons(ETH_P_IPV6)
		   && icmp_type == ICMPV6_ECHO_REQUEST) {
		swap_src_dst_ipv6(ipv6hdr);
		echo_reply = ICMPV6_ECHO_REPLY;
	} else {
		goto out;
	}

	swap_src_dst_mac(eth);

	old_csum = icmphdr->cksum;
	icmphdr->cksum = 0;
	icmphdr_old = *icmphdr;
	icmphdr->type = echo_reply;
	icmphdr->cksum = icmp_checksum_diff(~old_csum, icmphdr, &icmphdr_old);

	action = XDP_TX;

out:
	return xdp_stats_record_action(ctx, action);
}
```

### 3.6 What each part does

**Declarations and the default action (lines 83--95).**

- `ctx->data` and `ctx->data_end` are 32-bit packet addresses, which is why they
  are cast through `(long)` to real pointers. `data_end` is the first byte
  *after* the frame.
- `nh` is the cursor.
- `iphdr` and `ipv6hdr` are only one valid at a time; the branches decide which.
- `action = XDP_PASS` is the default, so every early `goto out` returns
  `XDP_PASS`. That is the correct behaviour for "this is not my packet".

**Ethernet and L3 (lines 97--112).**

```c
	nh.pos = data;
	eth_type = parse_ethhdr(&nh, data_end, &eth);
	if (eth_type == bpf_htons(ETH_P_IP)) {
		ip_type = parse_iphdr(&nh, data_end, &iphdr);
		if (ip_type != IPPROTO_ICMP)
			goto out;
	} else if (eth_type == bpf_htons(ETH_P_IPV6)) {
		ip_type = parse_ip6hdr(&nh, data_end, &ipv6hdr);
		if (ip_type != IPPROTO_ICMPV6)
			goto out;
	} else {
		goto out;
	}
```

- `parse_ethhdr` returns the EtherType in network order, hence `bpf_htons`.
- Anything that is not IPv4 or IPv6 -- ARP, LLDP, a bare VLAN frame -- goes to
  `out` and is passed.
- `parse_iphdr` / `parse_ip6hdr` return the protocol field: a TCP or UDP frame
  also goes to `out`.
- The IPv6 path does not follow extension headers. That is a limitation,
  acceptable here because the lab sends plain ICMPv6.

**The ICMP type check (lines 114--132).**

```c
	icmp_type = parse_icmphdr_common(&nh, data_end, &icmphdr);
	if (eth_type == bpf_htons(ETH_P_IP) && icmp_type == ICMP_ECHO) {
		swap_src_dst_ipv4(iphdr);
		echo_reply = ICMP_ECHOREPLY;
	} else if (eth_type == bpf_htons(ETH_P_IPV6)
		   && icmp_type == ICMPV6_ECHO_REQUEST) {
		swap_src_dst_ipv6(ipv6hdr);
		echo_reply = ICMPV6_ECHO_REPLY;
	} else {
		goto out;
	}
```

- `parse_icmphdr_common` reads only 4 bytes: `type`, `code`, `cksum`. That is all
  this assignment needs; identifier, sequence number and payload stay opaque.
- The EtherType is tested *again* because `icmphdr` alone does not say whether
  the type byte is an ICMP or an ICMPv6 type. Without the second test, 8 and 128
  could be confused.
- Only echo requests continue. Echo replies, destination-unreachable,
  time-exceeded, router advertisements and neighbour discovery all go to `out`.
- The L3 swap happens here; the reply constants are `ICMP_ECHOREPLY = 0` and
  `ICMPV6_ECHO_REPLY = 129`.

**The L2 swap (lines 134--135).**

```c
	swap_src_dst_mac(eth);
```

The frame must go back to the sender's MAC, not to its own former source. The
helper uses three `__builtin_memcpy` calls through a 6-byte stack temporary.

**The checksum patch (lines 137--144).**

```c
	old_csum = icmphdr->cksum;
	icmphdr->cksum = 0;
	icmphdr_old = *icmphdr;
	icmphdr->type = echo_reply;
	icmphdr->cksum = icmp_checksum_diff(~old_csum, icmphdr, &icmphdr_old);
```

1. `old_csum` saves the received checksum before the field is overwritten.
2. Zeroing it removes the checksum itself from the difference: both the old and
   new 4-byte blocks then have `cksum = 0`, so only `type` can differ.
3. `icmphdr_old = *icmphdr` copies the four bytes **by value** onto the stack.
   It is a snapshot, not a pointer; later writes to the packet do not change it.
4. The type becomes the reply value.
5. `icmp_checksum_diff()` passes the snapshot as `from`, the modified header as
   `to`, and `~old_csum` as the seed. Section 4 proves that this is the RFC 1624
   update.

**Returning and recording (lines 146--149).**

```c
	action = XDP_TX;
out:
	return xdp_stats_record_action(ctx, action);
```

- `XDP_TX` tells the driver to transmit this frame back out of the ingress
  interface.
- The single `out` label means there is one return path. Every path records its
  action in the statistics map before returning it.
- `xdp_stats_record_action()` rejects an out-of-range action with `XDP_ABORTED`,
  looks up the per-CPU record for that action, adds
  `ctx->data_end - ctx->data` to `rx_bytes`, increments `rx_packets`, and returns
  the action. This is why the `XDP_TX` line in `t stats` is exactly the number of
  frames the program returned as `XDP_TX`.

**Why `XDP_PASS` is zero in the results.** The testenv installs permanent
neighbour entries on both ends (`ip neigh ... nud permanent`) and disables
duplicate-address detection and unsolicited MLD reports, so the run produces no
ARP or neighbour-discovery frames. The only frames arriving on `test` during the
measurement are echo requests, and those all take the `XDP_TX` path. `XDP_PASS`
therefore stays at zero even though the program would pass any other protocol.

### 3.7 The 60-second explanation

1. The kernel calls `xdp_icmp_echo_func` with the frame.
2. `parse_ethhdr` checks the frame is long enough and returns the EtherType;
   up to two VLAN tags are skipped.
3. `parse_iphdr` / `parse_ip6hdr` check and skip the L3 header; only
   ICMP / ICMPv6 continues.
4. `parse_icmphdr_common` reads the 4-byte common ICMP header; only echo
   requests continue.
5. The IP addresses are swapped, then the MAC addresses.
6. The type field is changed to the reply value, and the checksum is repaired
   with `bpf_csum_diff`, seeded with the complement of the old checksum.
7. The function returns `XDP_TX`, so the driver sends the same frame back out of
   the same port.
8. `xdp_stats_record_action` increments the per-CPU `XDP_TX` counter and returns
   the action.

### 3.8 Design choices and the alternatives

| Choice | Why | Alternative / trade-off |
|---|---|---|
| Parse every header | the verifier requires proof that every access is in bounds | none in XDP |
| `goto out` with a default `XDP_PASS` | one exit, stats always recorded, other protocols unaffected | early returns would skip the stats call |
| Swap in place | no allocation, frame length unchanged, no head/tail adjustment | `bpf_xdp_adjust_head` only if the size changes |
| `XDP_TX` | the reply leaves through the port it arrived on | `bpf_redirect(ifindex)` if it should leave elsewhere |
| Incremental checksum | only 4 bytes change; the payload can stay untouched | full recompute needs to read the payload |
| `__always_inline` helpers | BPF has no arbitrary function calls; inline is required | none |
| Per-CPU stats | XDP runs in softirq context, so a per-CPU update needs no atomics | a global map would need `atomic_t` |

---

## 4. Why the checksum update is valid

The IPv4 header checksum and the ICMPv6 pseudo-header both contain the source
and destination addresses. Because the checksum is a ones-complement sum,
swapping two terms does not change it, so those two checksums stay valid
without being touched.

Only the 16-bit word holding `type` and `code` changes:

| Packet | `type` | `code` | 16-bit word |
|---|---:|---:|---|
| ICMP echo request | 8 | 0 | `0x0800` |
| ICMP echo reply | 0 | 0 | `0x0000` |
| ICMPv6 echo request | 128 | 0 | `0x8000` |
| ICMPv6 echo reply | 129 | 0 | `0x8100` |

RFC 1624 gives the incremental rule

$$
HC' = \widetilde{\left(\widetilde{HC} + \widetilde{m} + m'\right)}
$$

where `m` and `m'` are the old and new words. `bpf_csum_diff(old, 4, new, 4,
~HC)` computes exactly the difference of that 4-byte header, and
`csum_fold_helper` performs the end-around carry and the final complement.

The 4-byte size is not arbitrary: `bpf_csum_diff` operates on 32-bit words, and
`sizeof(struct icmphdr_common)` is 4 bytes (`type`, `code`, `cksum`). This is
also why the whole payload does not need to be read — which keeps the program
short and avoids large packet accesses under the verifier.

---

## 5. Running and results

```bash
make
eval $(../testenv/testenv.sh alias)

t setup -n test --legacy-ip
t exec -n test -- ./xdp-loader load --prog-name xdp_pass_func veth0 xdp_prog_kern.o
t load -n test -- --prog-name xdp_icmp_echo_func xdp_prog_kern.o

t ping                # IPv6
t ping --legacy-ip    # IPv4
t stats -n test
```

The setup run printed the environment and one validation ping:

```text
Setting up new environment 'test'
Setup environment 'test' with peer ip fc00:dead:cafe:2::2 and 10.11.2.2.
...
64 bytes from fc00:dead:cafe:2::1: icmp_seq=1 ttl=64 time=0.032 ms
```

The two measured runs, after the program was loaded:

```text
PING fc00:dead:cafe:2::1(fc00:dead:cafe:2::1) 56 data bytes
64 bytes from fc00:dead:cafe:2::1: icmp_seq=1 ttl=64 time=0.069 ms
...
64 bytes from fc00:dead:cafe:2::1: icmp_seq=10 ttl=64 time=0.075 ms

--- fc00:dead:cafe:2::1 ping statistics ---
10 packets transmitted, 10 received, 0% packet loss, time 9227ms
rtt min/avg/max/mdev = 0.062/0.087/0.116/0.014 ms
```

```text
PING 10.11.2.1 (10.11.2.1) 56(84) bytes of data.
64 bytes from 10.11.2.1: icmp_seq=1 ttl=64 time=0.029 ms
...
64 bytes from 10.11.2.1: icmp_seq=10 ttl=64 time=0.086 ms

--- 10.11.2.1 ping statistics ---
10 packets transmitted, 10 received, 0% packet loss, time 9231ms
rtt min/avg/max/mdev = 0.029/0.070/0.086/0.015 ms
```

The statistics map (pinned under `/sys/fs/bpf/test`) showed:

```text
XDP-action
XDP_ABORTED            0 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:0.250430
XDP_DROP               0 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:0.250384
XDP_PASS               0 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:0.250385
XDP_TX                20 pkts (         0 pps)           2 Kbytes (     0 Mbits/s) period:0.250387
XDP_REDIRECT           0 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:0.250388
```

The following lines repeated every two seconds with the same values.

**Interpretation**

- **`XDP_TX` = 20.** This is 10 IPv6 plus 10 IPv4 requests. The single ping that
  `t setup` performs happened before the program was loaded, so it is not part
  of the count.
- **Every other action is 0.** In particular `XDP_PASS` is 0, so no echo request
  reached the kernel stack; the replies came from the XDP program and not from
  the host's ICMP handling.
- **`2 Kbytes` agrees with the frame sizes.** An ICMPv6 request with 56 bytes of
  data is `14 + 40 + 8 + 56 = 118` bytes; an ICMPv4 request is
  `14 + 20 + 8 + 56 = 98` bytes. Ten of each give `1180 + 980 = 2160` B, and the
  tool prints the cumulative byte count divided by 1000 as an integer.
- **`0 pps` is expected after the fact.** The pps column describes the last
  sampling interval, and no traffic was generated while `t stats` was running;
  the packet and byte columns are cumulative.
- **The RTTs are not an XDP measurement.** Both families show roughly 0.07 ms,
  which is the round trip over the local veth pair including the ping process;
  it says nothing about the cost of the XDP program itself.

---

## 6. Notes and limitations

- The program does not verify that the destination address belongs to the
  interface. It replies to any echo request arriving on `test`, so it is a
  reflector rather than an ICMP server bound to a local address.
- It does not decrement the TTL or hop limit: the packet is answered locally,
  not forwarded.
- It answers only echo requests; all other traffic returns `XDP_PASS`
  untouched, which keeps the interface usable for everything else.
- The reply is built in place, so the frame size is unchanged and no head/tail
  adjustment is needed.
- The checksum is patched incrementally rather than recomputed; this is the
  technique the assignment asks for and avoids reading the full ICMP payload.
- The veth peer requirement is specific to this test setup; on a physical NIC
  the frame normally goes straight to the driver.

---

## 7. Conclusion

The implementation turns the host side of the veth pair into an XDP-level echo
responder. Parsing functions validate each header, the address swaps reverse the
frame, the ICMP type is changed to the reply value, and the checksum is repaired
incrementally with `bpf_csum_diff`. Returning `XDP_TX` sends the result back out
of the same interface without involving the network stack.

The measurements match that description: 20 requests produced 20 replies over
IPv6 and IPv4, `XDP_TX` recorded exactly those 20 frames while every other
action remained at zero, and the cumulative byte count is consistent with the
118-byte and 98-byte frame sizes of the two families. The dummy pass program on
the inner veth end was necessary for the transmitted frames to be delivered.

**In one sentence:** the program validates the frame, reverses the L2 and L3
addresses, changes the ICMP type to the reply value, repairs the checksum
incrementally, and returns `XDP_TX`, so the echo request is answered before the
kernel stack ever sees it.

