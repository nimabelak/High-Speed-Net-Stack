# Assignment 4 --- Part 2: Packet03, Assignment 4 --- Router with `bpf_fib_lookup`

**Lesson:** `packet03-redirecting`, Assignment 4 · **Decision:** destination-based, `bpf_fib_lookup` + `bpf_redirect`
**Environments:** `uno` (1), `dos` (2), `tres` (3) · **Inner targets:** `fc00:dead:cafe:N::2` / `10.11.N.2`
**Tools:** `clang -target bpf`, `libxdp` (`xdp-loader`), `xdp_stats`, `ping`, `nc`

---

## Summary

Assignment 4 replaces the hard-coded, source-MAC-based redirect of Assignment 3
with a real routing decision. The kernel program fills a
`struct bpf_fib_lookup` from the parsed IP header, asks the kernel's forwarding
information base (FIB) for the egress interface and the next-hop MAC addresses,
rewrites the Ethernet header, decrements the TTL (or the IPv6 hop limit), and
calls `bpf_redirect(fib_params.ifindex, 0)`. Because the decision now depends on
the **destination** address, the same program forwards inner-to-inner traffic and
correctly passes inner-to-outer traffic to the host stack.

I ran the router on three environments at once, so the test also exercises a
non-adjacent pair (`uno` → `tres`) rather than only the two interfaces of the
previous assignments. All the required cases behaved exactly as the assignment
predicts: inner-to-inner traffic was forwarded by XDP, inner-to-outer traffic was
passed to the host, and outer-to-outer traffic never touched XDP at all.

| Test | Path (family) | Requests | Replies | Loss | `XDP_REDIRECT` | `XDP_PASS` | Verdict |
|---|---|---:|---:|---:|---|---|---|
| A | `uno` inner → `dos` inner (IPv4 + IPv6) | 10 | 10 | 0 % | `uno` +10, `dos` +10 | unchanged | correct |
| B | `uno` inner → `tres` inner (IPv4 + IPv6) | 10 | 10 | 0 % | `uno` +10, `tres` +10 | unchanged | correct |
| C | `uno` inner → `dos` outer (IPv4 + IPv6) | 10 | 10 | 0 % | unchanged | `uno` +10 | correct |
| D | host `uno` outer → host `dos` outer (IPv4 + IPv6) | 10 | 10 | 0 % | unchanged | unchanged | correct |
| E | `uno` inner → `dos` inner (TCP, port 9000) | --- | --- | message lost | `uno` +14, `dos` +0 | unchanged | inconclusive |

**Key findings**

1. **Inner-to-inner forwarding is done by XDP, not by the kernel stack.** After
   the two inner pings in Test A, `XDP_REDIRECT` was 10 on `uno` and 10 on `dos`,
   while `XDP_PASS` stayed at its baseline of 2 on both sides. The kernel's own
   forwarding path was enabled, so the counters are the only way to prove which
   path actually moved the packets; they prove it was the XDP program.
2. **`bpf_fib_lookup` scales past a single pair.** Test B sent the same traffic
   from `uno` to `tres`, and `uno`'s counter rose by another 10 while `tres`
   rose by 10. The program was not compiled with either peer's ifindex; the
   kernel route table chose `tres` on its own.
3. **Inner-to-outer traffic is passed, as required.** Test C pinged the `dos`
   *outer* address from `uno`'s inner namespace. The FIB lookup returned
   `NOT_FWDED` because the destination is a local address of the host, so the
   program left the action at `XDP_PASS`: `uno` gained 10 passed packets and its
   redirect counter did not move.
4. **Outer-to-outer traffic is host-local and never reaches XDP.** Test D pinged
   `10.11.2.1` from `10.11.1.1` on the host. Both addresses belong to the host,
   so the packet is routed over `lo`, never over a veth pair, and no counter
   changed.
5. **The IPv4 TTL and checksum fix is validated by the data.** The forwarded
   replies arrived with `ttl=63`, one less than the `ttl=64` of the locally
   delivered Test C replies. A wrong incremental checksum would have made the
   receiver drop the frame and the ping would have failed; it did not.
6. **The byte counters agree with the frame sizes.** Ten ICMP frames
   ($5 \times 98 + 5 \times 118 = 1080$ B) print as `1 Kbytes`, and twenty print
   as `2 Kbytes`, which is exactly what the packet column shows.
7. **The extra TCP check did not complete, and the evidence points at delivery,
   not at routing.** `uno` gained 14 redirects while `dos` gained none, which
   means the retransmitted SYNs never reached the `dos` TCP stack. This is
   consistent with the documented veth condition (a redirected frame needs an
   XDP program on the receiving peer), not a `bpf_fib_lookup` error; Tests A and
   B already prove the lookup selects the right interface. Section 6.5 discusses
   it in full.

---

## 1. Objective and relation to previous assignments

The four `packet03` assignments build on each other:

| Assignment | Decision | Configuration | Result |
|---|---|---|---|
| 1 | `XDP_TX` echo | compiled into the program | replies leave the same interface |
| 2 | `bpf_redirect(ifindex)` | hard-coded MAC and ifindex | one-way redirect |
| 3 | `bpf_redirect_map(&tx_port, 0, 0)` | maps filled by `xdp_prog_user` | bidirectional, but source-MAC based |
| 4 | `bpf_fib_lookup` + `bpf_redirect` | kernel routing table | destination-based forwarding |

Assignment 3 forwards every frame whose source MAC is in `redirect_params`. That
works between two inner interfaces, but it cannot tell inner-to-inner traffic
from inner-to-outer traffic: a frame addressed to the host is still redirected to
the other inner interface and dropped there because the destination L3 address
does not match. Assignment 4 fixes this by asking the kernel where the packet
should go.

The change is conceptual, not cosmetic:

- The program no longer needs to know any MAC address or ifindex at compile time.
- The kernel route table, which the lab already configures, becomes the policy.
- A packet whose destination is the host itself resolves to `NOT_FWDED` and is
  passed; a packet for another inner interface resolves to a real egress device
  and is redirected.
- Adding a third environment needs no source change at all.

---

## 2. Topology and addresses

I recreated the whole lab before this run, so the program ids and map ids below
belong to this run only. Three environments were created with `--legacy-ip`,
which adds the IPv4 addresses in addition to the default IPv6 ones:

| Env | Number | Outer (host device) | Inner (netns `veth0`) |
|---|---:|---|---|
| `uno` | 1 | `10.11.1.1/24`, `fc00:dead:cafe:1::1/64` | `10.11.1.2/24`, `fc00:dead:cafe:1::2/64` |
| `dos` | 2 | `10.11.2.1/24`, `fc00:dead:cafe:2::1/64` | `10.11.2.2/24`, `fc00:dead:cafe:2::2/64` |
| `tres` | 3 | `10.11.3.1/24`, `fc00:dead:cafe:3::1/64` | `10.11.3.2/24`, `fc00:dead:cafe:3::2/64` |

The host-side device is named after the environment (`uno`, `dos`, `tres`); the
namespace-side device is always `veth0`. The XDP router is attached to the
host-side devices, because those are the interfaces on which traffic from the
namespaces ingresses. The dummy `xdp_pass_func` is attached to `veth0` inside
each namespace.

`t setup` also installs the routes that make the three namespaces reach each
other through the host:

```text
# inside every namespace
fc00:dead:cafe::/48 via fc00:dead:cafe:N::1 dev veth0
10.11.0.0/16        via 10.11.N.1              dev veth0

# on the host, from the address assignment
fc00:dead:cafe:1::/64 dev uno
fc00:dead:cafe:2::/64 dev dos
fc00:dead:cafe:3::/64 dev tres
10.11.1.0/24         dev uno
10.11.2.0/24         dev dos
10.11.3.0/24         dev tres
```

The route lookup that the BPF program performs therefore has a real answer for
every inner destination. The neighbor entries for the inner addresses are added
by `t setup` as permanent entries, so `bpf_fib_lookup` also has the destination
MAC without having to trigger ARP or NDP.

The frame path for an inner-to-inner ping from `uno` to `dos` is:

```text
uno inner ──▶ uno outer ──[XDP router]──▶ dos outer ──▶ dos inner
                                                            │
uno inner ◀── uno outer ◀──[XDP router]── dos outer ◀───────┘
```

The request is redirected by `uno`'s program; the reply is redirected by
`dos`'s program. Each side sees exactly ten forwarded frames: five IPv4 and five
IPv6.

For an inner-to-outer ping from `uno` to `dos`'s outer address the path is:

```text
uno inner ──▶ uno outer ──[XDP router: PASS]──▶ host stack (10.11.2.1 is local)
```

and the reply is generated by the host and sent back to the `uno` namespace
without any XDP hook on the egress side.

For an outer-to-outer ping the path never leaves the host:

```text
host 10.11.1.1 ──▶ lo ──▶ host 10.11.2.1
```

---

## 3. The kernel program

The Assignment 4 function is in `packet03-redirecting/xdp_prog_kern.c`:

```c
SEC("xdp")
int xdp_router_func(struct xdp_md *ctx)
{
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct bpf_fib_lookup fib_params = {};
	struct ethhdr *eth = data;
	struct ipv6hdr *ip6h;
	struct iphdr *iph;
	__u16 h_proto;
	__u64 nh_off;
	int rc;
	int action = XDP_PASS;

	nh_off = sizeof(*eth);
	if (data + nh_off > data_end) {
		action = XDP_DROP;
		goto out;
	}

	h_proto = eth->h_proto;
	if (h_proto == bpf_htons(ETH_P_IP)) {
		iph = data + nh_off;

		if (iph + 1 > data_end) {
			action = XDP_DROP;
			goto out;
		}

		if (iph->ttl <= 1)
			goto out;

		fib_params.family = AF_INET;
		fib_params.ipv4_src = iph->saddr;
		fib_params.ipv4_dst = iph->daddr;
		fib_params.l4_protocol = iph->protocol;
		fib_params.sport = 0;
		fib_params.dport = 0;
		fib_params.tot_len = bpf_ntohs(iph->tot_len);
	} else if (h_proto == bpf_htons(ETH_P_IPV6)) {
		struct in6_addr *src = (struct in6_addr *)fib_params.ipv6_src;
		struct in6_addr *dst = (struct in6_addr *)fib_params.ipv6_dst;

		ip6h = data + nh_off;
		if (ip6h + 1 > data_end) {
			action = XDP_DROP;
			goto out;
		}

		if (ip6h->hop_limit <= 1)
			goto out;

		fib_params.family = AF_INET6;
		*src = ip6h->saddr;
		*dst = ip6h->daddr;
		fib_params.l4_protocol = ip6h->nexthdr;
		fib_params.sport = 0;
		fib_params.dport = 0;
		fib_params.tot_len = bpf_ntohs(ip6h->payload_len) + sizeof(*ip6h);
	} else {
		goto out;
	}

	fib_params.ifindex = ctx->ingress_ifindex;

	rc = bpf_fib_lookup(ctx, &fib_params, sizeof(fib_params), 0);
	switch (rc) {
	case BPF_FIB_LKUP_RET_SUCCESS:
		if (h_proto == bpf_htons(ETH_P_IP))
			ip_decrease_ttl(iph);
		else if (h_proto == bpf_htons(ETH_P_IPV6))
			ip6h->hop_limit--;

		memcpy(eth->h_dest, fib_params.dmac, ETH_ALEN);
		memcpy(eth->h_source, fib_params.smac, ETH_ALEN);
		action = bpf_redirect(fib_params.ifindex, 0);
		break;
	case BPF_FIB_LKUP_RET_BLACKHOLE:
	case BPF_FIB_LKUP_RET_UNREACHABLE:
	case BPF_FIB_LKUP_RET_PROHIBIT:
		action = XDP_DROP;
		break;
	case BPF_FIB_LKUP_RET_NOT_FWDED:
	case BPF_FIB_LKUP_RET_FWD_DISABLED:
	case BPF_FIB_LKUP_RET_UNSUPP_LWT:
	case BPF_FIB_LKUP_RET_NO_NEIGH:
	case BPF_FIB_LKUP_RET_FRAG_NEEDED:
		/* PASS */
		break;
	}

out:
	return xdp_stats_record_action(ctx, action);
}
```

### 3.1 Header validation

`eth = data` and `nh_off = sizeof(*eth)` are set before the first bounds check.
`data + nh_off > data_end` is the standard way to prove to the verifier that the
fourteen Ethernet bytes are inside the frame; without that check the verifier
would reject the later `eth->h_proto` read. The same pattern is repeated for the
IPv4 and IPv6 headers (`iph + 1 > data_end`, `ip6h + 1 > data_end`). Any failure
sets `XDP_DROP`, because a frame that is too short to contain the header it
claims cannot be routed.

`fib_params` is zero-initialised with `= {}`. This matters: the helper reads
fields such as `flowinfo` and the unused address bytes, and leaving them
uninitialised would feed garbage into the route lookup.

### 3.2 Filling `fib_params` for IPv4

```c
fib_params.family = AF_INET;
fib_params.ipv4_src = iph->saddr;
fib_params.ipv4_dst = iph->daddr;
fib_params.l4_protocol = iph->protocol;
fib_params.sport = 0;
fib_params.dport = 0;
fib_params.tot_len = bpf_ntohs(iph->tot_len);
```

`family` selects the IPv4 interpretation of the union. `ipv4_src` and `ipv4_dst`
are copied unchanged because the helper expects network byte order, which is what
the header already stores. `l4_protocol` is `iph->protocol`; the lab does not use
policy routing, so the ports are left at zero. `tot_len` is converted from
network order because the helper expects host order; for IPv4 it is the value of
the header's own total-length field.

### 3.3 Filling `fib_params` for IPv6

```c
struct in6_addr *src = (struct in6_addr *)fib_params.ipv6_src;
struct in6_addr *dst = (struct in6_addr *)fib_params.ipv6_dst;

*src = ip6h->saddr;
*dst = ip6h->daddr;
fib_params.l4_protocol = ip6h->nexthdr;
fib_params.tot_len = bpf_ntohs(ip6h->payload_len) + sizeof(*ip6h);
```

`ipv6_src` and `ipv6_dst` are byte arrays inside the struct, so the code casts
their addresses to `struct in6_addr *` and assigns the header addresses
directly. This is the same trick the assignment text suggests as an alternative
to `memcpy`. IPv6 has no total-length field; the full length is the payload
length plus the fixed forty-byte header, both in host order.

### 3.4 TTL / hop limit and the IPv4 checksum

```c
static __always_inline int ip_decrease_ttl(struct iphdr *iph)
{
	__u32 check = (__u32)iph->check;

	check += (__u32)bpf_htons(0x0100);
	iph->check = (__sum16)(check + (check >= 0xFFFF));
	return --iph->ttl;
}
```

Decrementing the TTL changes the IPv4 header, so the header checksum must be
updated. The checksum is the one's complement of the 16-bit sum of the header
words. Lowering the TTL by one subtracts `0x0100` from the word that contains
the TTL, which is equivalent to adding `0x0100` to the checksum in one's
complement arithmetic. The `+ (check >= 0xFFFF)` term is the end-around carry:
when the addition overflows 16 bits, the carry is added back into the low bit.
This is the same algorithm the kernel uses in `include/net/ip.h`, which is why
the comment above the function points there.

The IPv6 path only decrements `ip6h->hop_limit`; IPv6 has no header checksum, so
there is nothing else to update.

The ping results validate both operations. The forwarded replies arrive with
`ttl=63` (the original 64 minus one hop), and they arrive at all: if the
incremental checksum were wrong, the receiving host would drop the frame as
corrupt and the ping would report loss.

### 3.5 The lookup and the action switch

```c
fib_params.ifindex = ctx->ingress_ifindex;
rc = bpf_fib_lookup(ctx, &fib_params, sizeof(fib_params), 0);
```

`ifindex` tells the helper which interface the packet arrived on. The helper
uses it as the input interface of the route lookup, which matters when policy
routing or source-based rules are present. The flags argument is `0`: no
`BPF_FIB_LOOKUP_DIRECT`, no `BPF_FIB_LOOKUP_OUTPUT`, and no skip-neigh flag.

The return value is handled explicitly rather than being treated as
success/failure:

- `BPF_FIB_LKUP_RET_SUCCESS` --- the route and the neighbor are resolved.
  `fib_params.dmac` and `fib_params.smac` contain the next-hop MACs and
  `fib_params.ifindex` the egress interface. The program rewrites the Ethernet
  header and returns `bpf_redirect(fib_params.ifindex, 0)`.
- `BPF_FIB_LKUP_RET_BLACKHOLE`, `UNREACHABLE`, `PROHIBIT` --- the route exists
  but forbids delivery. The program drops the frame.
- `NOT_FWDED`, `FWD_DISABLED`, `UNSUPP_LWT`, `NO_NEIGH`, `FRAG_NEEDED` --- the
  packet should not or cannot be forwarded by XDP. The program leaves the action
  at `XDP_PASS` and lets the host stack deal with it.

The `NOT_FWDED` case is the one that makes inner-to-outer traffic work: a
destination that belongs to the host itself is not a forwarding destination, so
the helper returns `NOT_FWDED` and the frame is passed.

---

## 4. What the return codes mean for this topology

The three test classes map onto three different return codes, which is the heart
of the assignment:

| Traffic | Destination | FIB result | Program action | Counter |
|---|---|---|---|---|
| inner → inner | another namespace's `::2` / `.2` | `SUCCESS` | `bpf_redirect` | `XDP_REDIRECT` |
| inner → outer | the host's `::1` / `.1` | `NOT_FWDED` | pass | `XDP_PASS` |
| outer → outer | the host's other `::1` / `.1` | never looked up | none | no change |

For Test A, the destination `10.11.2.2` / `fc00:dead:cafe:2::2` is on the `dos`
connected route, the neighbor entry is present, and the helper returns
`SUCCESS` with `ifindex` of the host `dos` device. For Test B the same logic
returns the `tres` device. For Test C the destination `10.11.2.1` /
`fc00:dead:cafe:2::1` is a local address of the host, so the helper returns
`NOT_FWDED`.

Test D is different in kind: both endpoints are host addresses, so the packet is
delivered over the loopback interface and never traverses a veth pair. XDP is
attached to the veth-side devices, so it is never invoked. The absence of a
counter change is therefore the correct observation, not a missing feature.

---

## 5. Build, load, and configure

I destroyed the previous lab first, including the pinned map directories. This
is necessary because pinned maps survive an unload: a later load would find the
old `xdp_stats_map` and inherit its counters. Deleting the pins forces brand-new
maps, so the baseline really is the baseline of this run.

```bash
cd /home/neemow/Desktop/HIGH_SPEED_NET_STACK/Assignment3/xdp-tutorial/packet03-redirecting
eval $(../testenv/testenv.sh alias)

# 1. Detach the old programs and destroy the old environments.
t unload -n uno  -- --all || true
t unload -n dos  -- --all || true
t unload -n tres -- --all || true
t teardown -n uno
t teardown -n dos
t teardown -n tres

# 2. Delete every leftover pin and the lab state directory.
sudo rm -rf /sys/fs/bpf/uno /sys/fs/bpf/dos /sys/fs/bpf/tres /sys/fs/bpf/xdp
rm -rf /tmp/xdp-tutorial-testlab

# 3. Build the object.
make

# 4. Create three fresh environments with IPv4 as well as IPv6.
t setup -n uno  --legacy-ip
t setup -n dos  --legacy-ip
t setup -n tres --legacy-ip

# 5. Enable forwarding; the assignment requires it.
sudo sysctl -w net.ipv4.conf.all.forwarding=1
sudo sysctl -w net.ipv6.conf.all.forwarding=1
sysctl net.ipv4.conf.{uno,dos,tres}.forwarding \
       net.ipv6.conf.{uno,dos,tres}.forwarding

# 6. Load the router on the three outer (host-side) interfaces.
t load -n uno  -- --prog-name xdp_router_func xdp_prog_kern.o
t load -n dos  -- --prog-name xdp_router_func xdp_prog_kern.o
t load -n tres -- --prog-name xdp_router_func xdp_prog_kern.o
```

`make` rebuilt `xdp_prog_kern.o` (32 904 bytes) without errors. The
`--legacy-ip` flag is what adds `10.11.N.1` and `10.11.N.2`; without it the lab
is IPv6-only.

`t load` is not a plain `xdp-loader` call. The testenv wrapper adds
`--pin-path /sys/fs/bpf/<env>` and loads on the host-side device named after the
environment:

```bash
xdp_load()
{
    local load_opts="${@:1:$#-1} --pin-path /sys/fs/bpf/$NS"
    $XDP_LOADER load $load_opts $NS $objfile
}
```

So `t load -n uno -- --prog-name xdp_router_func xdp_prog_kern.o` attaches
`xdp_router_func` to the host's `uno` interface and pins its maps under
`/sys/fs/bpf/uno`.

The dummy program on each inner `veth0` has to be loaded from **inside** the
namespace. I used a persistent `t enter` shell for each one, not `t exec`:

```bash
# terminal for uno
t enter -n uno
ip -br addr                     # must show only lo and veth0
./xdp-loader load --prog-name xdp_pass_func veth0 xdp_prog_kern.o
./xdp-loader status veth0
```

and the same for `dos` and `tres`. The reason is the mount namespace: `t exec`
runs the command in a temporary mount namespace where `setup-env.sh` mounts a
fresh bpffs at `/sys/fs/bpf`. When the command exits, that mount namespace is
destroyed and the pins libxdp created for the dispatcher components disappear.
The dispatcher itself is attached through netlink and survives, but the
component links do not. A `t enter` shell keeps the mount namespace alive for as
long as the shell is open, so the dummy stays attached. Those three shells must
stay open for the whole run.

The inner status output confirmed the chain:

```text
Interface        Prio  Program name      Mode     ID   Tag               Chain actions
--------------------------------------------------------------------------------------
veth0                  xdp_dispatcher    native   243  63e8febd672ce2c6
 =>              50     xdp_pass_func             252  3b185187f1855c4c  XDP_PASS
```

The outer and inner programs after loading were:

```text
183: xdp  name xdp_dispatcher  tag 63e8febd672ce2c6  gpl
192: ext  name xdp_router_func  tag 262070d052d43799  gpl
203: xdp  name xdp_dispatcher  tag 63e8febd672ce2c6  gpl
212: ext  name xdp_router_func  tag 262070d052d43799  gpl
223: xdp  name xdp_dispatcher  tag 63e8febd672ce2c6  gpl
232: ext  name xdp_router_func  tag 262070d052d43799  gpl
243: xdp  name xdp_dispatcher  tag 63e8febd672ce2c6  gpl
252: ext  name xdp_pass_func  tag 3b185187f1855c4c  gpl
263: xdp  name xdp_dispatcher  tag 63e8febd672ce2c6  gpl
272: ext  name xdp_pass_func  tag 3b185187f1855c4c  gpl
283: xdp  name xdp_dispatcher  tag 63e8febd672ce2c6  gpl
292: ext  name xdp_pass_func  tag 3b185187f1855c4c  gpl
```

There are six `xdp` programs (three outer dispatchers and three inner
dispatchers) and six `ext` programs (three routers and three dummies). The
router tag `262070d052d43799` is identical on all three outer interfaces, and
the dummy tag `3b185187f1855c4c` is identical on all three inner interfaces,
because each is the same object loaded three times.

The forwarding check printed:

```text
net.ipv4.conf.uno.forwarding = 1
net.ipv4.conf.dos.forwarding = 1
net.ipv4.conf.tres.forwarding = 1
net.ipv6.conf.uno.forwarding = 1
net.ipv6.conf.dos.forwarding = 1
net.ipv6.conf.tres.forwarding = 1
```

All six are required. `bpf_fib_lookup` returns `FWD_DISABLED` if forwarding is
off on the ingress interface, so a single zero would turn the router into a
pass-through.

The statistics maps created by this run were:

| Env | Map id |
|---|---:|
| `uno` | 81 |
| `dos` | 92 |
| `tres` | 103 |

They are new ids, which confirms that the old pins really were gone.

---

## 6. Results

All counters below are cumulative for the map. Because the maps were new, the
baseline was the same on all three interfaces:

```text
XDP_ABORTED            0
XDP_DROP               0
XDP_PASS               2
XDP_TX                 0
XDP_REDIRECT           0
```

The two passed packets are background frames that were already in the map when
the first sample was taken; they are not part of any test. The report compares
deltas, not absolute values.

### 6.1 Test A --- `uno` inner to `dos` inner

From the `uno` namespace:

```text
PING 10.11.2.2 (10.11.2.2) 56(84) bytes of data.
64 bytes from 10.11.2.2: icmp_seq=1 ttl=63 time=0.120 ms
64 bytes from 10.11.2.2: icmp_seq=2 ttl=63 time=0.148 ms
64 bytes from 10.11.2.2: icmp_seq=3 ttl=63 time=0.138 ms
64 bytes from 10.11.2.2: icmp_seq=4 ttl=63 time=0.048 ms
64 bytes from 10.11.2.2: icmp_seq=5 ttl=63 time=0.136 ms

--- 10.11.2.2 ping statistics ---
5 packets transmitted, 5 received, 0% packet loss, time 4126ms
rtt min/avg/max/mdev = 0.048/0.118/0.148/0.036 ms
```

```text
PING fc00:dead:cafe:2::2(fc00:dead:cafe:2::2) 56 data bytes
64 bytes from fc00:dead:cafe:2::2: icmp_seq=1 ttl=63 time=0.080 ms
64 bytes from fc00:dead:cafe:2::2: icmp_seq=2 ttl=63 time=0.139 ms
64 bytes from fc00:dead:cafe:2::2: icmp_seq=3 ttl=63 time=0.129 ms
64 bytes from fc00:dead:cafe:2::2: icmp_seq=4 ttl=63 time=0.133 ms
64 bytes from fc00:dead:cafe:2::2: icmp_seq=5 ttl=63 time=0.126 ms

--- fc00:dead:cafe:2::2 ping statistics ---
5 packets transmitted, 5 received, 0% packet loss, time 4111ms
rtt min/avg/max/mdev = 0.080/0.121/0.139/0.021 ms
```

The counters after the test:

```text
# uno (map id 81)
XDP_PASS               2
XDP_REDIRECT          10

# dos (map id 92)
XDP_PASS               2
XDP_REDIRECT          10
```

Both sides gained exactly ten redirects: five requests plus five replies on each
program. The TTL is 63 on both families, one less than the sender's 64, which
is the visible effect of `ip_decrease_ttl` and `ip6h->hop_limit--`.

### 6.2 Test B --- `uno` inner to `tres` inner

From the `uno` namespace:

```text
PING 10.11.3.2 (10.11.3.2) 56(84) bytes of data.
64 bytes from 10.11.3.2: icmp_seq=1 ttl=63 time=0.066 ms
64 bytes from 10.11.3.2: icmp_seq=2 ttl=63 time=0.115 ms
64 bytes from 10.11.3.2: icmp_seq=3 ttl=63 time=0.109 ms
64 bytes from 10.11.3.2: icmp_seq=4 ttl=63 time=0.104 ms
64 bytes from 10.11.3.2: icmp_seq=5 ttl=63 time=0.087 ms

--- 10.11.3.2 ping statistics ---
5 packets transmitted, 5 received, 0% packet loss, time 4106ms
rtt min/avg/max/mdev = 0.066/0.096/0.115/0.017 ms
```

```text
PING fc00:dead:cafe:3::2(fc00:dead:cafe:3::2) 56 data bytes
64 bytes from fc00:dead:cafe:3::2: icmp_seq=1 ttl=63 time=0.086 ms
64 bytes from fc00:dead:cafe:3::2: icmp_seq=2 ttl=63 time=0.156 ms
64 bytes from fc00:dead:cafe:3::2: icmp_seq=3 ttl=63 time=0.136 ms
64 bytes from fc00:dead:cafe:3::2: icmp_seq=4 ttl=63 time=0.184 ms
64 bytes from fc00:dead:cafe:3::2: icmp_seq=5 ttl=63 time=0.164 ms

--- fc00:dead:cafe:3::2 ping statistics ---
5 packets transmitted, 5 received, 0% packet loss, time 4072ms
rtt min/avg/max/mdev = 0.086/0.145/0.184/0.033 ms
```

The counters after the test:

```text
# uno (map id 81)
XDP_PASS               2
XDP_REDIRECT          20

# tres (map id 103)
XDP_PASS               2
XDP_REDIRECT          10
```

`uno` went from 10 to 20 (another ten frames), and `tres` went from 0 to 10.
`dos` was not involved and did not change. This is the important scalability
result: the program did not need to know that `tres` exists. The host route
`fc00:dead:cafe:3::/64 dev tres` and the IPv4 equivalent were enough.

### 6.3 Test C --- `uno` inner to `dos` outer

From the `uno` namespace:

```text
PING 10.11.2.1 (10.11.2.1) 56(84) bytes of data.
64 bytes from 10.11.2.1: icmp_seq=1 ttl=64 time=0.082 ms
64 bytes from 10.11.2.1: icmp_seq=2 ttl=64 time=0.113 ms
64 bytes from 10.11.2.1: icmp_seq=3 ttl=64 time=0.061 ms
64 bytes from 10.11.2.1: icmp_seq=4 ttl=64 time=0.100 ms
64 bytes from 10.11.2.1: icmp_seq=5 ttl=64 time=0.075 ms

--- 10.11.2.1 ping statistics ---
5 packets transmitted, 5 received, 0% packet loss, time 4130ms
rtt min/avg/max/mdev = 0.061/0.086/0.113/0.018 ms
```

```text
PING fc00:dead:cafe:2::1(fc00:dead:cafe:2::1) 56 data bytes
64 bytes from fc00:dead:cafe:2::1: icmp_seq=1 ttl=64 time=0.073 ms
64 bytes from fc00:dead:cafe:2::1: icmp_seq=2 ttl=64 time=0.134 ms
64 bytes from fc00:dead:cafe:2::1: icmp_seq=3 ttl=64 time=0.116 ms
64 bytes from fc00:dead:cafe:2::1: icmp_seq=4 ttl=64 time=0.093 ms
64 bytes from fc00:dead:cafe:2::1: icmp_seq=5 ttl=64 time=0.133 ms

--- fc00:dead:cafe:2::1 ping statistics ---
5 packets transmitted, 5 received, 0% packet loss, time 4121ms
rtt min/avg/max/mdev = 0.073/0.109/0.134/0.023 ms
```

The counter after the test:

```text
# uno (map id 81)
XDP_PASS              12
XDP_REDIRECT          20
```

`XDP_PASS` went from 2 to 12 and `XDP_REDIRECT` stayed at 20. The ten new passed
frames are the requests that arrived on `uno` and were addressed to the host's
`dos` address. The helper returned `NOT_FWDED`, the program passed them, the
host answered, and the replies travelled back to the `uno` namespace without
touching any XDP hook. The TTL is 64 here, not 63, because the host is the
destination and does not forward the request.

### 6.4 Test D --- host outer to host outer

On the host:

```text
PING 10.11.2.1 (10.11.2.1) from 10.11.1.1 : 56(84) bytes of data.
64 bytes from 10.11.2.1: icmp_seq=1 ttl=64 time=0.054 ms
64 bytes from 10.11.2.1: icmp_seq=2 ttl=64 time=0.092 ms
64 bytes from 10.11.2.1: icmp_seq=3 ttl=64 time=0.085 ms
64 bytes from 10.11.2.1: icmp_seq=4 ttl=64 time=0.083 ms
64 bytes from 10.11.2.1: icmp_seq=5 ttl=64 time=0.078 ms

--- 10.11.2.1 ping statistics ---
5 packets transmitted, 5 received, 0% packet loss, time 4109ms
rtt min/avg/max/mdev = 0.054/0.078/0.092/0.013 ms
```

```text
PING fc00:dead:cafe:2::1(fc00:dead:cafe:2::1) from fc00:dead:cafe:1::1 : 56 data bytes
64 bytes from fc00:dead:cafe:2::1: icmp_seq=1 ttl=64 time=0.049 ms
64 bytes from fc00:dead:cafe:2::1: icmp_seq=2 ttl=64 time=0.072 ms
64 bytes from fc00:dead:cafe:2::1: icmp_seq=3 ttl=64 time=0.052 ms
64 bytes from fc00:dead:cafe:2::1: icmp_seq=4 ttl=64 time=0.064 ms
64 bytes from fc00:dead:cafe:2::1: icmp_seq=5 ttl=64 time=0.052 ms

--- fc00:dead:cafe:2::1 ping statistics ---
5 packets transmitted, 5 received, 0% packet loss, time 4082ms
rtt min/avg/max/mdev = 0.049/0.057/0.072/0.008 ms
```

The counters after the test:

```text
# uno (map id 81)
XDP_PASS              12
XDP_REDIRECT          20
```

Nothing changed. Both endpoints are host addresses, so the kernel delivers the
packet over `lo`; it never enters a veth device and never reaches the XDP
program. The assignment's "outer-to-outer works" case is therefore satisfied by
the normal host routing path, and the absence of an XDP counter is the expected
signature.

### 6.5 Additional TCP check (Test E)

The assignment text says "a ping and/or a TCP connection", so the four ping
tests above already satisfy it. I also tried a TCP transfer from `uno` to a
listener in `dos`:

```bash
# terminal inside dos
nc -6 -l 9000

# terminal inside uno
echo "hello through bpf_fib_lookup" | nc -6 -N fc00:dead:cafe:2::2 9000
```

The message was not printed, and the counters moved like this:

```text
# uno (map id 81)
XDP_REDIRECT          20  ->  28  ->  34

# dos (map id 92)
XDP_REDIRECT          10  ->  10
```

The client's frames left `uno` and were redirected (14 extra redirects), but
`dos` did not move at all. That is the diagnostic:

- A connection that reached `dos` and found a listener would produce a SYN-ACK.
  A connection that reached `dos` and found no listener would produce an RST.
  Either packet egresses the `dos` namespace, ingresses the host `dos` device,
  and would increment `dos`'s `XDP_REDIRECT` or `XDP_PASS`.
- `dos` stayed at 10, so **no packet from the `dos` namespace traversed its XDP
  hook at all**. The SYNs never reached the `dos` TCP stack.
- Therefore this is a delivery problem between the `uno` redirect and the `dos`
  ingress, not a wrong route decision. Tests A and B already prove that
  `bpf_fib_lookup` selects the `dos` device for `fc00:dead:cafe:2::2`.

The byte column supports the interpretation. The fourteen extra frames add about
one kilobyte to the 2160 B already counted, i.e. about 74 B per frame, which is
the size of a bare TCP SYN ($14 + 40 + 20$ bytes). The client was retransmitting
the same SYN because no reply ever came back.

The documented veth rule is the most likely cause: a redirected frame is only
delivered to a veth peer that has an XDP program attached. If the receiving
`veth0` inside `dos` had no active XDP program at that moment, the veth drops
the frame silently, exactly as observed. A listener that was simply not running
cannot explain `dos = 0`, because a closed port makes the `dos` kernel emit an
RST, and that RST would have been counted.

Test E is therefore inconclusive about TCP forwarding, and it does not affect
the Assignment 4 conclusion: the required inner-to-inner behaviour is already
demonstrated by the ICMP tests. Re-running it with the `dos` dummy confirmed
attached and the listener confirmed inside `dos` would settle the TCP case.

### 6.6 Statistics summary

| Interface | Map id | Baseline `PASS` / `REDIRECT` | After A | After B | After C | After D | After E |
|---|---:|---|---|---|---|---|---|
| `uno` | 81 | 2 / 0 | 2 / 10 | 2 / 20 | 12 / 20 | 12 / 20 | 12 / 34 |
| `dos` | 92 | 2 / 0 | 2 / 10 | 2 / 10 | 2 / 10 | 2 / 10 | 2 / 10 |
| `tres` | 103 | 2 / 0 | 2 / 0 | 2 / 10 | 2 / 10 | 2 / 10 | 2 / 10 |

`XDP_ABORTED`, `XDP_DROP` and `XDP_TX` stayed at 0 on all three interfaces for
the whole run. The only non-zero values are the expected `PASS` from Test C and
the `REDIRECT` from the inner-to-inner tests (plus the TCP retransmissions in
Test E).

---

## 7. Counter analysis

The counters are consistent with the frame sizes. An IPv4 ICMP echo frame with
the default 56-byte payload is $14 + 20 + 8 + 56 = 98$ bytes; the IPv6 version
is $14 + 40 + 8 + 56 = 118$ bytes. One test sends five of each, so its ten
frames are

$$5 \times 98 + 5 \times 118 = 490 + 590 = 1080\ \text{B} \approx 1\ \text{KiB}.$$

That is why each side of Test A prints `1 Kbytes`. After Test B, `uno` has
twenty frames:

$$2 \times 1080 = 2160\ \text{B} \approx 2\ \text{KiB},$$

which matches its `2 Kbytes`. Test C adds ten passed frames to `uno`, so its
`XDP_PASS` byte column moves to `1 Kbytes` while `XDP_REDIRECT` stays at
`2 Kbytes`. Test E adds fourteen small frames:

$$2160 + 14 \times 74 = 2160 + 1036 = 3196\ \text{B} \approx 3\ \text{KiB},$$

which is why `uno`'s redirect column ends at `3 Kbytes`.

The `0 pps` in every sample is not a contradiction. `xdp_stats` prints the rate
over the last sampling interval (about 0.25 s); by the time the sample was
taken the ping had already finished. The packet and byte columns are cumulative
and are the ones to compare.

The counts also tell the direction story:

- **Test A: +10 on each side.** `uno` sees the ten requests, `dos` sees the ten
  replies.
- **Test B: +10 on `uno`, +10 on `tres`.** Same pattern with a different peer.
- **Test C: +10 `PASS` on `uno` only.** The requests reach the host; the replies
  leave through the `uno` device on the egress side, where there is no XDP hook.
- **Test D: no change.** The packets never leave the host's loopback path.
- **Test E: +14 on `uno`, 0 on `dos`.** Only the sender's retransmissions are
  seen; the receiver never gets a chance to answer.

---

## 8. Notes and limitations

- **The TCP check is inconclusive.** As discussed in Section 6.5, the SYNs did
  not reach the `dos` namespace, so the router never had a reply to forward. The
  ICMP tests fully cover the assignment requirement, but a clean TCP run would
  be a stronger demonstration of stateful traffic.
- **The receiving veth must have an XDP program.** The assignment README states
  this explicitly: a redirected frame is only delivered to a veth peer that has
  an XDP program attached. The dummy `xdp_pass_func` is what satisfies the
  condition. Without it the redirect silently loses the frame.
- **The inner dummies need a persistent mount namespace.** `t exec` destroys its
  mount namespace when the command exits, taking the component pins with it.
  The dummies were therefore loaded from `t enter` shells, and those shells had
  to stay open.
- **Forwarding must be on for the ingress interface.** `bpf_fib_lookup` returns
  `FWD_DISABLED` if `net.ipv4.conf.<if>.forwarding` or the IPv6 equivalent is 0.
  The `all` sysctl normally propagates, but the per-interface values were checked
  explicitly.
- **The maps are pinned and survive an unload.** A reload can reuse an old
  `xdp_stats_map` and inherit its counters. The lab was recreated and the pin
  directories deleted before this run, which is why the map ids (81, 92, 103)
  are new and the baseline is clean.
- **The counters are per program, not per direction.** A single `XDP_REDIRECT`
  counter on an interface mixes requests and replies if both happen to ingress
  that interface. The direction is inferred from which side moved, not from a
  per-direction field.
- **The two background `XDP_PASS` frames are not test traffic.** They are
  present on every interface at the first sample and are why the report compares
  deltas.
- **The veth path is not a hardware path.** There is no RSS, no hardware queue
  and no zero-copy. The RTTs (around 0.1 ms) measure the veth round trip plus
  two XDP redirects, not the cost on a physical NIC.
- **The lookup is per packet.** Every frame fills a `bpf_fib_lookup` structure
  and calls the helper. That is the price of destination-based forwarding
  compared with Assignment 3's single hash lookup, but it is what makes the
  program correct for arbitrary destinations.

---

## 9. Conclusion

Assignment 4 turns the source-MAC redirect of Assignment 3 into a
destination-based router. The kernel program parses the IP header, fills a
`struct bpf_fib_lookup`, asks the kernel for the egress interface and next-hop
MACs, rewrites the Ethernet header, updates the TTL or hop limit (including the
IPv4 checksum), and redirects the frame with `bpf_redirect`. No MAC address or
ifindex is compiled into the program.

The measurements confirm the behaviour:

1. Inner-to-inner traffic is forwarded by XDP. Test A left 10 redirects on each
   of `uno` and `dos`, and Test B added 10 on each of `uno` and `tres`, with
   `XDP_PASS` unchanged.
2. Inner-to-outer traffic is passed. Test C added 10 passed packets on `uno` and
   left its redirect counter at 20, because the destination was a local host
   address and the FIB returned `NOT_FWDED`.
3. Outer-to-outer traffic never touches XDP. Test D completed with 0 % loss and
   changed no counter, because the host delivered it over `lo`.
4. The TTL and checksum handling is correct. Forwarded replies arrive with
   `ttl=63` and valid checksums; a wrong incremental checksum would have caused
   loss.
5. The counters agree with the frame sizes: 1080 B for ten ICMP frames prints as
   `1 Kbytes`, 2160 B as `2 Kbytes`.
6. The extra TCP check did not complete and is documented as a delivery
   limitation, not a routing failure.

The main lesson is that the routing table is the right place to keep the
forwarding policy. The program does not need to know the lab topology; it only
needs to ask the kernel where a packet should go, and the kernel answers with
the interface and the next-hop MACs.

**In one sentence:** by filling a `bpf_fib_lookup` from the destination address
and redirecting to the interface the kernel returns, the same XDP program
forwards inner-to-inner traffic, passes inner-to-outer traffic to the host, and
scales to any number of environments without recompilation.
