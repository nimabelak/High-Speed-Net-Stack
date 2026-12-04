# Assignment 3 --- Part 2: Packet03, Assignment 2 --- Hard-coded Redirect from `right` to `left`

**Lesson:** `packet03-redirecting`, Assignment 2 · **Redirect:** `right` outer → `left` outer
**Target:** `fc00:dead:cafe:1::2` (left inner IPv6) · **Attach point:** `right` (host ifindex 5)
**Tools:** `clang -target bpf`, `libxdp` (`xdp-loader`), `xdp_stats`, `tcpdump`, `ping`

---

## Summary

I replaced the echo-server logic of Assignment 1 with a one-way redirect. The
program rewrites the destination MAC of every frame arriving on `right` to the
MAC of the left inner interface and returns `bpf_redirect(4, 0)`, where `4` is
the host ifindex of `left`. The frame therefore leaves the host through `left`
and is delivered to the left namespace without a routing lookup or a forwarding
decision.

The capture on the left inner shows the complete effect: the five echo requests
arrive with destination MAC `62:94:0b:f2:1d:c1`, and the left stack answers each
one. The XDP counter on `right` records exactly five `XDP_REDIRECT` and zero of
every other action. `ping` still reports 100 % loss because only the request
direction is redirected; the reply reaches the host on `left` and is dropped
there because IPv6 forwarding is disabled.

| Run | Requests | Requests on left `veth0` | Replies on left `veth0` | `XDP_REDIRECT` (cumulative) | `ping` |
|---|---:|---:|---:|---:|---|
| 1 | 5 | 5 | 5 | 5 | 100 % loss |
| 2 | 5 | 5 | 5 | 10 | 100 % loss |

**Key findings**

1. **The redirect is one-way and it works.** All five requests reached the left
   inner and were answered; the destination MAC in the capture is the value
   hard-coded in the program, not the right inner's MAC.
2. **Only the destination MAC is rewritten.** The source MAC remains
   `e6:55:81:cb:1c:17` (the right inner), which is harmless because the left
   inner accepts the frame on its destination MAC and routes the reply through
   its own gateway.
3. **`XDP_REDIRECT` counts requests, not frames on the wire.** Five requests
   produce five redirects, while tcpdump sees ten frames (five requests plus
   five replies). The replies never traverse the `right` XDP hook.
4. **`XDP_PASS` is zero because the lab is quiet.** Permanent neighbour entries
   and disabled DAD/MLD suppress all other IPv6 traffic on `right`, so every
   frame that arrives during the measurement takes the redirect branch.
5. **The values are environment-specific.** The left inner MAC and the left
   outer ifindex are properties of one `t setup`; recreating the lab changes
   them, and a stale object then redirects to a MAC that no longer exists.

---

## 1. Objective and topology

The `packet03` lab creates two independent environments, `left` and `right`.
Each is a veth pair with one end in the host and one end in a network namespace:

| End | Where | Device | IPv6 | MAC | Role |
|---|---|---|---|---|---|
| `left` outer | host | `left` (ifindex 4) | `fc00:dead:cafe:1::1/64` | `f2:1b:2c:59:a2:49` | redirect target |
| `left` inner | netns `left` | `veth0` | `fc00:dead:cafe:1::2/64` | `62:94:0b:f2:1d:c1` | final destination |
| `right` outer | host | `right` (ifindex 5) | `fc00:dead:cafe:2::1/64` | `72:11:3f:a3:00:b2` | XDP attach point |
| `right` inner | netns `right` | `veth0` | `fc00:dead:cafe:2::2/64` | `e6:55:81:cb:1c:17` | ping source |

`t setup` assigns the subnet number, so the `1` and `2` in the addresses are
specific to this lab instance. The same is true for the ifindexes and the MAC
addresses. The assignment is deliberately hard-coded, which is why the values
must be re-read after a rebuild of the environment.

The path is:

```text
right inner ──▶ right outer (host) ──▶ XDP on right ──▶ bpf_redirect(4)
                                                              │
                                                              ▼
left inner ◀── left outer (host) ◀────────────────────────────┘
```

The reply takes a different path:

```text
left inner ──▶ left outer (host) ──▶ host IPv6 stack ──▶ forwarding disabled ──▶ drop
```

The host never forwards the reply to `right`, so the ping fails. That is the
expected result: the assignment is about proving the redirect, not about making
the two namespaces communicate end to end.

---

## 2. The redirect mechanism

`bpf_redirect(ifindex, flags)` is a helper that returns the action
`XDP_REDIRECT`. The actual transmission is done by the kernel after the program
returns: the redirect path calls the target device's `ndo_xdp_xmit` operation
with the same frame buffer. There is no FIB lookup, no neighbour resolution and
no new socket.

| Mechanism | Target | Uses a map | Typical use |
|---|---|---|---|
| `XDP_TX` | the same interface the frame arrived on | no | echo server (Assignment 1) |
| `bpf_redirect(ifindex, 0)` | an ifindex chosen at compile time | no | hard-coded redirect (Assignment 2) |
| `bpf_redirect_map(&map, key, 0)` | an ifindex stored in a map | yes | configurable redirect (Assignment 3) |

The `flags` argument is `0`, which means "transmit on the target device". The
alternative, `BPF_F_INGRESS`, would inject the frame on the target's ingress
side instead. That is not what this assignment asks for.

Two details matter for the ifindex:

- The program runs in the **host** network namespace, because `right` is a host
  device. `bpf_redirect` resolves the ifindex in that namespace.
- `left` (ifindex 4) is a host device. The left inner `veth0` lives in the
  `left` namespace and has its own ifindex there, but that number is meaningless
  in the host namespace. The redirect target is therefore the outer `left`
  device, not the inner `veth0`.

The redirect path does not rewrite the L2 header. The frame is transmitted
exactly as the program left it, so the program must have set a destination MAC
that the target side will accept. That is the reason for the `memcpy` in the
next section.

---

## 3. Code changes and full walkthrough

### 3.1 What was provided and what I wrote

| Element | Origin | Lines |
|---|---|---|
| Includes, `memcpy` macro, maps, stats map | lesson skeleton / `common/` | 1--33 |
| Assignment 1 helpers and echo server | previous assignment | 35--150 |
| `xdp_redirect_func` | **written by me** | 152--189 |
| `dst` and `ifindex` values | **read from the environment by me** | 172--173 |
| `memcpy` and `bpf_redirect` | **written by me** | 184--185 |
| `xdp_stats_record_action()` | `common/xdp_stats_kern.h` | 188 |

The Assignment 1 code is still in the file. `--prog-name xdp_redirect_func`
selects the Assignment 2 function, so the other programs are compiled but not
loaded.

### 3.2 The complete program

```c
/* Assignment 2 */
SEC("xdp")
int xdp_redirect_func(struct xdp_md *ctx)
{
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct hdr_cursor nh;
	struct ethhdr *eth;
	int eth_type;
	int action = XDP_PASS;
	/* Assignment 2: values for the *left* environment. These are specific to
	 * one `t setup`; re-read them if the environment is recreated.
	 *
	 *   dst     = MAC of the left inner interface (veth0 inside netns left)
	 *   ifindex = ifindex of the left outer interface (host device "left")
	 *
	 * Read them with:
	 *   sudo ip netns exec left cat /sys/class/net/veth0/address
	 *   cat /sys/class/net/left/ifindex
	 */
	unsigned char dst[ETH_ALEN] = { 0x62, 0x94, 0x0b, 0xf2, 0x1d, 0xc1 };
	unsigned int ifindex = 4;

	/* These keep track of the next header type and iterator pointer */
	nh.pos = data;

	/* Parse Ethernet and IP/IPv6 headers */
	eth_type = parse_ethhdr(&nh, data_end, &eth);
	if (eth_type == -1)
		goto out;

	/* Rewrite the destination MAC and redirect out of the left interface */
	memcpy(eth->h_dest, dst, ETH_ALEN);
	action = bpf_redirect(ifindex, 0);

out:
	return xdp_stats_record_action(ctx, action);
}
```

### 3.3 Line by line

**`SEC("xdp")` (line 153).** The attribute places the function in the `xdp` ELF
section. `xdp-loader` finds the program by its function name when
`--prog-name xdp_redirect_func` is given. Without the section the program would
not be visible to the loader.

**`ctx->data` and `ctx->data_end` (lines 156--157).** These are the start and
the first byte after the frame. The fields are 32-bit, so they are cast through
`(long)` to obtain real pointers. `data_end` is what makes the verifier's bounds
checks possible.

**`struct hdr_cursor nh` (line 158).** The cursor holds one `void *pos`. Every
parser reads from `nh.pos`, checks the bounds, and advances the cursor. This is
the contract described in `common/parsing_helpers.h`.

**`struct ethhdr *eth` (line 159).** `parse_ethhdr` writes the address of the
Ethernet header into this pointer. After the call, `eth->h_dest` is safe to
write because the parser has already checked that 14 bytes are present.

**`int action = XDP_PASS` (line 161).** This is the default. If the frame is
shorter than an Ethernet header, the program jumps to `out` and passes it
unchanged. The same default would apply to any frame the program decides not to
redirect; in this assignment there is no such branch, so every well-formed
frame is redirected.

**`unsigned char dst[ETH_ALEN]` (line 172).** The six bytes are the MAC address
of the left inner interface, in wire order. A MAC address is not an integer, so
no byte-order conversion is needed: the array is copied verbatim into
`h_dest`.

**`unsigned int ifindex = 4` (line 173).** This is the host ifindex of `left`.
It is the number that `bpf_redirect` resolves in the host namespace. It is not
the ifindex of `veth0` inside the `left` namespace.

**`nh.pos = data` (line 176).** The cursor starts at the first byte of the
Ethernet header.

**`parse_ethhdr` (line 179).** The parser:

1. reads `nh->pos` as `struct ethhdr *`;
2. checks `eth + 1 <= data_end`;
3. walks up to two VLAN tags if the EtherType is `ETH_P_8021Q` or
   `ETH_P_8021AD`;
4. sets `*eth` to the start of the Ethernet header;
5. advances `nh->pos` past the header and any VLAN tags;
6. returns the EtherType in network order.

The return value is only tested against `-1`. The program does not branch on
IPv4 versus IPv6 because the assignment redirects the frame regardless of its
L3 protocol. That is a deliberate simplification: a production redirector
would usually filter on the EtherType or on the destination address.

**`memcpy(eth->h_dest, dst, ETH_ALEN)` (line 184).** This overwrites the six
destination bytes. The local `memcpy` macro maps to `__builtin_memcpy`, so with
the constant length `ETH_ALEN` clang emits six byte stores. The verifier can
prove that all six are inside the Ethernet header. The source MAC is left
untouched.

**`bpf_redirect(ifindex, 0)` (line 185).** The helper returns `XDP_REDIRECT` and
records the target ifindex. The kernel transmits the frame out `left` after the
program returns. The `0` flag means normal egress; there is no `BPF_F_INGRESS`.

**`out:` and `xdp_stats_record_action` (lines 187--188).** There is a single
exit. The helper looks up the per-CPU record for the action, adds the frame
length to `rx_bytes`, increments `rx_packets`, and returns the action. If the
action were out of range it would return `XDP_ABORTED`; that cannot happen here
because the only values are `XDP_PASS` and `XDP_REDIRECT`.

### 3.4 Why only the destination MAC

A router normally rewrites both MAC addresses: the source becomes the outgoing
interface's MAC and the destination becomes the next hop's MAC. This program
rewrites only the destination, and that is sufficient here:

- The left inner's NIC accepts the frame because the destination MAC is its own.
- The IPv6 stack does not validate the source MAC against the neighbour table
  for an incoming packet. It only uses the destination MAC to decide whether
  the frame is for this host.
- The reply is generated by the left inner's stack. Its routing table sends
  `fc00:dead:cafe:2::2` via the left outer `fc00:dead:cafe:1::1`, so the reply's
  destination MAC is the left outer's MAC, not the original source MAC. The
  right inner's MAC never appears in the reply.

If the left inner were on the same L2 segment as the right inner and replied
directly to the source MAC, the stale source would matter. In this routed lab it
does not, and the reference solution also rewrites only `h_dest`.

### 3.5 Environment-specific values

The two constants are not portable. They are read from the live lab:

```bash
# MAC of veth0 inside the left namespace
sudo ip netns exec left cat /sys/class/net/veth0/address
# -> 62:94:0b:f2:1d:c1

# ifindex of the host-side left device
cat /sys/class/net/left/ifindex
# -> 4
```

`t setup` increments a counter stored in `/tmp/xdp-tutorial-testlab/highest_num`,
so a teardown and a new setup can produce different subnet numbers, different
veth MACs and different host ifindexes. After any such change the two lines must
be updated and the object rebuilt. The earlier attempt in this session failed
for exactly this class of reason: the object had been built for an older MAC,
and the loaded program was not the one that had just been compiled.

---

## 4. Build, load, and the double-attach problem

### 4.1 The clean sequence

```bash
cd /home/neemow/Desktop/HIGH_SPEED_NET_STACK/Assignment3/xdp-tutorial/packet03-redirecting
eval $(../testenv/testenv.sh alias)

# 1. Remove every program from right. The "--" is required.
t unload -n right -- --all

# 2. Confirm the interface is clean.
sudo ./xdp-loader status right
# right   <No XDP program loaded!>

# 3. Rebuild after any edit to the .c file.
make
#     CLANG    xdp_prog_kern.o

# 4. Load exactly one program.
t load -n right -- --prog-name xdp_redirect_func xdp_prog_kern.o

# 5. Confirm the chain.
sudo ./xdp-loader status right
ip link show right | grep prog
```

### 4.2 The `--` gotcha

`t` is a wrapper around `testenv.sh`, and `testenv.sh` parses its own options
with `getopt` before dispatching to `xdp-loader`. `--all` is an `xdp-loader`
option, not a `testenv.sh` option. Without the `--`, the wrapper rejects it:

```text
$ t unload -n right --all
getopt: unrecognized option '--all'
```

The command exits without unloading anything. With the separator, `testenv.sh`
stops parsing at `--` and forwards the remaining argument:

```text
$ t unload -n right -- --all
# executes: ./xdp-loader unload --all right
```

The direct form avoids the wrapper entirely:

```bash
sudo ./xdp-loader unload --all right
```

### 4.3 Why `t load` did not replace the old program

`xdp-loader` is built on libxdp. When a program is already attached, libxdp
does not replace it by default. `xdp_program__attach_multi()` reads the existing
multiprogram, copies its programs into a new array, appends the newly loaded
program, sorts the array, and attaches a new dispatcher:

```c
/* libxdp.c, xdp_program__attach_multi() */
num_new_progs = old_mp ? old_mp->num_links : 0;
...
for (i = 0, prog = old_mp->first_prog; prog; prog = prog->next)
        new_progs[i++] = prog;          /* old programs first */
if (!remove_progs)
        for (j = 0; i < num_new_progs; i++, j++)
                new_progs[i] = progs[j]; /* new program appended */
qsort(new_progs, num_new_progs, sizeof(*new_progs), cmp_xdp_programs);
```

The sort key is priority, then program name, then tag. Both copies here are
named `xdp_redirect_func` and both use the default priority 50, so the order is
decided by the tag --- effectively arbitrary. In the failed attempt the old copy
ran first, rewrote the destination MAC to the old value and returned
`XDP_REDIRECT`; the new copy never saw the packet. `ip link` still showed a
dispatcher, and tcpdump still showed the old MAC, even though the object on disk
contained the new one.

The clean unload removes the dispatcher and the old program. The next load
creates a fresh dispatcher and a fresh user program, which is the state the
readings below belong to.

### 4.4 What the status output means

After the clean load:

```text
CURRENT XDP PROGRAM STATUS:

Interface        Prio  Program name      Mode     ID   Tag               Chain actions
--------------------------------------------------------------------------------------
right                  xdp_dispatcher    native   116  63e8febd672ce2c6
 =>              50     xdp_redirect_func          125  84b54f441c55e04f  XDP_PASS
```

- `xdp_dispatcher` (id 116) is the program the kernel actually has attached to
  `right`. `ip link show right` reports this id (`prog/xdp id 116`).
- `xdp_redirect_func` (id 125) is the user program that the dispatcher calls.
  It is not a separate kernel attachment; libxdp reaches it through the
  dispatcher's function pointer.
- `Tag` is a hash of the program's instructions. The dispatcher tag is the same
  on every libxdp interface because the dispatcher object is the same; the user
  program tag `84b54f441c55e04f` identifies this particular build.
- `Chain actions: XDP_PASS` is the action that would cause the dispatcher to
  continue to the next program. There is no next program here, so the chain ends
  after this one.

The earlier `ip link show right` in the terminal log showed `prog/xdp id 96`.
That was the stale dispatcher from the failed attempt, before the clean unload
and reload. The reload changed it to 116. This is why `ip link` alone is not
enough to know which user program is loaded: it only shows the dispatcher.

---

## 5. Running and results

The measured commands were:

```bash
# terminal 1 (host)
t unload -n right -- --all
sudo ./xdp-loader status right
make
t load -n right -- --prog-name xdp_redirect_func xdp_prog_kern.o
sudo ./xdp-loader status right
t stats -n right

# terminal 2 (left)
t enter -n left
tcpdump -l -n -e -i veth0

# terminal 3 (right)
t enter -n right
ping -c 5 fc00:dead:cafe:1::2
```

`make` rebuilt the object:

```text
    CLANG    xdp_prog_kern.o
```

The clean status was:

```text
Interface        Prio  Program name      Mode     ID   Tag               Chain actions
--------------------------------------------------------------------------------------
right                  <No XDP program loaded!>
```

After the load:

```text
right                  xdp_dispatcher    native   116  63e8febd672ce2c6
 =>              50     xdp_redirect_func          125  84b54f441c55e04f  XDP_PASS
```

and:

```text
$ ip link show right | grep prog
    prog/xdp id 116
```

### 5.1 tcpdump on the left inner

The first measured run, `id 15660`, produced five request/reply pairs. The first
and last pairs are:

```text
20:09:39.081899 e6:55:81:cb:1c:17 > 62:94:0b:f2:1d:c1, ethertype IPv6 (0x86dd), length 118: fc00:dead:cafe:2::2 > fc00:dead:cafe:1::2: ICMP6, echo request, id 15660, seq 1, length 64
20:09:39.081929 62:94:0b:f2:1d:c1 > f2:1b:2c:59:a2:49, ethertype IPv6 (0x86dd), length 118: fc00:dead:cafe:1::2 > fc00:dead:cafe:2::2: ICMP6, echo reply, id 15660, seq 1, length 64
...
20:09:43.181043 e6:55:81:cb:1c:17 > 62:94:0b:f2:1d:c1, ethertype IPv6 (0x86dd), length 118: fc00:dead:cafe:2::2 > fc00:dead:cafe:1::2: ICMP6, echo request, id 15660, seq 5, length 64
20:09:43.181098 62:94:0b:f2:1d:c1 > f2:1b:2c:59:a2:49, ethertype IPv6 (0x86dd), length 118: fc00:dead:cafe:1::2 > fc00:dead:cafe:2::2: ICMP6, echo reply, id 15660, seq 5, length 64
```

The second run, `id 34829`, repeated the same pattern five times. In total the
capture counted 21 packets: ten requests, ten replies, and one unrelated mDNS
query at `20:10:07` from the host's avahi daemon to `ff02::fb`. The mDNS frame
is on the left side and never reaches the `right` XDP hook, so it does not
affect the counter.

### 5.2 ping

```text
PING fc00:dead:cafe:1::2(fc00:dead:cafe:1::2) 56 data bytes

--- fc00:dead:cafe:1::2 ping statistics ---
5 packets transmitted, 0 received, 100% packet loss, time 4101ms
```

The same 100 % loss was obtained on the repeat pings (`time 4099ms` and
`4086ms`).

### 5.3 statistics

A standalone `xdp_stats -d right` read, taken with the program loaded and before
the measured pings, showed the map at zero:

```text
XDP_ABORTED            0 pkts
XDP_DROP               0 pkts
XDP_PASS               0 pkts
XDP_TX                 0 pkts
XDP_REDIRECT           0 pkts
```

After the first run:

```text
XDP_ABORTED            0 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:0.250412
XDP_DROP               0 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:0.250383
XDP_PASS               0 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:0.250385
XDP_TX                 0 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:0.250386
XDP_REDIRECT           5 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:0.250387
```

After the second run, the cumulative counter had advanced to ten:

```text
XDP_REDIRECT           8 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:0.250392
XDP_REDIRECT          10 pkts (         1 pps)           1 Kbytes (     0 Mbits/s) period:2.000321
XDP_REDIRECT          10 pkts (         0 pps)           1 Kbytes (     0 Mbits/s) period:2.000480
```

The following samples repeated the final values until Ctrl+C.

### 5.4 Interpretation

- **`XDP_REDIRECT = 5` after one ping.** One ping sends five echo requests, and
  all five arrive on `right` and take the redirect branch.
- **`XDP_REDIRECT = 10` after two pings.** The counter is cumulative; the second
  run added five more. The `8 -> 10` transition in the second run's first
  samples is the tail of the ping that was still in progress when `t stats`
  started.
- **The replies are not counted.** The five replies are generated by the left
  inner and sent out `veth0` in the left namespace. They never traverse `right`,
  so the `right` XDP hook never sees them. This is why tcpdump sees ten frames
  but the counter says five.
- **`XDP_PASS = 0`.** The only frames arriving on `right` during the measurement
  are echo requests. Permanent neighbour entries and disabled DAD/MLD suppress
  the rest. The program's default `XDP_PASS` is never reached for a well-formed
  frame in this run.
- **The byte counter confirms the frame size.** An ICMPv6 echo request is
  118 bytes:

$$
14_{\text{Ethernet}} + 40_{\text{IPv6}} + 8_{\text{ICMPv6}} + 56_{\text{payload}} = 118\ \text{B}.
$$

Five frames give 590 B, which the tool prints as `0 Kbytes` after integer
division by 1000. Ten frames give 1180 B, which it prints as `1 Kbytes`. The
transition from 0 to 1 Kbyte at ten packets is exactly what 118-byte frames
predict.

- **`0 pps` is not a contradiction.** The pps column describes the last
  sampling interval. The pings were finished before the later samples, so the
  interval saw no new packets; the packet and byte columns are cumulative.
  The `1 pps` line in the second run is the two packets that arrived during
  that 2-second interval.

---

## 6. Why the ping still fails

The request direction is handled by XDP and succeeds. The reply direction is
handled by the normal kernel stack and fails:

1. The left inner receives the request and generates an echo reply.
2. Its routing table sends `fc00:dead:cafe:2::2` via the left outer
   `fc00:dead:cafe:1::1`, so the reply leaves `veth0` with destination MAC
   `f2:1b:2c:59:a2:49`.
3. The host receives the reply on `left`.
4. The host would have to forward it to `right`, but IPv6 forwarding is
   disabled (`net.ipv6.conf.all.forwarding = 0`), so the reply is dropped.
5. The right inner never receives it, and `ping` reports 100 % loss.

This is the expected result for Assignment 2. The assignment only installs an
XDP program on `right`; there is no program on `left` to redirect the reply
back, and the host is not configured as a router. Enabling forwarding would
make the ping succeed through the normal stack, but that would demonstrate
routing, not the XDP redirect. Assignment 3 moves the target into a map so the
same program can be configured from userspace; it still does not solve the
reply direction.

---

## 7. Notes and limitations

- **Hard-coded values are fragile.** The MAC and ifindex belong to one
  `t setup`. Recreating the lab changes them; the program then redirects to a
  MAC that no longer exists, and the frames are dropped by the left inner. The
  code comment records the two commands that read the correct values.
- **The program redirects every Ethernet frame.** It does not check the
  EtherType, the destination address or the source MAC. In this lab only IPv6
  echo requests arrive, so the behaviour is correct, but a real redirector
  would filter. Assignment 3 adds a source-MAC lookup in `redirect_params`.
- **Only the destination MAC is rewritten.** The source MAC stays the right
  inner's. This works because the left inner is routed, not bridged, and replies
  through its gateway. A bridge or a MAC filter could reject the frame.
- **The redirect is one-way.** There is no program on `left`, so replies are
  not redirected back. The 100 % loss is a property of the setup, not a bug in
  the redirect.
- **The counter counts requests only.** `XDP_REDIRECT` is incremented in the
  `right` hook, so it sees the five requests and none of the five replies.
  tcpdump on the left `veth0` sees both directions, which is why the two numbers
  differ.
- **The byte column is integer kilobytes.** 590 B prints as `0 Kbytes`; the
  packet count is the precise quantity. The 0 -> 1 Kbyte transition at ten
  packets is the useful cross-check.
- **The pps column is a rate over the sampling interval.** It is not a
  per-packet measurement and it is rounded to an integer. The cumulative packet
  and byte columns are the reliable values.
- **The veth path is not a hardware path.** There is no RSS, no hardware queue
  and no zero-copy. These results say nothing about redirect performance on a
  physical NIC.
- **The mDNS frame is unrelated.** It appears in the capture because tcpdump
  sees all traffic on the left `veth0`, but it is generated by the host's avahi
  daemon and never reaches `right`.

---

## 8. Conclusion

The program implements the assignment's one-way redirect. It validates the
Ethernet header, overwrites the destination MAC with the left inner's address,
and returns `bpf_redirect(4, 0)`, where `4` is the host ifindex of `left`. The
kernel then transmits the frame out `left` without a routing lookup or a
forwarding decision.

The measurements agree with that description. Five echo requests produced five
redirects on `right`; tcpdump on the left inner showed the same five requests
with the rewritten destination MAC and five replies from the left stack. A
second ping added five more redirects, bringing the cumulative counter to ten.
Every other XDP action stayed at zero, and the byte counter moved from 0 to
1 Kbyte at ten packets, consistent with 118-byte frames. The ping still reported
100 % loss because the reply is dropped by the host, which is expected for a
one-way redirect.

The debugging history is part of the result: the first attempt used a stale
object, and the second left the old program in the libxdp chain because
`t unload -n right --all` was rejected by the wrapper's `getopt`. The clean
sequence is `t unload -n right -- --all`, verify with `xdp-loader status`, then
`make`, then `t load`. `ip link` shows the dispatcher id, not the user program
id; `xdp-loader status` is the command that shows the actual chain.

**In one sentence:** the program rewrites the destination MAC of every frame
arriving on `right` to the left inner's address and returns
`bpf_redirect(left_ifindex, 0)`, so the kernel sends the request directly to the
left namespace, where it is answered --- while the reply is dropped by the host
because forwarding is disabled, leaving the ping at 100 % loss.
