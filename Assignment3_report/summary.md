# `packet03-redirecting` --- Refresher (Assignments 1--3)

**Lesson:** [xdp-project/xdp-tutorial · packet03-redirecting](https://github.com/xdp-project/xdp-tutorial/tree/main/packet03-redirecting)
**Scope:** Assignments 1, 2 and 3 · **Last updated:** 2026-12-05

**Contents:** [At a glance](#at-a-glance) ·
[Vocabulary](#1-vocabulary-inner-vs-outer-ingress-vs-egress) ·
[The lab](#2-the-lab) ·
[Assignment 1](#3-assignment-1-xdp-echo-server) ·
[Assignment 2](#4-assignment-2-hard-coded-redirect) ·
[Assignment 3](#5-assignment-3-map-based-bidirectional-router) ·
[Concepts](#6-cross-cutting-concepts) · [Reports](#7-reports-in-this-folder) ·
[Next](#8-whats-next) · [Quick start](#9-quick-start-fresh-day)

---

## At a glance

| Assignment | Mechanism | Configuration | Result |
|---|---|---|---|
| 1 | `XDP_TX` echo server | compiled into the program | replies leave the same interface, 0 % loss |
| 2 | `bpf_redirect(ifindex, 0)` | hard-coded MAC and ifindex | one-way redirect, reply dropped, 100 % loss |
| 3 | `bpf_redirect_map(&tx_port, 0, 0)` | maps filled by userspace | bidirectional forwarding, 0 % loss |

The lesson builds one idea at a time: first *generate* a packet in XDP, then
*move* a packet to another interface, then *configure* that move from userspace
so the program becomes generic.

---

## 1. Vocabulary: inner vs outer, ingress vs egress

Two pairs of words carry most of the meaning in this lesson, and they are easy
to mix up because both describe direction. They are pinned down here once, so
the rest of the document can use them without re-explaining.

### 1.1 Inner and outer: the two ends of one cable

Each test environment is a **network namespace** containing exactly one
interface, `veth0`. That interface is one end of a veth pair; the other end
lives in the **host** and is named after the environment (`left`, `right`,
`uno`, `dos`, `tres`, ...).

```text
                    host (this is the "router")
   ┌──────────────────────────────────────────────────┐
   │  uno  fc00:dead:cafe:1::1      <- OUTER          │
   │  dos  fc00:dead:cafe:2::1      <- OUTER          │
   │  tres fc00:dead:cafe:3::1      <- OUTER          │
   └───┬──────────────────┬───────────────────┬───────┘
       │ veth pair        │ veth pair         │ veth pair
   ┌───┴──────┐      ┌────┴─────┐        ┌────┴─────┐
   │ veth0    │      │ veth0    │        │ veth0    │   <- INNER
   │ ...:1::2 │      │ ...:2::2 │        │ ...:3::2 │
   └──────────┘      └──────────┘        └──────────┘
     netns uno         netns dos           netns tres
```

- **Inner interface** = `veth0` **inside** the namespace (address `::2`). It is
  "inner" because it is inside the environment.
- **Outer interface** = the host-side device named after the environment
  (`uno`, `dos`, ...; address `::1`). It is "outer" because it is outside the
  environment, in the host namespace.

The inner and outer of the *same* environment are directly connected: they are
the two ends of one virtual cable. A frame leaving `veth0` immediately appears
on `uno`, and vice versa. There is no router between them.

The host holds all the outer interfaces, so the host is what connects the
environments to each other. Inside each namespace the route for the whole test
subnet points at the outer address (`fc00:dead:cafe::/48 via ::1`), i.e. the
host acts as the default gateway.

#### The three traffic classes

| Term | Source | Destination | Path | What XDP should do |
|---|---|---|---|---|
| **inner-inner** | `veth0` of env A (`A::2`) | `veth0` of env B (`B::2`) | A inner → A outer → **host forwarding** → B outer → B inner | `XDP_REDIRECT` to B's outer |
| **inner-outer** | `veth0` of env A (`A::2`) | outer of some env (`B::1`, a host address) | A inner → A outer → **host local stack** (the host is the destination) | `XDP_PASS` |
| **outer-outer** | host address (`A::1`) | host address (`B::1`) | stays inside the host (local delivery) | not in the path; simply works |

Concretely, with `uno` = `1::/64` and `dos` = `2::/64`:

```bash
# inner-inner: both endpoints are inside namespaces
t enter -n uno
ping fc00:dead:cafe:2::2        # -> should be REDIRECTed

# inner-outer: destination is the host's own address
ping fc00:dead:cafe:2::1        # -> should be PASSed

# outer-outer: both addresses belong to the host
ping -I fc00:dead:cafe:1::1 fc00:dead:cafe:2::1   # -> local, no veth involved
```

#### Why this matters for Assignment 4

Assignment 3 looked only at the **source MAC**. A packet from `uno`'s inner to
`dos`'s outer has a known source MAC, so it was redirected to the other inner
even though its destination was the host. That is why the outer pings failed.

Assignment 4 instead asks the kernel routing table, via `bpf_fib_lookup()`:

- if the destination is **another inner** (not a local address), the lookup
  returns a forwardable route and an egress ifindex → rewrite the MACs and
  `XDP_REDIRECT`;
- if the destination is a **local (outer) address**, the lookup says the packet
  is not forwarded → `XDP_PASS`, and the host stack answers;
- if forwarding is disabled on the ingress interface, the helper returns
  `FWD_DISABLED` — which is exactly why Assignment 4 requires:

```bash
sudo sysctl net.ipv4.conf.all.forwarding=1
sudo sysctl net.ipv6.conf.all.forwarding=1
```

(Assignments 2 and 3 did not need this, because `bpf_redirect` does not consult
the routing table.)

> **Naming warning:** the README's ASCII diagram uses `eth0`/`veth0` differently
> from the real `testenv` layout. In this lab, trust `ip link` and `t status`:
> the namespace device is `veth0` (inner, `::2`), the host device is
> `uno`/`dos`/... (outer, `::1`).

In one line: **inner = the namespace's `veth0` (`::2`); outer = the host-side
peer (`::1`)** — and the three test cases are just the three possible
source/destination combinations of those two kinds of address.

### 1.2 Ingress and egress: arriving vs leaving

Both words describe a **direction relative to one interface**, not relative to
the machine.

| Term | Direction | Typical Linux name | What XDP sees |
|---|---|---|---|
| **ingress** | frame **enters** the interface (RX) | `rx`, "ingress hook", `tc ... ingress` | yes — XDP lives here |
| **egress** | frame **leaves** the interface (TX) | `tx`, "egress hook", `tc ... egress` | no — XDP has no egress hook |

The same frame is *egress* on one interface and *ingress* on another. That is
the key idea:

```text
        netns uno                          host
   ┌────────────────┐               ┌─────────────────┐
   │  veth0 (::2)   │               │   uno (::1)     │
   └───────┬────────┘               └────────┬────────┘
           │        one veth pair            │
           └─────────────────────────────────┘
              egress on veth0   ──▶   ingress on uno
```

A ping from inside `uno` leaves `veth0` (**egress on `veth0`**) and immediately
arrives on the host device `uno` (**ingress on `uno`**). Since the XDP program
is attached to `uno`, it runs at that ingress moment, before the kernel stack
sees the frame.

So when the assignment says *"forwarding is disabled for the ingress
interface"*, it means the interface **on which the packet arrived**, i.e. the
one XDP is attached to — here `uno`. Concretely that is
`net.ipv6.conf.uno.forwarding`, not a global switch (the `all` sysctl is just a
convenient way to flip every interface at once).

#### Where each helper sends the packet

| Action | Direction | Meaning |
|---|---|---|
| `XDP_PASS` | continue ingress | hand the frame to the local stack; it may be delivered locally or routed |
| `XDP_TX` | egress on the **same** interface | bounce the frame back out of the interface it came in on |
| `bpf_redirect(ifindex, 0)` | **egress** on *another* interface | transmit the frame out of `ifindex` as if the host had sent it |
| `bpf_redirect_map(&tx_port, 0, 0)` | **egress** on the mapped interface | same, but the ifindex comes from a devmap at runtime |
| `XDP_DROP` | nowhere | free the frame |

The `0` in `bpf_redirect(ifindex, 0)` is not a dummy argument: it is the
**flags** field, and `0` means "egress redirect". The alternative flag,
`BPF_F_INGRESS`, injects the frame into the *ingress* path of the target
interface instead (used in container/veth setups to make a packet look like it
arrived from outside). Assignments 2 and 3 deliberately use `0`.

That is also why the Assignment 2 text says:

> *"Redirected packets will appear on the egress port of the `left` interface
> and thus the Ethernet header should be changed to (dest=X2, source=X1)"*

Because on egress the frame must carry the MACs of the link it is about to
traverse: **destination = next hop on that link**, **source = the egress
interface's own MAC**. That is exactly what `bpf_fib_lookup()` hands back in
Assignment 4: `ifindex` = egress port, `smac`/`dmac` = the two MACs to write.

#### Why this explains the veth quirk from Assignment 1

When `XDP_TX` (or a redirect) sends a frame out of `veth0`, it appears on the
**ingress** path of the peer. Veth only runs that ingress path through XDP if
the peer has an XDP program attached — otherwise the frame is dropped. That is
why the dummy `xdp_pass_func` had to be loaded on `veth0` inside each
namespace: it is the *ingress* program on the receiving side that lets the
transmitted frame through.

In one line: **ingress = the interface a frame arrives on (where XDP runs);
egress = the interface it leaves from (where `XDP_TX`/`bpf_redirect` send it)**
— and `bpf_fib_lookup` exists precisely to tell a forwarding program which
egress interface and MACs a frame needs.

---

## 2. The lab

`packet03` gives two independent test environments, `left` and `right`. Each is
a veth pair with one end in the host and one end inside a network namespace:

| End | Where | Device | IPv6 | MAC | Role |
|---|---|---|---|---|---|
| `left` outer | host | `left` (ifindex 6) | `fc00:dead:cafe:1::1/64` | `f2:1b:2c:59:a2:49` | XDP attach point |
| `left` inner | netns `left` | `veth0` | `fc00:dead:cafe:1::2/64` | `2a:e6:a0:59:e5:fc` | endpoint |
| `right` outer | host | `right` (ifindex 7) | `fc00:dead:cafe:2::1/64` | `72:11:3f:a3:00:b2` | XDP attach point |
| `right` inner | netns `right` | `veth0` | `fc00:dead:cafe:2::2/64` | `5a:da:2a:6f:f0:f2` | endpoint |

MACs and ifindexes are assigned by `t setup` and change when the lab is
recreated. The values above belong to the most recent run. To read them from the
live lab:

```bash
# host-side (outer) devices: ifindex and MAC
cat /sys/class/net/left/ifindex          # 6
cat /sys/class/net/left/address          # f2:1b:2c:59:a2:49
cat /sys/class/net/right/ifindex         # 7
cat /sys/class/net/right/address         # 72:11:3f:a3:00:b2

# inner veth0 MAC (inside each namespace; needs root)
sudo ip netns exec left  cat /sys/class/net/veth0/address   # 2a:e6:a0:59:e5:fc
sudo ip netns exec right cat /sys/class/net/veth0/address   # 5a:da:2a:6f:f0:f2

# same information via iproute2
ip -br link show left
ip -br -n left  link show veth0
ip -br -n right link show veth0

# prefixes and interface addresses
t status -n left
t status -n right
```

`t redirect right left` performs the two inner-MAC lookups itself and passes them
to `xdp_prog_user` with `--src-mac` and `--dest-mac`, which is why Assignment 3
needs no recompilation when the lab is recreated.

```text
left inner ──▶ left outer ──▶ XDP on left ──▶ bpf_redirect_map ──▶ right outer ──▶ right inner
                                                                                       │
right inner ◀── right outer ◀── XDP on right ◀── bpf_redirect_map ◀── left outer ◀─────┘
```

The tooling is the `t` wrapper around `testenv.sh`: `t setup`, `t enter`,
`t load`, `t unload`, `t exec`, `t stats`, `t redirect`.

---

## 3. Assignment 1: XDP echo server

**Goal:** answer ICMPv6 echo requests from inside XDP, without the kernel
network stack.

**What we wrote** --- `xdp_icmp_echo_func` in `xdp_prog_kern.c`:

1. parse Ethernet, IPv6 and ICMPv6 headers with the lesson's parsing helpers;
2. accept only echo requests;
3. swap the source and destination MAC addresses;
4. change the ICMP type from request to reply;
5. fix the ICMPv6 checksum (the pseudo-header includes the IPv6 addresses);
6. return `XDP_TX` so the frame leaves through the same interface.

**Result:** pings aimed at the interface carrying the program were answered,
with `XDP_TX` recorded in the statistics.

> **Key lesson:** `XDP_TX` transmits back out of the ingress interface. A veth
> only delivers XDP-transmitted frames if the **receiving** peer also has an XDP
> program, which is why a dummy `xdp_pass_func` is loaded on the inner `veth0`.

---

## 4. Assignment 2: Hard-coded redirect

**Goal:** move frames from `right` to `left` with `bpf_redirect`, without
letting the host stack route them.

**What we wrote** --- `xdp_redirect_func`:

```c
memcpy(eth->h_dest, dst, ETH_ALEN);   /* dst = left inner MAC, read from the lab */
action = bpf_redirect(ifindex, 0);    /* ifindex = host ifindex of "left"        */
```

**Result:**

| Measurement | Value |
|---|---|
| Echo requests redirected | 5 |
| Requests seen on the left inner | 5, with destination MAC rewritten |
| Replies generated by the left stack | 5 |
| `XDP_REDIRECT` on `right` | 5 |
| `ping` | 100 % loss |

The ping still fails because only the request direction is redirected. The
reply reaches the host on `left` and is dropped there: IPv6 forwarding is
disabled, and there is no XDP program on `left` to send it back.

**Lessons learned the hard way:**

- The redirect target is the **host** device `left`, not the inner `veth0`;
  the inner ifindex is meaningless in the host namespace.
- Only the destination MAC is rewritten; the source MAC stays the sender's,
  which is harmless in this routed setup.
- `t unload -n right --all` is rejected by `testenv.sh`'s `getopt`; the correct
  form is `t unload -n right -- --all`.
- libxdp **appends** a new program to the dispatcher chain instead of replacing
  the old one. An old program can run first and mask the new one, so always
  unload, check `xdp-loader status`, then load.

---

## 5. Assignment 3: Map-based bidirectional router

**Goal:** remove the hard-coded values and forward traffic in both directions,
configured at runtime.

### Kernel side

`xdp_redirect_map_func` (already provided by the lesson):

```c
dst = bpf_map_lookup_elem(&redirect_params, eth->h_source);
if (!dst)
        goto out;                       /* unknown source: XDP_PASS          */

memcpy(eth->h_dest, dst, ETH_ALEN);
action = bpf_redirect_map(&tx_port, 0, 0);
```

| Map | Type | Key | Value | Purpose |
|---|---|---|---|---|
| `tx_port` | `BPF_MAP_TYPE_DEVMAP` | `0` | target ifindex | where to transmit |
| `redirect_params` | hash | source MAC | destination MAC | what to write into `h_dest` |

Both maps are pinned by name under `/sys/fs/bpf/<ifname>/`.

### Userspace side

`xdp_prog_user.c` opens the two pinned maps for one interface and fills them:

- `tx_port[0] = redirect_ifindex`
- `redirect_params[src_mac] = dest_mac`

`t redirect right left` runs the helper twice, once per direction, and reads the
inner MACs live with `ip netns exec <env> cat /sys/class/net/veth0/address`.

### Results (fresh, independent run)

| Test | Sent | Received | Loss |
|---|---:|---:|---:|
| left inner → right inner | 5 | 5 | 0 % |
| right inner → left inner | 5 | 5 | 0 % |
| left inner → right outer | 3 | 0 | 100 % |
| right inner → left outer | 3 | 0 | 100 % |

| Interface | Map id | Before pings | After inner pings | After outer pings |
|---|---:|---:|---:|---:|
| `right` | 107 | 0 | 10 | 13 |
| `left` | 96 | 0 | 10 | 13 |

`XDP_PASS` stayed at 2 on each side (background traffic); `XDP_ABORTED`,
`XDP_DROP` and `XDP_TX` stayed at 0.

The arithmetic is exact: ten redirects per side are five requests plus five
replies; each outer ping adds one more redirect per side, so 13. At 118 bytes per
ICMPv6 frame, 10 packets print as `1 Kbytes` and 13 still print as `1 Kbytes`.

### Why the outer pings fail

The program forwards on the **source MAC**, not the destination address. A
request from the left inner to the right outer has a source MAC that is in the
map, so it is redirected to the right inner, whose stack drops it because the IP
destination is not its own. This is the limitation the assignment documents,
and the motivation for Assignment 4.

### The statistics trap

Pinned maps survive an unload. An earlier run reused the `right` map from
Assignment 2 and showed 20 redirects instead of 10, with map ids `36`/`55`.
For a clean measurement: tear the environments down, delete
`/sys/fs/bpf/left` and `/sys/fs/bpf/right`, then set up again. That is how the
fresh run above produced 0 → 10 → 13 on both sides.

---

## 6. Cross-cutting concepts

- **XDP runs before the stack.** The return value decides the frame's fate:
  `XDP_PASS`, `XDP_TX`, `XDP_REDIRECT`, `XDP_DROP`.
- **`bpf_redirect` vs `bpf_redirect_map`.** The first takes an immediate ifindex;
  the second takes it from a device map, so userspace can change it at runtime.
- **libxdp uses a dispatcher.** `ip link` shows the dispatcher id;
  `xdp-loader status` shows the real chain (dispatcher plus user programs).
- **veth needs XDP on both peers** to deliver transmitted or redirected frames.
- **Pinned maps are persistent state.** Counters accumulate until the pins are
  deleted, even across unloads.
- **Everything environment-specific is per `t setup`:** MACs, ifindexes,
  prefixes. Assignment 3's design reads them live instead of compiling them in.

---

## 7. Reports in this folder

| File | Lesson | Content |
|---|---|---|
| `assignment1.md` | `advanced03-AF_XDP`, Assignment 1 | different lesson (AF_XDP), not `packet03` |
| `assignment2_1.md` | `packet03`, Assignment 1 | XDP echo server |
| `assignment2_2.md` | `packet03`, Assignment 2 | hard-coded redirect |
| `assignment2_3.md` | `packet03`, Assignment 3 | map-based bidirectional router |

For a clean reset before any of these, use the shared unload/teardown/setup
block in [`README.md`](README.md#fresh-start-for-the-packet03-reports).

---

## 8. What's next

Assignment 4 replaces the source-MAC lookup with a **kernel FIB lookup**
(`bpf_fib_lookup`) so the program becomes a real L3 router: it can choose the
next hop from the routing table, decrement the hop limit, and scale beyond two
interfaces. The failing outer-interface pings in Assignment 3 are the exact
limitation that motivates it.

---

## 9. Quick start (fresh day)

The canonical unload/teardown/setup block lives in
[`README.md`](README.md#fresh-start-for-the-packet03-reports). It resets
`test`, `left` and `right`, deletes the pinned maps, and creates the
environments again. After it, read the new addresses:

```bash
cd /home/neemow/Desktop/HIGH_SPEED_NET_STACK/Assignment3/xdp-tutorial/packet03-redirecting
eval "$(../testenv/testenv.sh alias)"

t exec -n left  -- ip -6 -br addr show veth0
t exec -n right -- ip -6 -br addr show veth0
```

Then build, load, and configure the map-based router:

```bash
make

t load -n left  -- --prog-name xdp_redirect_map_func xdp_prog_kern.o
t load -n right -- --prog-name xdp_redirect_map_func xdp_prog_kern.o

t exec -n left  -- ./xdp-loader load --prog-name xdp_pass_func veth0 xdp_prog_kern.o
t exec -n right -- ./xdp-loader load --prog-name xdp_pass_func veth0 xdp_prog_kern.o

t redirect right left
```

Ping the peer's **inner** address (the values below are from the lab used for
this recording; substitute what the commands above print):

```bash
# terminal 2: left inner to right inner
t exec -n left -- ping -6 -c 5 fc00:dead:cafe:6::2

# terminal 3: right inner to left inner
t exec -n right -- ping -6 -c 5 fc00:dead:cafe:5::2
```

Both should report 5 received. `t stats -n left` and `t stats -n right` should
each show ten `XDP_REDIRECT` decisions after the two runs.

> **In one sentence:** the three assignments progress from generating a reply in
> XDP, to redirecting a frame with a hard-coded target, to a bidirectional
> router whose forwarding table lives in pinned BPF maps and is configured from
> userspace --- with the outer-interface limitation setting up the FIB-based
> router of Assignment 4.
