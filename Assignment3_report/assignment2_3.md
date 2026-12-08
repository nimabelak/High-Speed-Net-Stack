# Assignment 3 · Forwarding in both directions with a device map

**Packet03, exercise 3.** Five IPv6 pings succeeded in each direction between the inner interfaces. Both host interfaces ran the same XDP program. A userspace helper gave each instance a different destination MAC and egress interface, so a reply had a configured path back. Pings to the outer addresses were redirected but not answered.

## What userspace configures

The exercise asks for changes to `xdp_prog_user.c`. For each ingress interface, the helper opens its pinned maps under `/sys/fs/bpf/<interface>/`. It writes the opposite host ifindex to slot 0 of the `tx_port` device map and a six-byte source-to-destination MAC entry to the `redirect_params` hash map. The two invocations made by `t redirect right left` configure both directions.

| Host ingress | Source MAC lookup key | Replacement destination MAC | Egress from `tx_port[0]` |
|---|---|---|---|
| `right` | Right inner MAC | Left inner MAC | `left` |
| `left` | Left inner MAC | Right inner MAC | `right` |

The helper reads the MACs and ifindices itself, so these values do not have to be typed. In the lab used for this recording the right inner MAC was `aa:e7:87:1c:d0:30`, the left inner MAC was `5e:42:3c:78:0e:a5`, and the host ifindices were 9 for `right` and 8 for `left`. A fresh `t setup` produces different values; the helper always reads the live ones.

On each frame, `xdp_redirect_map_func` looks up the Ethernet source in its local `redirect_params`. A miss returns `XDP_PASS`. A hit rewrites the destination MAC and calls `bpf_redirect_map(&tx_port, 0, 0)`. Slot 0 can select a different egress on each side because each side owns separate maps. This forwarding decision leaves the IP header untouched.

```mermaid
sequenceDiagram
    participant L as Left inner
    participant HL as Host left
    participant HR as Host right
    participant R as Right inner
    L->>HL: Echo request
    HL->>HR: Left maps select right egress
    HR->>R: Deliver request to right inner MAC
    R->>HR: Echo reply
    HR->>HL: Right maps select left egress
    HL->>L: Deliver reply to left inner MAC
```

## Fresh start

Reset `left` and `right` before this report. The shared block in
[`README.md`](README.md#fresh-start-for-the-packet03-reports) also resets
`test` and deletes the pinned maps. If you only need these two environments:

```bash
cd Assignment3/xdp-tutorial/packet03-redirecting
eval "$(../testenv/testenv.sh alias)"

for side in left right; do
    # Remove the host program and the inner dummy program.
    t unload -n "$side" -- --all 2>/dev/null || true
    t exec -n "$side" -- ./xdp-loader unload veth0 --all 2>/dev/null || true

    # Destroy the namespace and its pinned maps.
    t teardown -n "$side" 2>/dev/null || true
    sudo rm -rf "/sys/fs/bpf/$side"
done

# Create clean environments.
t setup -n left
t setup -n right
```

Re-read the inner addresses afterwards; they change with every setup. If you ran
this block, skip the two `t setup` lines in T1 below.

## Terminal roles

All terminals are **host** terminals. `t exec` enters the namespace for one command, so `t enter` is not needed. Each terminal needs the alias: from `packet03-redirecting`, run `eval "$(../testenv/testenv.sh alias)"` once per terminal.

| Terminal | Role |
|---|---|
| T1 | Build, load both programs, configure both map sets, read counters |
| T2 | Ping from the left inner interface |
| T3 | Ping from the right inner interface |

## T1 — build, load, and configure both directions

```bash
cd Assignment3/xdp-tutorial/packet03-redirecting
eval "$(../testenv/testenv.sh alias)"
make
```

If the environments do not exist yet, create them and read their inner
addresses:

```bash
t setup -n left  2>/dev/null || true
t setup -n right 2>/dev/null || true

t exec -n left  -- ip -6 -br addr show veth0
t exec -n right -- ip -6 -br addr show veth0
```

Write the two addresses down; T2 and T3 ping them. In the lab used for this
recording they were:

| Environment | Inner address |
|---|---|
| `left` | `fc00:dead:cafe:5::2` |
| `right` | `fc00:dead:cafe:6::2` |

A new `t setup` can assign a different prefix, so always use what the commands
above print.

Unload any old instance first, then load the map-based program on both host
interfaces:

```bash
t unload -n left  -- --all 2>/dev/null || true
t unload -n right -- --all 2>/dev/null || true
t exec -n left  -- ./xdp-loader unload veth0 --all 2>/dev/null || true
t exec -n right -- ./xdp-loader unload veth0 --all 2>/dev/null || true

# Same map-based program on both host interfaces.
t load -n left  -- --prog-name xdp_redirect_map_func xdp_prog_kern.o
t load -n right -- --prog-name xdp_redirect_map_func xdp_prog_kern.o

# Dummy pass program on both inner veth0 interfaces.
t exec -n left  -- ./xdp-loader load --prog-name xdp_pass_func veth0 xdp_prog_kern.o
t exec -n right -- ./xdp-loader load --prog-name xdp_pass_func veth0 xdp_prog_kern.o

# Populate tx_port and redirect_params for both directions.
t redirect right left
```

`t redirect right left` runs `xdp_prog_user` twice: it reads the inner MAC of
each namespace and writes the two maps on the corresponding host interface. It
must run **after** the programs are loaded, because it opens the pinned maps. It
prints two blocks, one per direction, each with a `redirect from ifnum=A to
ifnum=B` line and a `forward: src -> dest` MAC line. An error about opening a
map means the program was not loaded, or `t load` used a different pin path.

Verify the attachments:

```bash
sudo ./xdp-loader status left
sudo ./xdp-loader status right
t exec -n left  -- ./xdp-loader status veth0
t exec -n right -- ./xdp-loader status veth0
```

The host interfaces must show `xdp_redirect_map_func`; the inner interfaces must
show `xdp_pass_func`.

## T2 — ping from the left inner interface

Use the **right inner** address read in T1. In the lab used for this recording
it was `fc00:dead:cafe:6::2`.

```bash
t exec -n left -- ping -6 -c 5 fc00:dead:cafe:6::2
```

Expected: 5 sent, 5 received, 0 % loss.

## T3 — ping from the right inner interface

Use the **left inner** address read in T1. In the lab used for this recording
it was `fc00:dead:cafe:5::2`.

```bash
t exec -n right -- ping -6 -c 5 fc00:dead:cafe:5::2
```

Expected: 5 sent, 5 received, 0 % loss.

## T1 — counters after the inner tests

```bash
t stats -n left
t stats -n right
```

Stop each with `Ctrl-C` after the first sample. Each host interface should show
**10 redirects**: five requests in one direction plus five replies in the other.
`PASS` should stay at whatever baseline it had before the pings (2 in the
recorded run); it does not grow with the pings.

## T2 and T3 — outer-address probes

These probes show the limitation described in the assignment: the program
selects the egress by source MAC, not by destination IP.

```bash
# T2: left inner to right outer
t exec -n left -- ping -6 -c 3 fc00:dead:cafe:6::1

# T3: right inner to left outer
t exec -n right -- ping -6 -c 3 fc00:dead:cafe:5::1
```

Use the outer addresses printed by `ip -br addr show right` and
`ip -br addr show left` if the prefix differs.

Expected: 100 % packet loss in both cases.

## T1 — counters after the outer probes

```bash
t stats -n left
t stats -n right
```

Each side should gain **3 more redirects**, reaching 13, with no new replies. The request is redirected to the opposite inner MAC, but that namespace does not own the outer address, so it drops the frame.

## Recorded results

These counts came from a run with inner addresses `3::2` and `4::2` and map ids
96 and 107. The counts depend only on the program logic, so they are the same
for any prefix; the map ids, addresses and ifindexes will differ.

| Source → target | Pings sent | Replies received |
|---|---:|---:|
| Left inner → right inner | 5 | 5 |
| Right inner → left inner | 5 | 5 |
| Left inner → right outer | 3 | 0 |
| Right inner → left outer | 3 | 0 |

| Host ingress | Baseline REDIRECT | After both inner tests | After both outer tests |
|---|---:|---:|---:|
| `left` · map 96 | 0 | 10 | 13 |
| `right` · map 107 | 0 | 10 | 13 |

Each successful ping generates a request and a reply. Five pings initiated on each side therefore produce ten ingress decisions **per side** across the two inner tests. The later outer-address probes add three redirects per side with no replies. PASS stayed at its initial value of two on each interface.

**For the oral discussion.** Why does a ping to an outer IP increase REDIRECT? An inner host uses the same source MAC whether it pings the peer or the host itself. The forwarding rule consequently sends both requests to the opposite inner MAC. That namespace owns the inner address, while the outer address belongs to the host. Exercise 4 uses the destination IP to resolve this ambiguity.

## Limitations

- The forwarding decision keys on the Ethernet **source** MAC, not the
  destination IP. Inner-to-outer traffic therefore goes to the opposite inner
  interface and is dropped there.
- Each host interface owns one `tx_port` map with a single slot 0, so the design
  does not scale past two interfaces without adding more entries or maps.
- The program does not decrement the IPv6 hop limit or consult the routing
  table. It forwards a frame, but it is not an L3 router yet. Assignment 4 adds
  `bpf_fib_lookup`.

## Cleanup

Unload both host programs and both inner dummy programs:

```bash
t unload -n left  -- --all 2>/dev/null || true
t unload -n right -- --all 2>/dev/null || true
t exec -n left  -- ./xdp-loader unload veth0 --all 2>/dev/null || true
t exec -n right -- ./xdp-loader unload veth0 --all 2>/dev/null || true
```

To destroy the environments and reset the counters, run the fresh-start block
at the top of this report or the shared block in
[`README.md`](README.md#fresh-start-for-the-packet03-reports).

**In one sentence:** a lookup on the source MAC selects the destination MAC and
a device-map slot selects the egress, so one program forwards in both directions
after userspace fills one map set per interface.

[Original assignment](https://github.com/xdp-project/xdp-tutorial/tree/main/packet03-redirecting#assignment-3-extend-to-a-bidirectional-router) · [Local map configuration helper](../Assignment3/xdp-tutorial/packet03-redirecting/xdp_prog_user.c) · [Local forwarding program](../Assignment3/xdp-tutorial/packet03-redirecting/xdp_prog_kern.c)
