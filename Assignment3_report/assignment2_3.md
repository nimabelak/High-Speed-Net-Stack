# Assignment 3 · Forwarding in both directions with a device map

**Packet03, exercise 3.** Five IPv6 pings succeeded in each direction between the inner interfaces. Both host interfaces ran the same XDP program. A userspace helper gave each instance a different destination MAC and egress interface, so a reply had a configured path back.

## What userspace configures

The exercise asks for changes to `xdp_prog_user.c`. For each ingress interface, the helper opens its pinned maps under `/sys/fs/bpf/<interface>/`. It writes the opposite host ifindex to slot 0 of the `tx_port` device map and a six-byte source-to-destination MAC entry to the `redirect_params` hash map. The two invocations made by `t redirect right left` configure both directions.

| Host ingress | Source MAC lookup key | Replacement destination MAC | Egress from `tx_port[0]` |
|---|---|---|---|
| `right` | Right inner · `5a:da:2a:6f:f0:f2` | Left inner · `2a:e6:a0:59:e5:fc` | `left`, ifindex 6 |
| `left` | Left inner · `2a:e6:a0:59:e5:fc` | Right inner · `5a:da:2a:6f:f0:f2` | `right`, ifindex 7 |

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

## Set up the two directions

From `packet03-redirecting`, use fresh `left` and `right` environments. The recorded ifindices and MAC addresses belong to this run. The wrapper reads the current values when invoked.

```bash
make
eval "$(../testenv/testenv.sh alias)"
for side in left right; do
    t setup -n "$side"
    t load -n "$side" -- --prog-name xdp_redirect_map_func xdp_prog_kern.o
    t exec -n "$side" -- ./xdp-loader load --prog-name xdp_pass_func veth0 xdp_prog_kern.o
done
t redirect right left
```

Read `t stats -n left` and `t stats -n right` before traffic, after the inner-to-inner tests, and after the outer-address tests. For example, `t exec -n left -- ping -6 -c 5 fc00:dead:cafe:2::2` targets right inner in the recorded lab. Changing the suffix to `::1` targets right outer.

## Recorded results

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

Each successful ping generates a request and a reply. Five pings initiated on each side therefore produce ten ingress decisions **per side** across the two tests. The later outer-address probes add three redirects per side with no replies. PASS stayed at its initial value of two on each interface.

**For the oral discussion.** Why does a ping to an outer IP increase REDIRECT? An inner host uses the same source MAC whether it pings the peer or the host itself. The forwarding rule consequently sends both requests to the opposite inner MAC. That namespace owns the inner address, while the outer address belongs to the host. Exercise 4 uses the destination IP to resolve this ambiguity.

[Original assignment](https://github.com/xdp-project/xdp-tutorial/tree/main/packet03-redirecting#assignment-3-extend-to-a-bidirectional-router) · [Local map configuration helper](../Assignment3/xdp-tutorial/packet03-redirecting/xdp_prog_user.c) · [Local forwarding program](../Assignment3/xdp-tutorial/packet03-redirecting/xdp_prog_kern.c)
