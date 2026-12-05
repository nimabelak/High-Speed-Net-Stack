# Assignment 3 · Routing IPv4 and IPv6 with the kernel FIB

**Packet03, exercise 4.** The same XDP router forwarded traffic from `uno` to two different namespaces and let Linux answer requests for the host itself. All eight five-ping runs succeeded. Changes in each ingress action map show which paths used XDP forwarding.

## How the router chooses a path

The forwarding information base (FIB) holds the kernel's routing information. For an IPv4 or IPv6 packet, `xdp_router_func` supplies `bpf_fib_lookup` with the address family, source and destination IP, ingress ifindex, length and protocol. A successful lookup supplies the egress ifindex and the Ethernet addresses needed for the next hop.

```mermaid
flowchart TD
    A["Frame enters a host veth"] --> B{"Ethernet and fixed IP header checks"}
    B -->|Truncated header| D["XDP_DROP"]
    B -->|Other EtherType or hop budget at most one| P["XDP_PASS to Linux"]
    B -->|Eligible IPv4 or IPv6| F{"FIB lookup result"}
    F -->|Forwarding success| H["Decrement TTL or hop limit and rewrite both MACs"]
    H --> R["Redirect to resolved egress ifindex"]
    F -->|Blackhole, unreachable or prohibited| D
    F -->|Local delivery or kernel handling needed| P
```

On success, decrementing the IPv4 TTL changes its header checksum, so the program adjusts the checksum incrementally. IPv6 has a hop limit and no IP header checksum. Both IP endpoints survive forwarding. For a missing neighbour, disabled forwarding, or fragmentation requirement, the program leaves the action at PASS and Linux handles the frame. The address and hop-limit checks here cover the untagged traffic used in this lab.

## Set up three routing choices

Each namespace has an inner `veth0` and a host-side interface bearing its name. In the recorded environment, `uno`, `dos`, and `tres` used subnet numbers 1, 2, and 3. For subnet number *N*, the host owned `10.11.N.1` and `fc00:dead:cafe:N::1`. Its namespace owned the corresponding `.2` and `::2` addresses.

From `packet03-redirecting`, the following commands prepare the outer interfaces in a fresh tutorial lab.

```bash
make
eval "$(../testenv/testenv.sh alias)"
for side in uno dos tres; do
    t setup -n "$side" --legacy-ip
done
sudo sysctl -w net.ipv4.conf.all.forwarding=1
sudo sysctl -w net.ipv6.conf.all.forwarding=1
for side in uno dos tres; do
    sysctl "net.ipv4.conf.$side.forwarding" "net.ipv6.conf.$side.forwarding"
    t load -n "$side" -- --prog-name xdp_router_func xdp_prog_kern.o
done
```

All six per-interface forwarding settings read 1. In the recorded run, three separate `t enter -n <name>` shells were kept open. In each, the peer setup was `./xdp-loader load --prog-name xdp_pass_func veth0 xdp_prog_kern.o`, checked with `./xdp-loader status veth0`. Take a baseline with `t stats -n uno`, `t stats -n dos`, and `t stats -n tres`, then compare the same maps after each test.

## Recorded results

Each row combines five IPv4 and five IPv6 pings. The hop column gives the TTL or hop limit **on the reply as seen by ping**. The map changes are cumulative-counter differences over that row's test window.

| Source → destination | IPv4 replies | IPv6 replies | Reply hops remaining | Change on host ingress |
|---|---:|---:|---:|---|
| A · `uno` inner → `dos` inner | 5/5 | 5/5 | 63 | `uno` +10 REDIRECT requests, `dos` +10 REDIRECT replies |
| B · `uno` inner → `tres` inner | 5/5 | 5/5 | 63 | `uno` +10 REDIRECT requests, `tres` +10 REDIRECT replies |
| C · `uno` inner → `dos` outer | 5/5 | 5/5 | 64 | `uno` +10 PASS requests |
| D · `uno` outer → `dos` outer | 5/5 | 5/5 | 64 | No change on the three monitored interfaces |

For A–C, run both ping families inside `uno`, for example `t exec -n uno -- ping -4 -c 5 10.11.2.2` and `t exec -n uno -- ping -6 -c 5 fc00:dead:cafe:2::2` for A. For D, bind the host ping to the **source address**, as in `ping -4 -I 10.11.1.1 -c 5 10.11.2.1` and `ping -6 -I fc00:dead:cafe:1::1 -c 5 fc00:dead:cafe:2::1`.

**Why the results differ.** In A and B, each request entered through `uno` and each reply entered through the remote host veth. Their paired REDIRECT increases identify the fast path even though ordinary IP forwarding was enabled. In C, the destination belonged to the host. The +10 PASS count fits local delivery, for which the expected lookup result is `NOT_FWDED`. The counters record actions and cannot identify the exact helper return code. In D, both addresses belonged to the host, so host-local delivery required no veth ingress.

All three maps started at PASS 2 and REDIRECT 0. Final PASS/REDIRECT totals were **12/20 on uno**, **2/10 on dos**, and **2/10 on tres**. DROP, ABORTED and TX stayed zero. The reply hop counts agree with the code's hop decrement on forwarded traffic. The report contains no independent packet-level checksum capture.

**For the oral discussion.** Why use three namespaces? The switch from destination `dos` to `tres` changed which interface carried the replies. Both paths worked with the same compiled program because the kernel routes and neighbour entries supplied the next hop. The assignment permits ping or TCP, and these dual-stack ping tests cover all three requested endpoint combinations.

[Original assignment](https://github.com/xdp-project/xdp-tutorial/tree/main/packet03-redirecting#assignment-4-use-the-bpf-helper-for-routing) · [Local FIB router and return-code handling](../Assignment3/xdp-tutorial/packet03-redirecting/xdp_prog_kern.c)
