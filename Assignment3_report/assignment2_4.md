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

On success, the program decrements the IPv4 TTL (and repairs the header checksum incrementally) or the IPv6 hop limit, copies `fib_params.smac` and `fib_params.dmac` into the Ethernet header, and calls `bpf_redirect(fib_params.ifindex, 0)`. Both IP endpoints survive forwarding. For a missing neighbour, disabled forwarding, fragmentation requirement, or local delivery, the program leaves the action at `PASS` and Linux handles the frame.

### Why forwarding must be enabled

`bpf_fib_lookup` refuses to return a forwarding decision when forwarding is disabled on the ingress interface: it returns `BPF_FIB_LKUP_RET_FWD_DISABLED`, and the program falls through to `XDP_PASS`. That is why the assignment says to enable forwarding before loading the router. `bpf_redirect` in Assignments 2 and 3 did not need it.

The commands below set the global `all.forwarding` switches and then verify the per-interface values:

```bash
sudo sysctl -w net.ipv4.conf.all.forwarding=1
sudo sysctl -w net.ipv6.conf.all.forwarding=1
for side in uno dos tres; do
    sysctl "net.ipv4.conf.$side.forwarding" "net.ipv6.conf.$side.forwarding"
done
```

All six per-interface settings should print `= 1`. If one prints `0`, the lookup on that interface will not forward.

## Fresh start

Reset the three router environments before starting. This removes the old programs and pinned maps and creates clean namespaces. All commands are on the host, from `packet03-redirecting`.

```bash
cd Assignment3/xdp-tutorial/packet03-redirecting
eval "$(../testenv/testenv.sh alias)"

for side in uno dos tres; do
    # Remove the host router and the inner dummy program.
    t unload -n "$side" -- --all 2>/dev/null || true
    t exec -n "$side" -- ./xdp-loader unload veth0 --all 2>/dev/null || true

    # Destroy the namespace and its pinned maps.
    t teardown -n "$side" 2>/dev/null || true
    sudo rm -rf "/sys/fs/bpf/$side"
done

# Create clean dual-stack environments.
for side in uno dos tres; do
    t setup -n "$side" --legacy-ip
done
```

`ip netns list` should now show `uno`, `dos` and `tres` (plus any other lab). A new `t setup` can assign a different prefix, so read the addresses after it.

## Terminal roles

All terminals are **host** terminals. `t exec` enters a namespace for one command, so `t enter` is not needed. Each terminal needs the alias: from `packet03-redirecting`, run `eval "$(../testenv/testenv.sh alias)"` once per terminal.

| Terminal | Role |
|---|---|
| T1 | Build, enable forwarding, load the router and inner pass programs, read addresses, take stats |
| T2 | Run tests A, B and C from `uno` |
| T3 | Run test D from the host with source-bound pings |

## T1 — build, enable forwarding, and load

### 1. Build

```bash
cd Assignment3/xdp-tutorial/packet03-redirecting
eval "$(../testenv/testenv.sh alias)"
make
```

If you did not run the fresh-start block, create the environments now:

```bash
for side in uno dos tres; do
    t setup -n "$side" --legacy-ip 2>/dev/null || true
done
```

### 2. Read the addresses

The lab keeps a global counter, so the prefix is not fixed. Record the values before running the tests.

```bash
for side in uno dos tres; do
    echo "== $side (outer) =="
    ip -br addr show "$side"
    echo "== $side (inner) =="
    t exec -n "$side" -- ip -6 -br addr show veth0
done
```

For subnet number *N*, the host owns `10.11.N.1` and `fc00:dead:cafe:N::1`; the namespace owns `10.11.N.2` and `fc00:dead:cafe:N::2`. The lab at the time of writing uses `uno` = 3, `dos` = 4 and `tres` = 5; the recorded run used 1, 2 and 3.

| Endpoint | IPv4 | IPv6 |
|---|---|---|
| `uno` inner | `10.11.3.2` | `fc00:dead:cafe:3::2` |
| `dos` inner | `10.11.4.2` | `fc00:dead:cafe:4::2` |
| `tres` inner | `10.11.5.2` | `fc00:dead:cafe:5::2` |
| `uno` outer (host) | `10.11.3.1` | `fc00:dead:cafe:3::1` |
| `dos` outer (host) | `10.11.4.1` | `fc00:dead:cafe:4::1` |
| `tres` outer (host) | `10.11.5.1` | `fc00:dead:cafe:5::1` |

Substitute what the commands print if your prefix differs, especially after a fresh `t setup`.

### 3. Enable forwarding

```bash
sudo sysctl -w net.ipv4.conf.all.forwarding=1
sudo sysctl -w net.ipv6.conf.all.forwarding=1
for side in uno dos tres; do
    sysctl "net.ipv4.conf.$side.forwarding" "net.ipv6.conf.$side.forwarding"
done
```

### 4. Load the router and the inner pass programs

```bash
for side in uno dos tres; do
    t unload -n "$side" -- --all 2>/dev/null || true
    t exec -n "$side" -- ./xdp-loader unload veth0 --all 2>/dev/null || true

    # Remove pins left by an earlier run so the counters start at zero.
    sudo rm -rf "/sys/fs/bpf/$side"

    t load -n "$side" -- --prog-name xdp_router_func xdp_prog_kern.o
    t exec -n "$side" -- ./xdp-loader load --prog-name xdp_pass_func veth0 xdp_prog_kern.o
done
```

The host interfaces run `xdp_router_func`; the inner `veth0` interfaces run `xdp_pass_func`. The inner program is required because a veth peer must have an XDP program to receive redirected frames.

### 5. Verify and take a baseline

```bash
for side in uno dos tres; do
    echo "== $side host =="
    sudo ./xdp-loader status "$side"
    echo "== $side inner =="
    t exec -n "$side" -- ./xdp-loader status veth0
done
```

The host should show `xdp_router_func`; the inner interface should show `xdp_pass_func`. Record the baseline action counters:

```bash
t stats -n uno
t stats -n dos
t stats -n tres
```

Stop each with `Ctrl-C` after the first sample. In the recorded run every map started at `PASS 2`, `REDIRECT 0`, with the other actions at 0.

## T2 — tests A, B and C from `uno`

Run both address families for each test. The destination addresses are the values read in T1; the commands below use the recorded subnet numbers.

### Test A · `uno` inner → `dos` inner

```bash
t exec -n uno -- ping -4 -c 5 10.11.4.2
t exec -n uno -- ping -6 -c 5 fc00:dead:cafe:4::2
```

Expected: 5/5 replies for both families. Each request first enters the host on `uno`, the FIB resolves the directly connected `dos` subnet, and the program redirects the frame out of `dos`.

### Test B · `uno` inner → `tres` inner

```bash
t exec -n uno -- ping -4 -c 5 10.11.5.2
t exec -n uno -- ping -6 -c 5 fc00:dead:cafe:5::2
```

Expected: 5/5 replies. This is the same code path as A with a different resolved egress.

### Test C · `uno` inner → `dos` outer

```bash
t exec -n uno -- ping -4 -c 5 10.11.4.1
t exec -n uno -- ping -6 -c 5 fc00:dead:cafe:4::1
```

Expected: 5/5 replies, but the program returns `XDP_PASS` on `uno` for the requests: the destination is the host's own address, so the FIB result is local delivery rather than forwarding. Linux answers the ping.

## T3 — test D from the host

Both addresses in this test belong to the host, so no veth receives the request. Bind the source to the `uno` outer address so the packet is generated on that interface:

```bash
ping -4 -I 10.11.3.1 -c 5 10.11.4.1
ping -6 -I fc00:dead:cafe:3::1 -c 5 fc00:dead:cafe:4::1
```

Expected: 5/5 replies. The action maps on `uno`, `dos` and `tres` do not change, because the packets never enter an XDP hook.

## T1 — final counters

```bash
t stats -n uno
t stats -n dos
t stats -n tres
```

Stop each with `Ctrl-C` after the first sample. Compare the totals with the baseline.

## Recorded results

Each row combines five IPv4 and five IPv6 pings. The hop column gives the TTL or hop limit **on the reply as seen by ping**. The map changes are cumulative-counter differences over that row's test window.

| Source → destination | IPv4 replies | IPv6 replies | Reply hops remaining | Change on host ingress |
|---|---:|---:|---:|---|
| A · `uno` inner → `dos` inner | 5/5 | 5/5 | 63 | `uno` +10 REDIRECT requests, `dos` +10 REDIRECT replies |
| B · `uno` inner → `tres` inner | 5/5 | 5/5 | 63 | `uno` +10 REDIRECT requests, `tres` +10 REDIRECT replies |
| C · `uno` inner → `dos` outer | 5/5 | 5/5 | 64 | `uno` +10 PASS requests |
| D · `uno` outer → `dos` outer | 5/5 | 5/5 | 64 | No change on the three monitored interfaces |

All three maps started at PASS 2 and REDIRECT 0. Final PASS/REDIRECT totals were:

| Host interface | Baseline PASS | Baseline REDIRECT | Final PASS | Final REDIRECT |
|---|---:|---:|---:|---:|
| `uno` | 2 | 0 | 12 | 20 |
| `dos` | 2 | 0 | 2 | 10 |
| `tres` | 2 | 0 | 2 | 10 |

DROP, ABORTED and TX stayed zero.

**Why the results differ.** In A and B, each request entered through `uno` and each reply entered through the remote host veth. Their paired REDIRECT increases identify the fast path even though ordinary IP forwarding was enabled. In C, the destination belonged to the host. The +10 PASS count fits local delivery, for which the expected lookup result is `NOT_FWDED`. The counters record actions and cannot identify the exact helper return code. In D, both addresses belonged to the host, so host-local delivery required no veth ingress.

The reply hop counts agree with the code's hop decrement on forwarded traffic: A and B lose one hop, while C and D do not. The report contains no independent packet-level checksum capture.

**For the oral discussion.** Why use three namespaces? The switch from destination `dos` to `tres` changed which interface carried the replies. Both paths worked with the same compiled program because the kernel routes and neighbour entries supplied the next hop. The dual-stack ping tests cover the three requested endpoint combinations: inner-inner, inner-outer and outer-outer.

## Limitations

- The action counters record only the XDP verdict. A `PASS` in test C is consistent with local delivery, but the same counter would also result from `NO_NEIGH`, `FRAG_NEEDED` or `FWD_DISABLED`.
- The hop counts come from `ping`. No packet capture independently verifies the TTL/checksum rewrite.
- The tests cover untagged IPv4 and IPv6 only; VLAN and fragmentation paths are not exercised.
- All three namespaces sit on one host, so the FIB contains only directly connected routes. A multi-hop topology would test the helper more thoroughly.
- Forwarding must stay enabled for the duration of the tests; turning it off changes the lookup result without changing the program.
- Test D is host-local by design, so it does not exercise the XDP program.

## Cleanup

Unload the router and the inner pass programs:

```bash
for side in uno dos tres; do
    t unload -n "$side" -- --all 2>/dev/null || true
    t exec -n "$side" -- ./xdp-loader unload veth0 --all 2>/dev/null || true
done
```

To destroy the environments and delete their pinned maps as well:

```bash
for side in uno dos tres; do
    t teardown -n "$side" 2>/dev/null || true
    sudo rm -rf "/sys/fs/bpf/$side"
done
```

If you no longer need forwarding on this host, set `net.ipv4.conf.all.forwarding` and `net.ipv6.conf.all.forwarding` back to 0.

**In one sentence:** the same program becomes a router by asking the kernel FIB for the next hop, decrementing the hop limit, rewriting both MAC addresses, and redirecting out the resolved interface.

[Original assignment](https://github.com/xdp-project/xdp-tutorial/tree/main/packet03-redirecting#assignment-4-use-the-bpf-helper-for-routing) · [Local FIB router and return-code handling](../Assignment3/xdp-tutorial/packet03-redirecting/xdp_prog_kern.c)
