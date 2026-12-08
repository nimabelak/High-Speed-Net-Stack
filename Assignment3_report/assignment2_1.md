# Assignment 3 · Returning an echo reply with XDP_TX

**Packet03, exercise 1.** The host-side XDP program answered ten IPv4 and ten IPv6 echo requests. All twenty replies reached the sender. The action map recorded twenty `XDP_TX` decisions and zero `XDP_PASS`, tying the successful pings to the XDP responder.

## How a request becomes a reply

```mermaid
flowchart LR
    A["Namespace veth0 sends request"] --> B["Host interface test"]
    B --> C{"Recognized ICMP echo request?"}
    C -->|Yes| D["Swap MAC and IP addresses, set reply type, repair checksum"]
    D --> E["XDP_TX on test"]
    E --> F["Namespace veth0 receives reply"]
    C -->|No| G["XDP_PASS to Linux"]
```

`xdp_icmp_echo_func` advances a bounds-checked cursor through Ethernet, IP and the common ICMP header. For this lab, IPv4 carries ICMP and IPv6 carries ICMPv6 directly. A matching request is edited in place. The identifier, sequence number, payload and frame length survive the edit, allowing the sender to match the reply to its request.

### Why the addresses have to be swapped

An echo request arrives with the namespace as source and the host as destination. `XDP_TX` sends the edited frame back out of the same interface, but it does not rewrite any address: the frame still says "from the namespace, to the host". Sending it unchanged would address it to the host again, not to the pinger, so the namespace would not accept it as a reply. Swapping both pairs makes the frame "from the pinged host address, to the pinging namespace address", which is exactly an echo reply.

| | Request (namespace → host) | Reply (host → namespace) |
|---|---|---|
| Ethernet | src = namespace MAC, dst = host MAC | src = host MAC, dst = namespace MAC |
| IPv4 / IPv6 | src = namespace address, dst = host address | src = host address, dst = namespace address |

The IP swap needs no IPv4 header-checksum update. That checksum is the one's-complement sum of the header's 16-bit words, and addition is commutative, so exchanging `saddr` and `daddr` leaves the sum unchanged. IPv6 has no header checksum. Its ICMPv6 checksum pseudo-header contains both addresses as well, and swapping their order does not change that part of the sum.

### What the code does

1. **Parse with a bounds-checked cursor.** `parse_ethhdr`, `parse_iphdr` / `parse_ip6hdr` and `parse_icmphdr_common` advance `nh.pos` and return the next protocol. A frame that is not an ICMP or ICMPv6 echo request jumps to `out` with `XDP_PASS`.
2. **Swap the MAC addresses.** `swap_src_dst_mac` uses `memcpy(tmp, eth->h_source, ETH_ALEN)` and two more calls. `memcpy(dst, src, n)` copies `n` raw bytes; the temporary array is essential because the first copy overwrites the source before the second copy reads it. The file maps `memcpy` to `__builtin_memcpy`, which clang lowers to a few loads and stores because BPF programs have no libc.
3. **Swap the IP addresses.** `swap_src_dst_ipv4` and `swap_src_dst_ipv6` perform the same three-way swap with a temporary `__be32` or `struct in6_addr`.
4. **Change the echo type.** IPv4 type 8 (`ICMP_ECHO`) becomes 0 (`ICMP_ECHOREPLY`); ICMPv6 type 128 becomes 129 (`ICMPV6_ECHO_REPLY`).
5. **Repair the checksum.** The code saves the old checksum, zeroes the field, snapshots the four-byte common ICMP header, sets the new type, and calls `bpf_csum_diff(old, new, ~old_csum)`. `csum_fold_helper` folds the 32-bit sum and complements it. Only the changed words are processed, not the payload.
6. **Transmit.** `action = XDP_TX` and `xdp_stats_record_action` send the frame out of the receiving interface and record the decision.

| Change | IPv4 | IPv6 |
|---|---|---|
| Swap addresses | Header sum unchanged, so no IP checksum update | No header checksum; pseudo-header sum unchanged |
| Change type | 8 → 0, update the ICMP checksum | 128 → 129, update the ICMPv6 checksum |

## Fresh start

Use this when the environment already exists or is in an unknown state. It removes the old programs and namespace, then creates a clean one. All commands are on the host.

```bash
cd Assignment3/xdp-tutorial/packet03-redirecting
eval "$(../testenv/testenv.sh alias)"

# Remove XDP programs from the host and inner interfaces.
t unload -n test -- --all 2>/dev/null || true
t exec -n test -- ./xdp-loader unload veth0 --all 2>/dev/null || true

# Destroy the environment and its pinned maps.
t teardown -n test 2>/dev/null || true
sudo rm -rf /sys/fs/bpf/test

# Create a clean dual-stack environment.
t setup -n test --legacy-ip
```

`ip netns list` should show `test`, and `sudo ./xdp-loader status test` should show no program until the procedure loads one. If you ran this block, skip the `t setup` line in T1 below.

## Test procedure

All three terminals are **host** terminals. `t exec` enters the namespace for a single command, so you do not need to run `t enter` first. Each terminal needs the alias: from `packet03-redirecting`, run `eval "$(../testenv/testenv.sh alias)"` once per terminal.

| Terminal | Role |
|---|---|
| T1 | Build, create the lab, attach the XDP programs |
| T2 | Send the IPv6 and IPv4 pings |
| T3 | Read the action counters (blocking; stop with `Ctrl-C`) |

### T1 — build and attach

From `packet03-redirecting`:

```bash
make
eval "$(../testenv/testenv.sh alias)"

# Create test if it does not exist yet; ignore "already exists".
t setup -n test --legacy-ip 2>/dev/null || true

# Replace any previous programs.
t unload -n test -- --all 2>/dev/null || true
t exec -n test -- ./xdp-loader unload veth0 --all 2>/dev/null || true

t exec -n test -- ./xdp-loader load --prog-name xdp_pass_func veth0 xdp_prog_kern.o
t load -n test -- --prog-name xdp_icmp_echo_func xdp_prog_kern.o
```

The host interface is `test`; its peer is `veth0` inside the `test` namespace. The inner pass program is required because a veth peer must have an XDP program to receive XDP-transmitted frames.

### T2 — send the pings

Read the host addresses of `test` first, because a new setup can change the
prefix:

```bash
ip -br addr show test
```

At the time of writing they were `fc00:dead:cafe:2::1` and `10.11.2.1`:

```bash
t exec -n test -- ping -6 -c 10 fc00:dead:cafe:2::1
t exec -n test -- ping -4 -c 10 10.11.2.1
```

### T3 — read the counters

```bash
t stats -n test
```

Stop it with `Ctrl-C` after the first sample. The addresses reflect the recorded lab; a fresh environment may receive a different subnet number.

## Recorded results

| Destination on host | Sent | Received | Mean RTT |
|---|---:|---:|---:|
| IPv6 · `fc00:dead:cafe:2::1` | 10 | 10 | 0.087 ms |
| IPv4 · `10.11.2.1` | 10 | 10 | 0.070 ms |

The host action map reported **TX 20, PASS 0, DROP 0, ABORTED 0, REDIRECT 0**. Its byte total is consistent with ten 118-byte IPv6 frames and ten 98-byte IPv4 frames, or 2,160 bytes. The setup ping happened before attachment. The idle sample printed `0 pps` because its sampling interval came after the measured traffic.

**For the oral discussion.** A successful ping alone would also be possible with the ordinary Linux echo responder. Here the host ingress program counted one `XDP_TX` per request. That action sends the edited frame out through the same interface where the request arrived.

[Original assignment](https://github.com/xdp-project/xdp-tutorial/tree/main/packet03-redirecting#assignment-1-send-packets-back-where-they-came-from) · [Local echo implementation](../Assignment3/xdp-tutorial/packet03-redirecting/xdp_prog_kern.c) · [Header parsers](../Assignment3/xdp-tutorial/common/parsing_helpers.h)
