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

| Field | ICMP over IPv4 | ICMPv6 |
|---|---|---|
| Ethernet and IP endpoints | Swap both address pairs | Swap both address pairs |
| Echo type | 8 → 0 | 128 → 129 |
| Effect of swapping IP addresses | IPv4 header checksum sum is unchanged | IPv6 has no header checksum. Both addresses contribute to the ICMPv6 pseudo-header, and swapping their order preserves its sum. |
| Effect of changing the type | Update ICMP checksum | Update ICMPv6 checksum |

The checksum uses one's-complement addition. Reordering the same address words leaves the sum unchanged, but changing the type replaces one word's contribution. The code saves the original checksum, zeroes the checksum field, snapshots the four-byte common header, and changes the type. It passes the old and new headers to `bpf_csum_diff`, seeded with the complement of the original checksum. Folding the carries and complementing the result yields the reply checksum without scanning the payload.

## Test procedure

From `packet03-redirecting`, build the program and create a dual-stack environment. The host interface is `test`, and its peer is `veth0` in the `test` namespace. The inner pass program follows the tutorial's native-veth setup for receiving XDP-transmitted frames.

```bash
make
eval "$(../testenv/testenv.sh alias)"
t setup -n test --legacy-ip
t exec -n test -- ./xdp-loader load --prog-name xdp_pass_func veth0 xdp_prog_kern.o
t load -n test -- --prog-name xdp_icmp_echo_func xdp_prog_kern.o
t exec -n test -- ping -6 -c 10 fc00:dead:cafe:2::1
t exec -n test -- ping -4 -c 10 10.11.2.1
t stats -n test
```

The addresses reflect the recorded lab. A fresh environment may receive a different subnet number.

## Recorded results

| Destination on host | Sent | Received | Mean RTT |
|---|---:|---:|---:|
| IPv6 · `fc00:dead:cafe:2::1` | 10 | 10 | 0.087 ms |
| IPv4 · `10.11.2.1` | 10 | 10 | 0.070 ms |

The host action map reported **TX 20, PASS 0, DROP 0, ABORTED 0, REDIRECT 0**. Its byte total is consistent with ten 118-byte IPv6 frames and ten 98-byte IPv4 frames, or 2,160 bytes. The setup ping happened before attachment. The idle sample printed `0 pps` because its sampling interval came after the measured traffic.

**For the oral discussion.** A successful ping alone would also be possible with the ordinary Linux echo responder. Here the host ingress program counted one `XDP_TX` per request. That action sends the edited frame out through the same interface where the request arrived.

[Original assignment](https://github.com/xdp-project/xdp-tutorial/tree/main/packet03-redirecting#assignment-1-send-packets-back-where-they-came-from) · [Local echo implementation](../Assignment3/xdp-tutorial/packet03-redirecting/xdp_prog_kern.c) · [Header parsers](../Assignment3/xdp-tutorial/common/parsing_helpers.h)
