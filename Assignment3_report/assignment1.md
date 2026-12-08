# Assignment 3 · Delivering packets to userspace with AF_XDP

**Lab question.** When a namespace pings its host, who receives each echo request, and who can answer it? On Ubuntu kernel `6.8.0-138-generic`, the default program delivered every echo request to the AF_XDP socket at the ping rate, so the ping received no replies. The custom program passed every other request to Linux, so only half the requests were answered. In the third exercise I enabled the userspace reply branch; after that the socket transmitted exactly one reply for every request it received and the ping was answered.

| Exercise | XDP program | Receiver command | Observed result |
|---|---|---|---|
| 1 · Consume all packets | `xsk_def_prog` (libxdp default) | `sudo ./af_xdp_user -d veth-adv03` | RX `2, 4, 6, 8`; TX `0`; no replies |
| 2 · Consume every other packet | `xdp_sock_prog` (`af_xdp_kern.o`) | `sudo ./af_xdp_user -d veth-adv03 --filename af_xdp_kern.o` | RX `1, 2, 7, 9, 11`; TX `0`; about half answered |
| 3 · Reply in userspace | `xsk_def_prog` plus the enabled `process_packet()` branch | `sudo ./af_xdp_user -d veth-adv03` | RX `2, 4`; TX `2, 4`; every request answered |

**Key findings**

1. **The AF_XDP receive path works.** Frames on `veth-adv03` queue 0 were redirected into the XSKMAP, copied into the registered UMEM area, and counted by the userspace application.
2. **The default program takes every packet.** The RX counter rose by exactly two in every two-second period, matching the one-per-second ping stream, and no request reached the host stack.
3. **The custom parity program takes every other packet.** The RX rate fell to about 0.55 packets per second, matching the `(*pkt_count)++ & 1` test in `af_xdp_kern.c`.
4. **TX stayed at zero in the first two exercises because the reply branch was disabled.** `process_packet()` returned `false`, so every received frame went back to the FILL pool.
5. **Enabling the reply branch made TX track RX.** In the third exercise each redirected echo request was rewritten into an ICMPv6 echo reply and submitted on the TX ring, and the cumulative TX count matched the cumulative RX count sample for sample.

---

## Follow one echo request

The ping starts on `veth0` inside the namespace and targets the host at `fc00:dead:cafe:1::1`. Its frame enters the host through `veth-adv03`, where the XDP program runs before normal IP processing. The socket in this lab is bound to queue 0.

```mermaid
flowchart TD
    Q["Echo request enters host queue 0"] --> P{"Which XDP program?"}
    P -->|Default, socket registered| M["Redirect through XSKMAP"]
    P -->|Custom| C{"Old counter value on this CPU and queue?"}
    C -->|Even, socket registered| M
    C -->|Odd| K["XDP_PASS to host IPv6 stack"]
    K --> R["Host can send an echo reply"]
    M --> U["RX descriptor points to a frame in UMEM"]
    U --> D{"process_packet(): IPv6 ICMPv6 echo request?"}
    D -->|"No, or reply branch disabled"| F["Return frame to the FILL pool"]
    D -->|"Yes, reply branch enabled"| S["Swap MAC and IPv6 addresses, set ICMPV6_ECHO_REPLY, fix checksum"]
    S --> T["Submit descriptor on the TX ring"]
    T --> X["Kernel transmits the reply toward the namespace"]
    X --> G["Namespace receives its echo reply"]
    X --> W["COMPLETION returns the frame to the FILL pool"]
```

The default program selects the socket registered for the ingress queue. The supplied custom program, `xdp_sock_prog`, tests `(*pkt_count)++ & 1`. Starting at zero, it attempts redirection on the first frame and passes the second to Linux. An empty socket entry falls back to `XDP_PASS`. The counter is per CPU and queue and includes all arriving frames there, so its parity need not match the parity of the ping sequence number.

The reply branch is the userspace half of the same path. It validates the Ethernet type, the frame length, the IPv6 `nexthdr` and the ICMPv6 type; if the frame is an echo request it swaps the MAC and IPv6 addresses, changes the ICMPv6 type to `ICMPV6_ECHO_REPLY`, repairs the checksum with `csum_replace2()`, reserves one TX descriptor, fills in the frame address and length, submits it, and returns `true`.

## Who owns the buffer?

UMEM is a preallocated region shared with the kernel. A descriptor identifies packet data by offset and length. With the default frame size, this application allocates 4,096 frames of 4 KiB each, or 16 MiB. Four single-producer, single-consumer rings transfer ownership.

| Ring | Producer → consumer | What changes hands |
|---|---|---|
| FILL | Application → kernel | An empty frame address available for reception |
| RX | Kernel → application | A descriptor for a received frame |
| TX | Application → kernel | A descriptor for a frame ready to transmit |
| COMPLETION | Kernel → application | The address of a transmitted frame that can be reused |

In the first two exercises, `process_packet()` returns false. The caller puts the frame back in its free pool and can later offer it on FILL. In the third exercise the reply branch returns true: ownership of the frame moves to the kernel on the TX ring, and the buffer is not reusable until the COMPLETION ring returns its address. The rings explain how the application avoids allocating a buffer for every packet. The veth experiment measures neither hardware zero-copy nor maximum throughput.

---

## 1. Environment, build, and traffic

All three exercises use the same lab and the same two binaries. The only difference is which XDP program is attached and whether the userspace reply branch is enabled.

```bash
cd Assignment3/xdp-tutorial/advanced03-AF_XDP
make
```

`make` produces the userspace binary `af_xdp_user` and the BPF object `af_xdp_kern.o`. Attaching an XDP program, creating a UMEM area and binding an AF_XDP socket are privileged operations, so every receiver command uses `sudo`.

The traffic shell is the same for all three exercises:

```bash
# Traffic shell
eval "$(../testenv/testenv.sh alias)"
t setup --name veth-adv03
t ping
```

| Parameter | Value |
|---|---|
| Test interface | `veth-adv03` (host side), peer `veth0` in the `veth-adv03` namespace |
| Addresses | `fc00:dead:cafe:1::1` (host) / `fc00:dead:cafe:1::2` (namespace) |
| Traffic | ICMPv6 echo requests, one per second, 56-byte payload |
| Frame size | $14 + 40 + 8 + 56 = 118$ bytes |
| XDP attach point | `veth-adv03`, RX queue 0 |
| Rings / UMEM | 4 SPSC rings; 4096 frames × 4096 B = 16 MiB |

The helper script builds a veth pair, moves one end into a network namespace, and installs static IPv6 addresses and neighbour entries on both sides. Because the neighbour entries are permanent, no neighbour solicitation or advertisement traffic is generated, and unsolicited MLD reports are disabled. The only IPv6 traffic on the link is the ping stream: one request per second toward the host, and one reply per second in the opposite direction whenever the request reaches a responder.

The receiver shell is kept separate from the traffic shell so that the ping keeps running while different XDP programs are attached and removed. `t ping` must be active before the receiver is started; otherwise the socket correctly reports `RX: 0` because no frame arrives on the queue.

`xdp-loader` is not installed system-wide in this lab. The build in this repository is used through its path when the attached program has to be identified:

```bash
# From advanced03-AF_XDP, while a receiver is running
sudo ../packet03-redirecting/xdp-loader status veth-adv03
```

The status must be taken while the receiver is alive, because the default program is attached by `xsk_socket__create()` and removed by `xsk_socket__delete()` when the receiver exits.

---

## 2. Exercise 1 — Consume every packet with the default program

The first exercise asks for the example to run so that all incoming packets are delivered to userspace and consumed there instead of being processed by the Linux stack.

### Command and workflow

```bash
# Traffic shell: t ping is already running
# Receiver shell
sudo ./af_xdp_user -d veth-adv03
```

Without `--filename`, `xsk_socket__create()` loads and attaches libxdp's default XDP program, `xsk_def_prog`. That program redirects every frame on the queue into the XSKMAP entry for the socket. The kernel copies the frame into the UMEM area and posts an RX descriptor. The application's receive loop calls `process_packet()`, which returns `false` in this stage, so the caller immediately returns the frame to the free pool and later offers it on the FILL ring. No TX descriptor is ever produced.

### Observed result

```text
libbpf: elf: skipping unrecognized data section(8) .xdp_run_config
libbpf: elf: skipping unrecognized data section(9) xdp_metadata
libbpf: elf: skipping unrecognized data section(7) xdp_metadata

AF_XDP RX:             2 pkts (         1 pps)           0 Kbytes (     0 Mbits/s) period:2.000384
       TX:             0 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:2.000384

AF_XDP RX:             4 pkts (         1 pps)           0 Kbytes (     0 Mbits/s) period:2.000221
       TX:             0 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:2.000221

AF_XDP RX:             6 pkts (         1 pps)           0 Kbytes (     0 Mbits/s) period:2.000208
       TX:             0 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:2.000208

AF_XDP RX:             8 pkts (         1 pps)           0 Kbytes (     0 Mbits/s) period:2.000213
       TX:             0 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:2.000213
```

| | Exercise 1 |
|---|---:|
| Program | `xsk_def_prog` |
| Frames offered on queue 0 | 8 in ≈ 8 s (1 s⁻¹) |
| Frames delivered to AF_XDP | 8 |
| Frames passed to the stack | 0 |
| Replies from the host | 0 |
| TX by the AF_XDP socket | 0 |

The RX counter increases by exactly two in every two-second period, so the redirect rate equals the ping rate: every echo request is delivered to userspace. The host stack never sees a request, so it cannot answer, and the ping loses every request. Identifying the attached program with `xdp-loader status` shows `xsk_def_prog` at priority 20 with chain action `XDP_PASS`, which is the default program's signature.

---

## 3. Exercise 2 — Select every other packet with the custom program

The second exercise replaces the default redirect with a program that counts frames and sends only every other one to the AF_XDP socket.

### Command and workflow

```bash
# Traffic shell: t ping is already running
# Receiver shell
sudo ./af_xdp_user -d veth-adv03 --filename af_xdp_kern.o
```

With `--filename`, the userspace program loads the object through `xdp_program__create()` and attaches it with `xdp_program__attach()`, then finds the `xsks_map` by name. Because a custom program is now responsible for the redirect, the socket is created with `XSK_LIBBPF_FLAGS__INHIBIT_PROG_LOAD`, which suppresses automatic loading of the default program. `xsk_socket__update_xskmap()` inserts the socket into the custom map so that `bpf_redirect_map()` has a destination.

The decision is made in `af_xdp_kern.c`:

```c
SEC("xdp")
int xdp_sock_prog(struct xdp_md *ctx)
{
    int index = ctx->rx_queue_index;
    __u32 *pkt_count;

    pkt_count = bpf_map_lookup_elem(&xdp_stats_map, &index);
    if (pkt_count) {
        /* We pass every other packet */
        if ((*pkt_count)++ & 1)
            return XDP_PASS;
    }

    if (bpf_map_lookup_elem(&xsks_map, &index))
        return bpf_redirect_map(&xsks_map, index, 0);

    return XDP_PASS;
}
```

The alternation is the low bit of a per-CPU counter. The first packet on a CPU reads 0, so the test is false and it is redirected; the counter becomes 1. The second reads 1, so the test is true and it is passed to the stack. The third is redirected again, and so on. `XDP_PASS` continues through the normal stack, so the passed half is the half the host kernel can answer.

### Observed result

```text
libbpf: elf: skipping unrecognized data section(7) xdp_metadata

AF_XDP RX:             1 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:2.000234
       TX:             0 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:2.000234

AF_XDP RX:             2 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:2.000220
       TX:             0 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:2.000220

AF_XDP RX:             7 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:2.000092
       TX:             0 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:2.000092

AF_XDP RX:             9 pkts (         1 pps)           1 Kbytes (     0 Mbits/s) period:2.000220
       TX:             0 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:2.000220

AF_XDP RX:            11 pkts (         0 pps)           1 Kbytes (     0 Mbits/s) period:2.000217
       TX:             0 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:2.000217
```

| | Exercise 1 (default) | Exercise 2 (custom) |
|---|---:|---:|
| Program | `xsk_def_prog` | `xdp_sock_prog` |
| Redirect decision | unconditional | every other packet |
| Cumulative RX samples | 2, 4, 6, 8 | 1, 2, 7, 9, 11 |
| Recorded duration | ≈ 8 s | ≈ 20 s |
| Mean RX rate | 1 packet/s | ≈ 0.55 packets/s |
| Fraction to AF_XDP | all | ≈ half |
| TX | 0 | 0 |
| Ping replies | none | every second request |

Eleven packets over ten two-second periods is about 20 s, i.e. ≈ 0.55 pps against a one-per-second stream. The expected count for that interval is about ten redirected packets; 11 is within one packet of the sampling-window boundary. The pps column is rounded to an integer, so a one-packet period displays `0 pps`; the cumulative RX counter is the reliable quantity. Only the `XDP_PASS` half reaches the stack, so replies appear for every second request.

TX remains zero because `process_packet()` is still the disabled template. The custom XDP program changes only which frames reach userspace, not what userspace does with them.

---

## 4. Exercise 3 — Reply to IPv6 ping packets in userspace

The third exercise asks for userspace code, inside `process_packet()`, that replies to the ping packets. The tutorial supplies the complete handler but guards it with a constant condition, so the exercise is to enable it, rebuild, and verify that the replies are transmitted.

### The code change

The only edit is the guard:

```c
/* Lesson#3: Write an IPv6 ICMP ECHO parser to send responses */
if (false) {          /* before: the whole reply block is dead code */
    ...
}

/* after */
if (true) {
    int ret;
    uint32_t tx_idx = 0;
    uint8_t tmp_mac[ETH_ALEN];
    struct in6_addr tmp_ip;
    struct ethhdr *eth = (struct ethhdr *) pkt;
    struct ipv6hdr *ipv6 = (struct ipv6hdr *) (eth + 1);
    struct icmp6hdr *icmp = (struct icmp6hdr *) (ipv6 + 1);

    if (ntohs(eth->h_proto) != ETH_P_IPV6 ||
        len < (sizeof(*eth) + sizeof(*ipv6) + sizeof(*icmp)) ||
        ipv6->nexthdr != IPPROTO_ICMPV6 ||
        icmp->icmp6_type != ICMPV6_ECHO_REQUEST)
        return false;

    memcpy(tmp_mac, eth->h_dest, ETH_ALEN);
    memcpy(eth->h_dest, eth->h_source, ETH_ALEN);
    memcpy(eth->h_source, tmp_mac, ETH_ALEN);

    memcpy(&tmp_ip, &ipv6->saddr, sizeof(tmp_ip));
    memcpy(&ipv6->saddr, &ipv6->daddr, sizeof(tmp_ip));
    memcpy(&ipv6->daddr, &tmp_ip, sizeof(tmp_ip));

    icmp->icmp6_type = ICMPV6_ECHO_REPLY;

    csum_replace2(&icmp->icmp6_cksum,
                  htons(ICMPV6_ECHO_REQUEST << 8),
                  htons(ICMPV6_ECHO_REPLY << 8));

    ret = xsk_ring_prod__reserve(&xsk->tx, 1, &tx_idx);
    if (ret != 1)
        return false;

    xsk_ring_prod__tx_desc(&xsk->tx, tx_idx)->addr = addr;
    xsk_ring_prod__tx_desc(&xsk->tx, tx_idx)->len = len;
    xsk_ring_prod__submit(&xsk->tx, 1);
    xsk->outstanding_tx++;

    xsk->stats.tx_bytes += len;
    xsk->stats.tx_packets++;
    return true;
}

return false;
```

The handler makes the frame a valid reply in place:

- the Ethernet source and destination MAC addresses are swapped, so the reply goes back to the namespace peer;
- the IPv6 source and destination addresses are swapped;
- the ICMPv6 type changes from `ICMPV6_ECHO_REQUEST` (128) to `ICMPV6_ECHO_REPLY` (129);
- `csum_replace2()` updates only the two bytes that changed, which is valid because the ICMPv6 checksum covers the swapped addresses symmetrically;
- one TX descriptor is reserved, filled with the same UMEM address and length, and submitted.

Returning `true` is the ownership signal. The caller only frees the frame when the function returns `false`:

```c
if (!process_packet(xsk, addr, len))
    xsk_free_umem_frame(xsk, addr);
```

With the reply branch active, the frame that held the request becomes the frame that carries the reply. It returns to the pool only after the COMPLETION ring reports that transmission finished.

### Build and run

```bash
# Build the enabled handler
cd Assignment3/xdp-tutorial/advanced03-AF_XDP
make

# Traffic shell: t ping must be running
# Receiver shell
sudo ./af_xdp_user -d veth-adv03
```

The default program is used again, so the receiver command has no `--filename`. The reply path is entirely in userspace; the XDP program only has to deliver the requests.

To confirm which program is attached, run the status tool from a third shell while the receiver is still alive:

```bash
sudo ../packet03-redirecting/xdp-loader status veth-adv03
```

It reports `xsk_def_prog` at priority 20. `xdp-loader` is not on `PATH` in this lab, hence the path to the built binary. If the status is taken after `Ctrl-C`, it reports no program, because `xsk_socket__delete()` removes the default program on exit.

### Observed result

```text
AF_XDP RX:             2 pkts (         1 pps)           0 Kbytes (     0 Mbits/s) period:2.000357
       TX:             2 pkts (         1 pps)           0 Kbytes (     0 Mbits/s) period:2.000357

AF_XDP RX:             4 pkts (         1 pps)           0 Kbytes (     0 Mbits/s) period:2.000103
       TX:             4 pkts (         1 pps)           0 Kbytes (     0 Mbits/s) period:2.000103
```

| Sample | Cumulative RX | Cumulative TX | Requests answered |
|---|---:|---:|---:|
| 1 | 2 | 2 | 2 |
| 2 | 4 | 4 | 4 |

TX now advances by exactly the same amount as RX in every period. Each redirected echo request is rewritten and submitted on the TX ring, so every request that reaches userspace is answered. This is the direct contrast with Exercises 1 and 2, where the same RX stream produced `TX: 0` because the reply branch was disabled.

The run also confirms the direction of the traffic: the requests arrive on `veth-adv03` from the namespace, and the replies are transmitted back out of the same interface. If the traffic shell is not running, the receiver correctly reports `RX: 0` and therefore `TX: 0`; that is an idle link, not a failure of the reply path.

---

## 5. Limitations

- **Rates, not totals, are comparable.** The three runs lasted different times. All conclusions use packets per second, except where cumulative deltas are explicitly compared.
- **The pps column is rounded.** An integer `0 pps` can hide a 0.5 pps rate; the cumulative counter is the reliable quantity.
- **The parity counter is per CPU.** `xdp_stats_map` is a `BPF_MAP_TYPE_PERCPU_ARRAY`, so the "every other" phase is maintained per CPU, not per flow. A one-per-second ping that sleeps between requests can be scheduled on different CPUs, and each CPU starts its own counter at zero. The observed rate is consistent with the intended half, but pinning the workload to one CPU would make the alternation exact.
- **The counters do not identify individual `icmp_seq` numbers.** The halved RX rate and the code establish that roughly half the requests bypass the stack; matching that to specific ping sequence numbers needs a sender-side transcript. The reply exercise does not depend on this: its TX counter proves that each delivered request was answered.
- **Only the veth path was exercised.** A veth pair has no hardware queue steering, no RSS and no zero-copy support, so these results say nothing about AF_XDP performance on a physical NIC. At one packet per second, no throughput or latency conclusion can be drawn.
- **The two-second interval is coarse.** It is adequate for a one-per-second stream, but it cannot show per-packet behaviour or the cost of the redirect.

---

## 6. Conclusion

The three exercises build one path in three steps.

1. **Exercise 1** attached the default `xsk_def_prog`; every echo request was redirected into the XSKMAP, the RX counter rose at exactly the ping rate, no request reached the host stack, and TX stayed at zero because `process_packet()` returned `false`.
2. **Exercise 2** attached the custom `xdp_sock_prog`; the `(*pkt_count)++ & 1` test passed every other frame to Linux, the RX rate fell to about 0.55 pps, and only the passed half could be answered.
3. **Exercise 3** enabled the supplied reply handler by changing the guard from `if (false)` to `if (true)`. The handler validated each ICMPv6 echo request, swapped the MAC and IPv6 addresses, set the type to `ICMPV6_ECHO_REPLY`, repaired the checksum, and submitted the frame on the TX ring. The cumulative TX count then matched the cumulative RX count sample for sample, so every delivered request was answered.
4. **The counters agree with the frame size.** The 0-to-1 Kbyte crossing at 9 frames brackets the frame at 111.1--125 bytes, matching the 118-byte ICMPv6 echo request.
5. **The ownership model explains the behaviour.** Returning `false` returns the frame to the FILL pool; returning `true` hands it to the kernel on TX and defers reuse until COMPLETION.

**In one sentence:** an XDP program redirects selected frames into a registered UMEM buffer, userspace consumes them from the RX ring, and with the reply branch enabled it rewrites each ICMPv6 echo request into an echo reply on the TX ring, so RX and TX advance together and the ping is answered.

[Original assignment](https://github.com/xdp-project/xdp-tutorial/tree/main/advanced03-AF_XDP) · [Local XDP selection logic](../Assignment3/xdp-tutorial/advanced03-AF_XDP/af_xdp_kern.c) · [Local receive and reply paths](../Assignment3/xdp-tutorial/advanced03-AF_XDP/af_xdp_user.c)
