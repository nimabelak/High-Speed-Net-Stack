# Assignment 3 · Delivering packets to userspace with AF_XDP

**Lab question.** When a namespace pings its host, who receives each echo request, and who can answer it? On Ubuntu kernel `6.8.0-138-generic`, the default program delivered traffic to the AF_XDP socket at about one packet per second. The custom program delivered roughly half that rate. Userspace transmitted zero frames in both runs.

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
    U --> F["Application counts the frame and recycles its buffer"]
```

The default program selects the socket registered for the ingress queue. The supplied custom program, `xdp_sock_prog`, tests `(*pkt_count)++ & 1`. Starting at zero, it attempts redirection on the first frame and passes the second to Linux. An empty socket entry falls back to `XDP_PASS`. The counter is per CPU and queue and includes all arriving frames there, so its parity need not match the parity of the ping sequence number.

## Who owns the buffer?

UMEM is a preallocated region shared with the kernel. A descriptor identifies packet data by offset and length. With the default frame size, this application allocates 4,096 frames of 4 KiB each, or 16 MiB. Four single-producer, single-consumer rings transfer ownership.

| Ring | Producer → consumer | What changes hands |
|---|---|---|
| FILL | Application → kernel | An empty frame address available for reception |
| RX | Kernel → application | A descriptor for a received frame |
| TX | Application → kernel | A descriptor for a frame ready to transmit |
| COMPLETION | Kernel → application | The address of a transmitted frame that can be reused |

In these runs, `process_packet()` returns false. The caller puts the frame back in its free pool and can later offer it on FILL. A working reply branch would submit the frame on TX and wait for COMPLETION before reusing it. The rings explain how the application avoids allocating a buffer for every packet. The veth experiment measures neither hardware zero-copy nor maximum throughput.

## Run and read the experiment

From `advanced03-AF_XDP`, build with `make`. In one shell, start the traffic. In a second shell, run each receiver separately, stopping the first before starting the second.

```bash
# Traffic shell
eval "$(../testenv/testenv.sh alias)"
t setup --name veth-adv03
t ping

# Receiver shell, first run
sudo ./af_xdp_user -d veth-adv03

# Receiver shell, second run
sudo ./af_xdp_user -d veth-adv03 --filename af_xdp_kern.o
```

The first invocation lets libxdp install its default redirect program. The second attaches the named object, inhibits automatic program loading with `XSK_LIBBPF_FLAGS__INHIBIT_PROG_LOAD`, and registers the socket in the custom map with `xsk_socket__update_xskmap()`. During either run, `sudo xdp-loader status` can distinguish `xsk_def_prog` from `xdp_sock_prog`.

| Recorded observation | Default program | Custom program |
|---|---:|---:|
| Selected cumulative RX samples | 2, 4, 6, 8 | 1, 2, 7, 9, 11 |
| Duration reported in lab notes | ≈8 s | ≈20 s |
| Mean RX rate over that duration | ≈1 packet/s | ≈0.55 packets/s |
| Final application TX | 0 | 0 |

The RX totals count frames delivered to userspace. A sample with one new frame in just over two seconds can display `0 pps` because the rate is rounded to a whole number. For a 56-byte ping payload, the expected Ethernet frame is 118 bytes. Eight such frames total 944 bytes and nine total 1,062 bytes, consistent with the displayed change from 0 to 1 decimal Kbyte.

## Coverage of the three AF_XDP exercises

| Tutorial exercise | Evidence and remaining work |
|---|---|
| 1 · Consume all packets | The default run shows RX rising at the offered ping rate and TX staying zero. With this handler the redirected requests have no responder. |
| 2 · Select every other packet | The supplied parity program was run and its RX rate fell as expected. The report lacks the sender-side `icmp_seq` transcript that would demonstrate alternating replies directly. A short ping capture alongside socket counters would close that gap. |
| 3 · Reply to IPv6 pings in userspace | In the checked-in source the reply branch is guarded by `if (false)`. Completing the exercise requires activating and testing the handler that validates the echo request, swaps MAC and IPv6 addresses, updates the ICMPv6 type and checksum, and submits the frame on TX. Record both successful pings and corresponding RX/TX increases with the default redirect program. |

**For the oral discussion.** Can a ping succeed while AF_XDP TX stays zero? Yes. When the custom XDP program passes a request, the Linux IPv6 stack can answer it. That reply never enters the application's TX ring.

[Original assignment](https://github.com/xdp-project/xdp-tutorial/tree/main/advanced03-AF_XDP) · [Local XDP selection logic](../Assignment3/xdp-tutorial/advanced03-AF_XDP/af_xdp_kern.c) · [Local receive and reply paths](../Assignment3/xdp-tutorial/advanced03-AF_XDP/af_xdp_user.c)
