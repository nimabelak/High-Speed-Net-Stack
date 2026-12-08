# Assignment 3 · Redirecting a frame from right to left

**Packet03, exercise 2.** The program on the host's `right` interface rewrites the destination Ethernet address and redirects the frame out of the host's `left` interface. In the recorded forward-path run, the left namespace received every request and generated a reply, but the right sender received none, because the host does not forward the replies back. The right action map recorded one `XDP_REDIRECT` per request.

## One ping, two different paths

```mermaid
sequenceDiagram
    participant R as Right namespace (6::2)
    participant HR as Host right (ifindex 9)
    participant HL as Host left (ifindex 8)
    participant L as Left namespace (5::2)
    R->>HR: IPv6 echo request, dst=Y2 src=Y1
    HR->>HL: rewrite dst=X2, bpf_redirect(8, 0)
    HL->>L: request delivered to left veth0
    L->>HL: echo reply to the host left MAC
    Note over HL,HR: No reverse XDP rule. IPv6 forwarding is disabled.
    Note over R: Ping times out
```

Both namespaces call their inner interface `veth0`. The host calls the outer ends `right` and `left`. In the lab used for this recording the right inner address was `fc00:dead:cafe:6::2` and the left inner address was `fc00:dead:cafe:5::2`. On ingress at `right`, `xdp_redirect_func` checks the Ethernet header, rewrites the destination MAC, and returns the result of `bpf_redirect(8, 0)`. Here 8 is the host's **left outer ifindex**. The frame crosses that veth pair into the left namespace with its original IP endpoints unchanged.

## Why the destination MAC changes

`bpf_redirect` changes the device the frame leaves through; it does not rewrite the Ethernet header. The frame arrives at `right` with the right inner MAC as source and the right outer MAC as destination. After the redirect it leaves through the **left** outer device toward the left inner `veth0`, so its destination must be the left inner MAC. Otherwise the left inner would see a frame addressed to someone else.

| Value | Meaning | How to read it |
|---|---|---|
| Destination (`X2`) | MAC of left inner `veth0` | `t exec -n left -- cat /sys/class/net/veth0/address` |
| Egress device | ifindex of host `left` | `cat /sys/class/net/left/ifindex` |

The reference solution patches only these two values; it does not rewrite `eth->h_source`. The README's diagram also names `X1` (the left outer MAC) as the source, but the supplied solution leaves the original right inner MAC in that field. On a veth pair the frame is delivered regardless, because the peer does not filter source MACs; rewriting the source would be a stricter variant, not part of the expected patch. The IP header is deliberately untouched, because this exercise forwards the packet rather than terminating it.

## Fresh start

Use this when `left` and `right` already exist or are in an unknown state. It removes the old programs and namespaces, then creates clean ones. All commands are on the host.

```bash
cd Assignment3/xdp-tutorial/packet03-redirecting
eval "$(../testenv/testenv.sh alias)"

for side in left right; do
    # Remove XDP programs from the host and inner interfaces.
    t unload -n "$side" -- --all 2>/dev/null || true
    t exec -n "$side" -- ./xdp-loader unload veth0 --all 2>/dev/null || true

    # Destroy the environment and its pinned maps.
    t teardown -n "$side" 2>/dev/null || true
    sudo rm -rf "/sys/fs/bpf/$side"
done

# Create clean environments.
t setup -n left
t setup -n right
```

`ip netns list` should show `left` and `right`. If you ran this block, skip step 1 below.

## Exact procedure

All terminals are **host** terminals. `t exec` enters the namespace for one command, so you do not need to run `t enter` first. Each terminal needs the alias: from `packet03-redirecting`, run `eval "$(../testenv/testenv.sh alias)"` once per terminal.

| Terminal | Role |
|---|---|
| T1 | Create the lab, read the values, build, attach, read the counters |
| T2 | Capture on the left while the ping runs |
| T3 | Send the pings from the right |

### 1. T1 — create the two environments

```bash
cd Assignment3/xdp-tutorial/packet03-redirecting
eval "$(../testenv/testenv.sh alias)"
t setup -n left  2>/dev/null || true
t setup -n right 2>/dev/null || true
```

The setup prints the inner address of each environment. In the lab used for this recording they were `fc00:dead:cafe:5::2` for `left` and `fc00:dead:cafe:6::2` for `right`; read them again if you created the environments fresh.

### 2. T1 — read the two values that go into the program

```bash
ip link show left                    # ifindex of the host interface
cat /sys/class/net/left/ifindex      # 8 in the lab used for this recording
t exec -n left -- ip link show veth0 # inner MAC (X2)
```

In the lab used for this recording:

| Value | Recorded |
|---|---|
| Left outer ifindex | `8` |
| Left inner MAC (`X2`) | `5e:42:3c:78:0e:a5` |

The left outer MAC (`f2:1b:2c:59:a2:49`) is useful when reading the capture, but the reference solution does not put it into the frame. The values are instance-specific: re-read them after every new `t setup`, because the ifindex and the MACs change when environments are created or destroyed.

### 3. T1 — patch `xdp_redirect_func`

The two values go into the top of the function, and one `memcpy` is required:

```c
unsigned char dst[ETH_ALEN] = { 0x5e, 0x42, 0x3c, 0x78, 0x0e, 0xa5 }; /* X2 */
unsigned int ifindex = 8;

/* ... parse the Ethernet header ... */

memcpy(eth->h_dest, dst, ETH_ALEN);
action = bpf_redirect(ifindex, 0);
```

This matches the shape of the supplied solution in `packet-solutions/xdp_prog_kern_03.c`, which has placeholders only for `dst` and `ifindex`.

### 4. T1 — build and attach

```bash
make

# Dummy program on the left inner veth0: the receiving veth peer must have XDP.
t exec -n left -- ./xdp-loader unload veth0 --all 2>/dev/null || true
t exec -n left -- ./xdp-loader load --prog-name xdp_pass_func veth0 xdp_prog_kern.o

# Remove any previous component before loading the corrected program.
t unload -n right -- --all 2>/dev/null || true
t load -n right -- --prog-name xdp_redirect_func xdp_prog_kern.o

sudo ./xdp-loader status right
```

`xdp-loader status right` must show exactly one `xdp_redirect_func` under the dispatcher. `sudo ./xdp-loader status left` shows no program on the **host** `left`, which is expected: the pass program is attached inside the namespace to `veth0`, not to the host interface.

### 5. T2 — capture on the left

```bash
t exec -n left -- tcpdump -l -n -e -i veth0 icmp6
```

Leave it running while T3 sends the pings.

### 6. T3 — send five pings from the right

```bash
t exec -n right -- ping -6 -c 5 fc00:dead:cafe:5::2
```

The ping target is the **left inner address** read in step 2. In the lab used for this recording it was `fc00:dead:cafe:5::2`. Pinging an old address such as `fc00:dead:cafe:1::2` reaches no current environment, so no frame arrives at the `right` XDP hook and `XDP_REDIRECT` stays at zero. Stop T2 with `Ctrl-C` after the five requests.

### 7. T1 — read the counters

```bash
t stats -n right
```

Stop it with `Ctrl-C` after the first sample. The `XDP_REDIRECT` row must increase by the number of requests. `XDP_PASS`, `XDP_DROP`, `XDP_TX` and `XDP_ABORTED` should stay at zero.

## Expected observations

| Observation | Expected |
|---|---|
| Capture at left | request `6::2 → 5::2`, then reply `5::2 → 6::2` |
| Request Ethernet at left | destination `5e:42:3c:78:0e:a5` (`X2`); source remains the right inner MAC, as the solution does not rewrite it |
| Right sender | `100% packet loss` |
| Right action map | `XDP_REDIRECT` increases by 5 per five pings; other actions 0 |

The 100 % loss is the correct result for this exercise. The request is delivered to the left namespace, and the left namespace does generate a reply, but that reply enters the host at `left` with no XDP program to redirect it and with IPv6 forwarding disabled. It is therefore not delivered back to `right`. Assignment 3 adds the reverse direction.

## Common failure modes

Two mistakes produce exactly the symptoms seen in the first attempt.

- **Pinging the wrong inner address.** The right namespace must ping the **left** inner address, `fc00:dead:cafe:5::2` in the lab used for this recording. Pinging an old address such as `fc00:dead:cafe:1::2` sends nothing to the current `right` interface, so `XDP_REDIRECT` stays at 0 even though the program is loaded.
- **Keeping stale compiled-in values.** The ifindex and destination MAC are tied to one `t setup`. In the first attempt the program still contained `ifindex = 4` and the MAC `62:94:0b:f2:1d:c1` from an older lab. At that moment ifindex 4 belonged to `veth-adv03`, not `left`, so the redirect would have gone to the wrong device even with the correct ping target. The lab used for this recording had ifindex `8`; re-read the two values before every run.

One thing that looks wrong but is not: the source MAC. The reference solution rewrites only the destination, so the capture still shows the right inner MAC as the source. The left veth accepts the frame anyway; the source rewrite mentioned in the README's diagram is not part of the supplied solution.

## Recorded results

The counts below were recorded with the reference patch (destination and ifindex only) on an earlier setup whose inner addresses were `3::2` and `4::2`. The counts do not depend on the prefix. The capture from that run also showed the source still carrying the right inner MAC, which is the expected behaviour of the supplied solution.

| Run | Requests at left | Replies leaving left | Replies at right sender | Right REDIRECT total |
|---|---:|---:|---:|---:|
| Baseline | — | — | — | 0 |
| First five pings | 5 | 5 | 0 | 5 |
| Next five pings | 5 | 5 | 0 | 10 |

The action counter records the decision on right ingress, the capture verifies delivery on left ingress, and ping measures the full round trip. Together they explain how a successful forward redirect can coexist with 100 % ping loss.

**For the oral discussion.** Which result would disappear if the forward path failed? The left-side capture would lose the request/reply pair. A right-side timeout alone cannot distinguish that failure from a missing return path.

[Original assignment](https://github.com/xdp-project/xdp-tutorial/tree/main/packet03-redirecting#assignment-2-redirect-packets-between-two-interfaces) · [Local redirect implementation](../Assignment3/xdp-tutorial/packet03-redirecting/xdp_prog_kern.c)
