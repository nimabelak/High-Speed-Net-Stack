# Assignment 3 · Redirecting a frame from right to left

**Packet03, exercise 2.** In two five-request runs, the left namespace received every request and generated every reply. The right sender received zero replies. A capture on the left establishes forward delivery and also reveals one incomplete part of the Ethernet rewrite.

## One ping, two different paths

```mermaid
sequenceDiagram
    participant R as Right namespace
    participant HR as Host right
    participant HL as Host left
    participant L as Left namespace
    R->>HR: IPv6 echo request
    HR->>HL: XDP redirect to left egress
    HL->>L: Request delivered to left veth0
    L->>HL: Echo reply to the host gateway MAC
    Note over HL,HR: No reverse XDP rule. Host IPv6 forwarding disabled in this lab.
    Note over R: Ping times out
```

Both namespaces call their inner interface `veth0`. The host calls the outer ends `right` and `left`. In this run the right inner IP was `fc00:dead:cafe:2::2` and the left inner IP was `fc00:dead:cafe:1::2`. On ingress at `right`, `xdp_redirect_func` checks the Ethernet header, overwrites the destination MAC, and returns the result of `bpf_redirect(4, 0)`. Here 4 is the host's **left outer ifindex**. The frame crosses that veth pair into the left namespace with its original IP endpoints.

### Ethernet header audit

| MAC field on the request received at left | Required by the assignment | Recorded by tcpdump |
|---|---|---|
| Destination | Left inner · `62:94:0b:f2:1d:c1` | `62:94:0b:f2:1d:c1` ✓ |
| Source | Left outer · `f2:1b:2c:59:a2:49` | Right inner · `e6:55:81:cb:1c:17` |

**Remaining requirement.** The checked-in function writes only `eth->h_dest`. The capture confirms that the left inner interface accepted this frame. To meet the tutorial's complete egress header specification, also write the current left outer MAC to `eth->h_source`, rebuild, and capture the request again with Ethernet headers visible. Correcting that field still leaves the separate return-path exercise.

## Reproduce the observation

From `packet03-redirecting`, initialize the shell alias with `eval "$(../testenv/testenv.sh alias)"` and create environments with `t setup -n left` and `t setup -n right`. Before building, check the actual addresses and update any compiled-in values to match this instance.

```bash
ip link show left
t exec -n left -- ip link show veth0
make
t exec -n left -- ./xdp-loader load --prog-name xdp_pass_func veth0 xdp_prog_kern.o
t load -n right -- --prog-name xdp_redirect_func xdp_prog_kern.o
sudo ./xdp-loader status right
```

The recorded clean attachment showed one `xdp_redirect_func` under the dispatcher. Checking the chain matters when repeating the lab because a second load can add another component. Take an initial `t stats -n right` reading, then capture on the left while sending five pings from the right in a separate terminal.

```bash
t exec -n left -- tcpdump -l -n -e -i veth0 icmp6
# In another terminal with the alias initialized
t exec -n right -- ping -6 -c 5 fc00:dead:cafe:1::2
t stats -n right
```

## Recorded results

| Run | Requests at left | Replies leaving left | Replies at right sender | Right REDIRECT total |
|---|---:|---:|---:|---:|
| Baseline | — | — | — | 0 |
| First five pings | 5 | 5 | 0 | 5 |
| Next five pings | 5 | 5 | 0 | 10 |

The first captured request (ID 15660, sequence 1) arrived at 20:09:39.081899. The corresponding reply left at 20:09:39.081929, addressed to the left outer MAC. The action counter records the decision on right ingress, the capture verifies delivery on left ingress, and ping measures the full round trip. Together they explain how a successful forward redirect can coexist with 100% ping loss.

**For the oral discussion.** Which result would disappear if the forward path failed? The left-side capture would lose the request/reply pair. A right-side timeout alone cannot distinguish that failure from a missing return path.

[Original assignment](https://github.com/xdp-project/xdp-tutorial/tree/main/packet03-redirecting#assignment-2-redirect-packets-between-two-interfaces) · [Local redirect implementation](../Assignment3/xdp-tutorial/packet03-redirecting/xdp_prog_kern.c)
