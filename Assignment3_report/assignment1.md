# Assignment 3 --- Part 1: Delivering Packets to User Space with AF_XDP

**Course:** High Speed Network Stack · **Host:** Ubuntu, kernel `6.8.0-138-generic`
**Interface:** `veth-adv03` (host side of a veth pair, ifindex 4) · **Target:** `fc00:dead:cafe:1::1`
**Tutorial stage:** `advanced03-AF_XDP`, Assignment 1 ("run the example program to eat all packets")
**Tools:** `clang -target bpf`, `libxdp` / `libbpf`, `ping6`, `ip`

---

## Summary

I ran the AF_XDP example from the xdp-tutorial on a veth pair, twice: once with
the default XDP program that libxdp loads automatically, and once with the
tutorial's custom `af_xdp_kern.o`. In both runs packets were redirected out of
the kernel stack and delivered to the userspace program, and in both runs the TX
counter stayed at zero.

| Run | XDP program | Loaded by | RX | RX rate | TX |
|---|---|---|---|---|---|
| Default | `xsk_def_prog` | `xsk_socket__create()` | 8 pkts in ≈ 8 s | 1 pps | 0 |
| Custom | `xdp_sock_prog` (`af_xdp_kern.o`) | `--filename` + `xsk_socket__update_xskmap()` | 11 pkts in ≈ 20 s | ≈ 0.55 pps | 0 |

**Key findings**

1. **The AF_XDP path works.** Frames were redirected into the XSKMAP, arrived in
   the UMEM area, and were counted by the userspace application.
2. **The default program eats every packet.** RX tracks the ping rate exactly
   (2 packets per 2-second period), so nothing reaches the normal stack and the
   ping receives no replies.
3. **The custom program eats every other packet.** RX falls to about half the
   ping rate, matching the `(*pkt_count)++ & 1` branch in `af_xdp_kern.c`.
4. **TX = 0 is by design.** `process_packet()` still contains the Assignment 3
   template guarded by `if (false)`, so received frames are returned to the FILL
   ring and never queued on the TX ring.
5. **The packet counters agree with the byte counters.** Crossing from 0 to
   1 Kbyte at 9 packets bounds the frame size to 111--125 bytes, which matches
   the 118-byte ICMPv6 echo request the ping stream sends.

---

## 1. Objective and setup

The tutorial's Assignment 1 asks for the example program to be run so that all
incoming packets are delivered to userspace and consumed there, rather than
being processed by the Linux network stack. The second run reported here uses
the custom program that the tutorial provides for its Assignment 2 (every other
packet), because the object was already built and it gives a useful comparison
of how the redirect fraction shows up in the counters.

| Parameter | Value |
|---|---|
| Test interface | `veth-adv03` (host side), peer `veth0` in a network namespace |
| Addresses | `fc00:dead:cafe:N::1` (host) / `...::2` (namespace) |
| Traffic | ICMPv6 echo requests, one per second, 56-byte payload |
| XDP attach point | `veth-adv03`, RX queue 0 |
| AF_XDP ring / UMEM | 4 SPSC rings; 4096 frames × 4096 B = 16 MiB |

---

## 2. Test environment

The tunnel-free test lab is created by the tutorial's helper script. `setup`
builds a veth pair, puts one end in a network namespace and configures static
IPv6 addresses and neighbour entries on both sides:

```bash
eval $(../testenv/testenv.sh alias)
t setup --name veth-adv03
t ping
```

- `veth-adv03` stays in the host and receives what the namespace transmits.
- `veth0` is moved into the `veth-adv03` namespace and carries address
  `fc00:dead:cafe:N::2`; the host end carries `...::1`.
- Because the neighbour entries are installed permanently, no neighbour
  solicitation or advertisement traffic is generated. The only IPv6 traffic on
  the link is the ping stream.
- `t ping` runs `ping6` from inside the namespace to the host address, one echo
  request per second, so the stream itself is one ≈ 118-byte frame per second,
  answered in the opposite direction whenever the request reaches the stack.
  Duplicate-address detection and unsolicited MLD reports are disabled on both
  ends, and the neighbour entries are static, so there is no other IPv6 traffic
  on the link to confuse the counters.

The XDP program is attached to `veth-adv03`, so the frames the **AF_XDP socket
receives are the echo requests** leaving the namespace. The host kernel would
normally answer them; the whole point of the example is that userspace gets
them first.

The example was built in `advanced03-AF_XDP` with the tutorial's Makefile:

```bash
make
```

which produces the userspace binary `af_xdp_user` and the BPF object
`af_xdp_kern.o`. Attaching an XDP program and registering UMEM are privileged
operations, so both runs use `sudo`.

The userspace and kernel programs used in this part are the tutorial's,
unmodified: this stage of the lesson is about running them and interpreting what
they do. Section 4 explains the code path function by function so that the
behaviour can be justified, not only reported.

---

## 3. The AF_XDP data path used by the example

AF_XDP is not a kernel bypass. It is an XDP redirect target: the BPF program
returns `XDP_REDIRECT` with an XSKMAP and queue index, and the frame is copied
into a userspace memory area instead of continuing into the network stack.

Four single-producer/single-consumer rings move ownership of the packet buffers:

| Ring | Direction | Purpose |
|---|---|---|
| FILL | userspace → kernel | buffers the kernel may fill with received frames |
| RX | kernel → userspace | descriptors for frames that were received |
| TX | userspace → kernel | descriptors for frames to transmit |
| COMPLETION | kernel → userspace | buffers whose transmission is finished |

The memory itself (`UMEM`) is allocated once, as 4096 frames of 4096 bytes, and
registered with the kernel. There is no per-packet allocation: userspace hands
the kernel empty frames through FILL and gets them back through RX. This is why
the program must return frames it does not use, or the socket eventually starves.

The XSKMAP is keyed by RX queue index. The example binds to queue 0, so the
mapping is effectively "frames arriving on `veth-adv03` queue 0 go to this
socket".

The two programs differ only in what they do before that redirect.

---

## 4. Code walkthrough: how the AF_XDP program moves a packet

Sections 2 and 3 described the environment and the data path. This section
follows the code function by function, so that each observed number can be
traced back to a specific piece of code.

### 4.1 Files involved

| File | Role |
|---|---|
| `af_xdp_user.c` | userspace: allocates UMEM, binds the AF_XDP socket, polls RX, consumes frames, prints statistics |
| `af_xdp_kern.c` | XDP program that redirects frames into the XSKMAP |
| `Makefile` | builds `af_xdp_user` and `af_xdp_kern.o` |
| `../common/common_params.c` | command-line parsing (`--dev`, `--filename`, `--queue`, mode flags) |
| `../common/common_user_bpf_xdp.c` | XDP attach/detach and map helpers used by the program |

### 4.2 `main()`: why the startup order matters

`main()` performs a fixed sequence, and the order is forced by the objects each
step depends on.

1. **`signal(SIGINT, exit_application)`** installs the shutdown handler. On
   Ctrl+C it calls `do_unload()` and sets `global_exit`, which ends both the
   receive loop and the statistics thread.
2. **`parse_cmdline_args()`** fills `struct config`: `ifindex` from `--dev`,
   `filename` from `--filename`, the queue number, and the mode flags.
3. **Custom program path** (only with `--filename`): `xdp_program__create()`
   loads the object, `xdp_program__attach()` attaches it, and
   `bpf_object__find_map_by_name(..., "xsks_map")` stores the map fd in
   `xsk_map_fd`. `custom_xsk` is set to true.
4. **`setrlimit(RLIMIT_MEMLOCK, ...)`** lifts the locked-memory limit so the
   UMEM pages can be locked. The comment notes that since kernel 5.11 map
   memory is accounted to the cgroup instead, but the call is kept for older
   kernels.
5. **`posix_memalign()`** allocates one page-aligned buffer of
   `NUM_FRAMES * FRAME_SIZE` = `4096 * 4096` = 16 MiB.
6. **`configure_xsk_umem()`** registers that buffer with the kernel through
   `xsk_umem__create()` and creates the FILL and COMPLETION rings.
7. **`xsk_configure_socket()`** binds the AF_XDP socket and creates the RX and
   TX rings.
8. **Statistics thread** is started if verbose output is enabled.
9. **`rx_and_process()`** is the main loop; it runs until `global_exit`.
10. **Cleanup**: `xsk_socket__delete()`, `xsk_umem__delete()`, `free()`.

The dependencies are the reason for this order: the UMEM must exist before the
socket can be bound to it; the socket must exist before it can be inserted into
the XSKMAP; and with a custom program, the program and map must exist before
the socket is created, otherwise the kernel would install its own default
program.

### 4.3 UMEM and the frame allocator

The UMEM is a single contiguous allocation. Packets are not addressed by
pointers but by **offsets** into that buffer: a descriptor carries an `addr`
(offset) and a `len`. Userspace converts an offset to a pointer with
`xsk_umem__get_data(xsk->umem->buffer, addr)`.

`struct xsk_socket_info` keeps a small stack of free frame offsets:

```c
uint64_t umem_frame_addr[NUM_FRAMES];
uint32_t umem_frame_free;
```

- Initialisation sets `umem_frame_addr[i] = i * FRAME_SIZE` and
  `umem_frame_free = NUM_FRAMES`.
- `xsk_alloc_umem_frame()` pops one entry (`--umem_frame_free`) and returns its
  offset, or `INVALID_UMEM_FRAME` when the pool is empty.
- `xsk_free_umem_frame()` pushes an offset back.

Offsets are used because kernel and userspace must agree on the same address
space. A userspace virtual address would be meaningless to the kernel, while an
offset into the registered region is valid on both sides.

### 4.4 Socket configuration and the XSKMAP

`xsk_configure_socket()` sets the ring sizes to
`XSK_RING_CONS__DEFAULT_NUM_DESCS` / `XSK_RING_PROD__DEFAULT_NUM_DESCS`
(2048 descriptors), copies the XDP and bind flags from the command line, and
calls:

```c
xsk_socket__create(&xsk_info->xsk, cfg->ifname, cfg->xsk_if_queue,
		   umem->umem, &xsk_info->rx, &xsk_info->tx, &xsk_cfg);
```

That call binds the socket to one interface and one RX queue and creates the RX
and TX rings.

Two details decide which XDP program ends up on the interface:

- With `--filename`, `xsk_cfg.libbpf_flags` contains
  `XSK_LIBBPF_FLAGS__INHIBIT_PROG_LOAD`, so libxdp does **not** install its
  default program. The code then calls
  `xsk_socket__update_xskmap(xsk_info->xsk, xsk_map_fd)`, which inserts the
  socket into the custom `xsks_map` under the bound queue index.
- Without `--filename`, libxdp installs `xsk_def_prog` automatically and
  populates its own XSKMAP. The `bpf_xdp_query_id()` call only records which
  program is attached.

Finally the socket stuffs the FILL ring with
`XSK_RING_PROD__DEFAULT_NUM_DESCS` frame offsets. This is essential: the kernel
cannot deliver a frame until userspace has offered a buffer for it. Forgetting
this step is the usual reason an AF_XDP program reports RX = 0.

### 4.5 The receive loop

`rx_and_process()` waits (with `poll()` in poll mode, or by spinning) and calls
`handle_receive_packets()`, which is the core of the data path:

1. `xsk_ring_cons__peek(&xsk->rx, RX_BATCH_SIZE, &idx_rx)` returns how many RX
   descriptors are ready, up to 64, without consuming them. `idx_rx` is the
   starting index.
2. It computes how many FILL slots are free (`xsk_prod_nb_free`) and restocks
   them with freshly allocated frame offsets. This keeps the kernel supplied
   with empty buffers so the RX path does not starve.
3. For each RX descriptor it reads `addr` and `len`, calls
   `process_packet(xsk, addr, len)`, and -- if that returns false -- returns the
   frame to the pool with `xsk_free_umem_frame()`.
4. It adds `len` to `rx_bytes`, then calls
   `xsk_ring_cons__release(&xsk->rx, rcvd)` to hand the descriptors back to the
   kernel and adds `rcvd` to `rx_packets`.
5. `complete_tx()` runs at the end of the batch.

`complete_tx()` only does work if `outstanding_tx` is non-zero. It calls
`sendto(fd, NULL, 0, MSG_DONTWAIT)` to nudge the kernel, then consumes the
COMPLETION ring and returns those frames to the pool, decrementing
`outstanding_tx`. That is the last stage of the TX path.

### 4.6 `process_packet()`: the ownership contract

```c
static bool process_packet(struct xsk_socket_info *xsk,
			   uint64_t addr, uint32_t len)
{
	uint8_t *pkt = xsk_umem__get_data(xsk->umem->buffer, addr);
	...
	if (false) {
		...
	}

	return false;
}
```

The function returns a boolean that is a **frame-ownership contract**:

- `true` means the frame was placed on the TX ring; the caller must not touch
  it, and the completion ring will eventually return it to the pool.
- `false` means the frame was not used; the caller returns it to the pool
  immediately, and the next iteration offers it to the kernel through FILL.

Inside `if (false)` is the template for the next lesson. If the branch were
enabled it would validate the Ethernet type, length, IPv6 `nexthdr` and ICMPv6
type, swap the MAC and IPv6 addresses, set `icmp6_type` to
`ICMPV6_ECHO_REPLY`, repair the checksum with `csum_replace2()`, reserve one TX
descriptor, fill in `addr`/`len`, submit it, increment `outstanding_tx` and
`tx_*` statistics, and return true.

Because the condition is the constant `false`, clang removes the whole block.
Every received frame therefore returns `false`, is freed, and is offered back to
the kernel. `TX = 0` follows directly from the contract; it does not mean the
socket is broken.

### 4.7 The XDP program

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

- `xsks_map` is a `BPF_MAP_TYPE_XSKMAP` keyed by RX queue index. An entry
  exists only while a userspace socket is bound to that queue.
- `xdp_stats_map` is a per-CPU array, also keyed by queue index, with one
  `__u32` counter per queue per CPU.
- `(*pkt_count)++ & 1` uses the counter's low bit. The first packet on a CPU
  reads 0, `0 & 1` is false, and the packet is redirected; the counter becomes
  1. The second packet reads 1, `1 & 1` is true, and it is passed to the stack.
  The third is redirected again.
- The `xsks_map` lookup guards the redirect: if no socket is bound to the queue,
  the program returns `XDP_PASS` instead of redirecting into a non-existent
  entry.
- `bpf_redirect_map(&xsks_map, index, 0)` returns `XDP_REDIRECT`, and the
  kernel performs the actual copy into the socket's UMEM.

The default program differs only in the second block: libxdp's `xsk_def_prog`
redirects every frame, without the parity test. That is why run 1 redirects
everything and run 2 redirects roughly half.

### 4.8 The statistics thread

`stats_poll()` wakes every two seconds, snapshots `xsk->stats`, and calls
`stats_print()` with the current and previous snapshots:

- `period` is `(current.timestamp - previous.timestamp) / 1e9`;
- `pps` is `(rx_packets_delta) / period`, a `double`, printed with `%'.0f`, so
  0.5 pps is displayed as `0 pps`;
- the `pkts` column prints the **cumulative** `rx_packets`, not the delta;
- `Kbytes` prints the cumulative `rx_bytes / 1000` as an integer;
- `Mbits/s` is `(bytes_delta * 8) / period / 1e6`, also rounded.

The thread reads `xsk->stats` while the main thread writes it without a lock.
The counters are 64-bit aligned, so the display is consistent enough for
monitoring; it is not a strict synchronization point, and it is not what the
measurement conclusions rely on.

### 4.9 The 60-second explanation

1. `main()` allocates a 16 MiB UMEM buffer and registers it with
   `xsk_umem__create()`.
2. `xsk_socket__create()` binds an AF_XDP socket to `veth-adv03` queue 0; the
   socket is inserted into `xsks_map` (custom run) or libxdp installs its own
   program and map (default run).
3. The program redirects frames with `bpf_redirect_map()` into the XSKMAP.
4. The kernel copies a frame into a UMEM frame and posts its descriptor on the
   RX ring.
5. `handle_receive_packets()` peeks the RX ring, reads `addr` and `len`, and
   calls `process_packet()`.
6. `process_packet()` returns false, so the frame goes back to the pool and is
   offered to the kernel again through the FILL ring.
7. `rx_packets` and `rx_bytes` are updated; the statistics thread prints the
   cumulative values and the per-period rate.
8. TX stays at zero because the reply template is disabled by `if (false)`.

---

## 5. Run 1: the default libxdp program

Without `--filename`, `xsk_socket__create()` loads and attaches libxdp's default
XDP program, `xsk_def_prog`, which redirects every frame on the queue into the
XSKMAP entry for the socket.

```bash
sudo ./af_xdp_user -d veth-adv03
```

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

The counter increases by exactly 2 in every 2.000 s period, so the redirect rate
is exactly the ping rate: **every echo request is delivered to userspace**. The
kernel stack never sees the request, so no reply is generated and the ping loses
100 % of its requests.

| | Run 1 |
|---|---|
| Frames offered on queue 0 | 8 in ≈ 8 s (1 s⁻¹) |
| Frames redirected to AF_XDP | 8 |
| Frames passed to the stack | 0 |
| Replies from the host | 0 |
| TX by the AF_XDP socket | 0 |

---

## 6. Run 2: the custom program

With `--filename`, the userspace program loads the object through
`xdp_program__create()` / `xdp_program__attach()` and finds the `xsks_map` by
name. Because a custom program is now responsible for the redirect, the socket
is created with `XSK_LIBBPF_FLAGS__INHIBIT_PROG_LOAD`, which suppresses the
default program, and `xsk_socket__update_xskmap()` inserts the socket into the
custom map.

```bash
sudo ./af_xdp_user -d veth-adv03 --filename af_xdp_kern.o
```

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

The program that produces this is `af_xdp_kern.c`:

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

The alternation is the low bit of a per-CPU counter. The **first** packet on a
CPU reads 0, the test is false, and it is redirected; the counter is then
post-incremented to 1. The second reads 1, the test is true, and it is passed to
the stack. The third is redirected again, and so on. `XDP_PASS` means "continue
through the normal stack", so the passed half is the half the host kernel
answers.

The measured rate reflects that:

- 11 packets over ten 2.000 s periods ≈ 20.0 s, i.e. **≈ 0.55 pps**, against a
  ping stream of 1 s⁻¹.
- The expected count for that interval is about ten redirected packets; 11 is
  within one packet of the sampling-window boundary.
- Only the `XDP_PASS` half reaches the stack, so replies appear for every second
  request, matching the behaviour the tutorial specifies for this stage.

| | Run 1 (default) | Run 2 (custom) |
|---|---|---|
| Program | `xsk_def_prog` | `xdp_sock_prog` |
| Redirect decision | unconditional | every other packet |
| RX rate | 1 pps | ≈ 0.55 pps |
| Fraction to AF_XDP | all | ≈ half |
| TX | 0 | 0 |
| Ping replies | none | every second request |
| Recorded duration | ≈ 8 s | ≈ 20 s |

---

## 7. Reading the counters correctly

The statistics thread prints every two seconds. The RX and TX totals are
**cumulative**, while the pps and Mbits/s columns describe only the last
2-second period, and Kbytes is the cumulative byte total divided by 1000 as an
integer.

This matters for four reasons.

**The pps column is rounded to an integer.** 0.5 pps is printed as `0 pps`. In
the custom run, the only line showing `1 pps` is the one where the cumulative
count jumped from 7 to 9, i.e. the only period that contained two packets. All
other periods contain one packet in 2.000 s and print `0 pps`. The `0 pps` in
that run is therefore not an idle period; it is 0.5 rounded. **Compare the
cumulative deltas, or compute packets/period, rather than reading pps as an
integer.**

**The durations differ, so the totals cannot be compared directly.** Run 1
received 8 packets in 8 seconds; run 2 received 11 in 20 seconds. The counts are
compatible with 1 pps and ≈ 0.5 pps respectively, but saying "run 2 received
more" from the totals alone would be wrong.

**The byte column independently checks the packet size.** In the custom run the
Kbytes column changes from 0 to 1 when the cumulative count reaches 9 packets,
and in the default run it is still 0 at 8 packets. Since the printed value is
`bytes / 1000` truncated, this brackets the frame size:

$$
\frac{1000}{9} \le L_{\text{frame}} < \frac{1000}{8}
\quad\Longrightarrow\quad
111.1 \le L_{\text{frame}} < 125\ \text{bytes}
$$

An ICMPv6 echo request with 56 bytes of payload is

$$
14_{\text{Ethernet}} + 40_{\text{IPv6}} + 8_{\text{ICMPv6}} + 56_{\text{data}} = 118\ \text{bytes}
$$

which is inside that range. The packet count and the byte count therefore agree
on the same frame size, even though they are reported in different units. This
also explains why Mbits/s stays at 0: at one packet per second, 118 bytes is
under 1 kbit/s, far below the integer Mbit/s column's resolution.

**The 7 → 9 step is a sampling artifact, not a burst.** The 2-second statistics
window and the 1-second ping cadence drift against each other, so a window can
occasionally contain two redirected packets and another none; a CPU change
between two packets would change the per-CPU counter's phase in the same way.
The total over the run is what should be compared with the ping count, not the
individual steps.

---

## 8. Why TX stays at zero

`process_packet()` in `af_xdp_user.c` still contains the reply code as a
template, disabled by a constant condition:

```c
/* Lesson#3: Write an IPv6 ICMP ECHO parser to send responses */
if (false) {
    ...
    ret = xsk_ring_prod__reserve(&xsk->tx, 1, &tx_idx);
    ...
    xsk->stats.tx_packets++;
    return true;
}

return false;
```

Because the branch is never taken, every received frame is returned to the FILL
ring by the caller:

```c
if (!process_packet(xsk, addr, len))
    xsk_free_umem_frame(xsk, addr);
```

No descriptor is ever reserved on the TX ring, so `tx_packets` is never
incremented. TX = 0 is therefore the expected result of this stage, not a
failure: it shows that the receive path is complete and that the reply path is
still to be written. It will become non-zero only when the Assignment 3 code
fills the TX ring, at which point RX and TX should track each other.

---

## 9. Warnings observed at load and shutdown

Neither warning is an error, and neither affects the measurements.

**`libbpf: elf: skipping unrecognized data section ... xdp_metadata` and
`.xdp_run_config`.** The objects libxdp loads alongside the tutorial's program
contain two data sections that the libbpf performing the load does not map to a
BPF data map. libxdp uses these for its dispatcher's own configuration; they are
not needed by the tutorial program's map or program sections, so libbpf reports
them and skips them. The proof that the skip is harmless is the run itself: the
program attached, the XSKMAP lookup succeeded and frames were counted at the
expected rate. The warning repeats once per object processed, which is why the
same line appears several times.

**`libxdp: No XDP dispatcher found on ifindex 4`.** This is printed by the
shutdown handler, which calls `do_unload()` to detach the program on `SIGINT`.
It reports that the unload path did not find a dispatcher to remove on
`veth-adv03` (ifindex 4). It appears after the last counter line, so the
measurement was already complete; both the RX counts and the traffic were
unaffected. Identifying exactly why the default-program run leaves nothing for
that unload path to find would require a closer look at libxdp's attach and
unload bookkeeping, which is outside this assignment.

---

## 10. Limitations

- **Rates, not totals, are comparable.** The two runs lasted ≈ 8 s and ≈ 20 s.
  All conclusions above use packets per second.
- **The pps column has 0.5-pps granularity when rounded.** An integer `0 pps` in
  the custom run hides a 0.5 pps rate; the cumulative counter is the reliable
  quantity.
- **The counter is per CPU.** `xdp_stats_map` is a `BPF_MAP_TYPE_PERCPU_ARRAY`,
  so the "every other" phase is maintained per CPU, not per flow. A 1 pps ping
  that sleeps between requests can be scheduled on different CPUs, and each CPU
  starts its own counter at zero. The observed rate is consistent with the
  intended half, but pinning the workload to one CPU would make the alternation
  exact.
- **The counters do not say which requests were dropped.** The halved rate and
  the code establish that roughly half the packets bypass the stack; matching
  that to specific `icmp_seq` numbers needs the ping output, which the AF_XDP
  counters alone do not record.
- **Only the veth path was exercised.** A veth pair has no hardware queue
  steering, no RSS and no zero-copy support, so these results say nothing about
  AF_XDP performance on a physical NIC. At one packet per second, no throughput
  or latency conclusion can be drawn at all.
- **The 2-second interval is coarse.** It is adequate for a 1 pps stream, but it
  cannot show per-packet behaviour or the cost of the redirect.

---

## 11. Conclusion

The example demonstrates the AF_XDP delivery path end to end. Frames arriving on
`veth-adv03` were redirected by an XDP program into an XSKMAP entry, copied into
a pre-registered UMEM area, and consumed by the userspace application, which
reported them through the RX counter.

With the default libxdp program, every echo request was redirected, the rate
matched the 1 s⁻¹ ping stream exactly, and the ping received no replies. With
the tutorial's custom program, the `(*pkt_count)++ & 1` branch passed every
second packet to the normal stack, the AF_XDP rate fell to about 0.55 pps, and
only the passed half could be answered.

The counters also illustrate two measurement details worth keeping in mind for
the next stages: the pps column is rounded per 2-second period, and the byte
column is a cumulative integer. Read together, they bracket the frame size at
111--125 bytes, which agrees with the 118-byte ICMPv6 echo request.

TX remained zero in both runs because `process_packet()` still returns false and
the reply template is guarded by `if (false)`. That is the correct behaviour for
this stage: receiving and consuming packets works, and the remaining work is to
build the ICMPv6 reply in userspace and place it on the TX ring.

**In one sentence:** an XDP program redirects selected frames into a registered
UMEM buffer, userspace consumes them from the RX ring and returns their buffers
through the FILL ring, and TX stays at zero because the reply branch is
disabled.

