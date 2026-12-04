# Assignment 3 --- Part 2: Packet03, Assignment 3 --- Bidirectional Router with `bpf_redirect_map`

**Lesson:** `packet03-redirecting`, Assignment 3 · **Redirect:** bidirectional, `left` ↔ `right`
**Targets:** `fc00:dead:cafe:1::2` (left inner) and `fc00:dead:cafe:2::2` (right inner)
**Tools:** `clang -target bpf`, `libxdp` (`xdp-loader`), `xdp_prog_user`, `xdp_stats`, `ping`

---

## Summary

This assignment removes the hard-coded MAC address and ifindex of Assignment 2
and makes the redirect bidirectional. The kernel program looks up the source MAC
in the `redirect_params` hash map, writes the mapped destination MAC into the
frame, and calls `bpf_redirect_map(&tx_port, 0, 0)`. The userspace helper
`xdp_prog_user` fills both maps for one interface, and `t redirect right left`
runs it in both directions.

The result is a working two-way router between the two inner interfaces: pings
from the left inner to the right inner and from the right inner to the left
inner both complete with 0 % loss. Pings aimed at the outer interfaces still
fail, which is the limitation the assignment documents: every frame from a
known inner MAC is redirected, including traffic that should have gone to the
host stack.

| Test | Sent | Received | Loss | Meaning |
|---|---:|---:|---:|---|
| left inner → right inner | 5 | 5 | 0 % | bidirectional redirect works |
| right inner → left inner | 5 | 5 | 0 % | bidirectional redirect works |
| left inner → right outer | 3 | 0 | 100 % | expected limitation |
| right inner → left outer | 3 | 0 | 100 % | expected limitation |

| Interface | `XDP_PASS` | `XDP_REDIRECT` after inner pings | `XDP_REDIRECT` after outer pings |
|---|---:|---:|---:|
| `right` | 2 | 10 | 13 |
| `left` | 2 | 10 | 13 |

**Key findings**

1. **Bidirectional forwarding works.** Both inner-to-inner pings returned five
   replies out of five requests. Assignment 2 could only forward the request
   direction; Assignment 3 forwards both.
2. **The maps replaced the hard-coded values.** `tx_port` holds the target
   ifindex and `redirect_params` holds the source-to-destination MAC mapping.
   Nothing about the environment is compiled into the program.
3. **The userspace helper is the real work.** The kernel program is short; the
   assignment is about opening the pinned maps and populating them from the
   live interface addresses.
4. **The outer-interface pings fail as documented.** The source MAC is in
   `redirect_params`, so the request is redirected to the other inner interface
   instead of being delivered to the host stack.
5. **Both statistics counters agree.** With the lab recreated so that both
   `xdp_stats_map`s start empty, the two inner pings left exactly 10
   `XDP_REDIRECT` on each side; the three outer pings then brought both to 13.
   `XDP_PASS` stayed at 2 per side, so the inner traffic is forwarded by XDP
   rather than passed to the kernel.

---

## 1. Objective and relation to previous assignments

The three `packet03` assignments build on each other:

| Assignment | Mechanism | Configuration | Result |
|---|---|---|---|
| 1 | `XDP_TX` echo server | compiled into the program | replies leave the same interface |
| 2 | `bpf_redirect(ifindex, 0)` | hard-coded destination MAC and ifindex | one-way redirect; reply dropped |
| 3 | `bpf_redirect_map(&tx_port, 0, 0)` | maps filled by `xdp_prog_user` | bidirectional forwarding |

Assignment 2 proved that an XDP program can move a frame from `right` to `left`.
It also exposed the cost of hard-coding: the MAC and ifindex belong to one
`t setup`, so recreating the lab requires editing the source and rebuilding.
The reply direction was never handled, so the ping still failed.

Assignment 3 fixes both problems:

- The target ifindex is no longer a constant. It is the value at key `0` of the
  `tx_port` device map.
- The destination MAC is no longer a constant. It is the value stored under the
  sender's source MAC in `redirect_params`.
- A userspace program fills both maps after the BPF program is loaded, using the
  real addresses of the live interfaces.
- `t redirect right left` runs the helper twice, so each outer interface knows
  how to send traffic back to the other inner interface.

The kernel program is now identical on `left` and `right`; only the contents of
the maps differ. That is the point of the assignment: move the environment
knowledge out of the program and into data.

---

## 2. Topology and addresses

The two environments were recreated for this run: the previous `left` and
`right` were torn down, their pinned map directories were deleted, and `t setup`
created fresh ones. The outer MACs came back identical to the earlier run, but
the inner `veth0` MACs and the host ifindexes are new. The addressing is:

| End | Where | Device | IPv6 | MAC |
|---|---|---|---|---|
| `left` outer | host | `left` (ifindex 6) | `fc00:dead:cafe:1::1/64` | `f2:1b:2c:59:a2:49` |
| `left` inner | netns `left` | `veth0` | `fc00:dead:cafe:1::2/64` | `2a:e6:a0:59:e5:fc` |
| `right` outer | host | `right` (ifindex 7) | `fc00:dead:cafe:2::1/64` | `72:11:3f:a3:00:b2` |
| `right` inner | netns `right` | `veth0` | `fc00:dead:cafe:2::2/64` | `5a:da:2a:6f:f0:f2` |

The numbering is the one `t setup` assigned: `left` is environment 1, `right` is
environment 2. The inner interface is always `::2`, the outer interface is
`::1`. The link-local addresses are the EUI-64 forms of the outer MAC
addresses.

The frame path for a ping from the left inner to the right inner is:

```text
left inner ──▶ left outer ──▶ XDP on left ──▶ bpf_redirect_map ──▶ right outer ──▶ right inner
                                                                                       │
right inner ◀── right outer ◀── XDP on right ◀── bpf_redirect_map ◀── left outer ◀─────┘
```

The request is redirected by the `left` program; the reply is redirected by the
`right` program. Both directions use the same kernel code and the same map
layout, with the contents swapped.

---

## 3. The kernel program

The Assignment 3 function is in `packet03-redirecting/xdp_prog_kern.c`:

```c
/* Assignment 3: nothing to do here, patch the xdp_prog_user.c program */
SEC("xdp")
int xdp_redirect_map_func(struct xdp_md *ctx)
{
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct hdr_cursor nh;
	struct ethhdr *eth;
	int eth_type;
	int action = XDP_PASS;
	unsigned char *dst;

	/* These keep track of the next header type and iterator pointer */
	nh.pos = data;

	/* Parse Ethernet and IP/IPv6 headers */
	eth_type = parse_ethhdr(&nh, data_end, &eth);
	if (eth_type == -1)
		goto out;

	/* Do we know where to redirect this packet? */
	dst = bpf_map_lookup_elem(&redirect_params, eth->h_source);
	if (!dst)
		goto out;

	/* Set a proper destination address */
	memcpy(eth->h_dest, dst, ETH_ALEN);
	action = bpf_redirect_map(&tx_port, 0, 0);

out:
	return xdp_stats_record_action(ctx, action);
}
```

### 3.1 The two maps

```c
struct {
	__uint(type, BPF_MAP_TYPE_DEVMAP);
	__type(key, int);
	__type(value, int);
	__uint(max_entries, 256);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} tx_port SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key,  unsigned char[ETH_ALEN]);
	__type(value, unsigned char[ETH_ALEN]);
	__uint(max_entries, 1);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} redirect_params SEC(".maps");
```

`tx_port` is a device map. Key `0` is a virtual port; the value is the ifindex
of the real device that `bpf_redirect_map` should transmit through. The
assignment uses one virtual port per interface, so `max_entries` is larger than
needed but harmless.

`redirect_params` is a hash map from a source MAC to a destination MAC. For the
two-interface lab, one entry per interface is enough, hence `max_entries = 1`.
The key is the MAC of the inner interface that sends traffic; the value is the
MAC of the inner interface that should receive it.

Both maps are pinned by name. `t load` passes `--pin-path /sys/fs/bpf/<env>`, so
the maps appear as:

```text
/sys/fs/bpf/left/tx_port
/sys/fs/bpf/left/redirect_params
/sys/fs/bpf/right/tx_port
/sys/fs/bpf/right/redirect_params
```

That is how `xdp_prog_user` finds them later.

### 3.2 Line by line

**`parse_ethhdr` (line 207).** The parser validates the Ethernet header and sets
`eth` to its start. The return value is checked against `-1`; the program does
not care whether the payload is IPv4 or IPv6 because the redirect is purely L2.

**`bpf_map_lookup_elem(&redirect_params, eth->h_source)` (line 212).** The key
is the six-byte source MAC of the arriving frame. If the MAC is not in the map,
the helper returns `NULL` and the program jumps to `out` with
`action = XDP_PASS`. That is the correct behaviour for an unknown sender: leave
the frame to the normal stack.

**`memcpy(eth->h_dest, dst, ETH_ALEN)` (line 217).** `dst` points to the value
stored in the map, which is the destination MAC. The program overwrites the six
destination bytes and leaves the source MAC unchanged. The same reasoning as in
Assignment 2 applies: the receiving inner interface only needs its own MAC in
`h_dest`, and the reply is routed through its gateway.

**`bpf_redirect_map(&tx_port, 0, 0)` (line 218).** The helper looks up key `0` in
the device map and returns `XDP_REDIRECT` with that ifindex as the target. The
third argument is the flags field; `0` means normal egress. If the key were
missing, the helper would return its fallback action, but `t redirect` always
fills key `0`.

**`xdp_stats_record_action` (line 221).** The action is recorded in the per-CPU
statistics map before it is returned. This is why `xdp_stats` can show
`XDP_REDIRECT` counts per interface.

### 3.3 Why `bpf_redirect_map` instead of `bpf_redirect`

`bpf_redirect(ifindex, 0)` takes the target as an immediate value. Changing the
target means changing the program and rebuilding it.

`bpf_redirect_map(map, key, flags)` takes the target from a map. The program
does not know or care which interface it is; userspace writes the ifindex into
the map at runtime. The same object can be loaded on `left` and `right`, and the
same source file can be used for a different lab without recompilation.

The map lookup has a small cost compared with the immediate form, but it buys
the configurability that the assignment is about.

---

## 4. The userspace helper

The helper is `packet03-redirecting/xdp_prog_user.c`. It is the part the
assignment asks the student to write.

### 4.1 Parsing the MAC address

```c
static int parse_u8(char *str, unsigned char *x)
{
	unsigned long z;

	z = strtoul(str, 0, 16);
	if (z > 0xff)
		return -1;

	if (x)
		*x = z;

	return 0;
}

static int parse_mac(char *str, unsigned char mac[ETH_ALEN])
{
	if (parse_u8(str, &mac[0]) < 0)
		return -1;
	if (parse_u8(str + 3, &mac[1]) < 0)
		return -1;
	if (parse_u8(str + 6, &mac[2]) < 0)
		return -1;
	if (parse_u8(str + 9, &mac[3]) < 0)
		return -1;
	if (parse_u8(str + 12, &mac[4]) < 0)
		return -1;
	if (parse_u8(str + 15, &mac[5]) < 0)
		return -1;

	return 0;
}
```

`parse_u8` reads one hexadecimal byte. `parse_mac` calls it at offsets 0, 3, 6,
9, 12 and 15, which are the positions of the six octets in a
`xx:xx:xx:xx:xx:xx` string. The separators are skipped because only the
two-digit fields are parsed.

The first build of the helper failed because `parse_u8` was missing: the
compiler emitted an implicit-declaration warning and the linker reported
`undefined reference to parse_u8`. Adding the function from
`packet-solutions/xdp_prog_user.c` fixed the build. The rest of the file already
matched the solution.

### 4.2 Writing one map entry

```c
static int write_iface_params(int map_fd, unsigned char *src, unsigned char *dest)
{
	if (bpf_map_update_elem(map_fd, src, dest, 0) < 0) {
		fprintf(stderr,
			"WARN: Failed to update bpf map file: err(%d):%s\n",
			errno, strerror(errno));
		return -1;
	}

	printf("forward: %02x:%02x:%02x:%02x:%02x:%02x -> %02x:%02x:%02x:%02x:%02x:%02x\n",
			src[0], src[1], src[2], src[3], src[4], src[5],
			dest[0], dest[1], dest[2], dest[3], dest[4], dest[5]
	      );

	return 0;
}
```

`bpf_map_update_elem(map_fd, src, dest, 0)` inserts one entry into
`redirect_params`: the key is the six-byte `src` array, the value is the
six-byte `dest` array. The `0` is `BPF_ANY`, so an existing entry is replaced.

### 4.3 Filling both maps

The excerpt below starts after the option parsing and the two `parse_mac()`
calls, which only validate `--src-mac` and `--dest-mac`:

```c
/* Assignment 3: open the tx_port map corresponding to the cfg.ifname interface */
	map_fd = open_bpf_map_file(pin_dir, "tx_port", NULL);
	if (map_fd < 0) {
		return EXIT_FAIL_BPF;
	}

	printf("map dir: %s\n", pin_dir);

	if (redirect_map) {
		/* setup a virtual port for the static redirect */
		i = 0;
		bpf_map_update_elem(map_fd, &i, &cfg.redirect_ifindex, 0);
		printf("redirect from ifnum=%d to ifnum=%d\n", cfg.ifindex, cfg.redirect_ifindex);

		/* Assignment 3: open the redirect_params map corresponding to the cfg.ifname interface */
		map_fd = open_bpf_map_file(pin_dir, "redirect_params", NULL);
		if (map_fd < 0) {
			return EXIT_FAIL_BPF;
		}

		/* Setup the mapping containing MAC addresses */
		if (write_iface_params(map_fd, src, dest) < 0) {
			fprintf(stderr, "can't write iface params\n");
			return 1;
		}
	}
```

`pin_dir` is built with `snprintf` as `/sys/fs/bpf/<ifname>`, so the helper looks
at the maps belonging to the interface named by `--dev`. `tx_port[0]` is set to
the ifindex given by `--redirect-dev`. `redirect_params[src_mac]` is set to
`dest_mac`.

The helper does not know about namespaces. `t redirect` obtains the inner MACs
with `ip netns exec <env> cat /sys/class/net/veth0/address` and passes them as
`--src-mac` and `--dest-mac`.

### 4.4 What `t redirect right left` does

The testenv function is:

```bash
populate_redirect_map()
{
    local src="$1"
    local dest="$2"
    local src_mac=$(ip netns exec $src cat /sys/class/net/veth0/address)
    local dest_mac=$(ip netns exec $dest cat /sys/class/net/veth0/address)

    # set bidirectional forwarding
    ./xdp_prog_user -d $src  -r $dest --src-mac $src_mac  --dest-mac $dest_mac
    ./xdp_prog_user -d $dest -r $src  --src-mac $dest_mac --dest-mac $src_mac
}
```

So `t redirect right left` is equivalent to:

```bash
./xdp_prog_user -d right -r left  --src-mac 5a:da:2a:6f:f0:f2 --dest-mac 2a:e6:a0:59:e5:fc
./xdp_prog_user -d left  -r right --src-mac 2a:e6:a0:59:e5:fc --dest-mac 5a:da:2a:6f:f0:f2
```

The first call configures the maps under `/sys/fs/bpf/right`; the second
configures the maps under `/sys/fs/bpf/left`. Together they make the redirect
bidirectional.

---

## 5. Build, load, and configure

The environments from the previous run were destroyed first, so that the new
statistics could not inherit anything from Assignment 2. The pinned maps are the
important part: `t unload` detaches the programs but leaves the map pins in
bpffs, so a later load would find and reuse them, counters included. Deleting
the two pin directories forces the next load to create brand-new maps.

```bash
cd /home/neemow/Desktop/HIGH_SPEED_NET_STACK/Assignment3/xdp-tutorial/packet03-redirecting
eval $(../testenv/testenv.sh alias)

# 1. Detach the running programs and destroy the old environments.
t unload -n left  -- --all || true
t unload -n right -- --all || true
t teardown -n left
t teardown -n right

# 2. Delete the pinned maps that the teardown leaves behind.
sudo rm -rf /sys/fs/bpf/left /sys/fs/bpf/right

# 3. Create fresh environments.
t setup -n left
t setup -n right
t status -n left
t status -n right

# 4. Build and load.
make

# Load the Assignment 3 program on both outer interfaces
t load -n left  -- --prog-name xdp_redirect_map_func xdp_prog_kern.o
t load -n right -- --prog-name xdp_redirect_map_func xdp_prog_kern.o

# Load the dummy pass program on both inner interfaces
t exec -n left  -- ./xdp-loader load --prog-name xdp_pass_func veth0 xdp_prog_kern.o
t exec -n right -- ./xdp-loader load --prog-name xdp_pass_func veth0 xdp_prog_kern.o

# 5. Populate the maps in both directions
t redirect right left
```

`t teardown` prints `rmdir: failed to remove '/sys/fs/bpf/left': Directory not
empty` (and the same for `right`). That is expected: the namespaces and veth
pairs are already deleted, and the message only means the pinned maps are still
in the directory, which is exactly what step 2 removes. The `|| true` on the
unload commands covers an interface that was already clean.

The status after loading:

```text
Interface        Prio  Program name      Mode     ID   Tag               Chain actions
--------------------------------------------------------------------------------------
left                   xdp_dispatcher    native   238  63e8febd672ce2c6
 =>              50     xdp_redirect_map_func          247  e538e888afb066e4  XDP_PASS

Interface        Prio  Program name      Mode     ID   Tag               Chain actions
--------------------------------------------------------------------------------------
right                  xdp_dispatcher    native   258  63e8febd672ce2c6
 =>              50     xdp_redirect_map_func          267  e538e888afb066e4  XDP_PASS
```

Both outer interfaces run the same user program, with the same tag
`e538e888afb066e4`. The dispatcher tag is also identical, because it is the same
libxdp dispatcher object. The difference between the two interfaces is entirely
in the map contents.

Both inner `veth0` interfaces accepted the dummy `xdp_pass_func` as well. Their
ids are not needed for the analysis; that the dummy programs are present is
confirmed by the pings, which would fail without them.

The dummy program is necessary because veth only delivers `XDP_REDIRECT` frames
to the peer when the peer also has an XDP program attached. It returns
`XDP_PASS`, so it does not interfere with the forwarded frames.

The map configuration printed by `t redirect right left` was:

```text
map dir: /sys/fs/bpf/right
redirect from ifnum=7 to ifnum=6
forward: 5a:da:2a:6f:f0:f2 -> 2a:e6:a0:59:e5:fc
map dir: /sys/fs/bpf/left
redirect from ifnum=6 to ifnum=7
forward: 2a:e6:a0:59:e5:fc -> 5a:da:2a:6f:f0:f2
```

`ifnum=7` is the host ifindex of `right`, `ifnum=6` is the host ifindex of
`left`. The MAC addresses are the inner `veth0` addresses read from the two
namespaces. The two lines are the two directions of the router.

---

## 6. Results

### 6.1 Inner-to-inner pings

From the left namespace:

```text
PING fc00:dead:cafe:2::2(fc00:dead:cafe:2::2) 56 data bytes
64 bytes from fc00:dead:cafe:2::2: icmp_seq=1 ttl=64 time=0.080 ms
64 bytes from fc00:dead:cafe:2::2: icmp_seq=2 ttl=64 time=0.128 ms
64 bytes from fc00:dead:cafe:2::2: icmp_seq=3 ttl=64 time=0.141 ms
64 bytes from fc00:dead:cafe:2::2: icmp_seq=4 ttl=64 time=0.140 ms
64 bytes from fc00:dead:cafe:2::2: icmp_seq=5 ttl=64 time=0.130 ms

--- fc00:dead:cafe:2::2 ping statistics ---
5 packets transmitted, 5 received, 0% packet loss, time 4104ms
rtt min/avg/max/mdev = 0.080/0.123/0.141/0.022 ms
```

From the right namespace:

```text
PING fc00:dead:cafe:1::2(fc00:dead:cafe:1::2) 56 data bytes
64 bytes from fc00:dead:cafe:1::2: icmp_seq=1 ttl=64 time=0.097 ms
64 bytes from fc00:dead:cafe:1::2: icmp_seq=2 ttl=64 time=0.154 ms
64 bytes from fc00:dead:cafe:1::2: icmp_seq=3 ttl=64 time=0.089 ms
64 bytes from fc00:dead:cafe:1::2: icmp_seq=4 ttl=64 time=0.136 ms
64 bytes from fc00:dead:cafe:1::2: icmp_seq=5 ttl=64 time=0.099 ms

--- fc00:dead:cafe:1::2 ping statistics ---
5 packets transmitted, 5 received, 0% packet loss, time 4109ms
rtt min/avg/max/mdev = 0.089/0.115/0.154/0.025 ms
```

Both directions are complete. The RTTs are around 0.1 ms, which is the cost of
the veth round trip plus the two XDP redirects; they are not a throughput
measurement.

### 6.2 Outer-interface pings

From the left namespace, pinging the right outer:

```text
PING fc00:dead:cafe:2::1(fc00:dead:cafe:2::1) 56 data bytes

--- fc00:dead:cafe:2::1 ping statistics ---
3 packets transmitted, 0 received, 100% packet loss, time 2059ms
```

From the right namespace, pinging the left outer:

```text
PING fc00:dead:cafe:1::1(fc00:dead:cafe:1::1) 56 data bytes

--- fc00:dead:cafe:1::1 ping statistics ---
3 packets transmitted, 0 received, 100% packet loss, time 2074ms
```

These failures are expected and are discussed in Section 7.

### 6.3 Statistics

The counters were read three times: before any traffic, after the two inner
pings, and after the two outer pings. Both maps are new, so the baseline is
zero.

Baseline, before any ping:

```text
# right (map id 107)
XDP_PASS               2 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:0.250152
XDP_REDIRECT           0 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:0.250155

# left (map id 96)
XDP_PASS               2 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:0.250259
XDP_REDIRECT           0 pkts (         0 pps)           0 Kbytes (     0 Mbits/s) period:0.250260
```

After the two inner-to-inner pings (one in each direction):

```text
# right
XDP_REDIRECT          10 pkts (         0 pps)           1 Kbytes (     0 Mbits/s) period:0.250206

# left
XDP_REDIRECT          10 pkts (         0 pps)           1 Kbytes (     0 Mbits/s) period:0.250189
```

After the two outer-interface pings (three requests in each direction):

```text
# right
XDP_REDIRECT          13 pkts (         0 pps)           1 Kbytes (     0 Mbits/s) period:0.250239

# left
XDP_REDIRECT          13 pkts (         0 pps)           1 Kbytes (     0 Mbits/s) period:0.250352
```

| Interface | Map id | Before pings | After inner pings | After outer pings |
|---|---:|---:|---:|---:|
| `right` | 107 | 0 | 10 | 13 |
| `left` | 96 | 0 | 10 | 13 |

`XDP_PASS` stayed at 2 on each side throughout, and `XDP_ABORTED`, `XDP_DROP`
and `XDP_TX` stayed at 0.

The map ids confirm that the maps are fresh. The `left` load ran first, so its
map is 96; the `right` load created 107. In the earlier run, before the lab was
recreated, the ids were 55 for `left` and 36 for `right` --- the `right` map was
older because it had survived from Assignment 2, and its counter started at 10
instead of 0. Deleting the pin directories removed that history.

The counts themselves are exactly what the traffic predicts:

- **10 per side after the inner pings.** Each side sees five echo requests and
  five echo replies, because the request leg is redirected by the sender's
  program and the reply leg by the receiver's program.
- **13 per side after the outer pings.** Each side sends three more requests
  that are redirected to the wrong inner interface; that adds three to each
  counter.
- **The byte column agrees.** A 118-byte frame gives $10 \times 118 = 1180$ B,
  printed as `1 Kbytes`, and $13 \times 118 = 1534$ B, still `1 Kbytes`.
- **`0 pps` is not a contradiction.** The pps column describes the last sampling
  interval; the pings were already finished when the later samples were taken.
  The packet and byte columns are cumulative.

---

## 7. Why the outer pings fail

The XDP program does not distinguish "traffic for the other inner interface"
from "traffic for the host". It only checks whether the source MAC is in
`redirect_params`. Both inner MACs are in the maps, so every frame they send is
redirected:

1. The left inner sends an echo request to `fc00:dead:cafe:2::1` (the right
   outer). Its source MAC is `2a:e6:a0:59:e5:fc`, which is in the `left` map.
2. The `left` program rewrites the destination MAC to the right inner's MAC and
   redirects the frame out `right`.
3. The frame arrives at the right inner, but its IP destination is the right
   outer's address, not the right inner's. The right inner's stack drops it.
4. No reply is generated, so the ping reports 100 % loss.

The same happens in the other direction: the right inner's request to the left
outer is redirected to the left inner, which drops it because the IP destination
is the left outer's.

This is exactly the limitation described in the assignment text: the design
forwards based on the source MAC, not on the destination address, so it cannot
tell the difference between inner-to-inner traffic and inner-to-outer traffic.
A real router needs a routing table and a longest-prefix match, which is the
subject of the next assignment.

---

## 8. Notes and limitations

- **Two interfaces only.** The `redirect_params` map has one entry per
  interface, and `tx_port` has one virtual port per interface. Adding a third
  interface would require more entries and a way to choose between them.
- **Source-MAC based, not destination-based.** The program forwards every frame
  from a known inner MAC to the other inner interface. It does not inspect the
  destination IP, so outer-interface traffic is misdirected.
- **No L3 routing.** The program does not decrement the TTL or hop limit and
  does not update the IPv4 header checksum. It is an L2 redirect, not a router.
- **The counters are cumulative while the map exists.** Pinned maps survive an
  unload, so a reload can reuse them and inherit earlier traffic; that is why the
  lab was recreated and the pin directories were deleted before this run. Compare
  the delta before and after a test, not the absolute value.
- **`XDP_PASS` is not zero.** The two passed packets on each side are background
  frames whose source MAC is not in `redirect_params`; they are not the inner
  pings. Every echo request and reply has a known source MAC, so all of those
  are redirected.
- **The inner dummy program is required.** Without `xdp_pass_func` on the peer
  `veth0`, the redirected frame is not delivered. The dummy program returns
  `XDP_PASS`, so it does not change the forwarding decision.
- **The veth path is not a hardware path.** There is no RSS, no hardware queue
  and no zero-copy. The RTTs say nothing about the cost of the XDP program on a
  physical NIC.
- **The map lookup is per packet.** Every frame does a hash lookup in
  `redirect_params` and a device-map lookup in `tx_port`. That is the price of
  configurability compared with Assignment 2's immediate values.

---

## 9. Conclusion

Assignment 3 turns the one-way, hard-coded redirect of Assignment 2 into a
bidirectional, map-driven router. The kernel program is now generic: it looks
up the source MAC in `redirect_params`, writes the mapped destination MAC, and
calls `bpf_redirect_map` on `tx_port`. The userspace helper `xdp_prog_user`
fills both maps for one interface, and `t redirect right left` runs it twice to
configure both directions.

The measurements confirm the result. Pings between the two inner interfaces
succeed in both directions with 0 % loss, while pings to the outer interfaces
fail with 100 % loss because their source MACs are also in the redirect maps.
With freshly created maps, both counters start at zero, reach 10 after the two
inner pings, and reach 13 after the three outer pings on each side; `XDP_PASS`
stays at 2 and all other actions stay at 0.

The main lesson is that the environment-specific knowledge has moved out of the
program and into data. The same BPF object runs on both interfaces, and the
userspace helper is what makes it a router. The remaining limitation --- no
destination-based forwarding and no scalability beyond two interfaces --- is
what the next assignment addresses with a proper forwarding mechanism.

**In one sentence:** the kernel looks up the sender's MAC in a pinned hash map,
rewrites the destination MAC, and redirects through a pinned device map, so the
same program forwards traffic in both directions while userspace supplies the
environment-specific addresses at runtime.
