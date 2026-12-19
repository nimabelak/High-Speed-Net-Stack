# Assignment 3 · Monitoring per-source TCP SYN rates with XDP

**Lab question.** Count TCP SYN packets per source address in XDP and report any source whose rate exceeds a configurable threshold. The XDP program parses Ethernet/VLAN, IPv4/IPv6 and TCP headers, keeps a per-CPU per-source counter in `syn_count_map`, and always returns `XDP_PASS`; the userspace monitor `syn_monitor` samples that map once per interval, computes per-source deltas and SYN/s rates, and flags sources above the threshold. The build, CLI validation, packet generator and userspace rate logic were verified locally; the privileged `testenv` experiments below still need to be run on the host and their output recorded, so the sample output is illustrative rather than a recorded run.

| Part | Where it runs | What it does | Result |
|---|---|---|---|
| Kernel (`xdp_syn_monitor`) | `syn-rate`/`syn6` host-side veth ingress | Parse Ethernet/VLAN + IPv4/IPv6 + TCP; accept only `SYN=1, ACK=0`; update per-source counter | Always `XDP_PASS`; kernel never drops or redirects |
| Map (`syn_count_map`) | Kernel, shared with userspace | `BPF_MAP_TYPE_PERCPU_HASH`, key = family + source address, value = `syn_packets` | 65,536 max sources; one 8-byte counter per CPU per source |
| Userspace (`syn_monitor`) | Host, privileged | Load/attach XDP, validate map, sample every interval, sum per-CPU values, subtract previous snapshot, compute SYN/s | Prints `SUSPICIOUS` sources above threshold, plus `ok` sources with `-v` |
| Generator (`syn_traffic.py`) | Namespace `veth0` egress | Build raw IPv4 or IPv6 TCP SYNs with chosen (spoofable) source address | Frames arrive on the host-side interface and are counted by XDP |

**Key implementation points**

1. **XDP does only the cheap per-packet work.** It checks the headers, filters out everything except connection-opening SYNs, and increments the current CPU's counter for that source address. Rate calculation, sorting and threshold decisions are left to userspace.
2. **Per-CPU storage avoids cross-CPU atomics.** Each CPU increments its own `struct syn_count` slot. The XDP fast path has no `__sync_fetch_and_add()` on the counter; userspace sums all CPU slots when it samples.
3. **A new source is created with `BPF_NOEXIST` and zero, then re-looked up.** If two CPUs race to create the same source, the winner inserts the entry and the loser re-looks it up and increments its own CPU's slot. If the map is full, the new source is simply not counted.
4. **Userspace reports deltas, not totals.** A baseline snapshot is taken before the first report. Every interval takes a new snapshot, computes `current - previous` per source, divides by the measured elapsed time, and sorts the active sources by rate.
5. **The threshold is strict.** A source is `SUSPICIOUS` only when its rate is strictly greater than `--threshold` (default `100` SYN/s); a rate equal to the threshold is `ok`. The experiment uses `-t 10` so a ~50 SYN/s stream is clearly flagged.
6. **Packets are observed, not blocked.** Every path through `xdp_syn_monitor` returns `XDP_PASS`; the Linux stack still receives the SYNs and can respond normally.

## How a SYN reaches the map and the report

A packet from the namespace leaves `veth0`, crosses the veth pair, and enters the host-side interface (`syn-rate` or `syn6`) where the XDP program is attached. The program examines the frame before the Linux network stack does.

```mermaid
flowchart TD
    G["syn_traffic.py sends raw SYN from namespace veth0"] --> H["Frame enters host interface syn-rate or syn6"]
    H --> X["xdp_syn_monitor on ingress"]
    X --> E{"Ethernet + up to two VLAN tags parsed?"}
    E -->|No| PASS["XDP_PASS to Linux stack"]
    E -->|EtherType is IPv4 or IPv6| IP{"IPv4/IPv6 header and TCP header in bounds?"}
    IP -->|No, or not TCP| PASS
    IP -->|Yes, TCP| F{"SYN=1 and ACK=0?"}
    F -->|No, SYN-ACK or other flags| PASS
    F -->|Yes| K["Build syn_key: family + source address"]
    K --> L{"Lookup syn_count_map"}
    L -->|Hit| INC["Increment this CPU's syn_packets counter"]
    L -->|Miss| U["bpf_map_update_elem with zero, BPF_NOEXIST"]
    U --> RL["Look up entry again"]
    RL --> INC
    INC --> PASS
    L -.-> MAP[("syn_count_map PERCPU_HASH")]
    U -.-> MAP
    MAP -.-> MON["syn_monitor samples every interval"]
    MON --> SUM["Sum all CPU slots for each source"]
    SUM --> DELTA["delta = current - previous snapshot"]
    DELTA --> RATE["rate = delta / measured elapsed time"]
    RATE --> OUT["Sort by rate and print SUSPICIOUS / ok"]
```

The parser is the tutorial's bounds-checked cursor from `../common/parsing_helpers.h`. `parse_ethhdr()` consumes Ethernet and up to two VLAN tags (`802.1Q` or `802.1ad`). The next EtherType selects IPv4 or IPv6, `parse_iphdr()` respects the IPv4 header length (options included), `parse_ip6hdr()` reads the base IPv6 header, and `parse_tcphdr()` validates the TCP data offset. Anything else, a truncated header, a non-TCP packet, a SYN-ACK (`ACK=1`), or any other TCP flag combination returns `XDP_PASS` without touching the map.

The key is defined in `common_kern_user.h`:

```c
struct syn_key {
    __u8 family;     /* SYN_FAMILY_IPV4 (4) or SYN_FAMILY_IPV6 (6) */
    __u8 pad[3];
    __u8 addr[16];   /* IPv4 uses addr[0..3]; IPv6 uses all 16 bytes */
};

struct syn_count {
    __u64 syn_packets;
};
```

The key is zero-initialized, so an IPv4 key stores the four address bytes in `addr[0..3]` and leaves the rest zero; the separate `family` byte keeps IPv4 and IPv6 entries distinct. The map is:

| Property | Value |
|---|---|
| BPF map type | `BPF_MAP_TYPE_PERCPU_HASH` |
| Name | `syn_count_map` |
| Key | `struct syn_key` (20 bytes on x86-64: 1 family + 3 pad + 16 address) |
| Value | `struct syn_count` (8 bytes per CPU per entry) |
| Maximum entries | `SYN_MAP_MAX_ENTRIES` = 65,536 distinct source addresses |
| Ownership | Loaded with the XDP object; not pinned under `/sys/fs/bpf` |

`syn_monitor` checks the live map metadata (`type`, key size, value size and max entries) against the expected structure before sampling, so a wrong or stale object file fails early with `map metadata mismatch`.

### Why a new entry is zeroed before incrementing

On a hash-map miss, the program calls `bpf_map_update_elem(&syn_count_map, &key, &zero, BPF_NOEXIST)`. For a per-CPU map, the kernel initializes every CPU's value from the supplied zero value. It then looks the key up again and increments `cnt->syn_packets`. If another CPU inserted the same key concurrently, `BPF_NOEXIST` leaves that entry alone; the losing CPU's second lookup finds the entry and increments only its own per-CPU slot. This avoids a lost update without using an atomic read-modify-write across CPUs.

### How `syn_monitor` turns counters into rates

1. **Arguments and attach.** `-d <ifname>` is required. The monitor resolves the interface, loads `xdp_prog_kern.o` with section `xdp_syn_monitor`, attaches it to the interface (auto mode unless `-S`, `-N` or `-A` is given), finds `syn_count_map`, and validates its metadata.
2. **Baseline snapshot.** It iterates every map key with `bpf_map_get_next_key`, calls `bpf_map_lookup_elem` into a per-CPU buffer of `nr_cpus * 8` bytes, sums the CPU slots, and stores the sorted `(key, cumulative packets)` set. Nothing from the baseline is reported, so traffic counted before the monitor started does not appear as a first-interval spike.
3. **Sampling loop.** It sleeps until an absolute monotonic deadline so intervals do not drift by the time spent printing. At each deadline it captures a new snapshot, sums per-CPU values, and computes the actual elapsed time between snapshots.
4. **Delta and rate.** For each current key, a binary search finds its previous cumulative count. If the entry disappeared or its counter went backwards (for example after a reload), the current value is treated as the delta. Zero deltas are omitted from the per-window active list. The rate is `delta / elapsed`.
5. **Classification and output.** `suspicious` counts sources with `rate > threshold`. Rows are sorted by descending rate, with the address as a deterministic tie-breaker. With `-v`, both `SUSPICIOUS` and `ok` rows are printed; without `-v`, only `SUSPICIOUS` rows are printed. The per-interval summary is always printed unless `-q` is set.
6. **Signals and detach.** `Ctrl-C` sets a stop flag, breaks out of the sleep loop, prints `Stopping monitor...` unless quiet, frees the snapshots, and detaches and closes the XDP program. `-U <id>` and `--unload-all` call the shared `do_unload()` path instead of starting the sampler.

## Files and build

| File | Role |
|---|---|
| `xdp_prog_kern.c` | XDP program `xdp_syn_monitor` and `syn_count_map` |
| `common_kern_user.h` | Shared key/value structs and constants |
| `syn_monitor.c` | Loader, map validation, snapshot sampler, rate calculator and reporter |
| `syn_traffic.py` | Raw IPv4/IPv6 TCP SYN generator with spoofable source address |
| `Makefile` | Tutorial common build rules for `syn_monitor` and `xdp_prog_kern.o` |
| `README.md` | This report and experiment guide |

Build from `Assignment3/xdp-tutorial/syn-rate-monitor`:

```bash
cd /home/neemow/Desktop/HIGH_SPEED_NET_STACK/Assignment3/xdp-tutorial/syn-rate-monitor
make
```

`make` uses `../common/common.mk` and the libbpf/libxdp libraries under `../lib/install`. It produces:

- `syn_monitor` — the privileged userspace loader/sampler;
- `xdp_prog_kern.o` — the clang-compiled BPF ELF object.

`make clean` removes both. The monitor needs root (or equivalent BPF and network administration privileges) to load and attach the XDP program. `syn_traffic.py` uses raw sockets and therefore needs `CAP_NET_RAW`; in the `testenv` procedure it runs inside the namespace through `t exec`, which carries the `t` alias's `sudo`.

### Command-line options

```bash
sudo ./syn_monitor -d <ifname> [options]
```

| Option | Meaning | Default |
|---|---|---|
| `-d, --dev <ifname>` | Interface to attach to and monitor (required) | none |
| `-i, --interval <seconds>` | Sampling window and reporting interval; must be `> 0` | `1.0` |
| `-t, --threshold <SYN/s>` | Flag a source when its rate is strictly `>` this value | `100` |
| `-v, --verbose` | Also print sources below the threshold as `ok` | off |
| `-q, --quiet` | Suppress banner, baseline line and per-interval summary; source rows still print | off |
| `-f, --filename <file>` | BPF ELF object | `xdp_prog_kern.o` |
| `-p, --progname <name>` | Program section name | `xdp_syn_monitor` |
| `-S, --skb-mode` | Attach in generic/SKB XDP mode | auto |
| `-N, --native-mode` | Attach in native driver mode | auto |
| `-A, --auto-mode` | Let libxdp choose the attach mode | on |
| `-U, --unload <id>` | Unload one XDP program ID from the interface | off |
| `--unload-all` | Unload all XDP programs from the interface | off |
| `-h, --help` | Print usage and exit | — |

`--unload-all` removes **all** XDP programs on the named interface, not only this monitor's program. It is the simplest recovery when a previous monitor was killed without detaching; use `-U <id>` when other programs on the interface must be preserved.

## Fresh start

Run this on the host before the experiments. It removes any stale XDP programs from `syn-rate` and `syn6`, tears down any old environments, and creates clean ones. Build first if `./syn_monitor` does not exist yet. All commands are from `syn-rate-monitor`.

```bash
cd /home/neemow/Desktop/HIGH_SPEED_NET_STACK/Assignment3/xdp-tutorial/syn-rate-monitor
eval "$(../testenv/testenv.sh alias)"

# 1. Remove old XDP programs and environments.
for env in syn-rate syn6; do
    sudo ./syn_monitor -d "$env" --unload-all 2>/dev/null || true
    t teardown -n "$env" 2>/dev/null || true
done

# 2. Create clean environments.
#    syn-rate is dual-stack and used for the IPv4 experiment.
#    syn6 is IPv6-only and used for the dedicated IPv6 experiment.
t setup -n syn-rate --legacy-ip
t setup -n syn6
```

`ip netns list` should now show `syn-rate` and `syn6` (plus any other lab environments). Do not run the fresh-start block while a monitor is still running in another terminal; stop monitors with `Ctrl-C` first, then reset.

### Read the live addresses after setup

The test lab keeps a global counter in `/tmp/xdp-tutorial-testlab/highest_num`, so every `t setup` can assign a different subnet number. Read the values printed by the commands; do not reuse old ones.

```bash
t status -n syn-rate
t status -n syn6

# Host-side addresses and interface state.
ip -br addr show syn-rate
ip -br addr show syn6

# Namespace-side addresses.
t exec -n syn-rate -- ip -br addr show veth0
t exec -n syn6     -- ip -br addr show veth0
```

The `t status` output has a `Prefix:  fc00:dead:cafe:<N>::/64` line and, for `syn-rate`, a `Legacy prefix:  10.11.<N>.0/24` line. For subnet number *N*, the host owns `10.11.<N>.1` and `fc00:dead:cafe:<N>::1`; the namespace's `veth0` owns `10.11.<N>.2` and `fc00:dead:cafe:<N>::2`. The code examples below use the example values `10.11.6` for `syn-rate` and `fc00:dead:cafe:8` for `syn6`. **Replace those prefixes with the ones printed on your host.** If your values differ, substitute them in every traffic command and expect them in the monitor output.

| Endpoint | Device | IPv4 | IPv6 |
|---|---|---|---|
| `syn-rate` host side | `syn-rate` (XDP attach point) | `10.11.<N>.1` | `fc00:dead:cafe:<N>::1` |
| `syn-rate` namespace side | `veth0` inside `syn-rate` | `10.11.<N>.2` | `fc00:dead:cafe:<N>::2` |
| `syn6` host side | `syn6` (XDP attach point) | none | `fc00:dead:cafe:<M>::1` |
| `syn6` namespace side | `veth0` inside `syn6` | none | `fc00:dead:cafe:<M>::2` |

Traffic sent from a namespace leaves its `veth0` and arrives on the matching host interface, so the monitor attaches to `syn-rate` or `syn6`, while `syn_traffic.py` runs inside the namespace with `t exec -n ...`.

## Terminal roles

All terminals are **host** terminals. `t exec` enters a namespace for one command, so `t enter` is not needed. Open each terminal in `Assignment3/xdp-tutorial/syn-rate-monitor` and load the alias once; shell aliases do not cross terminals.

```bash
cd /home/neemow/Desktop/HIGH_SPEED_NET_STACK/Assignment3/xdp-tutorial/syn-rate-monitor
eval "$(../testenv/testenv.sh alias)"
```

| Terminal | Role |
|---|---|
| T1 | Build, verify setup, read live addresses, start and stop `syn_monitor` |
| T2 | Send the spoofed high-rate IPv4 SYN stream (and later the IPv6 stream) |
| T3 | Send the low-rate IPv4 SYN stream to show an `ok` source |

Because every terminal starts in `syn-rate-monitor`, `t exec -n ... -- ./syn_traffic.py ...` resolves the generator from that directory. If you run from `../testenv` instead, use `../syn-rate-monitor/syn_traffic.py`.

## T1 — build, read live addresses, and start the IPv4 monitor

### 1. Build

```bash
cd /home/neemow/Desktop/HIGH_SPEED_NET_STACK/Assignment3/xdp-tutorial/syn-rate-monitor
eval "$(../testenv/testenv.sh alias)"
make
```

If you did not run the fresh-start block, create the environments now:

```bash
t setup -n syn-rate --legacy-ip 2>/dev/null || true
t setup -n syn6 2>/dev/null || true
```

### 2. Read the addresses

```bash
t status -n syn-rate
ip -br addr show syn-rate
t exec -n syn-rate -- ip -br addr show veth0
```

Write down the `10.11.<N>.` and `fc00:dead:cafe:<N>::` values from your terminal. The examples below use `10.11.6` and `fc00:dead:cafe:8`.

### 3. Start the IPv4 monitor

```bash
sudo ./syn_monitor -d syn-rate -i 1 -t 10 -v
```

`-d syn-rate` attaches the XDP program to the host-side interface and samples its `syn_count_map`. `-i 1` samples once per second, `-t 10` flags any source above 10 SYN/s, and `-v` prints both `SUSPICIOUS` and `ok` source rows. Leave this terminal running; the expected startup lines look like:

```text
Attached XDP program 'xdp_syn_monitor' to syn-rate (ifindex <N>)
Map 'syn_count_map': max_entries=65536, per-CPU counters, CPUs=<C>
Monitoring TCP SYN (SYN=1, ACK=0): interval=1.000s, threshold>10.00 SYN/s
Baseline captured (0 tracked sources). Starting monitor...
```

The ifindex and CPU count depend on the host. The baseline count is typically `0` on the quiet test link; if some SYNs arrived before the monitor attached, those entries appear in the baseline and are excluded from the first delta.

## T2 — send the high-rate IPv4 SYN stream

Wait until T1 prints `Baseline captured ... Starting monitor...`, then run this in T2:

```bash
t exec -n syn-rate -- ./syn_traffic.py \
  --src 10.11.6.50 --dst 10.11.6.1 \
  -p 80 -c 100 -i 0.02
```

Replace `10.11.6.50`'s prefix and `10.11.6.1` with your live `syn-rate` addresses. The generator sends 100 TCP SYN packets from the spoofed source `10.11.6.X.50` to the host destination on port 80, one every 0.02 s (about 50 SYN/s, lasting about 2 s). It prints:

```text
sent 100 TCP SYN(s) src=10.11.6.50 dst=10.11.6.1 dport=80 interval=0.020000s (~50.0 pps)
```

The source address does not need to be configured inside the namespace: `syn_traffic.py` builds the complete IP and TCP headers and sends them through a raw socket (`IP_HDRINCL` for IPv4). The destination is the host-side address, so the frames enter `syn-rate` and reach the XDP hook before the host stack processes them.

## T3 — send the low-rate IPv4 SYN stream

After T2 finishes (or in a separate window while T1 is still running), send four SYNs at about 4 SYN/s from a second spoofed source:

```bash
t exec -n syn-rate -- ./syn_traffic.py \
  --src 10.11.6.51 --dst 10.11.6.1 \
  -p 80 -c 4 -i 0.25
```

It prints:

```text
sent 4 TCP SYN(s) src=10.11.6.51 dst=10.11.6.1 dport=80 interval=0.250000s (~4.0 pps)
```

Four packets spread over 0.75 s produce roughly 4 SYN/s in the reporting window, below the `-t 10` threshold. With `-v` the monitor prints an `ok` row for this source; without `-v` the source is omitted and only the summary counts it under `active`.

### Expected monitor output (illustrative)

The block below shows the expected shape and values; it is **not a recorded live run** (see [Verification and recorded results](#verification-and-recorded-results)). Exact packet counts depend on where the one-second window boundary falls relative to the generator. A 100-packet stream at 0.02 s spacing usually splits into about 50 packets in each of two windows, but boundary shifts can move a packet or two between windows.

```text
[   1.001s] window=1.001s total=50 (49.95 SYN/s) active=1 suspicious=1
  SUSPICIOUS 10.11.6.50                            50 pkts      49.95 SYN/s  <-- SYN flood suspect
[   2.002s] window=1.001s total=50 (49.95 SYN/s) active=1 suspicious=1
  SUSPICIOUS 10.11.6.50                            50 pkts      49.95 SYN/s  <-- SYN flood suspect
[   3.003s] window=1.001s total=4 (3.99 SYN/s) active=1 suspicious=0
  ok         10.11.6.51                             4 pkts       3.99 SYN/s
```

The timestamps are monitor uptime, so they will be larger if you wait before sending traffic. The summary columns mean:

| Field | Meaning |
|---|---|
| `[ X.XXXs]` | Monitor uptime at this sample |
| `window=...` | Actual monotonic elapsed time since the previous sample |
| `total=N (... SYN/s)` | Sum of all source deltas in this window and its aggregate rate |
| `active=N` | Sources with a non-zero delta in this window, regardless of threshold |
| `suspicious=N` | Active sources whose rate is strictly greater than `--threshold` |
| `SUSPICIOUS <addr> <n> pkts <r> SYN/s` | A source above threshold, with the trailing flood-suspect marker |
| `ok <addr> <n> pkts <r> SYN/s` | A source at or below threshold; shown only with `-v` |

The IPv4 flood row should appear as `SUSPICIOUS` in the two windows that overlap the 2-second stream, and the normal row should appear as `ok` in the window that covers the four-packet stream. If the four-packet stream crosses a window boundary, its `ok` line may be split across two windows. Without `-v`, the `ok` line is not printed, but `active` still counts it.

### Optional checks

- **Default threshold.** Run the monitor without `-t`; the default is `100` SYN/s. The same ~50 SYN/s flood then appears as `ok` with `-v` and `suspicious=0` in the summary, because 50 is below 100.
- **Quiet mode.** `sudo ./syn_monitor -d syn-rate -i 1 -t 10 -v -q` suppresses the banner, baseline line and per-interval summary, but still prints source rows; without `-v` only `SUSPICIOUS` rows remain.
- **Non-SYN traffic.** Send an ICMP ping from the namespace (`t exec -n syn-rate -- ping -4 -c 3 10.11.6.1`). The XDP filter ignores it, so the totals stay at zero; this confirms that only TCP `SYN=1, ACK=0` is counted.
- **Stop cleanly.** Press `Ctrl-C` in T1. The monitor prints `Stopping monitor...` (unless quiet), detaches the program and exits. Verify with `sudo ../packet03-redirecting/xdp-loader status syn-rate`; it should show no program.

## IPv6 experiment on `syn6`

The XDP parser handles IPv6 TCP headers with the same SYN filter and the same map, using `SYN_FAMILY_IPV6` and the full 16-byte source address. `syn_traffic.py -6` builds an IPv6 header and TCP SYN, uses `IPV6_HDRINCL` and `IPV6_FREEBIND`, and accepts a spoofed source in the test prefix. Testenv configures permanent neighbour entries and disables duplicate-address-detection acceptance; its setup waits for addresses to leave the tentative state, so the IPv6 experiment can run immediately after `t setup`.

### T1 — stop the IPv4 monitor and read the IPv6 addresses

Press `Ctrl-C` in the IPv4 monitor if it is still running, then read the live addresses for `syn6`:

```bash
t status -n syn6
ip -br addr show syn6
t exec -n syn6 -- ip -br addr show veth0
```

Use the printed prefix in place of the example `fc00:dead:cafe:8::/64`. Start the monitor on the `syn6` host interface:

```bash
sudo ./syn_monitor -d syn6 -i 1 -t 10 -v
```

It prints the same banner and baseline lines with interface `syn6`.

### T2 — send the IPv6 SYN stream

Wait for `Baseline captured ...`, then send 100 IPv6 SYNs at about 50 SYN/s from a spoofed source in the same prefix:

```bash
t exec -n syn6 -- ./syn_traffic.py -6 \
  --src fc00:dead:cafe:8::50 --dst fc00:dead:cafe:8::1 \
  -p 80 -c 100 -i 0.02
```

The generator prints:

```text
sent 100 TCP SYN(s) src=fc00:dead:cafe:8::50 dst=fc00:dead:cafe:8::1 dport=80 interval=0.020000s (~50.0 pps)
```

Expected illustrative monitor rows (replace `8` with your live prefix number):

```text
[   1.001s] window=1.001s total=50 (49.95 SYN/s) active=1 suspicious=1
  SUSPICIOUS fc00:dead:cafe:8::50                    50 pkts      49.95 SYN/s  <-- SYN flood suspect
[   2.002s] window=1.001s total=50 (49.95 SYN/s) active=1 suspicious=1
  SUSPICIOUS fc00:dead:cafe:8::50                    50 pkts      49.95 SYN/s  <-- SYN flood suspect
```

The IPv6 source address is printed by `inet_ntop()`. IPv6 extension headers are not parsed: only a base IPv6 header whose `nexthdr` is TCP reaches the TCP parser. The generator emits no extension headers, so the test path is direct.

## Verification and recorded results

The privileged live XDP runs were **not** executed from the authoring environment because `sudo -n` reported `sudo: a password is required`. The following build and non-privileged checks were performed and passed; the live monitor output above is expected behaviour, not a fabricated observation.

| Check | Command or method | Verified result |
|---|---|---|
| Clean build | `make clean && make` | `CC syn_monitor`, `CLANG xdp_prog_kern.o`; both artifacts produced |
| CLI help and validation | `./syn_monitor --help`, invalid option checks | Usage printed; missing `--dev`, bad interval/threshold rejected |
| XDP object instructions | `llvm-objdump -d xdp_prog_kern.o` | Map lookup, `BPF_NOEXIST` update, re-lookup and per-CPU increment present |
| Packet generator frames | `syn_traffic.py` under an unprivileged network namespace with an AF_PACKET receiver | IPv4 frames `src 10.99.0.50 -> 10.99.0.2`, IPv6 frames `src 2001:db8:1::50 -> 2001:db8:1::2`, TCP flags `0x02` (SYN), one packet per sent SYN |
| Python syntax | `python3 -m py_compile syn_traffic.py` | Passed |
| Userspace rate logic | Synthetic harness linked against `syn_monitor.c` helpers with threshold `20` | Baseline `10.0.0.5=100`, `10.0.0.6=20`, `2001::9=5`; next sample added `+30`, `+0`, `+8`, and new `.7=5`; output: `total=43 active=3 suspicious=1 top_rate=30.0`; rows sorted `30.0`, `8.0`, `5.0`; reset/fallback case `total=7 suspicious=1 top_rate=3.5`; harness printed `all userspace logic checks passed` |

Because no live XDP attach was run, the repository does not yet contain recorded live captures. Run the T1/T2/T3 procedure and the IPv6 procedure above, then replace the illustrative output blocks and fill in the table below with the actual terminal output.

| Live run | Prefix used | Offered source(s) | Observed peak SYN/s | Observed verdict | Notes |
|---|---|---:|---:|---|---|
| IPv4 flood | `10.11.__.__` | `10.11.__.50` | | | |
| IPv4 normal | `10.11.__.__` | `10.11.__.51` | | | |
| IPv6 flood | `fc00:dead:cafe:__::` | `fc00:dead:cafe:__::50` | | | |

The expected distinctions are:

| Run | Traffic | Threshold | Expected monitor classification |
|---|---|---|---|
| IPv4 flood | 100 SYNs at 0.02 s (~50 SYN/s) from `.50` | `10` | `SUSPICIOUS` in the overlapping windows; total near 100 over the ~2 s stream |
| IPv4 normal | 4 SYNs at 0.25 s (~4 SYN/s) from `.51` | `10` | `ok` with `-v`; `suspicious=0`; omitted without `-v` |
| IPv6 flood | 100 SYNs at 0.02 s (~50 SYN/s) from `::50` | `10` | `SUSPICIOUS` with the IPv6 source address printed |

## Cleanup

Stop any running monitor with `Ctrl-C` first. That detaches the XDP program cleanly. If a monitor was killed or you need to clear a stale attachment, unload all XDP programs from the test interfaces:

```bash
cd /home/neemow/Desktop/HIGH_SPEED_NET_STACK/Assignment3/xdp-tutorial/syn-rate-monitor
eval "$(../testenv/testenv.sh alias)"

for env in syn-rate syn6; do
    sudo ./syn_monitor -d "$env" --unload-all 2>/dev/null || true
done
```

Verify that the interfaces have no attached XDP program:

```bash
sudo ../packet03-redirecting/xdp-loader status syn-rate
sudo ../packet03-redirecting/xdp-loader status syn6
```

Then destroy the environments:

```bash
for env in syn-rate syn6; do
    t teardown -n "$env" 2>/dev/null || true
done
```

`syn_count_map` is not pinned under `/sys/fs/bpf/<env>`, so there are no pinned maps to delete; closing/detaching the program releases the map and all cumulative counters. `t teardown` removes the namespace and the host-side veth interface. Check `ip netns list` and `t status` to confirm the environments are gone. If XDP or testenv leaves a stale link, remove it with `sudo ip link del syn-rate` or `sudo ip link del syn6` before setting up again.

## Limitations

- **Observation only.** Every packet returns `XDP_PASS`, including suspicious SYNs. The program does not rate-limit, drop or redirect traffic; it is a monitor, not a mitigation.
- **SYN definition is narrow.** Only TCP packets with `SYN=1` and `ACK=0` are counted. SYN-ACK replies, ACKs, data packets, RSTs, UDP, ICMP and other protocols pass untouched. A SYN with unusual IPv4 options or a TCP header that fails the cursor bounds checks is passed but not counted.
- **Header coverage is limited.** The parser handles Ethernet, up to two VLAN tags, IPv4 with options, base IPv6 and TCP with options. It does not decode IPv6 extension headers, IP fragmentation, tunnels or other encapsulation. Non-TCP traffic is ignored.
- **The map is bounded and entries never expire.** `SYN_MAP_MAX_ENTRIES` is 65,536 distinct source addresses. Once full, new sources cannot be inserted and are not counted; existing sources keep incrementing. There is no eviction, LRU or reset command short of reloading the program. Memory cost also scales with the number of possible CPUs because each entry holds one counter per CPU.
- **The rate is a window average, not instantaneous.** A burst shorter than the sampling interval is averaged over the interval, and a source close to the threshold can move between `SUSPICIOUS` and `ok` depending on window boundaries and scheduling delays. The measured elapsed time uses `CLOCK_MONOTONIC`, so drift is corrected, but traffic split across two windows is reported as two partial rates.
- **The threshold is strict and per window.** `rate > threshold` is the test; exactly equal is not flagged. A source that exceeds the threshold in one window is reported again in the next window only if it exceeds it again.
- **Counter resets look like traffic.** Userspace treats a decrease or missing previous entry as a delta equal to the current cumulative value. This makes reloads and entry recreation visible, but a counter reset artificially inflates that interval's delta.
- **One monitor per interface at a time.** The monitor attaches through libxdp and does not coordinate with other XDP programs; attaching another program adds to the dispatcher chain. `--unload-all` is deliberately broad and removes every program on the interface.
- **Fresh map per run.** `syn_count_map` is not pinned, so stopping and restarting `syn_monitor` starts all counters from zero. This is good for clean experiments but means counts do not survive a process restart.
- **The test network is a veth pair.** All measurements come from virtio/veth on one host: no hardware queues, RSS, offloads or NIC driver effects are exercised. The experiment demonstrates functional counting and rate calculation, not line-rate performance.
- **Generator scope.** `syn_traffic.py` is an experiment helper, not part of the XDP monitor. It needs `CAP_NET_RAW`, emits one TCP SYN per requested packet with a fixed TCP window and random sequence numbers, and does not complete handshakes. Responses from the host stack (if any) travel outbound on the host interface and are not counted by the ingress XDP hook.
- **Live results are pending.** The build, CLI, generator packet format and userspace rate logic are verified, but the privileged XDP attach/teardown runs have not been recorded here because `sudo` required a password in the authoring environment. The illustrative output must be replaced by the host's actual output.

## Conclusion

1. **The kernel program does the per-packet filtering.** It parses Ethernet/VLAN, IPv4/IPv6 and TCP, accepts only `SYN=1 && ACK=0`, builds a family-tagged source-address key, and always returns `XDP_PASS`.
2. **The map is the shared state.** `syn_count_map` is a per-CPU hash map with 65,536 possible keys and an 8-byte counter per CPU per key. New keys are initialized with `BPF_NOEXIST` and re-looked up; existing keys increment only the local CPU's slot, so no cross-CPU atomic is needed in the XDP path.
3. **Userspace owns the rate calculation.** `syn_monitor` validates the map, takes a baseline, samples every interval, sums per-CPU counters, computes deltas from the previous snapshot, divides by measured elapsed time, sorts sources by rate and flags every source strictly above `--threshold`.
4. **The experiment isolates both families.** `syn_traffic.py` sends spoofed IPv4 SYNs inside the `syn-rate` namespace and spoofed IPv6 SYNs inside the `syn6` namespace; those frames cross the veth pair into the host-side interfaces where the monitor is attached, and a low-rate second source demonstrates the `ok` classification with `-v`.
5. **Verification status.** The build, CLI validation, BPF instruction review, packet-generation checks and synthetic userspace rate tests all passed; the live `testenv` runs are the remaining step, and the guide gives the exact commands and expected output to record them.

**In one sentence:** an XDP program parses TCP SYN packets into a per-CPU, per-source hash map while the userspace monitor samples that map each interval, subtracts the previous snapshot, and flags any source whose SYN/s rate exceeds the configured threshold, without changing the packet's `XDP_PASS` path.

[Local XDP counter program](xdp_prog_kern.c) · [Local userspace monitor](syn_monitor.c) · [Local traffic generator](syn_traffic.py) · [Shared map definitions](common_kern_user.h) · [Header parsers](../common/parsing_helpers.h) · [Test environment guide](../testenv/README.org)
