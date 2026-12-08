# Assignment 3 — `packet03-redirecting` reports

| File | Exercise | What it shows |
|---|---|---|
| `assignment2_1.md` | 1 | Echo reply generated with `XDP_TX` |
| `assignment2_2.md` | 2 | Hard-coded redirect from `right` to `left` |
| `assignment2_3.md` | 3 | Map-based bidirectional router |
| `assignment2_4.md` | 4 | FIB-based router |

The fresh-start block below applies to the `packet03` reports; it resets `test`,
`left` and `right`. Run it before the report you are working on, then read the
addresses again: every `t setup` can assign a different prefix.
`assignment2_4.md` uses `uno`, `dos` and `tres` instead; its own setup block is
inside that report.

## Fresh start for the packet03 reports

Run this on the host, from `packet03-redirecting`, so that `./xdp-loader` and
`./xdp_prog_user` resolve. It unloads the XDP programs, destroys the three
namespaces, deletes their pinned maps, and creates the environments again. Each
host terminal needs the alias: run `eval "$(../testenv/testenv.sh alias)"` there
too, because shell aliases do not cross terminals.

```bash
cd /home/neemow/Desktop/HIGH_SPEED_NET_STACK/Assignment3/xdp-tutorial/packet03-redirecting
eval "$(../testenv/testenv.sh alias)"

# 1. Unload the host programs and the inner dummy programs.
for env in test left right; do
    t unload -n "$env" -- --all 2>/dev/null || true
    t exec -n "$env" -- ./xdp-loader unload veth0 --all 2>/dev/null || true
done

# 2. Destroy the namespaces and their pinned maps.
for env in test left right; do
    t teardown -n "$env" 2>/dev/null || true
    sudo rm -rf "/sys/fs/bpf/$env"
done

# 3. Create clean environments.
#    test needs IPv4 for assignment2_1.
t setup -n test --legacy-ip
t setup -n left
t setup -n right
```

`ip netns list` should now show `test`, `left` and `right` (plus any other lab,
such as `veth-adv03`). `sudo ./xdp-loader status test` should show no program
until a report loads one.

## Read the addresses after setup

The test lab keeps a global counter, so a new `t setup` does not necessarily
reuse the old prefix. Read the actual values before pinging or patching code.

```bash
# Host side (outer) addresses and ifindexes
ip -br addr show test
ip -br addr show left
ip -br addr show right
cat /sys/class/net/left/ifindex
cat /sys/class/net/left/address

# Namespace side (inner) addresses and MACs
t exec -n test  -- ip -6 -br addr show veth0
t exec -n left  -- ip -6 -br addr show veth0
t exec -n right -- ip -6 -br addr show veth0
t exec -n left  -- cat /sys/class/net/veth0/address
t exec -n right -- cat /sys/class/net/veth0/address
```

Use the **peer's inner** address when pinging from one namespace to the other.
The inner address is printed on `veth0`; the outer address is the host
interface named after the environment.

## Counters and pinned maps

Pinned maps outlive an unload. If you skip step 2 of the fresh-start block,
`t stats` can show totals from an earlier run (for example 20 redirects instead
of 10). The `sudo rm -rf /sys/fs/bpf/<env>` line is what resets them.

`t stats` itself keeps printing until you press `Ctrl-C`; stop it after the
first sample.

## Unload after an experiment

```bash
for env in test left right; do
    t unload -n "$env" -- --all 2>/dev/null || true
    t exec -n "$env" -- ./xdp-loader unload veth0 --all 2>/dev/null || true
done
```

To remove the namespaces and their maps as well, run step 2 of the fresh-start
block above.
