#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Small raw-packet TCP SYN generator for syn-rate-monitor experiments.

PURPOSE
-------
Generates TCP SYN packets with a chosen source address (which may be spoofed)
and sends them through a raw socket. It is a test helper, not part of the XDP
monitor itself.

WHY RAW SOCKETS
---------------
A normal TCP socket would complete a kernel-managed handshake and could not
spoof a source address. This script builds the Ethernet-independent IP and TCP
headers itself, calculates both checksums, and sends the finished IP packet:

  IPv4: AF_INET raw socket with IPPROTO_RAW + IP_HDRINCL
  IPv6: AF_INET6 raw socket with IPPROTO_TCP + IPV6_HDRINCL + IPV6_FREEBIND

PRIVILEGES
----------
Raw sockets need CAP_NET_RAW, so run this via `t exec` inside the test network
namespace (the `t` alias uses sudo) or as root.

WHAT GETS SENT
--------------
Each packet is a bare TCP SYN (flags 0x02, ACK not set) with:
  - fixed 20-byte TCP header (no TCP options, data offset = 5),
  - random 32-bit initial sequence number,
  - source port starting at --sport and incrementing per packet (wrapping),
  - destination port --dport,
  - checksum over the IP pseudo-header + TCP header.
The XDP program on the host side of the veth counts exactly these SYNs.
"""
import argparse
import random
import socket
import struct
import sys
import time


# SECTION: constants for IPv6 socket options
# -------------------------------------------
# Python does not always export these names in the socket module. On Linux:
#   IPV6_HDRINCL  (36) lets us supply the complete IPv6 header.
#   IPV6_FREEBIND (78) lets us send with a source address that is not assigned
#                    to a local interface (needed for spoofing an IPv6 source).
IPV6_HDRINCL = 36  # not always exported by Python's socket module
IPV6_FREEBIND = 78


# SECTION: Internet checksum
# --------------------------
# Standard one's-complement checksum over 16-bit big-endian words. If the data
# length is odd, append one zero byte (only for the checksum calculation).
# Used for both the IPv4 header checksum and the TCP checksum (which includes a
# pseudo-header containing source/destination addresses and protocol).
def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    words = struct.unpack("!%dH" % (len(data) // 2), data)
    total = sum(words)
    # Fold carries from the upper 16 bits back into the low 16 bits until the
    # sum fits in 16 bits, then take the one's complement.
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


# SECTION: build the 20-byte TCP header (including SYN flag and checksum)
# ----------------------------------------------------------------------
# struct.pack("!HHLLHHHH", ...) lays out big-endian:
#   source port (16), destination port (16), sequence number (32),
#   acknowledgement number (32), data offset + flags (16),
#   window (16), checksum (16), urgent pointer (16).
#
# `offset_flags = (5 << 12) | 0x002`:
#   high 4 bits of that 16-bit field = data offset = 5 words (20 bytes);
#   low flags bits set only SYN (0x002), so ACK (0x010) is clear.
#
# The TCP checksum covers a pseudo-header plus the TCP header. The pseudo-header
# differs between IPv4 and IPv6:
#   IPv4: src(4) + dst(4) + zero(1) + protocol(1) + tcp_length(2) = 12 bytes
#   IPv6: src(16) + dst(16) + tcp_length(4) + zero(3) + next_header(1) = 40 bytes
# The checksum field is initially packed as 0, then patched at bytes 16..17.
def build_tcp(src: bytes, dst: bytes, family: int, sport: int, dport: int,
              seq: int) -> bytes:
    # data offset = 5 (20 bytes), flags = SYN (0x002), window = 64240
    offset_flags = (5 << 12) | 0x002
    tcp = struct.pack("!HHLLHHHH", sport, dport, seq, 0,
                      offset_flags, 64240, 0, 0)
    if family == socket.AF_INET:
        pseudo = struct.pack("!4s4sBBH", src, dst, 0, socket.IPPROTO_TCP,
                             len(tcp))
    else:
        pseudo = struct.pack("!16s16sI3xB", src, dst, len(tcp),
                             socket.IPPROTO_TCP)
    csum = checksum(pseudo + tcp)
    return tcp[:16] + struct.pack("!H", csum) + tcp[18:]


# SECTION: build a complete IP packet around the TCP SYN
# ------------------------------------------------------
# The source and destination text addresses are converted to raw network-order
# bytes with inet_pton(). The returned bytes start at the IP header (no
# Ethernet header): the kernel raw socket adds the L2 header itself.
#
# IPv4:
#   Header is 20 bytes: version/IHL 0x45, DSCP/ECN 0, total length,
#   identification (random), flags/fragment offset 0, TTL 64, protocol TCP,
#   checksum, src, dst. The header checksum is computed and inserted.
#
# IPv6:
#   Header is 40 bytes: version 6 (0x60000000 in the first 32-bit word),
#   payload length = TCP length, next header TCP, hop limit 64, src, dst.
#   IPv6 has no header checksum; the TCP checksum already includes IPv6
#   pseudo-header addresses.
def build_packet(family: int, src_ip: str, dst_ip: str, sport: int,
                 dport: int, seq: int) -> bytes:
    src = socket.inet_pton(family, src_ip)
    dst = socket.inet_pton(family, dst_ip)
    tcp = build_tcp(src, dst, family, sport, dport, seq)

    if family == socket.AF_INET:
        ident = random.randrange(0, 0x10000)
        ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp),
                             ident, 0, 64, socket.IPPROTO_TCP, 0, src, dst)
        ip_csum = checksum(ip_hdr)
        ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp),
                             ident, 0, 64, socket.IPPROTO_TCP, ip_csum,
                             src, dst)
        return ip_hdr + tcp

    ipv6_hdr = struct.pack("!IHBB16s16s", 0x60000000, len(tcp),
                           socket.IPPROTO_TCP, 64, src, dst)
    return ipv6_hdr + tcp


# SECTION: command-line interface
# -------------------------------
# Argument parsing. The -4/-6 flags are mutually exclusive; IPv4 is the
# default. --src and --dst accept standard IPv4 or IPv6 text addresses and are
# validated with inet_pton() for the chosen family.
#
# EXPERIMENT IDEAS:
#   - Change -i to vary offered packet rate: 0.02 = 50 pps, 0.001 = 1000 pps.
#   - Vary --src across different addresses to fill multiple map entries.
#   - Set -i 0 to send as fast as possible (burst); watch how the monitor's
#     one-second window averages it.
def main() -> int:
    parser = argparse.ArgumentParser(
        description="Send TCP SYN packets from a chosen source IP")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("-4", "--ipv4", action="store_true", default=True,
                       help="send IPv4 SYNs (default)")
    group.add_argument("-6", "--ipv6", action="store_true",
                       help="send IPv6 SYNs")
    parser.add_argument("--src", required=True, help="source IP (can spoof)")
    parser.add_argument("--dst", required=True, help="destination IP")
    parser.add_argument("-p", "--dport", type=int, default=80,
                        help="destination TCP port (default: 80)")
    parser.add_argument("--sport", type=int, default=40000,
                        help="starting source TCP port (default: 40000)")
    parser.add_argument("-c", "--count", type=int, default=10,
                        help="number of SYN packets (default: 10)")
    parser.add_argument("-i", "--interval", type=float, default=0.02,
                        help="seconds between packets (default: 0.02 = 50 pps)")
    args = parser.parse_args()

    # SECTION: input validation
    # -------------------------
    # Reject nonsensical counts, negative timing and out-of-range TCP ports
    # before touching privileged socket APIs.
    if args.count < 1:
        parser.error("--count must be >= 1")
    if args.interval < 0:
        parser.error("--interval must be >= 0")
    if not 0 <= args.dport <= 65535:
        parser.error("--dport out of range")
    if not 0 <= args.sport <= 65535:
        parser.error("--sport out of range")

    # Convert text addresses to binary to validate them early and choose the
    # address family used by all later socket calls.
    family = socket.AF_INET6 if args.ipv6 else socket.AF_INET
    try:
        socket.inet_pton(family, args.src)
        socket.inet_pton(family, args.dst)
    except OSError as err:
        print(f"ERR: invalid address: {err}", file=sys.stderr)
        return 2

    # SECTION: create and configure the raw socket
    # --------------------------------------------
    # IPv4 uses IPPROTO_RAW and IP_HDRINCL (we supply the IP header ourselves).
    # IPv6 uses IPPROTO_TCP on a raw socket plus IPV6_HDRINCL for the full IPv6
    # header and IPV6_FREEBIND so the fake source address need not be assigned.
    # All of this requires CAP_NET_RAW; report a clear error if unavailable.
    protocol = socket.IPPROTO_RAW if family == socket.AF_INET else socket.IPPROTO_TCP
    try:
        sock = socket.socket(family, socket.SOCK_RAW, protocol)
        if family == socket.AF_INET:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        else:
            sock.setsockopt(socket.IPPROTO_IPV6, IPV6_HDRINCL, 1)
            sock.setsockopt(socket.IPPROTO_IPV6, IPV6_FREEBIND, 1)
    except OSError as err:
        print(f"ERR: raw socket requires CAP_NET_RAW/root: {err}",
              file=sys.stderr)
        return 1

    # SECTION: send loop with absolute pacing
    # ---------------------------------------
    # `send_time` is an absolute monotonic schedule: each iteration targets
    # send_time and sleeps only the remaining positive delay. That keeps the
    # average spacing at --interval instead of accumulating per-packet sleep
    # and send overhead.
    #
    # Source ports increment per packet and wrap modulo the valid range.
    # Each packet gets a fresh random sequence number.
    send_time = time.monotonic()
    for i in range(args.count):
        sport = args.sport + i
        if sport > 65535:
            sport = 40000 + (sport - 65536)
        seq = random.randrange(0, 1 << 32)
        packet = build_packet(family, args.src, args.dst, sport,
                              args.dport, seq)
        try:
            sock.sendto(packet, (args.dst, 0))
        except OSError as err:
            # This also catches cases where the route/address family does not
            # match inside the namespace (e.g. spoofed source family errors).
            print(f"ERR: sendto failed: {err}", file=sys.stderr)
            sock.close()
            return 1

        # Pace all but the last packet. If the deadline is already in the
        # past (scheduler delay), skip sleeping and send immediately.
        if args.interval > 0 and i + 1 < args.count:
            send_time += args.interval
            delay = send_time - time.monotonic()
            if delay > 0:
                time.sleep(delay)

    # SECTION: finish and report the offered rate
    # -------------------------------------------
    # The printed pps is the nominal rate 1/interval (or 0 for unpaced bursts),
    # useful for comparing against the monitor's measured rate.
    sock.close()
    rate = 0.0 if args.interval == 0 else 1.0 / args.interval
    print(f"sent {args.count} TCP SYN(s) src={args.src} dst={args.dst} "
          f"dport={args.dport} interval={args.interval:.6f}s "
          f"(~{rate:.1f} pps)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
