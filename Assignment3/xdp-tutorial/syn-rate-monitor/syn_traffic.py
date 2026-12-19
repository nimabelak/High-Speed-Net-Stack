#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Small TCP SYN traffic generator for syn-rate-monitor experiments.

Sends raw IPv4 or IPv6 TCP SYN packets with a chosen source address (which may
be spoofed). It needs CAP_NET_RAW (run as root or inside a network namespace).
"""
import argparse
import random
import socket
import struct
import sys
import time


IPV6_HDRINCL = 36  # not always exported by Python's socket module
IPV6_FREEBIND = 78


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    words = struct.unpack("!%dH" % (len(data) // 2), data)
    total = sum(words)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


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

    if args.count < 1:
        parser.error("--count must be >= 1")
    if args.interval < 0:
        parser.error("--interval must be >= 0")
    if not 0 <= args.dport <= 65535:
        parser.error("--dport out of range")
    if not 0 <= args.sport <= 65535:
        parser.error("--sport out of range")

    family = socket.AF_INET6 if args.ipv6 else socket.AF_INET
    try:
        socket.inet_pton(family, args.src)
        socket.inet_pton(family, args.dst)
    except OSError as err:
        print(f"ERR: invalid address: {err}", file=sys.stderr)
        return 2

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
            print(f"ERR: sendto failed: {err}", file=sys.stderr)
            sock.close()
            return 1

        if args.interval > 0 and i + 1 < args.count:
            send_time += args.interval
            delay = send_time - time.monotonic()
            if delay > 0:
                time.sleep(delay)

    sock.close()
    rate = 0.0 if args.interval == 0 else 1.0 / args.interval
    print(f"sent {args.count} TCP SYN(s) src={args.src} dst={args.dst} "
          f"dport={args.dport} interval={args.interval:.6f}s "
          f"(~{rate:.1f} pps)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
