#!/usr/bin/env python3
import argparse
import os
import random
import socket
import struct
import time
import uuid

MAGIC_COOKIE = b"\x63\x82\x53\x63"


def get_mac_bytes(arg_mac: str | None) -> bytes:
    if arg_mac:
        parts = arg_mac.split(":")
        if len(parts) != 6:
            raise ValueError("MAC must be 6 bytes like aa:bb:cc:dd:ee:ff")
        return bytes(int(p, 16) for p in parts)
    node = uuid.getnode()
    return node.to_bytes(6, "big", signed=False)


def build_discover(mac: bytes, xid: int, hostname: str | None) -> bytes:
    op = 1
    htype = 1
    hlen = 6
    hops = 0
    secs = 0
    flags = 0x8000
    ciaddr = yiaddr = siaddr = giaddr = 0
    chaddr = mac + b"\x00" * (16 - len(mac))
    sname = b"\x00" * 64
    bootfile = b"\x00" * 128
    fixed = struct.pack(
        "!BBBBIHHIIII16s64s128s",
        op,
        htype,
        hlen,
        hops,
        xid,
        secs,
        flags,
        ciaddr,
        yiaddr,
        siaddr,
        giaddr,
        chaddr,
        sname,
        bootfile,
    )
    options = bytearray()
    options += MAGIC_COOKIE
    options += b"\x35\x01\x01"  # DHCP Message Type: Discover
    if hostname:
        name = hostname.encode("ascii", "ignore")[:63]
        options += b"\x0c" + bytes([len(name)]) + name
    options += b"\x37\x03\x01\x03\x06"  # Parameter Request List: subnet, router, DNS
    options += b"\xff"
    return fixed + options


def parse_options(payload: bytes) -> dict[int, bytes]:
    opts = {}
    if MAGIC_COOKIE not in payload:
        return opts
    start = payload.find(MAGIC_COOKIE) + len(MAGIC_COOKIE)
    i = start
    while i < len(payload):
        code = payload[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(payload):
            break
        length = payload[i + 1]
        data = payload[i + 2 : i + 2 + length]
        opts[code] = data
        i += 2 + length
    return opts


def ip_from_option(opts: dict[int, bytes], code: int) -> str | None:
    data = opts.get(code)
    if not data or len(data) != 4:
        return None
    return socket.inet_ntoa(data)


def list_from_option(opts: dict[int, bytes], code: int) -> list[str]:
    data = opts.get(code)
    if not data or len(data) % 4 != 0:
        return []
    return [socket.inet_ntoa(data[i : i + 4]) for i in range(0, len(data), 4)]


def seconds_from_option(opts: dict[int, bytes], code: int) -> int | None:
    data = opts.get(code)
    if not data or len(data) != 4:
        return None
    return struct.unpack("!I", data)[0]


def main() -> int:
    parser = argparse.ArgumentParser(description="Send a DHCP discover and list responding servers.")
    parser.add_argument("--timeout", type=float, default=3.0, help="Seconds to wait for responses.")
    parser.add_argument("--count", type=int, default=5, help="Max responses to read before exiting.")
    parser.add_argument("--mac", help="Override client MAC (aa:bb:cc:dd:ee:ff).")
    parser.add_argument("--hostname", default=socket.gethostname(), help="DHCP hostname option.")
    args = parser.parse_args()

    mac = get_mac_bytes(args.mac)
    xid = random.randint(0, 0xFFFFFFFF)
    discover = build_discover(mac, xid, args.hostname)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.settimeout(args.timeout)

    try:
        sock.bind(("", 68))
    except PermissionError:
        print("Permission denied binding to UDP/68. Try running with sudo.")
        return 1

    sock.sendto(discover, ("<broadcast>", 67))

    servers: dict[str, dict[str, object]] = {}
    deadline = time.time() + args.timeout
    while len(servers) < args.count and time.time() < deadline:
        try:
            data, addr = sock.recvfrom(2048)
        except socket.timeout:
            break
        if len(data) < 240:
            continue
        op, htype, hlen, _, rxid = struct.unpack("!BBBBI", data[:8])
        if op != 2 or rxid != xid or htype != 1 or hlen != 6:
            continue
        yiaddr = socket.inet_ntoa(data[16:20])
        opts = parse_options(data)
        if 53 in opts and opts[53] not in (b"\x02", b"\x05"):  # Offer or Ack
            continue
        server_id = ip_from_option(opts, 54) or addr[0]
        servers[server_id] = {
            "offer": yiaddr,
            "subnet": ip_from_option(opts, 1),
            "router": list_from_option(opts, 3),
            "dns": list_from_option(opts, 6),
            "lease": seconds_from_option(opts, 51),
            "vendor": opts.get(60, b"").decode("ascii", "ignore") or None,
        }

    if servers:
        print("DHCP Servers")
        for ip in sorted(servers):
            info = servers[ip]
            print(ip)
            print(f"  offer: {info.get('offer')}")
            if info.get("subnet"):
                print(f"  subnet: {info.get('subnet')}")
            if info.get("router"):
                print(f"  router: {', '.join(info['router'])}")
            if info.get("dns"):
                print(f"  dns: {', '.join(info['dns'])}")
            if info.get("lease") is not None:
                print(f"  lease: {info.get('lease')}s")
            if info.get("vendor"):
                print(f"  vendor: {info.get('vendor')}")
        return 0

    print("No DHCP servers responded.")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
