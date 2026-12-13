#!/usr/bin/env python3
import json
import socket
import struct
import sys
import urllib.parse
import urllib.request


def build(subscription_path: str, output_path: str) -> None:
    with open(subscription_path, encoding="utf-8") as stream:
        subscription = json.load(stream)

    hysteria = next(outbound for outbound in subscription.get("outbounds", []) if outbound.get("type") == "hysteria2")
    hysteria = dict(hysteria)
    hysteria["tag"] = "entry-hysteria2"
    tls = dict(hysteria.get("tls") or {})
    tls["enabled"] = True
    tls["insecure"] = True
    tls.pop("certificate_sha256", None)
    hysteria["tls"] = tls

    config = {
        "log": {"level": "info"},
        "inbounds": [{
            "type": "socks",
            "tag": "client-socks",
            "listen": "127.0.0.1",
            "listen_port": 1080,
        }],
        "outbounds": [hysteria],
        "route": {"final": "entry-hysteria2"},
    }
    with open(output_path, "w", encoding="utf-8") as stream:
        json.dump(config, stream)


def http(url: str) -> None:
    proxy = urllib.request.ProxyHandler({"http": "socks5h://127.0.0.1:1080", "https": "socks5h://127.0.0.1:1080"})
    # urllib has no native SOCKS support; HTTP checks are intentionally run with curl from run.sh.
    raise RuntimeError("HTTP mode is not supported; use curl --socks5-hostname from run.sh")


def recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks = []
    remaining = size
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise RuntimeError("SOCKS5 connection closed unexpectedly")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def parse_socks_address(packet: bytes, offset: int):
    atyp = packet[offset]
    offset += 1
    if atyp == 1:
        host = socket.inet_ntoa(packet[offset:offset + 4])
        offset += 4
    elif atyp == 3:
        length = packet[offset]
        offset += 1
        host = packet[offset:offset + length].decode()
        offset += length
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, packet[offset:offset + 16])
        offset += 16
    else:
        raise RuntimeError(f"Unsupported SOCKS address type {atyp}")
    port = struct.unpack("!H", packet[offset:offset + 2])[0]
    return host, port, offset + 2


def udp(host: str, port: int) -> None:
    with socket.create_connection(("127.0.0.1", 1080), timeout=8) as control:
        control.sendall(b"\x05\x01\x00")
        if recv_exact(control, 2) != b"\x05\x00":
            raise RuntimeError("SOCKS5 authentication negotiation failed")

        control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        header = recv_exact(control, 4)
        if header[:2] != b"\x05\x00":
            raise RuntimeError(f"SOCKS5 UDP ASSOCIATE failed with reply {header[1]}")
        atyp = header[3]
        if atyp == 1:
            tail = recv_exact(control, 6)
        elif atyp == 3:
            length = recv_exact(control, 1)[0]
            tail = bytes([length]) + recv_exact(control, length + 2)
        elif atyp == 4:
            tail = recv_exact(control, 18)
        else:
            raise RuntimeError(f"Unsupported relay address type {atyp}")
        relay_host, relay_port, _ = parse_socks_address(bytes([atyp]) + tail, 0)
        if relay_host in ("0.0.0.0", "::"):
            relay_host = "127.0.0.1"

        try:
            target_ip = socket.inet_aton(host)
            address = b"\x01" + target_ip
        except OSError:
            encoded = host.encode()
            address = b"\x03" + bytes([len(encoded)]) + encoded

        packet = b"\x00\x00\x00" + address + struct.pack("!H", port) + b"router-smoke"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram:
            datagram.settimeout(8)
            datagram.sendto(packet, (relay_host, relay_port))
            response, _ = datagram.recvfrom(4096)
        if response[:3] != b"\x00\x00\x00":
            raise RuntimeError("Invalid SOCKS5 UDP response")
        _, _, offset = parse_socks_address(response, 3)
        print(response[offset:].decode())


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "build":
        build(sys.argv[2], sys.argv[3])
    elif mode == "udp":
        udp(sys.argv[2], int(sys.argv[3]))
    elif mode == "http":
        http(sys.argv[2])
    else:
        raise SystemExit(f"Unknown mode: {mode}")
