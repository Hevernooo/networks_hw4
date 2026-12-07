import argparse
import ipaddress
import logging
import re
import socket

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from scapy.all import (  # noqa: E402
    ICMP,
    ICMPv6DestUnreach,
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    IP,
    IPv6,
    TCP,
    UDP,
    conf,
    sr1,
)

conf.verb = 0
ASN_CACHE = {}

cli = argparse.ArgumentParser(add_help=False)
cli.add_argument("-t", type=float, default=2.0)
cli.add_argument("-p", type=int, default=33434)
cli.add_argument("-n", type=int, default=30)
cli.add_argument("-v", action="store_true")
cli.add_argument("target")
cli.add_argument("proto", choices=["tcp", "udp", "icmp"])
opt = cli.parse_args()

dst = ipaddress.ip_address(opt.target)
v6 = dst.version == 6


def lookup_asn(addr):
    if addr in ASN_CACHE:
        return ASN_CACHE[addr]
    if not ipaddress.ip_address(addr).is_global:
        return ASN_CACHE.setdefault(addr, "-")

    queries = [
        ("whois.cymru.com", f" -v {addr}"),
        ("whois.arin.net", f"n + {addr}"),
        ("whois.ripe.net", f"-r -T route,route6 {addr}"),
        ("whois.apnic.net", addr),
    ]
    for srv, q in queries:
        try:
            with socket.create_connection((srv, 43), timeout=opt.t) as sock:
                sock.settimeout(opt.t)
                sock.sendall((q + "\r\n").encode())
                chunks = []
                while True:
                    data = sock.recv(4096)
                    if not data:
                        break
                    chunks.append(data)
            out = b"".join(chunks).decode(errors="ignore")
            hit = re.search(
                r"\b(?:OriginAS|origin|aut-num)\s*:\s*AS?(\d+)|\bAS(\d+)\b",
                out,
                re.I,
            )
            asn = (hit.group(1) or hit.group(2)) if hit else None
            if asn and asn != "0":
                return ASN_CACHE.setdefault(addr, f"AS{asn}")
        except OSError:
            continue

    return ASN_CACHE.setdefault(addr, "-")


def make_probe(hop):
    net = IPv6(dst=str(dst), hlim=hop) if v6 else IP(dst=str(dst), ttl=hop)
    if opt.proto == "tcp":
        return net / TCP(dport=opt.p, flags="S")
    if opt.proto == "udp":
        return net / UDP(dport=opt.p + hop - 1)
    return net / (ICMPv6EchoRequest() if v6 else ICMP())


def reached_target(pkt, hop_ip):
    if hop_ip == str(dst):
        return True
    if v6:
        return pkt.haslayer(ICMPv6EchoReply) or (
            pkt.haslayer(ICMPv6DestUnreach) and pkt[ICMPv6DestUnreach].code == 4
        )
    return pkt.haslayer(ICMP) and (
        pkt[ICMP].type == 0 or (pkt[ICMP].type == 3 and pkt[ICMP].code == 3)
    )


for hop in range(1, min(opt.n, 255) + 1):
    probe = make_probe(hop)
    ans = sr1(probe, timeout=opt.t)
    if ans is None:
        print(f"{hop} *")
        continue

    hop_ip = ans[IPv6].src if v6 else ans[IP].src
    rtt = (ans.time - probe.sent_time) * 1000
    tail = f" {lookup_asn(hop_ip)}" if opt.v else ""
    print(f"{hop} {hop_ip} {rtt:.2f}{tail}")

    if reached_target(ans, hop_ip):
        break
