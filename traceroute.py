#!/usr/bin/env python3
import argparse, ipaddress, logging, os, re, socket, subprocess, sys, time

logging.getLogger("scapy").setLevel(logging.CRITICAL)

from prettytable import PrettyTable
from scapy.all import (
    ICMP, ICMPv6DestUnreach, ICMPv6EchoReply, ICMPv6EchoRequest,
    IP, IPv6, TCP, UDP, conf, sr1,
)

conf.verb = 0
ASN_CACHE, RIR_CACHE = {}, {}


def whois(srv, q, t):
    with socket.create_connection((srv, 43), timeout=t) as s:
        s.settimeout(t)
        s.sendall((q + "\r\n").encode())
        return b"".join(iter(lambda: s.recv(4096), b"")).decode(errors="ignore")


def lookup_asn(addr, t):
    if addr in ASN_CACHE:
        return ASN_CACHE[addr]
    ip = ipaddress.ip_address(addr)
    if not ip.is_global:
        return ASN_CACHE.setdefault(addr, "-")

    wt = max(t, 3.0)
    pfx = ipaddress.ip_network(f"{addr}/{8 if ip.version == 4 else 16}", strict=False)
    rir = RIR_CACHE.get(pfx)
    if not rir:
        try:
            m = re.search(r"^refer:\s*(\S+)", whois("whois.iana.org", addr, wt), re.I | re.M)
            rir = RIR_CACHE[pfx] = m.group(1) if m else None
        except OSError:
            pass

    if rir:
        s = rir.lower()
        q = f"n + {addr}" if "arin" in s else f"-V Md5.5.7 {addr}" if "apnic" in s else f"-r -T route,route6 {addr}" if ("ripe" in s or "afrinic" in s) else addr
        try:
            m = re.search(r"^(?:OriginAS|origin|aut-num)\s*:\s*AS?(\d+)\b", whois(rir, q, wt), re.I | re.M)
            if m and m.group(1) != "0":
                return ASN_CACHE.setdefault(addr, f"AS{m.group(1)}")
        except OSError:
            pass

    try:
        m = re.search(r"^\s*(\d+)\s*\|", whois("whois.cymru.com", f" -v {addr}", wt), re.M)
        if m and m.group(1) != "0":
            return ASN_CACHE.setdefault(addr, f"AS{m.group(1)}")
    except OSError:
        pass
    return ASN_CACHE.setdefault(addr, "-")


def warmup_gw(target, v6):
    if sys.platform != "win32":
        return
    try:
        iface, _, gw = (conf.route6 if v6 else conf.route).route(target)
        conf.iface = iface or conf.iface
        if not v6 and gw not in ("", "0.0.0.0"):
            out = subprocess.check_output(["arp", "-a", gw], text=True, errors="ignore", timeout=2)
            if m := re.search(r"([0-9a-f]{2}(?:-[0-9a-f]{2}){5})", out, re.I):
                conf.netcache.arp_cache[gw] = m.group(1).replace("-", ":").lower()
    except Exception:
        pass


def main():
    cli = argparse.ArgumentParser(prog="traceroute")
    cli.add_argument("-t", type=float, default=2.0)
    cli.add_argument("-p", type=int, default=None)
    cli.add_argument("-n", type=int, default=30)
    cli.add_argument("-v", action="store_true")
    cli.add_argument("target")
    cli.add_argument("proto", type=str.lower, choices=["tcp", "udp", "icmp"])
    opt = cli.parse_args()

    dst = ipaddress.ip_address(opt.target)
    v6, pid = dst.version == 6, os.getpid() & 0xFFFF
    warmup_gw(str(dst), v6)

    tbl = PrettyTable(["NUM", "IP", "TIME,ms"] + (["AS"] if opt.v else []))
    for hop in range(1, min(opt.n, 255) + 1):
        net = IPv6(dst=str(dst), hlim=hop) if v6 else IP(dst=str(dst), ttl=hop)
        sport = 40000 + hop
        if opt.proto == "tcp":
            probe = net / TCP(sport=sport, dport=opt.p or 80, flags="S", seq=hop)
        elif opt.proto == "udp":
            probe = net / UDP(sport=sport, dport=opt.p if opt.p is not None else 33434 + hop - 1)
        else:
            probe = net / (ICMPv6EchoRequest(id=pid, seq=hop) if v6 else ICMP(id=pid, seq=hop))

        t0 = time.perf_counter()
        ans = sr1(probe, timeout=opt.t)
        t1 = time.perf_counter()

        if ans is None:
            tbl.add_row([hop, "*", "-"] + (["-"] if opt.v else []))
            continue

        ip = ans[IPv6].src if (v6 and ans.haslayer(IPv6)) else ans[IP].src
        rtt = ((ans.time - probe.sent_time) if probe.sent_time else (t1 - t0)) * 1000
        tbl.add_row([hop, ip, f"{rtt:.2f}"] + ([lookup_asn(ip, opt.t)] if opt.v else []))

        done = ipaddress.ip_address(ip) == dst or (
            ans.haslayer(ICMPv6EchoReply) or ans.haslayer(ICMPv6DestUnreach)
            if v6 else ans.haslayer(ICMP) and ans[ICMP].type in (0, 3)
        )
        if done:
            break

    print(tbl)


if __name__ == "__main__":
    main()