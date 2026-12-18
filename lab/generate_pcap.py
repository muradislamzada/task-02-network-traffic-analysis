#!/usr/bin/env python3
"""NV ProjectLab -- Task 2: sintetik PCAP generatoru.

Bu skript HEC BIR shebekeye qoshulmur, hec bir real trafiki tutmur (sniff
etmir). Butun paketler Python-da elden qurulur (Ether/IP/TCP/UDP/Raw) ve
birbasha .pcap faylina yazilir. IP unvanlari qesden RFC 5737 "sened ucun
ayrilmish" diapazondan secilib (192.0.2.0/24, 198.51.100.0/24) ki, hec kim
bunlarin real trafik oldugunu zenn etmesin.

Ishe salinma: python3 lab/generate_pcap.py
Netice:       lab/sample_capture.pcap
"""
from __future__ import annotations

import pathlib
import random

from scapy.all import wrpcap
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

OUT = pathlib.Path(__file__).resolve().parent / "sample_capture.pcap"

CLIENT_MAC = "02:00:00:00:00:01"
SERVER_MAC = "02:00:00:00:00:02"
CLIENT_IP = "192.0.2.10"       # RFC 5737 TEST-NET-1 (yalnız sənəd/nümunə üçün)
SERVER_IP = "192.0.2.20"
DNS_IP = "192.0.2.53"

CLIENT_PORT = 51000
HTTP_PORT = 80
HTTPS_PORT = 443
DNS_PORT = 53

# Sintetik login melumatlari -- real istifadeci/sifre DEYIL, yalniz demo ucun.
DEMO_USERNAME = "alice"
DEMO_PASSWORD = "Summer2024!"


def eth_ip(src_mac, dst_mac, src_ip, dst_ip):
    return Ether(src=src_mac, dst=dst_mac) / IP(src=src_ip, dst=dst_ip)


def build_packets() -> list:
    pkts = []
    seq_c = 1000
    seq_s = 5000

    # --- 1) DNS sorgusu: secure-bank.example -> 192.0.2.20 (yalniz nümunə etibarli ad) ---
    qname = "secure-bank.example"
    dns_q = (
        eth_ip(CLIENT_MAC, SERVER_MAC, CLIENT_IP, DNS_IP)
        / UDP(sport=52000, dport=DNS_PORT)
        / DNS(id=0xAAAA, qr=0, rd=1, qdcount=1, qd=DNSQR(qname=qname))
    )
    dns_r = (
        eth_ip(SERVER_MAC, CLIENT_MAC, DNS_IP, CLIENT_IP)
        / UDP(sport=DNS_PORT, dport=52000)
        / DNS(
            id=0xAAAA, qr=1, aa=1, rd=1, ra=1, qdcount=1, ancount=1,
            qd=DNSQR(qname=qname),
            an=DNSRR(rrname=qname, type="A", ttl=60, rdata=SERVER_IP),
        )
    )
    pkts += [dns_q, dns_r]

    # --- 2) TCP 3-way handshake, HTTP (80/tcp) ---
    pkts.append(eth_ip(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP)
                / TCP(sport=CLIENT_PORT, dport=HTTP_PORT, flags="S", seq=seq_c))
    pkts.append(eth_ip(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP)
                / TCP(sport=HTTP_PORT, dport=CLIENT_PORT, flags="SA", seq=seq_s, ack=seq_c + 1))
    seq_c += 1
    pkts.append(eth_ip(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP)
                / TCP(sport=CLIENT_PORT, dport=HTTP_PORT, flags="A", seq=seq_c, ack=seq_s + 1))
    seq_s += 1

    # --- 3) HTTP GET / (login sehifesi istenilir) ---
    get_req = b"GET / HTTP/1.1\r\nHost: secure-bank.example\r\nUser-Agent: NVPL-Lab/1.0\r\n\r\n"
    pkts.append(eth_ip(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP)
                / TCP(sport=CLIENT_PORT, dport=HTTP_PORT, flags="PA", seq=seq_c, ack=seq_s)
                / Raw(load=get_req))
    seq_c += len(get_req)

    get_body = b"<html><body><form method=POST action=/login>...</form></body></html>"
    get_resp = (
        b"HTTP/1.1 200 OK\r\nServer: NVPL-Lab-Server/1.0\r\nContent-Type: text/html\r\n"
        + f"Content-Length: {len(get_body)}\r\n\r\n".encode() + get_body
    )
    pkts.append(eth_ip(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP)
                / TCP(sport=HTTP_PORT, dport=CLIENT_PORT, flags="PA", seq=seq_s, ack=seq_c)
                / Raw(load=get_resp))
    seq_s += len(get_resp)
    pkts.append(eth_ip(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP)
                / TCP(sport=CLIENT_PORT, dport=HTTP_PORT, flags="A", seq=seq_c, ack=seq_s))

    # --- 4) HTTP POST /login - acig metnde istifadeci adi/sifre (VULN-numunesi) ---
    body = f"username={DEMO_USERNAME}&password={DEMO_PASSWORD}".encode()
    post_req = (
        b"POST /login HTTP/1.1\r\nHost: secure-bank.example\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        + f"Content-Length: {len(body)}\r\n\r\n".encode() + body
    )
    pkts.append(eth_ip(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP)
                / TCP(sport=CLIENT_PORT, dport=HTTP_PORT, flags="PA", seq=seq_c, ack=seq_s)
                / Raw(load=post_req))
    seq_c += len(post_req)

    post_resp = (
        b"HTTP/1.1 302 Found\r\nServer: NVPL-Lab-Server/1.0\r\n"
        b"Set-Cookie: session=0f3b9c2a7e1d4a5b8c6d9e0f1a2b3c4d\r\n"
        b"Location: /dashboard\r\nContent-Length: 0\r\n\r\n"
    )
    pkts.append(eth_ip(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP)
                / TCP(sport=HTTP_PORT, dport=CLIENT_PORT, flags="PA", seq=seq_s, ack=seq_c)
                / Raw(load=post_resp))
    seq_s += len(post_resp)
    pkts.append(eth_ip(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP)
                / TCP(sport=CLIENT_PORT, dport=HTTP_PORT, flags="A", seq=seq_c, ack=seq_s))

    # --- 5) TCP teardown (HTTP) ---
    pkts.append(eth_ip(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP)
                / TCP(sport=CLIENT_PORT, dport=HTTP_PORT, flags="FA", seq=seq_c, ack=seq_s))
    seq_c += 1
    pkts.append(eth_ip(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP)
                / TCP(sport=HTTP_PORT, dport=CLIENT_PORT, flags="FA", seq=seq_s, ack=seq_c))
    seq_s += 1
    pkts.append(eth_ip(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP)
                / TCP(sport=CLIENT_PORT, dport=HTTP_PORT, flags="A", seq=seq_c, ack=seq_s))

    # --- 6) HTTPS (443/tcp): TCP handshake + TLS gorunushu (sifrelenmish, oxunmaz) ---
    c2 = CLIENT_PORT + 1
    sc, ss = 9000, 20000
    pkts.append(eth_ip(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP)
                / TCP(sport=c2, dport=HTTPS_PORT, flags="S", seq=sc))
    pkts.append(eth_ip(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP)
                / TCP(sport=HTTPS_PORT, dport=c2, flags="SA", seq=ss, ack=sc + 1))
    sc += 1
    pkts.append(eth_ip(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP)
                / TCP(sport=c2, dport=HTTPS_PORT, flags="A", seq=sc, ack=ss + 1))
    ss += 1

    # TLS record basligi (handshake, tls1.2) + "ClientHello" etiketi, basliqdan sonraki
    # hisse real TLS handshake bayt-bayt deyil, YALNIZ formatin gorunushunu izah ucundur.
    tls_client_hello = bytes([0x16, 0x03, 0x03, 0x00, 0x2f]) + b"\x01" + os_random(0x2e)
    pkts.append(eth_ip(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP)
                / TCP(sport=c2, dport=HTTPS_PORT, flags="PA", seq=sc, ack=ss)
                / Raw(load=tls_client_hello))
    sc += len(tls_client_hello)

    tls_server_hello = bytes([0x16, 0x03, 0x03, 0x00, 0x3a]) + b"\x02" + os_random(0x39)
    pkts.append(eth_ip(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP)
                / TCP(sport=HTTPS_PORT, dport=c2, flags="PA", seq=ss, ack=sc)
                / Raw(load=tls_server_hello))
    ss += len(tls_server_hello)

    # Application Data: eyni "username=alice&password=Summer2024!" melumati, amma
    # bu sefer TLS Application Data kimi (0x17) sifrelenmish/tesadufi baytlarla temsil olunur.
    tls_app_data = bytes([0x17, 0x03, 0x03]) + len(body + b"\x10" * 16).to_bytes(2, "big") + os_random(len(body) + 16)
    pkts.append(eth_ip(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP)
                / TCP(sport=c2, dport=HTTPS_PORT, flags="PA", seq=sc, ack=ss)
                / Raw(load=tls_app_data))

    return pkts


def os_random(n: int) -> bytes:
    return bytes(random.getrandbits(8) for _ in range(n))


def main() -> int:
    random.seed(1337)  # reproduksiya olunan netice ucun sabit seed
    pkts = build_packets()
    wrpcap(str(OUT), pkts)
    print(f"Yaradildi: {OUT} ({len(pkts)} paket, {OUT.stat().st_size} bayt)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
