#!/usr/bin/env python3
"""NV ProjectLab -- Task 2: Network Traffic Analysis.

Avtomatik yoxlama skripti. Yalniz lokal, sintetik PCAP faylini
(lab/sample_capture.pcap) analiz edir. HEC BIR shebeke interfeysini
dinlemir (sniff etmir), hec bir real/xarici hosta qoshulmur.

Ishe salinma: python3 tests/verify.py
"""
from __future__ import annotations

import pathlib
import sys

from scapy.all import rdpcap
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw

PCAP = pathlib.Path(__file__).resolve().parent.parent / "lab" / "sample_capture.pcap"

# Bu PCAP yalniz RFC 5737 (TEST-NET) sened-ucun-ayrilmish unvanlari isledir.
ALLOWED_NETS = ("192.0.2.", "198.51.100.")

RESULTS: list[tuple[str, str, bool, str]] = []


def record(check_id: str, name: str, passed: bool, detail: str) -> None:
    RESULTS.append((check_id, name, passed, detail))
    print(f"[{'PASS' if passed else 'FAIL'}] {check_id} {name} -> {detail}")


def guard_synthetic_only(pkts) -> None:
    """Bu PCAP-da butun IP unvanlarinin sened-ucun-ayrilmish (RFC 5737)
    diapazonda oldugunu tesdiqleyir - real trafik qarishmayib."""
    for p in pkts:
        if p.haslayer(IP):
            src, dst = p[IP].src, p[IP].dst
            for ip in (src, dst):
                if not ip.startswith(ALLOWED_NETS):
                    print(f"[ABORT] '{ip}' sened-ucun-ayrilmish diapazonda deyil. "
                          f"Bu skript yalniz sintetik RFC5737 trafiki qebul edir.", file=sys.stderr)
                    sys.exit(1)


def main() -> int:
    if not PCAP.exists():
        print(f"PCAP tapilmadi: {PCAP}\nEvvelce ishe salin: python3 lab/generate_pcap.py", file=sys.stderr)
        return 1

    pkts = rdpcap(str(PCAP))
    guard_synthetic_only(pkts)

    record("CAP-1", "pcap faylinda paket sayi (>0)", len(pkts) > 0, f"{len(pkts)} paket")

    tcp_count = sum(1 for p in pkts if p.haslayer(TCP))
    udp_count = sum(1 for p in pkts if p.haslayer(UDP))
    dns_count = sum(1 for p in pkts if p.haslayer(DNS))
    record("CAP-2", "protokol bolgusu (TCP/UDP/DNS)", tcp_count > 0 and dns_count > 0,
           f"TCP={tcp_count} UDP={udp_count} DNS={dns_count}")

    # --- DNS sorgusunun duzgun parse olunmasi ---
    dns_queries = [p for p in pkts if p.haslayer(DNS) and p[DNS].qr == 0]
    qname = None
    if dns_queries:
        qd = dns_queries[0][DNS].qd
        qname = qd.qname.decode(errors="replace").rstrip(".") if qd else None
    record("CAP-3", "DNS sorgusunda domen adi oxunur", qname == "secure-bank.example", str(qname))

    # --- HTTP POST /login -> acig metnde istifadeci adi/sifre tapilir ---
    http_payloads = [bytes(p[Raw].load) for p in pkts if p.haslayer(Raw) and p.haslayer(TCP) and p[TCP].dport == 80]
    creds = None
    for payload in http_payloads:
        if b"username=" in payload and b"password=" in payload:
            try:
                body = payload.split(b"\r\n\r\n", 1)[1].decode()
                creds = dict(kv.split("=", 1) for kv in body.split("&"))
            except Exception:
                pass
    found_creds = bool(creds and "username" in creds and "password" in creds)
    record(
        "VULN-1",
        "HTTP (port 80) -> acig metnde login melumati tapilir",
        found_creds,
        f"username={creds.get('username')!r} password={'*' * len(creds.get('password', ''))} "
        f"(uzunluq gosterilir, deyer gizlenib)" if found_creds else "tapilmadi",
    )

    # --- HTTPS (443/tcp) -> eyni melumat endi "oxunmaz" (duz ASCII deyil) gorunur ---
    https_payloads = [bytes(p[Raw].load) for p in pkts if p.haslayer(Raw) and p.haslayer(TCP) and p[TCP].dport == 443]
    tls_app_data = https_payloads[-1] if https_payloads else b""
    looks_like_tls_record = len(tls_app_data) > 5 and tls_app_data[0] == 0x17 and tls_app_data[1:3] == b"\x03\x03"
    is_plaintext_readable = b"username=" in tls_app_data or b"password=" in tls_app_data
    record(
        "FIX-1",
        "HTTPS (port 443) -> ayni melumat acig metnde GORUNMUR",
        looks_like_tls_record and not is_plaintext_readable,
        f"TLS record basligi=0x{tls_app_data[:3].hex() if tls_app_data else ''}, "
        f"acig metn tapildimi={is_plaintext_readable}",
    )

    print("\n=== XULASE ===")
    passed = sum(1 for *_, ok, _ in RESULTS if ok)
    total = len(RESULTS)
    for check_id, name, ok, _ in RESULTS:
        print(f"{check_id:8s} {name:55s} {'OK' if ok else 'FAIL'}")
    print(f"\nNeticeler: {passed}/{total} keciddi.")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
