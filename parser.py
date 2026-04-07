# parser.py
# Converts a raw Scapy DNS packet into a clean Python dictionary.
# Returns None if the packet is not a valid DNS query or response.

from __future__ import annotations
import time
from typing import Optional

import logger


def parse(pkt) -> Optional[dict]:
    """
    Extract DNS fields from a Scapy packet.

    Returns a dict with keys:
        txid        - int   : DNS transaction ID
        domain      - str   : queried domain (lowercase, no trailing dot)
        qtype       - str   : query type, e.g. "A", "AAAA"
        src_ip      - str   : source IP address
        dst_ip      - str   : destination IP address
        is_response - bool  : True if this is a DNS response (QR=1)
        answers     - list  : list of resolved IP strings (responses only)
        timestamp   - float : epoch time of capture
    """
    try:
        from scapy.layers.inet import IP, UDP
        from scapy.layers.dns import DNS, DNSQR, DNSRR

        if not (pkt.haslayer(IP) and pkt.haslayer(UDP) and pkt.haslayer(DNS)):
            return None

        dns = pkt["DNS"]
        ip  = pkt["IP"]

        if dns.qdcount < 1 or dns.qd is None:
            return None

        # --- Transaction ID ---
        txid = int(dns.id)

        # --- Is this a response? ---
        is_response = bool(dns.qr == 1)

        # --- Domain name ---
        raw = dns.qd.qname
        domain = (raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw))
        domain = domain.rstrip(".").lower()

        # --- Query type ---
        qtype = _qtype_str(dns.qd.qtype)

        # --- Answer IPs (only in responses) ---
        answers: list[str] = []
        if is_response and dns.ancount > 0 and dns.an is not None:
            rr = dns.an
            while rr is not None:
                try:
                    if rr.type in (1, 28):          # A or AAAA
                        rdata = rr.rdata
                        if isinstance(rdata, bytes):
                            answers.append(_bytes_to_ip(rdata))
                        else:
                            answers.append(str(rdata))
                    # Walk the linked list of RRs
                    nxt = rr.payload
                    rr  = nxt if (nxt and hasattr(nxt, "type")) else None
                except Exception:
                    break

        result = {
            "txid":        txid,
            "domain":      domain,
            "qtype":       qtype,
            "src_ip":      ip.src,
            "dst_ip":      ip.dst,
            "is_response": is_response,
            "answers":     answers,
            "timestamp":   time.time(),
        }

        logger.debug(f"Parsed: {result}")
        return result

    except Exception as exc:
        logger.debug(f"parse() skipped packet — {type(exc).__name__}: {exc}")
        return None


# ── Helpers ───────────────────────────────────────────────────────────────

_QTYPE_MAP = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA",
    12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
    33: "SRV", 255: "ANY",
}


def _qtype_str(n: int) -> str:
    return _QTYPE_MAP.get(n, str(n))


def _bytes_to_ip(raw: bytes) -> str:
    import socket
    try:
        if len(raw) == 4:
            return socket.inet_ntoa(raw)
        return socket.inet_ntop(socket.AF_INET6, raw)
    except Exception:
        return raw.hex()