# detector.py
# Core DNS spoofing detection engine.
#
# Detection rules:
#   1. MULTIPLE_RESPONSES   — >1 distinct IP set for the same (txid, domain)
#   2. RESPONSE_TIME_ANOMALY — response arrives suspiciously fast (< MIN_RESP_MS)
#   3. IP_INCONSISTENCY      — IP changed vs trusted baseline for that domain
#   4. UNEXPECTED_RESPONSE   — response with no matching outgoing request

from __future__ import annotations

import time
import threading
from collections import defaultdict
from typing import Dict, List

import config
import logger


class DNSDetector:
    """
    Thread-safe DNS spoofing detector.

    Feed parsed packet dicts via process().
    Alerts are printed to the terminal immediately.
    All events and alerts are stored in memory for the REST API to serve.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()

        # Pending outgoing requests: txid → request dict
        self._pending: Dict[int, dict] = {}

        # Recent responses per (txid, domain): used for multiple-response check
        self._seen_responses: Dict[tuple, List[dict]] = defaultdict(list)

        # Trusted IP baseline: domain → {ip: count}
        self._trusted_ips: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))

        # Alert suppression: (domain, txid, reason) → last alert timestamp
        self._alerted: Dict[tuple, float] = {}
        self._ALERT_COOLDOWN = 5.0

        # ── Shared state for the REST API ──────────────────────────────
        self.recent_events: List[dict] = []   # last N normal + alert events
        self.alerts: List[dict] = []          # all alerts ever raised
        self._MAX_EVENTS = 200

        # Stats
        self.stats = {
            "requests":  0,
            "responses": 0,
            "alerts":    0,
        }

    # ── Public entry point ────────────────────────────────────────────

    def process(self, pkt: dict) -> None:
        """Call with a parsed packet dict from parser.parse()."""
        if not pkt:
            return
        with self._lock:
            if pkt["is_response"]:
                self._handle_response(pkt)
            else:
                self._handle_request(pkt)
            self._expire_stale_requests()

    # ── Request handling ──────────────────────────────────────────────

    def _handle_request(self, pkt: dict) -> None:
        self.stats["requests"] += 1
        logger.debug(f"Request  txid={pkt['txid']:#06x}  domain={pkt['domain']}")

        # Prevent memory unbounded growth
        if len(self._pending) >= 5000:
            oldest = min(self._pending, key=lambda k: self._pending[k]["timestamp"])
            del self._pending[oldest]

        self._pending[pkt["txid"]] = pkt

    # ── Response handling ─────────────────────────────────────────────

    def _handle_response(self, pkt: dict) -> None:
        self.stats["responses"] += 1
        txid    = pkt["txid"]
        domain  = pkt["domain"]
        answers = pkt["answers"]
        now     = pkt["timestamp"]

        logger.debug(f"Response txid={txid:#06x}  domain={domain}  ips={answers}")

        # ── Rule 4: Unexpected response (no matching request) ──────────
        req = self._pending.get(txid)
        if req is None:
            self._raise_alert(domain, txid, "UNEXPECTED_RESPONSE",
                              f"Response txid={txid:#06x} has no recorded outgoing query")
            return

        # ── Rule 2: Response time anomaly ──────────────────────────────
        resp_ms = (now - req["timestamp"]) * 1000.0
        non_local = [ip for ip in answers if not ip.startswith("127.")]
        if resp_ms < config.MIN_RESP_MS and non_local:
            self._raise_alert(domain, txid, "RESPONSE_TIME_ANOMALY",
                              f"Response in {resp_ms:.3f} ms "
                              f"(threshold {config.MIN_RESP_MS} ms). "
                              f"IPs: {non_local}")

        # ── Record this response for multi-response window ─────────────
        key = (txid, domain)
        self._seen_responses[key].append({"ips": answers, "timestamp": now})
        self._seen_responses[key] = [
            r for r in self._seen_responses[key]
            if now - r["timestamp"] <= config.MULTI_RESP_WINDOW_SEC
        ]

        # ── Rule 1: Multiple distinct responses ────────────────────────
        unique_sets = {frozenset(r["ips"]) for r in self._seen_responses[key]}
        if len(unique_sets) > 1:
            self._raise_alert(domain, txid, "MULTIPLE_RESPONSES",
                              f"{len(unique_sets)} distinct answer sets within "
                              f"{config.MULTI_RESP_WINDOW_SEC}s: "
                              f"{[list(s) for s in unique_sets]}")

        # ── Rule 3: IP inconsistency vs trusted baseline ───────────────
        for ip in answers:
            if ip.startswith("127."):
                continue
            trusted = self._trusted_ips[domain]
            for seen_ip, count in trusted.items():
                if seen_ip != ip and count >= config.TRUST_THRESHOLD:
                    self._raise_alert(domain, txid, "IP_INCONSISTENCY",
                                      f"Previously resolved to {seen_ip} "
                                      f"(seen {count}x); now resolving to {ip}")
            trusted[ip] += 1

        # ── Normal: log and record event ───────────────────────────────
        if not self._was_alerted(domain, txid):
            for ip in answers:
                logger.ok(domain, ip, txid)
            display_ip = answers[0] if answers else "(no A/AAAA)"
            self._add_event("OK", domain, display_ip, txid, None)

        # Clean up matched request
        self._pending.pop(txid, None)

    # ── Alert helpers ─────────────────────────────────────────────────

    def _raise_alert(self, domain: str, txid: int, reason: str, details: str) -> None:
        key = (domain, txid, reason)
        now = time.time()
        if now - self._alerted.get(key, 0.0) < self._ALERT_COOLDOWN:
            logger.debug(f"Alert suppressed (cooldown): {reason} {domain}")
            return

        self._alerted[key] = now
        self.stats["alerts"] += 1
        logger.alert(domain, reason, details)

        record = {
            "type":      "ALERT",
            "domain":    domain,
            "txid":      hex(txid),
            "reason":    reason,
            "details":   details,
            "timestamp": now,
        }
        self.alerts.append(record)
        self._add_event("ALERT", domain, "", txid, reason)

    def _was_alerted(self, domain: str, txid: int) -> bool:
        return any(k[0] == domain and k[1] == txid for k in self._alerted)

    # ── Event log ─────────────────────────────────────────────────────

    def _add_event(self, status: str, domain: str, ip: str,
                   txid: int, reason) -> None:
        event = {
            "status":    status,
            "domain":    domain,
            "ip":        ip,
            "txid":      hex(txid),
            "reason":    reason,
            "timestamp": time.time(),
        }
        self.recent_events.append(event)
        if len(self.recent_events) > self._MAX_EVENTS:
            self.recent_events.pop(0)

    # ── Expiry ────────────────────────────────────────────────────────

    def _expire_stale_requests(self) -> None:
        cutoff = time.time() - config.REQUEST_TTL_SEC
        stale  = [t for t, r in self._pending.items() if r["timestamp"] < cutoff]
        for t in stale:
            logger.debug(f"Expired unmatched request txid={t:#06x} "
                         f"domain={self._pending[t]['domain']}")
            del self._pending[t]