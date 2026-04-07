# api.py
# Flask REST API for the DNS Spoofing Detector.
#
# Endpoints:
#   GET /              — health check
#   GET /api/stats     — request/response/alert counts
#   GET /api/events    — last 200 DNS events (OK + ALERT)
#   GET /api/alerts    — all alerts raised in this session
#   POST /api/test     — inject a synthetic test (no root needed)

from flask import Flask, jsonify
from flask_cors import CORS          # ← NEW
import time

import logger
import config

app = Flask(__name__)
CORS(app)                            # ← NEW — allows dashboard to connect

# The detector instance is injected by main.py at startup
_detector = None


def init_app(detector) -> None:
    """Call this from main.py before app.run()."""
    global _detector
    _detector = detector


# ── Routes ────────────────────────────────────────────────────────────────

@app.get("/")
def health():
    return jsonify({
        "status":  "running",
        "service": "DNS Spoofing Detector",
        "time":    time.time(),
    })


@app.get("/api/stats")
def get_stats():
    if _detector is None:
        return jsonify({"error": "Detector not initialised"}), 500
    return jsonify(_detector.stats)


@app.get("/api/events")
def get_events():
    if _detector is None:
        return jsonify({"error": "Detector not initialised"}), 500
    return jsonify(_detector.recent_events)


@app.get("/api/alerts")
def get_alerts():
    if _detector is None:
        return jsonify({"error": "Detector not initialised"}), 500
    return jsonify(_detector.alerts)


@app.post("/api/test")
def run_test():
    """
    Inject synthetic packets to verify all 4 detection rules.
    Safe to call without root — no real sniffing involved.
    """
    if _detector is None:
        return jsonify({"error": "Detector not initialised"}), 500

    _run_synthetic_test(_detector)
    return jsonify({
        "message": "Synthetic test complete. Check terminal for alerts.",
        "stats":   _detector.stats,
    })


# ── Synthetic test helper ─────────────────────────────────────────────────

def _run_synthetic_test(detector) -> None:
    now = time.time()

    def req(txid, domain, t=None):
        return {"txid": txid, "domain": domain, "qtype": "A",
                "src_ip": "192.168.1.10", "dst_ip": "8.8.8.8",
                "is_response": False, "answers": [],
                "timestamp": t or now}

    def resp(txid, domain, ips, t=None):
        return {"txid": txid, "domain": domain, "qtype": "A",
                "src_ip": "8.8.8.8", "dst_ip": "192.168.1.10",
                "is_response": True, "answers": ips,
                "timestamp": t or now + 0.05}

    logger.info("── Synthetic Test: Normal resolution ──")
    detector.process(req(0x1001, "example.com"))
    detector.process(resp(0x1001, "example.com", ["93.184.216.34"]))

    logger.info("── Synthetic Test: Multiple responses ──")
    detector.process(req(0x2001, "bank.com"))
    detector.process(resp(0x2001, "bank.com", ["1.2.3.4"], now + 0.05))
    detector.process(resp(0x2001, "bank.com", ["5.6.7.8"], now + 0.10))

    logger.info("── Synthetic Test: Response time anomaly ──")
    detector.process(req(0x3001, "shop.com"))
    detector.process(resp(0x3001, "shop.com", ["9.9.9.9"], now + 0.0001))

    logger.info("── Synthetic Test: IP inconsistency ──")
    for i in range(3):
        detector.process(req(0x4000 + i, "trusted.com"))
        detector.process(resp(0x4000 + i, "trusted.com", ["203.0.113.10"]))
    detector.process(req(0x4010, "trusted.com"))
    detector.process(resp(0x4010, "trusted.com", ["198.51.100.99"]))

    logger.info("── Synthetic Test: Unexpected response ──")
    detector.process(resp(0x9999, "evil.com", ["6.6.6.6"]))