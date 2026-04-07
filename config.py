import os

# --- Sniffing ---
SNIFF_INTERFACE   = os.environ.get("SNIFF_INTERFACE", None)
SNIFF_FILTER      = "udp port 53"

# --- Detection thresholds ---
REQUEST_TTL_SEC       = 10.0
MULTI_RESP_WINDOW_SEC = 2.0
MIN_RESP_MS           = 0.5
TRUST_THRESHOLD       = 2

# --- Flask API ---
# On Render, PORT is injected automatically. Locally defaults to 5000.
FLASK_HOST  = "0.0.0.0"
FLASK_PORT  = int(os.environ.get("PORT", 5000))
FLASK_DEBUG = False

# --- Cloud mode: disable sniffer automatically when running on Render ---
IS_CLOUD = os.environ.get("IS_CLOUD", "false").lower() == "true"

# --- Logging ---
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")
