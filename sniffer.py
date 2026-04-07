# sniffer.py
# Runs Scapy sniffing in a background daemon thread.
# Feeds each captured packet into the DNSDetector.

from __future__ import annotations

import threading
import logger
import config
import parser as pkt_parser


class DNSSniffer:
    """
    Wraps Scapy's sniff() in a daemon thread so Flask can run
    concurrently in the main thread.
    """

    def __init__(self, detector, iface: str | None = None) -> None:
        self._detector = detector
        self._iface    = iface or config.SNIFF_INTERFACE  # CLI arg overrides config
        self._thread   = None
        self._running  = False

    def start(self) -> None:
        if self._running:
            logger.warn("Sniffer already running.")
            return
        self._running = True
        self._thread  = threading.Thread(target=self._sniff_loop, daemon=True)
        self._thread.start()
        logger.info(f"Sniffer started on interface: {self._iface or 'auto'}")

    def stop(self) -> None:
        self._running = False
        logger.info("Sniffer stopped.")

    def _sniff_loop(self) -> None:
        try:
            from scapy.all import sniff
        except ImportError:
            logger.warn("Scapy not installed — sniffer disabled.")
            return

        def _callback(pkt):
            if not self._running:
                return
            parsed = pkt_parser.parse(pkt)
            if parsed:
                self._detector.process(parsed)

        try:
            sniff(
                iface=self._iface,      # uses CLI value if provided, else config/auto
                filter=config.SNIFF_FILTER,
                prn=_callback,
                store=False,
            )
        except PermissionError:
            logger.warn("Permission denied — restart with sudo/admin privileges.")
        except OSError as exc:
            logger.warn(f"Sniffer OS error: {exc} — check interface name with: python -c \"from scapy.all import get_if_list; print(get_if_list())\"")
        except Exception as exc:
            logger.warn(f"Sniffer error: {exc}")