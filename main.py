# main.py
import argparse
import os

import config
import logger
from detector import DNSDetector
from sniffer  import DNSSniffer
from api      import app, init_app


def parse_args():
    p = argparse.ArgumentParser(description="DNS Spoofing Detector — Backend")
    p.add_argument("-i", "--interface", default=None,
                   help='Network interface to sniff on (e.g. "Wi-Fi", "eth0").')
    p.add_argument("--test",     action="store_true", help="Run synthetic test then start API")
    p.add_argument("--no-sniff", action="store_true", help="Start API without live sniffing")
    p.add_argument("--debug",    action="store_true", help="Enable verbose debug logging")
    return p.parse_args()


def main():
    args = parse_args()

    if args.debug:
        config.LOG_LEVEL = "DEBUG"

    print("=" * 65)
    print("  DNS Spoofing Detector — Backend")
    print(f"  API  : http://{config.FLASK_HOST}:{config.FLASK_PORT}")
    print(f"  Cloud: {config.IS_CLOUD}")
    print("=" * 65)

    detector = DNSDetector()
    init_app(detector)

    if args.test:
        logger.info("Running synthetic test before starting API...")
        from api import _run_synthetic_test
        _run_synthetic_test(detector)
        logger.info("Synthetic test complete.\n")

    # Disable sniffing on cloud (no network access) or if --no-sniff passed
    sniff_disabled = args.no_sniff or config.IS_CLOUD
    if not sniff_disabled:
        sniffer = DNSSniffer(detector, iface=args.interface)
        sniffer.start()
        logger.info(f"Sniffing on interface: {args.interface or 'auto'}")
    else:
        if config.IS_CLOUD:
            logger.info("Cloud mode detected — sniffing disabled. API-only mode.")
        else:
            logger.info("Sniffing disabled (--no-sniff). API-only mode.")

    logger.info(f"Starting Flask on {config.FLASK_HOST}:{config.FLASK_PORT} ...")
    app.run(
        host=config.FLASK_HOST,
        port=config.FLASK_PORT,
        debug=config.FLASK_DEBUG,
        use_reloader=False,
    )


if __name__ == "__main__":
    main()
