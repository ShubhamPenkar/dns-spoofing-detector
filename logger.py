

# logger.py
# Coloured terminal output for the DNS Spoofing Detector.

import time
from datetime import datetime
from colorama import Fore, Style, init
import config

init(autoreset=True)


def _ts() -> str:
    """Return current time as HH:MM:SS.mmm string."""
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]


def info(msg: str) -> None:
    if config.LOG_LEVEL in ("INFO", "DEBUG"):
        print(f"{Fore.CYAN}[{_ts()}] [INFO]  {msg}{Style.RESET_ALL}")


def debug(msg: str) -> None:
    if config.LOG_LEVEL == "DEBUG":
        print(f"{Fore.WHITE}[{_ts()}] [DEBUG] {msg}{Style.RESET_ALL}")


def warn(msg: str) -> None:
    print(f"{Fore.YELLOW}[{_ts()}] [WARN]  {msg}{Style.RESET_ALL}")


def ok(domain: str, ip: str, txid: int) -> None:
    """Log a clean, benign DNS resolution."""
    print(
        f"{Fore.GREEN}[{_ts()}] [OK]    "
        f"{domain:40s} → {ip:18s} (txid={txid:#06x}){Style.RESET_ALL}"
    )


def alert(domain: str, reason: str, details: str = "") -> None:
    """Print a prominent spoofing alert to the terminal."""
    sep = "=" * 65
    print(f"\n{Fore.RED}{sep}")
    print(f"  ALERT: DNS Spoofing Detected")
    print(f"  Domain  : {domain}")
    print(f"  Reason  : {reason}")
    if details:
        print(f"  Details : {details}")
    print(f"  Time    : {_ts()}")
    print(f"{sep}{Style.RESET_ALL}\n")