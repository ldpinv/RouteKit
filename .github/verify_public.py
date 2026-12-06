#!/usr/bin/env python3
"""Check the public main rule URLs against the checked-out, validated publication."""
import concurrent.futures
import subprocess
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = "https://raw.githubusercontent.com/ldpinv/RouteKit/main/"


def check(item):
    path, expected = item
    try:
        request = urllib.request.Request(BASE + path, headers={"User-Agent": "RouteKit-publication-check"})
        with urllib.request.urlopen(request, timeout=20) as response:
            return path, response.read() == expected
    except (OSError, ValueError):
        return path, False


def main():
    paths = subprocess.check_output(["git", "ls-files", "--", "Surge", "Egern"], cwd=ROOT).decode().splitlines()
    pending = {p: (ROOT / p).read_bytes() for p in paths}
    total = len(pending)
    if not total:
        raise SystemExit("No published rules to verify")
    for attempt in range(8):
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(check, pending.items()))
        pending = {p: pending[p] for p, ok in results if not ok}
        if not pending:
            print(f"Public main URLs verified: {total}; bytes match validated publication.")
            return
        print(f"Public URL verification {attempt + 1}/8: {len(pending)} pending", flush=True)
        if attempt < 7:
            time.sleep(30)
    raise SystemExit("Public URL verification failed: " + ", ".join(sorted(pending)))


if __name__ == "__main__":
    main()
