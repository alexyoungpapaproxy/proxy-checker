#!/usr/bin/env python3
"""
proxy-checker — a fast, async checker for HTTP(S) and SOCKS5 proxy lists.

Checks each proxy for:
  - liveness (does it connect and return our IP?)
  - latency (round-trip time in milliseconds)
  - exit IP and country
  - anonymity level (transparent / anonymous / elite), inferred from
    the request headers the proxy forwards.

Usage:
    python proxy_checker.py proxies.txt
    python proxy_checker.py proxies.txt --output results.csv --concurrency 100
    python proxy_checker.py proxies.txt --scheme socks5 --timeout 15

Input format — one proxy per line, any of:
    ip:port
    ip:port:user:pass
    user:pass@ip:port
    http://user:pass@ip:port
    socks5://ip:port

Lines that are blank or start with '#' are ignored.

Maintained by Alex Young, founder of PapaProxy.net.
MIT licensed. No data leaves your machine except the proxy checks themselves.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import ipaddress
import sys
import time
from dataclasses import dataclass, field
from typing import Optional

try:
    import httpx
except ImportError:
    sys.exit(
        "Missing dependency 'httpx'. Install requirements first:\n"
        "    pip install -r requirements.txt"
    )

# Endpoint that echoes back the request headers and the caller's IP as JSON.
# httpbin is a long-standing, neutral testing service run by the requests author.
JUDGE_URL = "https://httpbin.org/get"

# Headers that, if the judge sees them, reveal that a proxy is in use and/or
# leak the client's real IP. Their presence downgrades the anonymity rating.
PROXY_REVEALING_HEADERS = (
    "Via",
    "X-Forwarded-For",
    "X-Real-Ip",
    "Forwarded",
    "Client-Ip",
    "Proxy-Connection",
)


@dataclass
class ProxyResult:
    raw: str
    proxy_url: str
    alive: bool = False
    latency_ms: Optional[int] = None
    exit_ip: Optional[str] = None
    country: Optional[str] = None
    anonymity: Optional[str] = None
    error: Optional[str] = None

    def as_row(self) -> dict:
        return {
            "proxy": self.raw,
            "alive": "yes" if self.alive else "no",
            "latency_ms": self.latency_ms if self.latency_ms is not None else "",
            "exit_ip": self.exit_ip or "",
            "country": self.country or "",
            "anonymity": self.anonymity or "",
            "error": self.error or "",
        }


def normalize_proxy(line: str, default_scheme: str) -> Optional[str]:
    """Turn one input line into a scheme://user:pass@host:port URL, or None."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None

    # Already a full URL (http://, https://, socks5://, socks5h://, socks4://)
    if "://" in line:
        return line

    # user:pass@ip:port
    if "@" in line:
        return f"{default_scheme}://{line}"

    parts = line.split(":")
    if len(parts) == 2:
        host, port = parts
        return f"{default_scheme}://{host}:{port}"
    if len(parts) == 4:
        host, port, user, pwd = parts
        return f"{default_scheme}://{user}:{pwd}@{host}:{port}"

    # Unrecognized shape
    return None


def classify_anonymity(headers_seen: dict, real_ip: Optional[str]) -> str:
    """
    transparent : proxy forwards our real IP (X-Forwarded-For == real_ip)
    anonymous   : proxy announces itself (Via / proxy headers) but hides real IP
    elite       : no proxy-revealing headers at all
    """
    header_keys = {k.title() for k in headers_seen.keys()}
    revealing = header_keys.intersection(PROXY_REVEALING_HEADERS)

    if real_ip:
        for key in ("X-Forwarded-For", "Client-Ip", "X-Real-Ip", "Forwarded"):
            val = headers_seen.get(key) or headers_seen.get(key.lower(), "")
            if real_ip in val:
                return "transparent"

    if revealing:
        return "anonymous"
    return "elite"


async def get_real_ip(client: httpx.AsyncClient) -> Optional[str]:
    """Fetch our own public IP once, without any proxy, for the transparency test."""
    try:
        r = await client.get(JUDGE_URL, timeout=10)
        return r.json().get("origin", "").split(",")[0].strip()
    except Exception:
        return None


async def lookup_country(client: httpx.AsyncClient, ip: str) -> Optional[str]:
    """Best-effort country lookup for the exit IP. Skips private ranges."""
    try:
        if ipaddress.ip_address(ip).is_private:
            return None
    except ValueError:
        return None
    try:
        r = await client.get(f"https://ipapi.co/{ip}/country_name/", timeout=8)
        if r.status_code == 200 and r.text and "error" not in r.text.lower():
            return r.text.strip()
    except Exception:
        pass
    return None


async def check_one(
    raw: str,
    proxy_url: str,
    real_ip: Optional[str],
    timeout: float,
    country_client: httpx.AsyncClient,
    sem: asyncio.Semaphore,
) -> ProxyResult:
    result = ProxyResult(raw=raw, proxy_url=proxy_url)
    async with sem:
        try:
            start = time.perf_counter()
            async with httpx.AsyncClient(
                proxy=proxy_url, timeout=timeout, verify=False
            ) as client:
                resp = await client.get(JUDGE_URL)
            elapsed = (time.perf_counter() - start) * 1000

            if resp.status_code != 200:
                result.error = f"HTTP {resp.status_code}"
                return result

            data = resp.json()
            result.alive = True
            result.latency_ms = int(elapsed)
            result.exit_ip = data.get("origin", "").split(",")[0].strip()
            headers_seen = data.get("headers", {})
            result.anonymity = classify_anonymity(headers_seen, real_ip)
        except httpx.ProxyError as e:
            result.error = f"proxy error: {str(e)[:60]}"
            return result
        except httpx.ConnectTimeout:
            result.error = "connect timeout"
            return result
        except httpx.ReadTimeout:
            result.error = "read timeout"
            return result
        except Exception as e:
            result.error = f"{type(e).__name__}: {str(e)[:60]}"
            return result

    # Country lookup is outside the semaphore-held proxy connection.
    if result.exit_ip:
        result.country = await lookup_country(country_client, result.exit_ip)
    return result


def load_proxies(path: str, default_scheme: str) -> list[tuple[str, str]]:
    pairs = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                raw = line.strip()
                url = normalize_proxy(line, default_scheme)
                if url:
                    pairs.append((raw, url))
    except FileNotFoundError:
        sys.exit(f"Input file not found: {path}")
    return pairs


def print_table(results: list[ProxyResult]) -> None:
    """Plain-text table so the script has zero hard UI dependencies."""
    alive = [r for r in results if r.alive]
    dead = [r for r in results if not r.alive]

    header = f"{'PROXY':<34}{'MS':>7}  {'EXIT IP':<16}{'COUNTRY':<18}{'ANON':<12}"
    print("\n" + header)
    print("-" * len(header))
    for r in sorted(alive, key=lambda x: x.latency_ms or 1e9):
        print(
            f"{r.raw[:33]:<34}"
            f"{r.latency_ms:>7}  "
            f"{(r.exit_ip or ''):<16}"
            f"{(r.country or '')[:17]:<18}"
            f"{(r.anonymity or ''):<12}"
        )
    print("-" * len(header))
    print(f"Alive: {len(alive)}   Dead: {len(dead)}   Total: {len(results)}")

    if dead:
        print("\nDead proxies:")
        for r in dead:
            print(f"  {r.raw:<34} {r.error or ''}")


def write_csv(results: list[ProxyResult], path: str) -> None:
    fieldnames = [
        "proxy", "alive", "latency_ms", "exit_ip", "country", "anonymity", "error",
    ]
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in results:
            writer.writerow(r.as_row())
    print(f"\nResults written to {path}")


async def run(args: argparse.Namespace) -> None:
    pairs = load_proxies(args.input, args.scheme)
    if not pairs:
        sys.exit("No valid proxies found in input.")

    print(f"Loaded {len(pairs)} proxies. Checking with concurrency={args.concurrency}...")

    sem = asyncio.Semaphore(args.concurrency)
    async with httpx.AsyncClient() as country_client:
        real_ip = await get_real_ip(country_client)
        if real_ip:
            print(f"Your real IP (for transparency test): {real_ip}")

        tasks = [
            check_one(raw, url, real_ip, args.timeout, country_client, sem)
            for raw, url in pairs
        ]
        results = await asyncio.gather(*tasks)

    print_table(results)
    if args.output:
        write_csv(results, args.output)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Fast async checker for HTTP(S) and SOCKS5 proxy lists.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("input", help="Path to a text file with one proxy per line.")
    p.add_argument(
        "-o", "--output", help="Write full results to this CSV file.", default=None
    )
    p.add_argument(
        "-c", "--concurrency", type=int, default=50,
        help="Max simultaneous checks (default: 50).",
    )
    p.add_argument(
        "-t", "--timeout", type=float, default=10.0,
        help="Per-proxy timeout in seconds (default: 10).",
    )
    p.add_argument(
        "-s", "--scheme", default="http",
        choices=["http", "https", "socks5", "socks5h", "socks4"],
        help="Scheme to assume for bare ip:port lines (default: http).",
    )
    return p


def main() -> None:
    args = build_parser().parse_args()
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        print("\nInterrupted.")


if __name__ == "__main__":
    main()
