# proxy-checker

A fast, dependency-light checker for HTTP(S) and SOCKS5 proxy lists. Point it at a
text file of proxies and it tells you which ones are alive, how fast they are,
where they exit, and how much they leak.

It checks each proxy for:

- **Liveness** — does it actually connect and route a request?
- **Latency** — round-trip time in milliseconds.
- **Exit IP & country** — the address the target site actually sees.
- **Anonymity level** — `transparent`, `anonymous`, or `elite`, inferred from the
  headers the proxy forwards.

Everything runs locally and asynchronously, so checking a few thousand proxies
takes seconds, not minutes.

## Install

```bash
git clone https://github.com/<your-username>/proxy-checker.git
cd proxy-checker
pip install -r requirements.txt
```

Requires Python 3.9+.

## Usage

```bash
python proxy_checker.py proxies.txt
```

With options:

```bash
# Write a full CSV report and raise concurrency
python proxy_checker.py proxies.txt --output results.csv --concurrency 100

# Treat bare ip:port lines as SOCKS5, with a longer timeout
python proxy_checker.py proxies.txt --scheme socks5 --timeout 15
```

| Flag | Default | Description |
|------|---------|-------------|
| `-o, --output` | – | Write full results to a CSV file |
| `-c, --concurrency` | `50` | Max simultaneous checks |
| `-t, --timeout` | `10` | Per-proxy timeout, in seconds |
| `-s, --scheme` | `http` | Scheme assumed for bare `ip:port` lines |

## Input format

One proxy per line. Blank lines and lines starting with `#` are ignored. All of
these work:

```
203.0.113.10:8080
203.0.113.11:8080:user:pass
user:pass@203.0.113.12:8080
socks5://203.0.113.13:1080
http://user:pass@203.0.113.14:8080
```

See [`example_proxies.txt`](example_proxies.txt) for a template.

## Example output

```
PROXY                                  MS  EXIT IP         COUNTRY           ANON
------------------------------------------------------------------------------------
203.0.113.12:8080                     241  45.87.x.x       United States     elite
203.0.113.10:8080                     318  185.22.x.x      Germany           anonymous
203.0.113.11:8080                     602  91.108.x.x      Netherlands       transparent
------------------------------------------------------------------------------------
Alive: 3   Dead: 1   Total: 4
```

## How the anonymity check works

The checker sends a request through the proxy to a header-echo endpoint and
inspects what arrives:

- **transparent** — the proxy passes your real IP through (e.g. in
  `X-Forwarded-For`). The target can see who you are.
- **anonymous** — the proxy announces itself via headers like `Via` or
  `X-Forwarded-For`, but does not leak your real IP.
- **elite** — none of the usual proxy-revealing headers are present; the request
  looks like an ordinary direct connection.

The exit-IP check uses [httpbin](https://httpbin.org/get); country lookup uses a
public IP API. No proxy credentials or results are sent anywhere else.

## Notes

- TLS verification is disabled for the check request, since many proxies
  intercept the test endpoint — this is expected for a reachability probe and
  does not affect how the proxy behaves for your real traffic.
- Country lookups are best-effort and rate-limited by the public API; for large
  lists, rely on the exit IP and resolve geolocation in bulk separately.

## License

MIT — see [LICENSE](LICENSE).

---

Maintained by [Alex Young](https://papaproxy.net/docs/author/alex-young.php) —
data professional since 2006, proxy specialist since 2011, founder of
[PapaProxy.net](https://papaproxy.net). If you need a clean pool of datacenter or
ISP proxies to run this against, that's what we do.
