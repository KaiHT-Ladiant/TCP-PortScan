<h1 align="center">TCP-PortScan</h1>

<p align="center">
  TCP port scanner for <strong>IP or domain</strong>.<br />
  Well-known service names + banner / HTTP probe, including non-standard ports.
</p>

<p align="center">
  <a href="./LICENSE"><img alt="License" src="https://img.shields.io/badge/license-MIT-blue.svg" /></a>
  <img alt="PowerShell 5.1+" src="https://img.shields.io/badge/PowerShell-5.1%2B-5391FE" />
  <img alt="Python 3.8+" src="https://img.shields.io/badge/Python-3.8%2B-3776AB" />
</p>

<p align="center">
  <a href="./README.ko.md">한국어</a>
</p>

---

Helper for **authorized** penetration testing and lab work.

> Use only on targets you are allowed to test.

---

## Features

| Area | What it does |
|------|----------------|
| Target | IPv4 / IPv6 / hostname / domain (`Dns.GetHostAddresses` / `getaddrinfo`) |
| Ports | Common list (default), nmap-style spec, range, or **full TCP 1–65535** |
| Service | IANA-style name when known; otherwise `unknown` until a banner/probe matches |
| Banner | SSH/FTP/SMTP-style greetings, HTTP `HEAD` + `Server`, TLS cert CN |
| Custom ports | Open ports **outside** well-known list are still scanned; silent ports get an HTTP HEAD fallback |
| Speed | Thread pool (PowerShell RunspacePool / Python `ThreadPoolExecutor`). Full scan auto-raises workers |

Default is the common-port list so a recon pass stays quick. Full 65535 is opt-in (`-Full` / `--full` / `-p 1-65535`).

---

## Layout

```text
PortScan.ps1         Windows PowerShell 5.1 / PowerShell 7 (concurrent, full range)
portscan.py          Python 3.8+ (Linux / macOS / Windows)
PortScan-paste.ps1   File-less paste for a restricted PS session
```

---

## Usage

### PowerShell

```powershell
# common ports
.\PortScan.ps1 example.com

# every TCP port 1-65535
.\PortScan.ps1 example.com -Full
.\PortScan.ps1 10.0.0.1 -p 1-65535

# mixed spec (single + range). 31337 is not well-known — still scanned
.\PortScan.ps1 10.0.0.1 -p 80,443,8000-8100,31337

# inclusive range
.\PortScan.ps1 example.com -StartPort 1 -EndPort 1024

# faster full scan on a quiet LAN
.\PortScan.ps1 10.0.0.1 -Full -Threads 250 -TimeoutMs 400

# objects for the pipeline
.\PortScan.ps1 10.0.0.1 -p 22,80,443 | Format-Table Port, Service, Banner
```

If execution policy blocks the file:

```powershell
powershell -ExecutionPolicy Bypass -File .\PortScan.ps1 example.com -Full
```

### Python

```bash
python3 portscan.py example.com
python3 portscan.py example.com --full
python3 portscan.py 10.0.0.1 -p 1-65535
python3 portscan.py 10.0.0.1 -p 80,443,8000-8100,31337
python3 portscan.py example.com --range 1-1024
python3 portscan.py 10.0.0.1 --full --threads 250 --timeout 0.4
```

### File-less paste

Open `PortScan-paste.ps1`, set `$t`, optionally `$ports = 1..65535`, paste into the session.
That loop is sequential — use `PortScan.ps1 -Full` for a real 65535-port run.

---

## Port selection

| Intent | PowerShell | Python |
|--------|------------|--------|
| Common (~70) | `.\PortScan.ps1 HOST` | `python3 portscan.py HOST` |
| All TCP | `-Full` or `-p 1-65535` | `--full` or `-p 1-65535` |
| Range | `-StartPort 1 -EndPort 1024` or `-p 1-1024` | `--range 1-1024` or `-p 1-1024` |
| List / mix | `-p 22,80,443,8000-8100,31337` | `-p 22,80,443,8000-8100,31337` |

Valid numbers are **1–65535**. Well-known mapping is only a *name* table. A listen on `18080` / `31337` / any high port is still reported; if the banner or HTTP probe matches, `SERVICE` is filled in.

Full scan timing (ballpark):

- Mostly RST (typical host): tens of seconds at 200+ threads
- Heavy filtering (timeout per port): several minutes — drop `-TimeoutMs` / `--timeout` if the path is clean

---

## Output

```
  Target   : scanme.nmap.org
  Address  : 45.33.32.156
  Ports    : 3  timeout=0.8s  threads=80

  PORT   STATE      SERVICE            BANNER
  ----   -----      -------            ------
  22     open       ssh                SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13
  80     open       http               HTTP/1.1 200 OK  Apache/2.4.7 (Ubuntu)

  Open 2 / 3 ports  |  0.2s
```

---

## Requirements

- **PortScan.ps1** — Windows PowerShell 5.1 or PowerShell 7. No extra modules.
- **portscan.py** — Python 3.8+. Stdlib only.

---

## Disclaimer

This tool is for systems you own or have written permission to test. Unauthorized scanning can be illegal. The author is not responsible for misuse.

---

## License

MIT. See [LICENSE](./LICENSE).
