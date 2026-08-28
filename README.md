<h1 align="center">TCP-PortScan</h1>

<p align="center">
  Windows PowerShell TCP scanner for <strong>IP or domain</strong>.<br />
  Well-known service names + banner / HTTP probe, including non-standard ports.
</p>

<p align="center">
  <a href="./LICENSE"><img alt="License" src="https://img.shields.io/badge/license-MIT-blue.svg" /></a>
  <img alt="PowerShell 5.1+" src="https://img.shields.io/badge/PowerShell-5.1%2B-5391FE" />
</p>

<p align="center">
  <a href="./README.ko.md">한국어</a>
</p>

---

Helper for **authorized** penetration testing and lab work. Windows only.

> Use only on targets you are allowed to test.

---

## Features

| Area | What it does |
|------|----------------|
| Target | IPv4 / IPv6 / hostname / domain |
| Ports | Common list (default), nmap-style spec, range, or **full TCP 1–65535** |
| Service | IANA-style name when known; otherwise `unknown` until a banner/probe matches |
| Banner | SSH/FTP/SMTP-style greetings, HTTP `HEAD` + `Server`, TLS cert CN |
| Custom ports | Open ports **outside** well-known list are still scanned; silent ports get an HTTP HEAD fallback |
| Speed | RunspacePool. Full scan auto-raises workers |

Default is the common-port list so a recon pass stays quick. Full 65535 is opt-in (`-Full` / `-p 1-65535`).

---

## Layout

```text
PortScan.ps1         Windows PowerShell 5.1 / 7 (concurrent, full range)
PortScan-paste.ps1   File-less paste for a restricted PS session
```

---

## Usage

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

### File-less paste

Open `PortScan-paste.ps1`, set `$t`, optionally `$ports = 1..65535`, paste into the session.
That loop is sequential — use `PortScan.ps1 -Full` for a real 65535-port run.

---

## Port selection

| Intent | Command |
|--------|---------|
| Common (~70) | `.\PortScan.ps1 HOST` |
| All TCP | `-Full` or `-p 1-65535` |
| Range | `-StartPort 1 -EndPort 1024` or `-p 1-1024` |
| List / mix | `-p 22,80,443,8000-8100,31337` |

Valid numbers are **1–65535**. Well-known mapping is only a *name* table. A listen on `18080` / `31337` / any high port is still reported; if the banner or HTTP probe matches, `SERVICE` is filled in.

Full scan timing (ballpark):

- Mostly RST (typical host): tens of seconds at 200+ threads
- Heavy filtering (timeout per port): several minutes — drop `-TimeoutMs` if the path is clean

---

## Output

```
  _  __      _     _   _ _____
 | |/ /__ _ (_)   | |_| |_   _|
 | ' </ _` || |   |  _  | | |
 |_|\_\__,_||_|   |_| |_| |_|
         TCP PortScan
  ----------------------------------------------
  Author     Kai_HT
  Contact    kaihtladiant@gmail.com
  ----------------------------------------------
  Target     scanme.nmap.org
  Address    45.33.32.156
  Scan       3 ports  ·  800ms  ·  80 threads
  ----------------------------------------------

  PORT   STATE      SERVICE            BANNER
  ----   -----      -------            ------
  22     open       ssh                SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13
  80     open       http               HTTP/1.1 200 OK  Apache/2.4.7 (Ubuntu)

  ----------------------------------------------
  Open 2 / 3  ·  0.2s  ·  Kai_HT
  ----------------------------------------------
```

---

## Requirements

Windows PowerShell 5.1 or PowerShell 7. No extra modules.

---

## Author

Kai_HT  
Contact: [kaihtladiant@gmail.com](mailto:kaihtladiant@gmail.com)

---

## Disclaimer

This tool is for systems you own or have written permission to test. Unauthorized scanning can be illegal. The author is not responsible for misuse.

---

## License

MIT. See [LICENSE](./LICENSE).
