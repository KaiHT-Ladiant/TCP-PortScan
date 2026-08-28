#!/usr/bin/env python3
"""TCP port scanner. IP or domain. Service ID via well-known ports + banner.

Scans any TCP port in 1-65535. Non-standard ports are not skipped: an open
port is banner-grabbed and probed with HTTP HEAD so custom web services
still get a name.

Python 3.8+. Authorized targets only.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import socket
import ssl
import sys
import time
from typing import Optional

SERVICE_MAP = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    80: "http",
    88: "kerberos",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    587: "submission",
    631: "ipp",
    636: "ldaps",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1433: "ms-sql-s",
    1521: "oracle",
    1723: "pptp",
    1883: "mqtt",
    2049: "nfs",
    2222: "ssh-alt",
    2375: "docker",
    2376: "docker-tls",
    2379: "etcd",
    3000: "http-alt",
    3306: "mysql",
    3389: "ms-wbt-server",
    4443: "https-alt",
    4444: "custom",
    5000: "upnp/http",
    5432: "postgresql",
    5555: "adb",
    5601: "kibana",
    5672: "amqp",
    5900: "vnc",
    5985: "wsman",
    5986: "wsman-https",
    6379: "redis",
    6443: "kubernetes-api",
    7001: "weblogic",
    8000: "http-alt",
    8008: "http",
    8009: "ajp13",
    8080: "http-proxy",
    8081: "http-alt",
    8443: "https-alt",
    8888: "http-alt",
    9000: "cslistener",
    9090: "prometheus",
    9200: "elasticsearch",
    9418: "git",
    9443: "https-alt",
    10443: "https-alt",
    11211: "memcached",
    15672: "rabbitmq-mgmt",
    18080: "http-alt",
    27017: "mongodb",
    31337: "custom",
    50000: "sap",
}

COMMON_PORTS = tuple(sorted(SERVICE_MAP.keys()))
HTTP_PORTS = {80, 8000, 8008, 8080, 8081, 8888, 3000, 5000, 9000, 9090, 18080}
TLS_PORTS = {443, 465, 636, 993, 995, 2376, 4443, 5986, 6443, 8443, 9443, 10443}


def resolve(target: str) -> tuple[str, list[str]]:
    infos = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
    addrs: list[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in addrs:
            addrs.append(addr)
    if not addrs:
        raise socket.gaierror(f"cannot resolve {target}")
    v4 = [a for a in addrs if ":" not in a]
    v6 = [a for a in addrs if ":" in a]
    ordered = v4 + v6
    return ordered[0], ordered


def parse_port_spec(spec: str) -> list[int]:
    found: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            try:
                start, end = int(a), int(b)
            except ValueError as exc:
                raise SystemExit(f"invalid port spec: {part}") from exc
            if start > end:
                start, end = end, start
            if not (1 <= start <= end <= 65535):
                raise SystemExit(f"port range out of 1-65535: {part}")
            found.update(range(start, end + 1))
        else:
            try:
                n = int(part)
            except ValueError as exc:
                raise SystemExit(f"invalid port spec: {part}") from exc
            if not 1 <= n <= 65535:
                raise SystemExit(f"port out of 1-65535: {n}")
            found.add(n)
    if not found:
        raise SystemExit("no ports in spec")
    return sorted(found)


def infer_service(banner: str, fallback: str) -> str:
    if not banner:
        return fallback
    b = banner.lower()
    guess = None
    if b.startswith("ssh-"):
        guess = "ssh"
    elif "ftp" in b and ("220" in b or "filezilla" in b or "vsftpd" in b):
        guess = "ftp"
    elif "smtp" in b or "esmtp" in b:
        guess = "smtp"
    elif "imap" in b or "* ok" in b:
        guess = "imap"
    elif b.startswith("+ok"):
        guess = "pop3"
    elif b.startswith("tls "):
        guess = "ssl"
    elif "http/" in b or "server:" in b:
        guess = "http"
    elif "+pong" in b or b.startswith("-err"):
        guess = "redis"
    elif b.startswith("rfb "):
        guess = "vnc"
    elif b.startswith("stat "):
        guess = "memcached"
    elif "mysql" in b or "mariadb" in b:
        guess = "mysql"
    if guess is None:
        return fallback
    if fallback in ("unknown", "custom"):
        return guess
    return fallback


def _clean(data: bytes) -> str:
    text = data.decode("latin-1", errors="replace")
    cleaned = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in text)
    return " ".join(cleaned.split())[:180]


def _summarize_http(data: bytes) -> str:
    text = data.decode("latin-1", errors="replace")
    status = ""
    server = ""
    for line in text.splitlines():
        if line.upper().startswith("HTTP/"):
            status = line.strip()
        elif line.lower().startswith("server:"):
            server = line.split(":", 1)[1].strip()
    return "  ".join(p for p in (status, server) if p)


def grab_banner(sock: socket.socket, host: str, port: int, timeout: float) -> str:
    sock.settimeout(timeout)
    http_req = f"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
    try:
        if port in TLS_PORTS:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                cn = ""
                if cert:
                    for part in cert.get("subject", ()):
                        for k, v in part:
                            if k == "commonName":
                                cn = v
                banner = f"TLS {ssock.version()}  CN={cn}".strip()
                try:
                    ssock.sendall(http_req)
                    data = ssock.recv(512)
                    extra = _summarize_http(data) if data else ""
                    if extra:
                        banner = f"{banner}  {extra}"
                except Exception:
                    pass
                return banner

        if port in HTTP_PORTS:
            sock.sendall(http_req)
        elif port == 6379:
            sock.sendall(b"PING\r\n")
        elif port == 11211:
            sock.sendall(b"stats\r\n")

        data = b""
        try:
            data = sock.recv(512)
        except socket.timeout:
            data = b""

        if data:
            if port in HTTP_PORTS or data[:4] in (b"HTTP", b"http"):
                return _summarize_http(data) or _clean(data)
            return _clean(data)

        # Unknown / silent open port: try HTTP. Custom apps often bind high ports.
        try:
            sock.sendall(http_req)
            data = sock.recv(512)
            if data:
                return _summarize_http(data) or _clean(data)
        except Exception:
            return ""
        return ""
    except Exception:
        return ""


def scan_one(ip: str, host: str, port: int, timeout: float, do_banner: bool) -> Optional[dict]:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
    except Exception:
        sock.close()
        return None

    banner = ""
    if do_banner:
        banner = grab_banner(sock, host, port, max(0.35, timeout / 2))
    try:
        sock.close()
    except Exception:
        pass

    fallback = SERVICE_MAP.get(port, "unknown")
    return {
        "port": port,
        "state": "open",
        "service": infer_service(banner, fallback),
        "banner": banner,
    }


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="TCP port scanner with service identification (IP or domain)"
    )
    ap.add_argument("target", help="IP or domain")
    ap.add_argument(
        "-p",
        "--ports",
        help="nmap-style spec: 80,443,8000-8100 or 1-65535",
    )
    ap.add_argument("--range", help="inclusive range, e.g. 1-1024 (alias of -p)")
    ap.add_argument("--full", action="store_true", help="scan TCP 1-65535")
    ap.add_argument("--timeout", type=float, default=0.8, help="connect timeout seconds")
    ap.add_argument("--threads", type=int, default=0, help="worker threads (0 = auto)")
    ap.add_argument("--no-banner", action="store_true")
    return ap.parse_args(argv)


def port_list(args: argparse.Namespace) -> list[int]:
    if args.full:
        return list(range(1, 65536))
    if args.ports:
        return parse_port_spec(args.ports)
    if args.range:
        return parse_port_spec(args.range)
    return list(COMMON_PORTS)


def main() -> int:
    args = parse_args()
    try:
        ip, addrs = resolve(args.target)
    except socket.gaierror as exc:
        print(f"resolve failed: {args.target} ({exc})", file=sys.stderr)
        return 1

    ports = port_list(args)
    threads = args.threads
    if threads <= 0:
        if len(ports) >= 20000:
            threads = 250
        elif len(ports) >= 2000:
            threads = 150
        else:
            threads = 80

    print()
    print(f"  Target   : {args.target}")
    print(f"  Address  : {', '.join(addrs)}")
    print(f"  Ports    : {len(ports)}  timeout={args.timeout}s  threads={threads}")
    print()

    t0 = time.time()
    open_rows: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, threads)) as ex:
        futs = [
            ex.submit(scan_one, ip, args.target, p, args.timeout, not args.no_banner)
            for p in ports
        ]
        for fut in concurrent.futures.as_completed(futs):
            row = fut.result()
            if row:
                open_rows.append(row)

    open_rows.sort(key=lambda r: r["port"])
    elapsed = time.time() - t0

    if not open_rows:
        print("  no open TCP ports.")
    else:
        print(f"  {'PORT':<6} {'STATE':<10} {'SERVICE':<18} BANNER")
        print(f"  {'----':<6} {'-----':<10} {'-------':<18} ------")
        for r in open_rows:
            print(f"  {r['port']:<6} {r['state']:<10} {r['service']:<18} {r['banner']}")

    print()
    print(f"  Open {len(open_rows)} / {len(ports)} ports  |  {elapsed:.1f}s")
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
