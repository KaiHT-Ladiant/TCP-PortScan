<h1 align="center">TCP-PortScan</h1>

<p align="center">
  Windows PowerShell <strong>IP / 도메인</strong> TCP 포트 스캐너.<br />
  Well-known 서비스명 + 배너 / HTTP 프로브. 비표준 포트도 스캔합니다.
</p>

<p align="center">
  <a href="./README.md">English</a>
</p>

---

허가된 모의침투·실습용입니다. Windows 전용.

> 권한이 있는 대상에만 사용하세요.

---

## 기능

| 항목 | 동작 |
|------|------|
| 대상 | IPv4 / IPv6 / 호스트명 / 도메인 |
| 포트 | 기본 공통 포트, nmap 스타일 스펙, 범위, **TCP 1–65535 전체** |
| 서비스 | 알려진 포트는 IANA 이름. 아니면 `unknown` → 배너/프로브로 채움 |
| 배너 | SSH/FTP/SMTP 그리팅, HTTP `HEAD` + `Server`, TLS 인증서 CN |
| 커스텀 포트 | well-known 밖 포트도 스캔. 무응답이면 HTTP HEAD 한 번 더 |
| 속도 | RunspacePool. 전체 스캔 시 워커 수 자동 상향 |

기본값은 공통 포트입니다. 전체 스캔은 `-Full` / `-p 1-65535` 로 켝니다.

---

## 구성

```text
PortScan.ps1         Windows PowerShell 5.1 / 7 (병렬, 전체 범위)
PortScan-paste.ps1   파일 드롭이 안 될 때 붙여넣기용
```

---

## 사용 방법

```powershell
# 공통 포트
.\PortScan.ps1 example.com

# TCP 1-65535 전체
.\PortScan.ps1 example.com -Full
.\PortScan.ps1 10.0.0.1 -p 1-65535

# 단일+범위 혼합. 31337처럼 well-known이 아니어도 스캔됨
.\PortScan.ps1 10.0.0.1 -p 80,443,8000-8100,31337

# 1-1024
.\PortScan.ps1 example.com -StartPort 1 -EndPort 1024

# LAN 전체 스캔을 빠르게
.\PortScan.ps1 10.0.0.1 -Full -Threads 250 -TimeoutMs 400

# 파이프라인
.\PortScan.ps1 10.0.0.1 -p 22,80,443 | Format-Table Port, Service, Banner
```

실행 정책에 막히면:

```powershell
powershell -ExecutionPolicy Bypass -File .\PortScan.ps1 example.com -Full
```

### 붙여넣기

`PortScan-paste.ps1`에서 `$t`를 바꾸고, 필요하면 `$ports = 1..65535` 로 지정한 뒤 세션에 붙여넣습니다.
이 루프는 순차 실행이라 65535 포트는 `PortScan.ps1 -Full`을 쓰는 편이 맞습니다.

---

## 포트 선택

| 목적 | 명령 |
|------|------|
| 공통 (~70개) | `.\PortScan.ps1 HOST` |
| TCP 전체 | `-Full` 또는 `-p 1-65535` |
| 범위 | `-StartPort 1 -EndPort 1024` 또는 `-p 1-1024` |
| 목록/혼합 | `-p 22,80,443,8000-8100,31337` |

포트 번호는 **1–65535**. well-known 맵은 이름표일 뿐이고, `18080` / `31337` / 임의 하이 포트도 열리면 보고합니다.

전체 스캔 시간 (대략):

- RST가 많은 호스트: 스레드 200+ 기준 수십 초
- 필터링이 심한 구간: 포트마다 타임아웃 → 수 분. 경로가 깨끗하면 `-TimeoutMs`를 낮추세요

---

## 출력 예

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
  22     open       ssh                SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13
  80     open       http               HTTP/1.1 200 OK  Apache/2.4.7 (Ubuntu)

  ----------------------------------------------
  Open 2 / 3  ·  0.2s  ·  Kai_HT
  ----------------------------------------------
```

---

## 요구 사항

Windows PowerShell 5.1 또는 PowerShell 7. 추가 모듈 없음.

---

## Author

Kai_HT  
문의: [kaihtladiant@gmail.com](mailto:kaihtladiant@gmail.com)

---

## 주의

소유하거나 서면 허가를 받은 시스템만 스캔하세요. 무단 스캔은 불법일 수 있습니다.

---

## License

MIT. [LICENSE](./LICENSE) 참고.
