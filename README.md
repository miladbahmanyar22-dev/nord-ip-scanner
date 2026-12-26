# NordVPN Clean IP Scanner (Windows PowerShell)

A fast, zero-dependency, multi-threaded **NordVPN Clean IP & Anti-DPI Scanner** for Windows PowerShell 5.1+.
Designed for restricted networks to test which NordVPN protocols and server IPs are genuinely reachable, stable, and not killed by ISP DPI.

---

## Features

- **Auto Protocol Diagnostic (10s):** Simultaneously tests 4 real protocols (**OpenVPN TCP 443**, **OpenVPN UDP 1194**, **IKEv2 UDP 500**, and **TLS 443**) on 20 servers to immediately reveal which protocol is open on your ISP.
- **3-Stage Anti-DPI Verification:**
  - **Stage 1:** Fast parallel reachability scan (100 threads) with live progress and optional country filter.
  - **Stage 2:** Real protocol probe (OpenVPN `P_CONTROL_HARD_RESET_CLIENT_V2`, IKEv2 `IKE_SA_INIT`, or TLS ClientHello).
  - **Stage 3 (Deep Stability Stress Test on Top 10):**
    - 10 sustained time-spaced probes (~9s) to measure **Avg Latency**, **Packet Loss %**, and **Jitter (ms)** and catch second-attempt ISP throttling.
    - **IKEv2:** Tests **UDP 4500 NAT-T** data channel (`UDP4500_OK` vs `UDP4500_DROP`).
    - **NordWhisper:** Tests real data inside **TLS 443** + 1200-byte **QUIC v1 Initial on UDP 443** (`TLS+QUIC_OK` vs `TLS_OK/NO_QUIC`).
    - **OpenVPN TCP:** Uses **RTT vs Reset-Time Fingerprinting** (`LOCAL_DPI_KILL` vs `SERVER_REACHED`).
    - **MTU 1360 (`DontFragment`)** check and final **`A+ / A / B / FAIL`** grading.
- **Public & Private/Special Separation:** Separates app-searchable **Public** servers from **Private/Special** servers, with a tailored software guide in both console output and `clean_nord_ips.txt`.
- **Parallel `.ovpn` Downloader (OpenVPN Connect v3 Ready):** Downloads ALL found servers (or only `A+/A` graded ones) in parallel into separate `ovpn_configs\Public\` and `ovpn_configs\Private\` folders, embeds the rank & grade in filenames, injects `setenv CLIENT_CERT 0`, and strips legacy OpenVPN 2.x directives rejected by OpenVPN Connect v3.
- **NordVPN App 2-Phase Auto-Tester (`12`):** Launches the NordVPN app and sequentially tests top Public servers (30s connect + 30s real IP check with instant early-drop detection), saving the first working server to `verified_best_server.txt` and staying connected.
- **1-Click Windows 11 Native IKEv2 Setup:** Downloads NordVPN's official `root.der`, creates the Windows IKEv2 VPN connection, and verifies real tunnel IP via `api.ipify.org`.
- **SOCKS5 Proxy Chain Generator:** Generates ready-to-import `socks://` links (copied to clipboard) and Xray JSON outbounds for **Happ** / **v2rayN** / **FoxyProxy**.
- **DPAPI Encrypted Credentials:** Optionally stores your NordVPN Service Credentials encrypted with Windows DPAPI (`nord_creds.enc`) — readable only by your Windows user on your machine.
- **Windows 11 Anti-Hijack DNS / DoH Manager (`11`):** Auto-detects active Wi-Fi/Ethernet, checks for DNS poisoning (`10.10.34.x`), and enables or reverts encrypted DoH (`9.9.9.9` Quad9 + `1.1.1.1` Cloudflare) with one click.
- **Factory Reset (`R`):** Safely wipes all generated files, cached lists, and saved credentials, leaving only the clean scripts.

---

## Quick Start

1. Download or clone this repository.
2. Double-click **`Run-Scanner.bat`**.
3. First time (with VPN **ON**): choose **`6`** to download the latest NordVPN server list locally (`nord_servers.json`).
4. Turn your VPN **OFF**, then run **`0`** (**Auto Protocol Diagnostic**) or **`1`–`5`** to scan on your direct ISP line.
5. View formatted results in **`clean_nord_ips.txt`** or **`clean_nord_ips.csv`**.

### Menu Overview (`Run-Scanner.bat`)

| Option | Action |
|---|---|
| `0` | Auto Protocol Diagnostic (10s — tests all 4 protocols) |
| `1` | Scan IKEv2 (`UDP 500` + `UDP 4500` NAT-T) + optional Windows 11 IKEv2 setup |
| `2` | Scan NordWhisper (`TCP 443` TLS Data + `UDP 443` QUIC) |
| `3` | Scan OpenVPN TCP (`443` + RTT Anti-DPI Fingerprinting) |
| `4` | Scan OpenVPN UDP (`1194`) |
| `5` | Scan SOCKS5 Proxy (`1080`) |
| `6` | Update Public + Private NordVPN Server List & cache `nord_root.der` *(requires VPN ON if API is blocked)* |
| `7` | Download `.ovpn` TCP configs (ALL or `A+/A` only) into `Public/` & `Private/` (OpenVPN Connect v3 ready) |
| `8` | Generate `socks://` link & Xray JSON for Happ / v2rayN Proxy Chain |
| `9` | 1-Click Native Windows 11 IKEv2 VPN Setup + Real IP Check |
| `10` | Save / Update NordVPN Service Credentials (Windows DPAPI Encrypted) |
| `11` | Windows 11 Anti-Hijack DNS / DoH Manager (Enable `9.9.9.9/1.1.1.1` DoH or Revert to DHCP) |
| `12` | Open NordVPN App & Auto-Test Top Servers for Real IP (30s Connect + 30s IP Check) |
| `V` | View Last Scan Report (`clean_nord_ips.txt` / `verified_best_server.txt`) in Notepad |
| `R` | Factory Reset (wipe all generated data & optionally remove created IKEv2 VPNs) |
| `Q` | Quit / Exit |

---

## راهنمای سریع (فارسی)

> **آموزش تعاملی اسلایدری (با فونت فارسی Vazirmatn):** فایل [`Guide-Persian.html`](./Guide-Persian.html) را مستقیم در مرورگر باز کنید.

این ابزار یک اسکنر سریع و ضد-DPI برای پیدا کردن سرورهای قابل‌دسترس و پایدار **NordVPN** روی ویندوز است (بدون نیاز به نصب هیچ پکیج اضافه‌ای).

### شروع کار
1. فایل **`Run-Scanner.bat`** را اجرا کنید.
2. بار اول (وقتی VPN روشن است) گزینه **`6`** را بزنید تا لیست کامل سرورهای نورد به‌صورت آفلاین ذخیره شود.
3. سپس VPN را **کاملاً خاموش** کنید و گزینه **`0`** (تست ۱۰ ثانیه‌ای هر ۴ پروتکل) یا گزینه‌های **`1` تا `5`** را اجرا کنید.
4. خروجی کامل همراه با تفکیک سرورهای عمومی و اختصاصی و راهنمای نرم‌افزار در فایل **`clean_nord_ips.txt`** ذخیره می‌شود.
5. برای ذخیره امن نام کاربری و رمز سرویس نورد (با رمزنگاری بومی ویندوز) از گزینه **`10`** و برای پاکسازی کامل پوشه از گزینه **`R`** استفاده کنید.

> **Security Note:** Never commit `nord_creds.enc`, `nord_socks5_link.txt`, or `xray_nord_socks_outbound.json` to a public repository. They are already excluded via `.gitignore`.
