@echo off
chcp 65001 >nul
for /f %%A in ('echo prompt $E ^| cmd') do set "ESC=%%A"
title NordVPN Clean IP Scanner V3 (CLI)

:menu
cls
echo %ESC%[96m===============================================================%ESC%[0m
echo %ESC%[96m  NordVPN Clean IP Scanner V3 (Anti-DPI + IKEv2 + DoH Manager)%ESC%[0m
echo %ESC%[96m===============================================================%ESC%[0m

if not exist "%~dp0nord_servers.json" (
    echo.
    echo %ESC%[93m+-------------------------------------------------------------+%ESC%[0m
    echo %ESC%[93m^| [FIRST RUN] Server list not downloaded yet!                 ^|%ESC%[0m
    echo %ESC%[93m^| Please press [6] FIRST to download NordVPN servers ^& cert.  ^|%ESC%[0m
    echo %ESC%[93m^| * If blocked by your ISP, turn ON a VPN briefly for [6],    ^|%ESC%[0m
    echo %ESC%[93m^|   then turn your VPN OFF before running any scan [0-5].     ^|%ESC%[0m
    echo %ESC%[93m+-------------------------------------------------------------+%ESC%[0m
    echo.
) else (
    echo %ESC%[92m[OK] Local server list is ready. Turn VPN OFF before scanning [0-5].%ESC%[0m
    echo.
)

echo %ESC%[92mA)  SMART AUTO-FIND ^& CONNECT (1-Click Zero-Touch: Scan + Anti-DPI + Real IP)%ESC%[0m
echo ---------------------------------------------------------------
echo 0)  Auto Protocol Diagnostic (10s - Tests ALL 5 Protocols!) [VPN OFF]
echo 1)  Scan IKEv2 UDP 500       (Real IKE_SA_INIT + UDP 4500)  [VPN OFF]
echo 2)  Scan NordWhisper 443     (TLS Data + QUIC UDP 443)      [VPN OFF]
echo 3)  Scan OpenVPN TCP 443     (RTT Anti-DPI Fingerprinting)  [VPN OFF]
echo 4)  Scan OpenVPN UDP 1194    (Sustained UDP + Anti-DPI)     [VPN OFF]
echo %ESC%[96mN)  Scan NordLynx UDP 51820  (WireGuard + UDP Path + MTU)   [VPN OFF]%ESC%[0m
echo 5)  Scan SOCKS5 Proxy 1080                                  [VPN OFF]
echo ---------------------------------------------------------------
echo 6)  Update Public + Private NordVPN Server List             [VPN ON]
echo 7)  Download .ovpn Configs (Auto TCP/UDP + A+/A Filter)
echo 8)  Generate Happ / Xray + NordVPN SOCKS5 Chain Link
echo 9)  Setup Native Windows 11 IKEv2 Connection (1-Click!)
echo 10) Save / Update NordVPN Service Username ^& Password (Encrypted)
echo 11) Windows 11 Anti-Hijack DNS / DoH Manager (Enable / Revert)
echo 12) Open NordVPN App ^& Auto-Test Top Servers for Real IP (30s+30s)
echo ---------------------------------------------------------------
echo V)  View Last Scan Report (clean_nord_ips.txt / verified_best_server.txt)
echo R)  Factory Reset (Wipe All Data ^& Reset Folder to Clean State)
echo Q)  Quit / Exit
echo.
set "choice="
set /p choice="Choose an option (A, N, 0-12, V, R, or Q): "

if /i "%choice%"=="Q" exit /b 0
if "%choice%"=="" goto menu

if /i "%choice%"=="A" (
    powershell -ExecutionPolicy Bypass -File "%~dp0Scan-NordIPs.ps1" -Mode NordWhisper -AutoConnect
    echo.
    pause
    goto menu
)

if /i "%choice%"=="N" (
    set "country="
    set /p country="Filter by Country (Enter for ALL): "
    powershell -ExecutionPolicy Bypass -File "%~dp0Scan-NordIPs.ps1" -Mode NordLynx -Country "%country%"
    echo.
    pause
    goto menu
)

if /i "%choice%"=="V" (
    if exist "%~dp0verified_best_server.txt" start notepad "%~dp0verified_best_server.txt"
    if exist "%~dp0clean_nord_ips.txt" (
        start notepad "%~dp0clean_nord_ips.txt"
    ) else (
        echo No scan report found yet. Run a scan [1-5] first!
        pause
    )
    goto menu
)

if "%choice%"=="0" powershell -ExecutionPolicy Bypass -File "%~dp0Scan-NordIPs.ps1" -ProtocolDiagnostic
if "%choice%"=="1" (
    set "country="
    set /p country="Filter by Country (Enter for ALL): "
    powershell -ExecutionPolicy Bypass -File "%~dp0Scan-NordIPs.ps1" -Mode IKEv2 -Country "%country%"
)
if "%choice%"=="2" (
    set "country="
    set /p country="Filter by Country (Enter for ALL): "
    powershell -ExecutionPolicy Bypass -File "%~dp0Scan-NordIPs.ps1" -Mode NordWhisper -Country "%country%"
)
if "%choice%"=="3" (
    set "country="
    set /p country="Filter by Country (Enter for ALL): "
    powershell -ExecutionPolicy Bypass -File "%~dp0Scan-NordIPs.ps1" -Mode Standard -Country "%country%"
)
if "%choice%"=="4" (
    set "country="
    set /p country="Filter by Country (Enter for ALL): "
    powershell -ExecutionPolicy Bypass -File "%~dp0Scan-NordIPs.ps1" -Mode OpenVpnUdp -Country "%country%"
)
if "%choice%"=="5" powershell -ExecutionPolicy Bypass -File "%~dp0Scan-NordIPs.ps1" -Mode Socks5
if "%choice%"=="6" powershell -ExecutionPolicy Bypass -File "%~dp0Scan-NordIPs.ps1" -UpdateList
if "%choice%"=="7" powershell -ExecutionPolicy Bypass -File "%~dp0Scan-NordIPs.ps1" -DownloadOvpn
if "%choice%"=="8" powershell -ExecutionPolicy Bypass -File "%~dp0Scan-NordIPs.ps1" -Socks5Chain
if "%choice%"=="9" powershell -ExecutionPolicy Bypass -File "%~dp0Scan-NordIPs.ps1" -SetupIkev2
if "%choice%"=="10" powershell -ExecutionPolicy Bypass -File "%~dp0Scan-NordIPs.ps1" -ManageCreds
if "%choice%"=="11" powershell -ExecutionPolicy Bypass -File "%~dp0Scan-NordIPs.ps1" -ManageDns
if "%choice%"=="12" powershell -ExecutionPolicy Bypass -File "%~dp0Scan-NordIPs.ps1" -AutoTestNordApp
if /i "%choice%"=="R" powershell -ExecutionPolicy Bypass -File "%~dp0Scan-NordIPs.ps1" -FactoryReset

echo.
pause
goto menu
