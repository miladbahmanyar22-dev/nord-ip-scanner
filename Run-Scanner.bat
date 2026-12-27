@echo off
chcp 65001 >nul
for /f %%A in ('echo prompt $E ^| cmd') do set "ESC=%%A"
title NordVPN Clean IP Scanner V3.7 (Zero-Loss History + 60s DL/UL Stability + Smart Pick)

:menu
cls
echo %ESC%[96m=====================================================================%ESC%[0m
echo %ESC%[96m  NordVPN Clean IP Scanner V3.7  ^|  Zero-Loss History + 60s Stability%ESC%[0m
echo %ESC%[96m=====================================================================%ESC%[0m

if not exist "%~dp0nord_servers.json" (
    echo.
    echo %ESC%[93m+-------------------------------------------------------------------+%ESC%[0m
    echo %ESC%[93m^| [FIRST RUN] Server list not downloaded yet!                       ^|%ESC%[0m
    echo %ESC%[93m^| Press [6] FIRST ^(with VPN ON^) to download NordVPN servers ^& cert. ^|%ESC%[0m
    echo %ESC%[93m+-------------------------------------------------------------------+%ESC%[0m
) else (
    echo %ESC%[92m  [OK] Server list ready. Turn VPN OFF before scanning.%ESC%[0m
)

echo.
echo %ESC%[92m  [ QUICK AUTO - 1-CLICK ZERO-TOUCH ]%ESC%[0m
echo   %ESC%[92mA^)%ESC%[0m  SMART AUTO-FIND ^& CONNECT  ^(Golden Fast-Path + 50 Subnets + Speed^)

echo.
echo %ESC%[96m  [ PROTOCOL SCANNERS - TURN VPN OFF ]%ESC%[0m
echo   %ESC%[96m0^)%ESC%[0m  Auto Protocol Diagnostic   ^(10s - Tests ALL 5 Protocols!^)
echo   %ESC%[96m1^)%ESC%[0m  Scan IKEv2 UDP 500         ^(IKE_SA_INIT + UDP 4500 MTU^)
echo   %ESC%[96m2^)%ESC%[0m  Scan NordWhisper 443       ^(Sustained TLS + QUIC UDP 443^)
echo   %ESC%[96m3^)%ESC%[0m  Scan OpenVPN TCP 443       ^(RTT Anti-DPI + Double-VPN/Obf^)
echo   %ESC%[96m4^)%ESC%[0m  Scan OpenVPN UDP 1194      ^(Sustained UDP + Anti-DPI^)
echo   %ESC%[95mN^)%ESC%[0m  Scan NordLynx UDP 51820    ^(WireGuard + UDP Path + MTU^)
echo   %ESC%[90m5^)%ESC%[0m  Scan SOCKS5 Proxy 1080

echo.
echo %ESC%[93m  [ SETUP ^& CONNECTION TOOLS ]%ESC%[0m
echo   %ESC%[93m6^)%ESC%[0m  Update NordVPN Server List ^(Standard + Double-VPN + Obf^) %ESC%[91m[VPN ON]%ESC%[0m
echo   %ESC%[93m7^)%ESC%[0m  Download .ovpn Configs     ^(Auto TCP/UDP + MTU 1360 Anti-Drop^)
echo   %ESC%[93m8^)%ESC%[0m  Happ / Xray + NordVPN SOCKS5 Chain Link ^(100%% DPI-Proof^)
echo   %ESC%[93m9^)%ESC%[0m  Setup Native Windows 11 IKEv2 Connection ^(1-Click^)
echo  %ESC%[93m10^)%ESC%[0m  Save / Update NordVPN Service Credentials ^(Encrypted^)
echo  %ESC%[93m11^)%ESC%[0m  Windows 11 Anti-Hijack DNS / DoH Manager
echo  %ESC%[93m12^)%ESC%[0m  Auto-Test NordVPN App      ^(Fast IP+Speed OR Deep 60s DL+UL^)

echo.
echo %ESC%[90m  [ REPORTS ^& SYSTEM ]%ESC%[0m
echo   %ESC%[97mV^)%ESC%[0m  View Last Scan Report  ^|  %ESC%[91mR^)%ESC%[0m Factory Reset  ^|  %ESC%[90mQ^)%ESC%[0m Quit
echo %ESC%[96m=====================================================================%ESC%[0m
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
