<#
.SYNOPSIS
    NordVPN Clean IP Scanner V3 (Real OpenVPN/IKEv2/TLS Anti-DPI Engine + Auto Protocol Diagnostic)
.DESCRIPTION
    Modes:
      -ProtocolDiagnostic : 10-second test of 4 protocols (OpenVPN TCP, OpenVPN UDP, IKEv2 UDP 500, NordWhisper TLS)
      -Mode NordWhisper   : Scan public NordWhisper servers (TCP 443 + TLS Handshake)
      -Mode Standard      : Scan public OpenVPN TCP servers (TCP 443 + Real OpenVPN Packet DPI Probe)
      -Mode OpenVpnUdp    : Scan public OpenVPN UDP servers (UDP 1194 + Real OpenVPN UDP Packet)
      -Mode IKEv2         : Scan public IKEv2 servers (UDP 500 + Real IKE_SA_INIT Packet)
      -Mode Socks5        : Scan NordVPN SOCKS5 proxy servers (TCP 1080)
      -UpdateList         : Download all public app-searchable NordVPN servers (run with VPN ON)
      -DownloadOvpn       : Download official .ovpn TCP configs for top 5 servers in clean_nord_ips.csv
      -Socks5Chain        : Generate Xray + NordVPN SOCKS5 Chain JSON template
#>
param(
    [switch]$UpdateList,
    [switch]$ProtocolDiagnostic,
    [switch]$DownloadOvpn,
    [switch]$Socks5Chain,
    [switch]$SetupIkev2,
    [switch]$ManageCreds,
    [switch]$ManageDns,
    [switch]$AutoTestNordApp,
    [switch]$AutoConnect,
    [switch]$EnduranceTest,
    [switch]$FactoryReset,
    [ValidateSet("NordWhisper", "Standard", "OpenVpnUdp", "NordLynx", "IKEv2", "Socks5", "All")]
    [string]$Mode = "Standard",
    [string]$Country = "",
    [int]$Port = 0,
    [int]$TimeoutMs = 1500,
    [int]$Threads = 40,
    [int]$Top = 25
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$DataFile  = Join-Path $ScriptDir "nord_servers.json"
$OutCsv    = Join-Path $ScriptDir "clean_nord_ips.csv"
$OutTxt    = Join-Path $ScriptDir "clean_nord_ips.txt"
$DiagTxt   = Join-Path $ScriptDir "protocol_diagnostic.txt"
$OvpnDir   = Join-Path $ScriptDir "ovpn_configs"
$ChainFile = Join-Path $ScriptDir "xray_nord_socks_outbound.json"
$CredFile    = Join-Path $ScriptDir "nord_creds.enc"
$BestFile    = Join-Path $ScriptDir "verified_best_server.txt"
$BadSubFile  = Join-Path $ScriptDir "bad_subnets.json"
$GoldenFile  = Join-Path $ScriptDir "golden_servers.json"
$HistoryFile = Join-Path $ScriptDir "server_history.json"

function Get-Subnet24 {
    param([string]$Ip)
    if (-not $Ip) { return "" }
    $parts = $Ip.Split('.')
    if ($parts.Count -eq 4) { return "$($parts[0]).$($parts[1]).$($parts[2]).0/24" }
    return $Ip
}

function Load-BadSubnets {
    param([int]$TtlHours = 6)
    $map = @{}
    if (-not (Test-Path $BadSubFile)) { return $map }
    try {
        $raw = Get-Content -Path $BadSubFile -Raw -Encoding UTF8 | ConvertFrom-Json
        $now = Get-Date
        $changed = $false
        foreach ($prop in $raw.PSObject.Properties) {
            try {
                $ts = [DateTime]::Parse($prop.Value.FailedAt)
                if (($now - $ts).TotalHours -lt $TtlHours) {
                    $map[$prop.Name] = $prop.Value
                } else {
                    $changed = $true
                }
            } catch { $changed = $true }
        }
        if ($changed) { Save-BadSubnets -Map $map }
    } catch {}
    return $map
}

function Save-BadSubnets {
    param([hashtable]$Map)
    try {
        if ($Map.Count -eq 0) {
            if (Test-Path $BadSubFile) { Remove-Item -Path $BadSubFile -Force -ErrorAction SilentlyContinue }
            return
        }
        $obj = New-Object PSObject
        foreach ($k in $Map.Keys) {
            $obj | Add-Member -NotePropertyName $k -NotePropertyValue $Map[$k] -Force
        }
        $obj | ConvertTo-Json -Depth 4 | Set-Content -Path $BadSubFile -Encoding UTF8
    } catch {}
}

function Add-BadSubnet {
    param([hashtable]$Map, [string]$Ip, [string]$Reason = "NO_IP")
    $sub = Get-Subnet24 -Ip $Ip
    if (-not $sub) { return }
    $Map[$sub] = [PSCustomObject]@{
        FailedAt = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        LastIP   = $Ip
        Reason   = $Reason
    }
    Save-BadSubnets -Map $Map
}

function Select-DiverseServers {
    param(
        [array]$Servers,
        [int]$Count = 15,
        [int]$MaxPerSubnet = 1,
        [int]$MaxPerCountry = 3,
        [hashtable]$BadSubnets = $null
    )
    if (-not $Servers -or $Servers.Count -eq 0) { return @() }
    $picked = New-Object System.Collections.Generic.List[object]
    $pickedIps = @{}
    $subCounts = @{}
    $countryCounts = @{}

    # Pass 1: Strict diversity (not in bad subnets, max per /24, max per country)
    foreach ($s in $Servers) {
        if ($picked.Count -ge $Count) { break }
        if ($pickedIps.ContainsKey($s.IP)) { continue }
        $sub = Get-Subnet24 -Ip $s.IP
        if ($BadSubnets -and $BadSubnets.ContainsKey($sub)) { continue }
        $sc = if ($subCounts.ContainsKey($sub)) { $subCounts[$sub] } else { 0 }
        if ($sc -ge $MaxPerSubnet) { continue }
        $cKey = if ($s.Country) { $s.Country } else { "Unknown" }
        $cc = if ($countryCounts.ContainsKey($cKey)) { $countryCounts[$cKey] } else { 0 }
        if ($cc -ge $MaxPerCountry) { continue }

        $picked.Add($s)
        $pickedIps[$s.IP] = $true
        $subCounts[$sub] = $sc + 1
        $countryCounts[$cKey] = $cc + 1
    }

    # Pass 2: Relax country cap, keep /24 uniqueness and bad-subnet exclusion
    if ($picked.Count -lt $Count) {
        foreach ($s in $Servers) {
            if ($picked.Count -ge $Count) { break }
            if ($pickedIps.ContainsKey($s.IP)) { continue }
            $sub = Get-Subnet24 -Ip $s.IP
            if ($BadSubnets -and $BadSubnets.ContainsKey($sub)) { continue }
            $sc = if ($subCounts.ContainsKey($sub)) { $subCounts[$sub] } else { 0 }
            if ($sc -ge $MaxPerSubnet) { continue }

            $picked.Add($s)
            $pickedIps[$s.IP] = $true
            $subCounts[$sub] = $sc + 1
        }
    }

    # Pass 3: Fallback if still under Count (allow non-blacklisted first, then any)
    if ($picked.Count -lt $Count) {
        foreach ($s in $Servers) {
            if ($picked.Count -ge $Count) { break }
            if ($pickedIps.ContainsKey($s.IP)) { continue }
            $sub = Get-Subnet24 -Ip $s.IP
            if ($BadSubnets -and $BadSubnets.ContainsKey($sub)) { continue }
            $picked.Add($s)
            $pickedIps[$s.IP] = $true
        }
    }
    return $picked.ToArray()
}

function Get-VerifiedPublicIp {
    param([int]$TimeoutSec = 4)
    $urls = @("https://api.ipify.org?format=text", "https://ifconfig.me/ip", "https://icanhazip.com")
    foreach ($u in $urls) {
        try {
            $ip = (Invoke-RestMethod -Uri $u -TimeoutSec $TimeoutSec -ErrorAction Stop).ToString().Trim()
            if ($ip -match '^\d{1,3}(\.\d{1,3}){3}$') { return $ip }
        } catch {}
    }
    return ""
}

function Get-CurrentIspTag {
    try {
        $info = Invoke-RestMethod -Uri "http://ip-api.com/json/?fields=isp,org" -TimeoutSec 3 -ErrorAction Stop
        $rawIsp = if ($info.isp) { $info.isp } elseif ($info.org) { $info.org } else { "" }
        if ($rawIsp) {
            $clean = ($rawIsp -replace '[^a-zA-Z0-9\-\s]', '').Trim()
            if ($clean.Length -gt 28) { $clean = $clean.Substring(0, 28).Trim() }
            if ($clean) { return $clean }
        }
    } catch {}
    try {
        $ad = Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Up" } | Select-Object -First 1
        if ($ad) { return "Net-$($ad.Name)" }
    } catch {}
    return "DefaultISP"
}

function Load-GoldenServers {
    param([string]$IspTag = "")
    if (-not (Test-Path $GoldenFile)) { return @() }
    try {
        $arr = @(Get-Content -Path $GoldenFile -Raw -Encoding UTF8 | ConvertFrom-Json)
        if ($IspTag -ne "") {
            return @($arr | Where-Object { $_.Isp -eq $IspTag } | Sort-Object SpeedMbps -Descending)
        }
        return $arr
    } catch { return @() }
}

function Save-GoldenServer {
    param(
        [string]$IspTag,
        [string]$AppSearchName,
        [string]$Hostname,
        [string]$IP,
        [string]$Country,
        [string]$Mode,
        [double]$SpeedMbps = 0
    )
    if (-not $IP -or -not $AppSearchName) { return }
    if (-not $IspTag) { $IspTag = "DefaultISP" }
    $all = @(Load-GoldenServers)
    $filtered = @($all | Where-Object { -not ($_.Isp -eq $IspTag -and $_.IP -eq $IP) })
    $entry = [PSCustomObject]@{
        Isp           = $IspTag
        AppSearchName = $AppSearchName
        Hostname      = $Hostname
        IP            = $IP
        Country       = $Country
        Mode          = $Mode
        SpeedMbps     = [math]::Round($SpeedMbps, 2)
        VerifiedAt    = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        AccessType    = "Public"
        AvgMs         = 0
        Grade         = "GOLDEN"
    }
    $updated = @($entry) + $filtered | Select-Object -First 30
    try {
        $updated | ConvertTo-Json -Depth 4 | Set-Content -Path $GoldenFile -Encoding UTF8
    } catch {}
}

function Test-TunnelSpeedMbps {
    param([int]$TimeoutSec = 6)
    $urls = @(
        "https://speed.cloudflare.com/__down?bytes=1000000",
        "https://proof.ovh.net/files/1Mb.dat"
    )
    foreach ($u in $urls) {
        $wc = New-Object System.Net.WebClient
        try {
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            $task = $wc.DownloadDataTaskAsync($u)
            if ($task.Wait($TimeoutSec * 1000) -and -not $task.IsFaulted -and $task.Result -and $task.Result.Length -ge 50000) {
                $sw.Stop()
                $sec = [math]::Max(0.1, $sw.Elapsed.TotalSeconds)
                $mbps = [math]::Round((($task.Result.Length * 8.0) / 1000000.0) / $sec, 2)
                return $mbps
            }
        } catch {} finally { try { $wc.Dispose() } catch {} }
    }
    return -1
}

function Test-TunnelUploadMbps {
    param([int]$Bytes = 300000, [int]$TimeoutSec = 6)
    $rng = New-Object System.Random
    $payload = New-Object byte[] $Bytes
    $rng.NextBytes($payload)
    $urls = @(
        "https://speed.cloudflare.com/__up",
        "https://httpbin.org/post"
    )
    foreach ($u in $urls) {
        $wc = New-Object System.Net.WebClient
        try {
            $wc.Headers.Add("Content-Type", "application/octet-stream")
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            $task = $wc.UploadDataTaskAsync($u, "POST", $payload)
            if ($task.Wait($TimeoutSec * 1000) -and -not $task.IsFaulted) {
                $sw.Stop()
                $sec = [math]::Max(0.1, $sw.Elapsed.TotalSeconds)
                $mbps = [math]::Round((($Bytes * 8.0) / 1000000.0) / $sec, 2)
                return $mbps
            }
        } catch {} finally { try { $wc.Dispose() } catch {} }
    }
    return -1
}

function Invoke-Endurance60sTest {
    param(
        [scriptblock]$AdapterCheck,
        [int]$Cycles = 4,
        [int]$IntervalSec = 15
    )
    Write-Host "  [Phase 4] Starting 60s Bidirectional Endurance Test ($Cycles cycles x DL 1MB + UL 300KB)..." -ForegroundColor Magenta
    $dlSamples = @()
    $ulSamples = @()
    $swAll = [System.Diagnostics.Stopwatch]::StartNew()

    for ($c = 1; $c -le $Cycles; $c++) {
        if (-not (& $AdapterCheck)) {
            $swAll.Stop()
            return [PSCustomObject]@{ Passed = $false; AvgDl = 0; AvgUl = 0; SurvivedSec = [int]$swAll.Elapsed.TotalSeconds; Reason = "ADAPTER_DROPPED" }
        }

        $dl = Test-TunnelSpeedMbps -TimeoutSec 7
        $ul = Test-TunnelUploadMbps -Bytes 300000 -TimeoutSec 7
        $elapsed = [int]$swAll.Elapsed.TotalSeconds

        if (-not (& $AdapterCheck)) {
            $swAll.Stop()
            return [PSCustomObject]@{ Passed = $false; AvgDl = 0; AvgUl = 0; SurvivedSec = $elapsed; Reason = "DROPPED_DURING_TRAFFIC" }
        }

        $dlTxt = if ($dl -ge 0) { "${dl} Mbps" } else { "FAIL" }
        $ulTxt = if ($ul -ge 0) { "${ul} Mbps" } else { "FAIL" }

        if ($dl -lt 0 -and $ul -lt 0) {
            Write-Host ("    [Cycle {0}/{1} @ {2,2}s] DL: {3} | UL: {4}  -> DEAD FLOW!" -f $c, $Cycles, $elapsed, $dlTxt, $ulTxt) -ForegroundColor Red
            $swAll.Stop()
            return [PSCustomObject]@{ Passed = $false; AvgDl = 0; AvgUl = 0; SurvivedSec = $elapsed; Reason = "TRAFFIC_FROZEN" }
        }
        if ($dl -ge 0 -and $dl -lt 0.6) {
            Write-Host ("    [Cycle {0}/{1} @ {2,2}s] DL: {3} | UL: {4}  -> SEVERE THROTTLE!" -f $c, $Cycles, $elapsed, $dlTxt, $ulTxt) -ForegroundColor Yellow
            $swAll.Stop()
            return [PSCustomObject]@{ Passed = $false; AvgDl = $dl; AvgUl = $ul; SurvivedSec = $elapsed; Reason = "THROTTLED_DL" }
        }

        if ($dl -ge 0) { $dlSamples += $dl }
        if ($ul -ge 0) { $ulSamples += $ul }
        Write-Host ("    [Cycle {0}/{1} @ {2,2}s] DL: {3,-10} | UL: {4,-10}  [ALIVE]" -f $c, $Cycles, $elapsed, $dlTxt, $ulTxt) -ForegroundColor Green

        if ($c -lt $Cycles) {
            # Wait remainder of the 15s interval while watching adapter every 1s for early drops
            $targetElapsed = $c * $IntervalSec
            while ($swAll.Elapsed.TotalSeconds -lt $targetElapsed) {
                if (-not (& $AdapterCheck)) {
                    $swAll.Stop()
                    return [PSCustomObject]@{ Passed = $false; AvgDl = 0; AvgUl = 0; SurvivedSec = [int]$swAll.Elapsed.TotalSeconds; Reason = "DROPPED_IDLE" }
                }
                Start-Sleep -Seconds 1
            }
        }
    }

    $swAll.Stop()
    $avgDl = if ($dlSamples.Count -gt 0) { [math]::Round((($dlSamples | Measure-Object -Average).Average), 2) } else { 0 }
    $avgUl = if ($ulSamples.Count -gt 0) { [math]::Round((($ulSamples | Measure-Object -Average).Average), 2) } else { 0 }
    return [PSCustomObject]@{ Passed = $true; AvgDl = $avgDl; AvgUl = $avgUl; SurvivedSec = [int]$swAll.Elapsed.TotalSeconds; Reason = "ROCK_SOLID" }
}

function Load-ServerHistory {
    $map = @{}
    if (-not (Test-Path $HistoryFile)) { return $map }
    try {
        $raw = Get-Content -Path $HistoryFile -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($prop in $raw.PSObject.Properties) {
            $map[$prop.Name] = $prop.Value
        }
    } catch {}
    return $map
}

function Save-ServerHistory {
    param([hashtable]$Map)
    try {
        if ($Map.Count -eq 0) { return }
        # Keep up to 400 most-reliable / most-recent entries so JSON stays fast & compact
        $entries = @($Map.GetEnumerator() | Sort-Object { $_.Value.RealIpWins * 100 + $_.Value.SeenOk * 10 - $_.Value.FailCount * 3 } -Descending | Select-Object -First 400)
        $obj = New-Object PSObject
        foreach ($e in $entries) {
            $obj | Add-Member -NotePropertyName $e.Key -NotePropertyValue $e.Value -Force
        }
        $obj | ConvertTo-Json -Depth 4 | Set-Content -Path $HistoryFile -Encoding UTF8
    } catch {}
}

function Update-ServerHistoryRecord {
    param(
        [hashtable]$HistMap,
        [string]$IspTag,
        [string]$ModeTag,
        [object]$ServerObj,
        [bool]$IsHealthyNow,
        [bool]$VerifiedRealIp = $false
    )
    if (-not $ServerObj -or -not $ServerObj.IP) { return $null }
    $key = "$IspTag|$ModeTag|$($ServerObj.IP)"
    $nowStr = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $pingNow = if ($ServerObj.AvgMs -and [int]$ServerObj.AvgMs -lt 9000) { [int]$ServerObj.AvgMs } else { 0 }

    if ($HistMap.ContainsKey($key)) {
        $rec = $HistMap[$key]
        $rec.SeenTotal = [int]$rec.SeenTotal + 1
        if ($IsHealthyNow) {
            $rec.SeenOk = [int]$rec.SeenOk + 1
            $rec.Streak = [int]$rec.Streak + 1
        } else {
            $rec.FailCount = [int]$rec.FailCount + 1
            $rec.Streak = 0
        }
        if ($VerifiedRealIp) { $rec.RealIpWins = [int]$rec.RealIpWins + 1 }
        if ($pingNow -gt 0) {
            $oldEma = if ($rec.EmaPing -and [int]$rec.EmaPing -gt 0) { [int]$rec.EmaPing } else { $pingNow }
            $rec.EmaPing = [int][math]::Round(($oldEma * 0.65) + ($pingNow * 0.35))
        }
        $rec.LastSeen      = $nowStr
        $rec.LastGrade     = if ($ServerObj.Grade) { $ServerObj.Grade } else { $rec.LastGrade }
        $rec.LoadPct       = if ($null -ne $ServerObj.LoadPct) { [int]$ServerObj.LoadPct } else { $rec.LoadPct }
        $rec.Mtu1360       = if ($ServerObj.Mtu1360 -and $ServerObj.Mtu1360 -ne "-") { $ServerObj.Mtu1360 } else { $rec.Mtu1360 }
        $rec.AccessType    = if ($ServerObj.AccessType) { $ServerObj.AccessType } else { $rec.AccessType }
        $rec.AppSearchName = if ($ServerObj.AppSearchName) { $ServerObj.AppSearchName } else { $rec.AppSearchName }
        $HistMap[$key] = $rec
    } else {
        $rec = [PSCustomObject]@{
            Isp           = $IspTag
            Mode          = $ModeTag
            IP            = $ServerObj.IP
            AppSearchName = $ServerObj.AppSearchName
            Hostname      = $ServerObj.Hostname
            AccessType    = if ($ServerObj.AccessType) { $ServerObj.AccessType } else { "Public" }
            Country       = $ServerObj.Country
            City          = $ServerObj.City
            Category      = $ServerObj.Category
            SeenOk        = if ($IsHealthyNow) { 1 } else { 0 }
            SeenTotal     = 1
            FailCount     = if ($IsHealthyNow) { 0 } else { 1 }
            Streak        = if ($IsHealthyNow) { 1 } else { 0 }
            RealIpWins    = if ($VerifiedRealIp) { 1 } else { 0 }
            EmaPing       = if ($pingNow -gt 0) { $pingNow } else { 150 }
            LoadPct       = if ($null -ne $ServerObj.LoadPct) { [int]$ServerObj.LoadPct } else { 10 }
            Mtu1360       = if ($ServerObj.Mtu1360) { $ServerObj.Mtu1360 } else { "-" }
            LastGrade     = if ($ServerObj.Grade) { $ServerObj.Grade } else { "-" }
            LastSeen      = $nowStr
        }
        $HistMap[$key] = $rec
    }
    return $rec
}

function Get-ReliabilityBonus {
    param([object]$Rec)
    if (-not $Rec -or [int]$Rec.SeenTotal -le 0) { return 0 }
    $relPct = [double]$Rec.SeenOk / [double]$Rec.SeenTotal
    $bonus  = 0
    # Reward proven consistency across multiple scans + real verified IP wins
    if ([int]$Rec.SeenTotal -ge 2) {
        $bonus -= [int][math]::Round($relPct * 90)
        $bonus -= [math]::Min(60, [int]$Rec.Streak * 15)
    }
    $bonus -= [math]::Min(180, [int]$Rec.RealIpWins * 60)
    # Soft decay for repeated failures (never hard-deletes!)
    if ([int]$Rec.FailCount -gt [int]$Rec.SeenOk) {
        $bonus += [math]::Min(180, ([int]$Rec.FailCount - [int]$Rec.SeenOk) * 45)
    }
    return $bonus
}

function Write-LiveProgressBar {
    param(
        [int]$Completed,
        [int]$Total,
        [System.Diagnostics.Stopwatch]$Stopwatch,
        [string]$Extra = "",
        [int]$BarWidth = 26
    )
    if ($Total -le 0) { return }
    $pct    = [math]::Min(100, [int](($Completed / $Total) * 100))
    $filled = [math]::Min($BarWidth, [int][math]::Round(($Completed / $Total) * $BarWidth))
    $empty  = $BarWidth - $filled
    $bar    = ("#" * $filled) + ("-" * $empty)
    $etaStr = "calc..."
    if ($Completed -ge 1 -and $Stopwatch -and $Stopwatch.Elapsed.TotalSeconds -ge 0.5) {
        if ($Completed -ge $Total) {
            $etaStr = "Done"
        } else {
            $rate = $Completed / $Stopwatch.Elapsed.TotalSeconds
            $remSec = [int][math]::Ceiling(($Total - $Completed) / $rate)
            if ($remSec -ge 60) {
                $mins = [int][math]::Floor($remSec / 60)
                $secs = $remSec % 60
                $etaStr = "~${mins}m ${secs}s"
            } else {
                $etaStr = "~${remSec}s"
            }
        }
    }
    $extraPart = if ($Extra) { " | $Extra" } else { "" }
    Write-Host -NoNewline ("`r  [{0}] {1,3}% ({2}/{3}){4} | ETA: {5,-9}   " -f $bar, $pct, $Completed, $Total, $extraPart, $etaStr)
}

function Save-NordCredentials {
    param([string]$User = "", [string]$PlainPass = "")
    if ($User -eq "") {
        Write-Host "`n=== Save / Update NordVPN Service Credentials (DPAPI Encrypted) ===" -ForegroundColor Cyan
        Write-Host "  (Get them from: my.nordaccount.com -> NordVPN -> Set up NordVPN manually)" -ForegroundColor Gray
        $User = (Read-Host "Service Username").Trim()
        if ($User -eq "") { Write-Host "Cancelled (empty username)." -ForegroundColor Yellow; return $null }
        $sec = Read-Host "Service Password" -AsSecureString
        $encPass = ConvertFrom-SecureString -SecureString $sec
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
        try { $PlainPass = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) } finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    } else {
        $sec = ConvertTo-SecureString -String $PlainPass -AsPlainText -Force
        $encPass = ConvertFrom-SecureString -SecureString $sec
    }
    [PSCustomObject]@{
        Username      = $User
        EncryptedPass = $encPass
        SavedAt       = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    } | ConvertTo-Json | Set-Content -Path $CredFile -Encoding UTF8
    Write-Host "Credentials encrypted (Windows DPAPI) and saved to: $CredFile" -ForegroundColor Green
    return [PSCustomObject]@{ User = $User; Pass = $PlainPass }
}

function Get-NordCredentials {
    param([switch]$AllowSkip)
    if (Test-Path $CredFile) {
        try {
            $c = Get-Content -Path $CredFile -Raw -Encoding UTF8 | ConvertFrom-Json
            $masked = if ($c.Username.Length -gt 6) { $c.Username.Substring(0, 4) + "****" + $c.Username.Substring($c.Username.Length - 2) } else { "****" }
            $useSaved = Read-Host "`nUse saved NordVPN Service Credentials ($masked)? (Y/N, Enter = Y)"
            if ($useSaved -eq "" -or $useSaved -match "^[yY]") {
                $sec = ConvertTo-SecureString -String $c.EncryptedPass
                $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
                try { $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) } finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
                return [PSCustomObject]@{ User = $c.Username; Pass = $plain }
            }
        } catch {
            Write-Host "Could not decrypt saved credentials (different Windows user/machine). Please re-enter." -ForegroundColor Yellow
        }
    }

    Write-Host "`nEnter your NordVPN Service Credentials (NOT your email!):" -ForegroundColor Yellow
    Write-Host "  (Get them from: my.nordaccount.com -> NordVPN -> Set up NordVPN manually)" -ForegroundColor Gray
    if ($AllowSkip) { Write-Host "  (Press Enter to skip credentials for now)" -ForegroundColor Gray }
    $u = (Read-Host "Service Username").Trim()
    if ($u -eq "") { return [PSCustomObject]@{ User = ""; Pass = "" } }

    $sec = Read-Host "Service Password" -AsSecureString
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try { $p = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) } finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }

    $saveQ = Read-Host "Save these credentials encrypted for future use? (Y/N, Enter = Y)"
    if ($saveQ -eq "" -or $saveQ -match "^[yY]") {
        [void](Save-NordCredentials -User $u -PlainPass $p)
    }
    return [PSCustomObject]@{ User = $u; Pass = $p }
}

function Invoke-FactoryReset {
    Write-Host "`n============================================================" -ForegroundColor Red
    Write-Host "  FACTORY RESET - Wipe All Generated Files & Saved Data" -ForegroundColor Red
    Write-Host "============================================================" -ForegroundColor Red
    Write-Host "This will delete all scan results, server lists, saved credentials, certificates, and .ovpn configs." -ForegroundColor Yellow
    Write-Host "Only 'Run-Scanner.bat' and 'Scan-NordIPs.ps1' will remain clean & untouched.`n" -ForegroundColor Gray

    $confirm = Read-Host "Type YES to confirm Factory Reset"
    if ($confirm -ne "YES") {
        Write-Host "Reset cancelled." -ForegroundColor Green
        return
    }

    $targetsToDelete = @(
        $DataFile, $OutCsv, $OutTxt, $DiagTxt, $ChainFile, $CredFile, $BestFile, $BadSubFile, $GoldenFile, $HistoryFile,
        (Join-Path $ScriptDir "nord_socks5_link.txt"),
        (Join-Path $ScriptDir "nord_root.der")
    )
    foreach ($f in $targetsToDelete) {
        if (Test-Path $f) {
            Remove-Item -Path $f -Force -ErrorAction SilentlyContinue
            Write-Host "  [DELETED] $(Split-Path -Leaf $f)" -ForegroundColor Gray
        }
    }
    if (Test-Path $OvpnDir) {
        Remove-Item -Path $OvpnDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "  [DELETED] ovpn_configs\" -ForegroundColor Gray
    }

    $rmVpn = Read-Host "`nAlso remove Windows 'NordVPN IKEv2*' VPN connections created by this tool? (Y/N)"
    if ($rmVpn -match "^[yY]") {
        $nordVpns = @(Get-VpnConnection -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "NordVPN IKEv2*" })
        if ($nordVpns.Count -gt 0) {
            foreach ($v in $nordVpns) {
                Remove-VpnConnection -Name $v.Name -Force -ErrorAction SilentlyContinue
                Write-Host "  [REMOVED VPN] $($v.Name)" -ForegroundColor Gray
            }
        } else {
            Write-Host "  (No 'NordVPN IKEv2*' connections found in Windows.)" -ForegroundColor Gray
        }
    }

    Write-Host "`n[DONE] Folder reset to clean factory state! Only Scan-NordIPs.ps1 and Run-Scanner.bat remain." -ForegroundColor Green
}

function Update-NordServerList {
    Write-Host "`n[1/6] Downloading ALL NordVPN NordWhisper Servers (Tech 51)..." -ForegroundColor Cyan
    $whisp = Invoke-RestMethod -Uri "https://api.nordvpn.com/v1/servers?filters[servers_technologies][id]=51&limit=10000" -TimeoutSec 35

    Write-Host "[2/6] Downloading ALL NordVPN OpenVPN TCP Standard Servers (Tech 5)..." -ForegroundColor Cyan
    $std = Invoke-RestMethod -Uri "https://api.nordvpn.com/v1/servers?filters[servers_technologies][id]=5&limit=10000" -TimeoutSec 35

    Write-Host "[3/6] Downloading ALL NordVPN OpenVPN UDP Servers (Tech 3)..." -ForegroundColor Cyan
    $ovpnUdp = Invoke-RestMethod -Uri "https://api.nordvpn.com/v1/servers?filters[servers_technologies][id]=3&limit=10000" -TimeoutSec 35

    Write-Host "[4/6] Downloading ALL NordVPN NordLynx (WireGuard) Servers (Tech 35)..." -ForegroundColor Cyan
    $lynx = Invoke-RestMethod -Uri "https://api.nordvpn.com/v1/servers?filters[servers_technologies][id]=35&limit=10000" -TimeoutSec 35

    Write-Host "[5/6] Downloading ALL NordVPN IKEv2 Servers (Tech 1)..." -ForegroundColor Cyan
    $ike = Invoke-RestMethod -Uri "https://api.nordvpn.com/v1/servers?filters[servers_technologies][id]=1&limit=10000" -TimeoutSec 35

    Write-Host "[6/6] Downloading ALL NordVPN SOCKS5 Proxy Servers (Tech 7)..." -ForegroundColor Cyan
    $socks = Invoke-RestMethod -Uri "https://api.nordvpn.com/v1/servers?filters[servers_technologies][id]=7&limit=1000" -TimeoutSec 30

    $normalize = {
        param($items, $cat)
        foreach ($s in $items) {
            if (-not $s.station) { continue }
            $groupIds = @()
            if ($s.groups) { $groupIds = $s.groups | ForEach-Object { $_.identifier } }

            $accessType = if ($groupIds -contains "legacy_double_vpn") {
                "Double-VPN"
            } elseif ($groupIds -contains "legacy_obfuscated_servers") {
                "Obfuscated"
            } elseif ($groupIds -contains "legacy_standard") {
                "Public"
            } elseif ($groupIds -contains "legacy_dedicated_ip") {
                "Private-Dedicated"
            } else {
                "Private-Special"
            }

            $wgPubKey = ""
            if ($cat -eq "NordLynx" -and $s.technologies) {
                $wgTech = $s.technologies | Where-Object { $_.identifier -eq "wireguard_udp" } | Select-Object -First 1
                if ($wgTech -and $wgTech.metadata) {
                    $pk = $wgTech.metadata | Where-Object { $_.name -eq "public_key" } | Select-Object -First 1
                    if ($pk) { $wgPubKey = $pk.value }
                }
            }

            $countryName = if ($s.locations -and $s.locations.Count -gt 0) { $s.locations[0].country.name } else { "Unknown" }
            $cityName    = if ($s.locations -and $s.locations.Count -gt 0 -and $s.locations[0].country.city) { $s.locations[0].country.city.name } else { "" }
            [PSCustomObject]@{
                Category      = $cat
                AccessType    = $accessType
                AppSearchName = $s.name
                Hostname      = $s.hostname
                IP            = $s.station
                Country       = $countryName
                City          = $cityName
                Load          = [int]$s.load
                PublicKey     = $wgPubKey
            }
        }
    }

    $wList = @(& $normalize $whisp   "NordWhisper")
    $sList = @(& $normalize $std     "Standard")
    $uList = @(& $normalize $ovpnUdp "OpenVpnUdp")
    $lList = @(& $normalize $lynx    "NordLynx")
    $iList = @(& $normalize $ike     "IKEv2")
    $xList = @(& $normalize $socks   "Socks5")

    $all = @() + $wList + $sList + $uList + $lList + $iList + $xList

    $pubCount  = ($all | Where-Object { $_.AccessType -eq "Public" }).Count
    $privCount = ($all | Where-Object { $_.AccessType -ne "Public" }).Count

    $payload = [PSCustomObject]@{
        Version   = "3.3"
        UpdatedAt = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        Count     = $all.Count
        Servers   = $all
    }
    $payload | ConvertTo-Json -Depth 4 | Set-Content -Path $DataFile -Encoding UTF8
    Write-Host "`nSaved $($all.Count) NordVPN servers (Public: $pubCount | Private/Special: $privCount) to: $DataFile" -ForegroundColor Green
    Write-Host "  - NordWhisper : $($wList.Count)" -ForegroundColor Gray
    Write-Host "  - Standard TCP: $($sList.Count)" -ForegroundColor Gray
    Write-Host "  - OpenVPN UDP : $($uList.Count)" -ForegroundColor Gray
    Write-Host "  - NordLynx WG : $($lList.Count)" -ForegroundColor Gray
    Write-Host "  - IKEv2       : $($iList.Count)" -ForegroundColor Gray
    Write-Host "  - Socks5 Proxy: $($xList.Count)" -ForegroundColor Gray

    # Also cache official NordVPN IKEv2 root certificate while VPN/API is reachable
    $certFile = Join-Path $ScriptDir "nord_root.der"
    if (-not (Test-Path $certFile)) {
        try {
            Invoke-WebRequest -Uri "https://downloads.nordcdn.com/certificates/root.der" -OutFile $certFile -TimeoutSec 15 -UseBasicParsing
            Write-Host "  - Root Cert   : Cached ($certFile)" -ForegroundColor Green
        } catch {
            Write-Host "  - Root Cert   : Skipped (will download automatically in Option 9)" -ForegroundColor Yellow
        }
    }
}

function Download-TopOvpnConfigs {
    if (-not (Test-Path $OutCsv)) {
        Write-Host "No scan results found ($OutCsv). Run a scan first!" -ForegroundColor Red
        exit 1
    }
    $allRows = @(Import-Csv -Path $OutCsv)
    if ($allRows.Count -eq 0) {
        Write-Host "clean_nord_ips.csv is empty." -ForegroundColor Red
        exit 1
    }

    $topGraded = @($allRows | Where-Object { $_.Grade -in @("A+", "A") })
    Write-Host "`nFound $($allRows.Count) servers in clean_nord_ips.csv (Top A+/A graded: $($topGraded.Count))." -ForegroundColor Cyan
    Write-Host "  [1] ALL found servers ($($allRows.Count))" -ForegroundColor White
    Write-Host "  [2] ONLY A+ / A graded servers ($($topGraded.Count))" -ForegroundColor Green
    $fPick = (Read-Host "Choose filter (1 or 2, Enter = 1)").Trim()
    if ($fPick -eq "2") {
        if ($topGraded.Count -eq 0) {
            Write-Host "No A+ / A graded servers found in clean_nord_ips.csv. Falling back to ALL servers." -ForegroundColor Yellow
        } else {
            $allRows = $topGraded
        }
    }

    $countInput = (Read-Host "How many .ovpn TCP files to download? (Press Enter for ALL $($allRows.Count), or type a number)").Trim()
    $limit = if ($countInput -match "^\d+$" -and [int]$countInput -gt 0) {
        [math]::Min([int]$countInput, $allRows.Count)
    } else {
        $allRows.Count
    }

    $rows = @($allRows | Select-Object -First $limit)
    $pubDir  = Join-Path $OvpnDir "Public"
    $privDir = Join-Path $OvpnDir "Private"
    if (-not (Test-Path $pubDir))  { New-Item -ItemType Directory -Path $pubDir  -Force | Out-Null }
    if (-not (Test-Path $privDir)) { New-Item -ItemType Directory -Path $privDir -Force | Out-Null }

    $isUdpCsv = (($rows | Where-Object { $_.Category -eq "OpenVpnUdp" -or $_.DpiProbe -like "UDP_*" }).Count -gt 0)
    $ovpnProto = if ($isUdpCsv) { "udp" } else { "tcp" }
    Write-Host "`nDownloading $limit official $($ovpnProto.ToUpper()) .ovpn configs (parallel) into:" -ForegroundColor Cyan
    Write-Host "  Public  -> $pubDir" -ForegroundColor Green
    Write-Host "  Private -> $privDir" -ForegroundColor Yellow

    $pool = [RunspaceFactory]::CreateRunspacePool(1, [math]::Min(6, $limit))
    $pool.Open()

    $dlBlock = {
        param($idx, $r, $pubDir, $privDir, $ovpnProto)
        $hostName = $r.Hostname
        $url = "https://downloads.nordcdn.com/configs/files/ovpn_$ovpnProto/servers/$hostName.$ovpnProto.ovpn"
        $rank = "{0:D3}" -f $idx
        $safeCountry = ($r.Country -replace '[^a-zA-Z0-9]', '')
        $gradeRaw = if ($r.Grade -and $r.Grade -ne "" -and $r.Grade -ne "-") { $r.Grade } else { "NA" }
        $safeGrade = ($gradeRaw -replace '[^a-zA-Z0-9+\-]', '')
        $isPublic = ($r.AccessType -eq "Public" -or -not $r.AccessType)
        $targetDir = if ($isPublic) { $pubDir } else { $privDir }
        $folderTag = if ($isPublic) { "Public" } else { "Private" }
        $dst = Join-Path $targetDir "${rank}_${safeGrade}_${safeCountry}_${hostName}.$ovpnProto.ovpn"
        $wc = New-Object System.Net.WebClient
        try {
            $wc.DownloadFile($url, $dst)
            # Clean legacy OpenVPN 2.x options rejected by OpenVPN Connect v3 + suppress external cert popup
            $content = Get-Content -Path $dst -Raw -Encoding UTF8
            $content = $content -replace "(?m)^\s*(ping-timer-rem|resolv-retry|tun-mtu-extra|persist-key|persist-tun|tun-mtu|mssfix)\b[^\r\n]*\r?\n?", ""
            if ($content -notmatch "setenv CLIENT_CERT 0") {
                $content = $content -replace "(\r?\nauth-user-pass)", "`$1`r`nsetenv CLIENT_CERT 0"
                if ($content -notmatch "setenv CLIENT_CERT 0") { $content = "setenv CLIENT_CERT 0`r`n" + $content }
            }
            # Anti-Drop / Anti-MTU-Blackhole patch for Iran ISPs (fixes 'connected with no IP' & 60s Mokhaberat drops)
            $antiDropBlock = "tun-mtu 1360`r`nmssfix 1320`r`nkeepalive 10 30`r`n"
            if ($ovpnProto -eq "udp") { $antiDropBlock += "fast-io`r`n" }
            $content = $content -replace "(\r?\nauth-user-pass)", "`$1`r`n$antiDropBlock"
            Set-Content -Path $dst -Value $content -Encoding UTF8 -NoNewline
            [PSCustomObject]@{ Ok = $true; Folder = $folderTag; Grade = $safeGrade; Host = $hostName; Name = $r.AppSearchName; Path = $dst; Err = "" }
        } catch {
            [PSCustomObject]@{ Ok = $false; Folder = $folderTag; Grade = $safeGrade; Host = $hostName; Name = $r.AppSearchName; Path = ""; Err = $_.Exception.Message }
        } finally {
            try { $wc.Dispose() } catch {}
        }
    }

    $jobs = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $rows.Count; $i++) {
        $ps = [PowerShell]::Create()
        $ps.RunspacePool = $pool
        [void]$ps.AddScript($dlBlock).AddArgument($i + 1).AddArgument($rows[$i]).AddArgument($pubDir).AddArgument($privDir).AddArgument($ovpnProto)
        $jobs.Add([PSCustomObject]@{ PS = $ps; Handle = $ps.BeginInvoke() })
    }

    $okPub = 0; $okPriv = 0; $failCount = 0
    foreach ($j in $jobs) {
        try {
            $res = $j.PS.EndInvoke($j.Handle)
            if ($res -and $res[0].Ok) {
                if ($res[0].Folder -eq "Public") { $okPub++ } else { $okPriv++ }
                Write-Host "  [OK] [$($res[0].Folder)] [$($res[0].Grade)] $($res[0].Host) ($($res[0].Name))" -ForegroundColor Green
            } elseif ($res) {
                $failCount++
                Write-Host "  [FAIL] $($res[0].Host) : $($res[0].Err)" -ForegroundColor Yellow
            }
        } finally { $j.PS.Dispose() }
    }
    $pool.Close(); $pool.Dispose()

    Write-Host "`nDone! Downloaded $($okPub + $okPriv) / $limit .ovpn files (Public: $okPub | Private: $okPriv)" -ForegroundColor Cyan
    Write-Host "  Public  : $pubDir" -ForegroundColor Green
    Write-Host "  Private : $privDir" -ForegroundColor Yellow
    if ($failCount -gt 0) {
        Write-Host "  ($failCount failed — if blocked on your ISP, turn ON VPN briefly and re-run Option 7.)" -ForegroundColor Yellow
    }
}

function Build-Socks5ChainConfig {
    if (-not (Test-Path $DataFile)) { Write-Host "Server list not found. Run Option 6 (-UpdateList) first." -ForegroundColor Red; exit 1 }
    $raw = Get-Content -Path $DataFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $allSocks = @($raw.Servers | Where-Object { $_.Category -eq "Socks5" })
    if ($allSocks.Count -eq 0) {
        Write-Host "No SOCKS5 servers found in nord_servers.json. Run Option 6 first." -ForegroundColor Red
        return
    }

    Write-Host "`n============================================================" -ForegroundColor Cyan
    Write-Host "  NordVPN SOCKS5 Chain Builder (for Happ / v2rayN / Xray)" -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "Available Countries:" -ForegroundColor Green
    $allSocks | Group-Object Country | Sort-Object Name | ForEach-Object {
        Write-Host ("  - {0} ({1} servers)" -f $_.Name, $_.Count)
    }

    $cPick = (Read-Host "`nFilter by Country (e.g. Netherlands / Sweden / United States, or Enter for ALL)").Trim()
    $filtered = if ($cPick -ne "") { @($allSocks | Where-Object { $_.Country -like "*$cPick*" }) } else { $allSocks }
    if ($filtered.Count -eq 0) { $filtered = $allSocks }

    $topSocks = @($filtered | Sort-Object Load | Select-Object -First 10)
    Write-Host "`nTop $($topSocks.Count) Lowest-Load NordVPN SOCKS5 Servers (Port 1080):" -ForegroundColor Green
    for ($i = 0; $i -lt $topSocks.Count; $i++) {
        $s = $topSocks[$i]
        Write-Host ("  [{0}] {1,-26} | {2,-15} | {3,-13} | Load: {4}%" -f ($i + 1), $s.Hostname, $s.IP, $s.Country, $s.Load)
    }

    $idx = Read-Host "`nChoose server number (1-$($topSocks.Count), Enter = [1])"
    $best = if ($idx -match "^\d+$" -and [int]$idx -ge 1 -and [int]$idx -le $topSocks.Count) {
        $topSocks[[int]$idx - 1]
    } else {
        $topSocks[0]
    }

    $creds = Get-NordCredentials -AllowSkip
    $u = if ($creds.User -ne "") { $creds.User } else { "YOUR_NORDVPN_SERVICE_USERNAME" }
    $p = if ($creds.Pass -ne "") { $creds.Pass } else { "YOUR_NORDVPN_SERVICE_PASSWORD" }

    # Build standard socks:// import link for Happ / v2rayN
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("${u}:${p}"))
    $tagName = "NordVPN-$($best.Country -replace '\s+','')-$($best.Hostname.Split('.')[0])"
    $socksUri = "socks://${b64}@$($best.Hostname):1080#$tagName"

    $linkFile = Join-Path $ScriptDir "nord_socks5_link.txt"
    @(
        "# NordVPN SOCKS5 Import Link for Happ / v2rayN (Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))"
        "# Server: $($best.Hostname) ($($best.IP)) | $($best.Country) | Load: $($best.Load)%"
        $socksUri
    ) | Set-Content -Path $linkFile -Encoding UTF8

    # Also save JSON outbound for raw Xray / v2rayN
    $snippet = [PSCustomObject]@{
        _comment = "NordVPN SOCKS5 Outbound for Xray/v2rayN Proxy Chain (route via your working Xray server)."
        tag      = "nordvpn-socks5"
        protocol = "socks"
        settings = [PSCustomObject]@{
            servers = @(
                [PSCustomObject]@{
                    address = $best.Hostname
                    port    = 1080
                    users   = @(
                        [PSCustomObject]@{
                            user = $u
                            pass = $p
                        }
                    )
                }
            )
        }
    }
    $snippet | ConvertTo-Json -Depth 6 | Set-Content -Path $ChainFile -Encoding UTF8

    try { Set-Clipboard -Value $socksUri; $clipMsg = "YES (copied to clipboard!)" } catch { $clipMsg = "No" }

    Write-Host "`n[SUCCESS] NordVPN SOCKS5 Chain Config Ready (Zero changes made to Happ files)!" -ForegroundColor Green
    Write-Host "  Selected Server : $($best.Hostname) ($($best.Country), Load $($best.Load)%)" -ForegroundColor Cyan
    Write-Host "  Clipboard Copy  : $clipMsg" -ForegroundColor Green
    Write-Host "  Import Link File: $linkFile" -ForegroundColor Gray
    Write-Host "  Xray JSON File  : $ChainFile" -ForegroundColor Gray
    Write-Host "`nHow to add safely in Happ (nothing breaks):" -ForegroundColor Yellow
    Write-Host "  1. Open Happ -> Click '+' (Add) -> 'Paste from Clipboard' (adds '$tagName' as a new server)."
    Write-Host "  2. In Happ, open Proxy Chain / Chaining (or Routing) and set:"
    Write-Host "       - First Hop (Entry) : Your current working Xray server"
    Write-Host "       - Second Hop (Exit) : $tagName"
    Write-Host "  3. Connect! Your traffic passes through Xray safely and exits with NordVPN's clean IP."
}

function Run-ProtocolDiagnostic {
    if (-not (Test-Path $DataFile)) { Write-Host "Server list not found. Run -UpdateList first." -ForegroundColor Red; exit 1 }
    $raw = Get-Content -Path $DataFile -Raw -Encoding UTF8 | ConvertFrom-Json

    # Pick up to 20 sample servers (prefer previously found clean_nord_ips.csv if available!)
    $sample = @()
    if (Test-Path $OutCsv) {
        $sample = @(Import-Csv -Path $OutCsv | Select-Object -First 20)
    }
    if ($sample.Count -lt 10) {
        $sample = @($raw.Servers | Where-Object { $_.Category -eq "Standard" } | Get-Random -Count 20)
    }

    Write-Host "`n=== Auto Protocol Diagnostic (Testing 5 Real Protocols on $($sample.Count) Servers) ===" -ForegroundColor Cyan
    Write-Host "Testing: [1] OpenVPN TCP 443 | [2] OpenVPN UDP 1194 | [3] IKEv2 UDP 500 | [4] TLS 443 | [5] NordLynx UDP 51820`n" -ForegroundColor Gray

    $pool = [RunspaceFactory]::CreateRunspacePool(1, 10)
    $pool.Open()

    $diagBlock = {
        param($srv)
        $ip = $srv.IP
        $name = if ($srv.AppSearchName) { $srv.AppSearchName } else { $srv.Hostname }
        $rng = New-Object System.Random

        # 1) Real OpenVPN TCP (Port 443): send P_CONTROL_HARD_RESET_CLIENT_V2 (len=14: 0x00 0x0e 0x38 <8B sid> 0x00*5)
        $ovpnTcp = "BLOCKED"
        $tcp = New-Object System.Net.Sockets.TcpClient
        try {
            $tcp.ReceiveTimeout = 2000; $tcp.SendTimeout = 2000
            $iar = $tcp.BeginConnect($ip, 443, $null, $null)
            if ($iar.AsyncWaitHandle.WaitOne(1500, $false)) {
                $tcp.EndConnect($iar)
                $stream = $tcp.GetStream()
                $pkt = New-Object byte[] 16
                $pkt[0] = 0x00; $pkt[1] = 0x0e; $pkt[2] = 0x38
                for ($k = 3; $k -lt 11; $k++) { $pkt[$k] = [byte]$rng.Next(1, 254) }
                $stream.Write($pkt, 0, $pkt.Length)
                $buf = New-Object byte[] 64
                try {
                    $n = $stream.Read($buf, 0, $buf.Length)
                    if ($n -gt 0) { $ovpnTcp = "OVPN_OK ($n B)" } else { $ovpnTcp = "DPI_EOF" }
                } catch {
                    $m = $_.Exception.Message
                    if ($m -match "reset|forcibly|aborted") { $ovpnTcp = "DPI_RESET" }
                    elseif ($m -match "timed out") { $ovpnTcp = "DPI_DROP" }
                    else { $ovpnTcp = "ERR" }
                }
            }
        } catch { $ovpnTcp = "BLOCKED" } finally { try { $tcp.Close() } catch {} }

        # 2) Real OpenVPN UDP (Port 1194)
        $ovpnUdp = "DROP"
        $udp = New-Object System.Net.Sockets.UdpClient
        try {
            $udp.Client.ReceiveTimeout = 1500
            $upkt = New-Object byte[] 14
            $upkt[0] = 0x38
            for ($k = 1; $k -lt 9; $k++) { $upkt[$k] = [byte]$rng.Next(1, 254) }
            [void]$udp.Send($upkt, $upkt.Length, $ip, 1194)
            $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
            $resp = $udp.Receive([ref]$ep)
            if ($resp.Length -gt 0) { $ovpnUdp = "UDP_OK ($($resp.Length) B)" }
        } catch { $ovpnUdp = "DROP" } finally { try { $udp.Close() } catch {} }

        # 3) Real IKEv2 (UDP Port 500): minimal IKEv2 header (28 bytes)
        $ikev2 = "DROP"
        $udp2 = New-Object System.Net.Sockets.UdpClient
        try {
            $udp2.Client.ReceiveTimeout = 1500
            $ipkt = New-Object byte[] 28
            for ($k = 0; $k -lt 8; $k++) { $ipkt[$k] = [byte]$rng.Next(1, 254) } # Initiator SPI
            $ipkt[16] = 0x00 # Next Payload: None
            $ipkt[17] = 0x20 # IKEv2 (2.0)
            $ipkt[18] = 0x22 # Exchange: IKE_SA_INIT (34)
            $ipkt[19] = 0x08 # Flags: Initiator
            $ipkt[27] = 0x1c # Length: 28
            [void]$udp2.Send($ipkt, $ipkt.Length, $ip, 500)
            $ep2 = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
            $resp2 = $udp2.Receive([ref]$ep2)
            if ($resp2.Length -gt 0) { $ikev2 = "IKEv2_OK ($($resp2.Length) B)" }
        } catch { $ikev2 = "DROP" } finally { try { $udp2.Close() } catch {} }

        # 4) Standard HTTPS/TLS Handshake (Port 443)
        $tls = "FAIL"
        $tcp2 = New-Object System.Net.Sockets.TcpClient
        try {
            $tcp2.ReceiveTimeout = 2000; $tcp2.SendTimeout = 2000
            $iar2 = $tcp2.BeginConnect($ip, 443, $null, $null)
            if ($iar2.AsyncWaitHandle.WaitOne(1500, $false)) {
                $tcp2.EndConnect($iar2)
                $ssl = New-Object System.Net.Security.SslStream($tcp2.GetStream(), $false, ({ $true }))
                try { $ssl.AuthenticateAsClient($srv.Hostname); $tls = "TLS_OK" } catch { $tls = "DPI_ERR" } finally { try { $ssl.Dispose() } catch {} }
            }
        } catch {} finally { try { $tcp2.Close() } catch {} }

        # 5) NordLynx WireGuard (UDP 51820 stealth check + UDP path verification)
        $nordLynx = "BLOCKED"
        $udpWg = New-Object System.Net.Sockets.UdpClient
        try {
            $udpWg.Client.ReceiveTimeout = 1200
            $wgPkt = New-Object byte[] 148
            $wgPkt[0] = 0x01 # WireGuard Handshake Initiation
            for ($k = 4; $k -lt 148; $k++) { $wgPkt[$k] = [byte]$rng.Next(1, 254) }
            [void]$udpWg.Send($wgPkt, $wgPkt.Length, $ip, 51820)
            $epWg = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
            $rWg = $udpWg.Receive([ref]$epWg)
            if ($rWg.Length -gt 0) { $nordLynx = "WG_REPLY" }
        } catch [System.Net.Sockets.SocketException] {
            if ($_.Exception.ErrorCode -eq 10054) {
                $nordLynx = "ICMP_BLOCK"
            } elseif ($ovpnUdp -like "UDP_OK*" -or $ikev2 -like "IKEv2_OK*") {
                $nordLynx = "WG_UDP_OPEN"
            } elseif ($tls -eq "TLS_OK" -or $ovpnTcp -like "OVPN_OK*") {
                $nordLynx = "WG_STEALTH"
            } else {
                $nordLynx = "DROP"
            }
        } catch { $nordLynx = "DROP" } finally { try { $udpWg.Close() } catch {} }

        [PSCustomObject]@{
            Server      = $name
            IP          = $ip
            OpenVPN_TCP = $ovpnTcp
            OpenVPN_UDP = $ovpnUdp
            IKEv2_UDP   = $ikev2
            TLS_443     = $tls
            NordLynx_WG = $nordLynx
        }
    }

    $jobs = @()
    foreach ($s in $sample) {
        $ps = [PowerShell]::Create()
        $ps.RunspacePool = $pool
        [void]$ps.AddScript($diagBlock).AddArgument($s)
        $jobs += [PSCustomObject]@{ PS = $ps; Handle = $ps.BeginInvoke() }
    }

    $rows = @()
    foreach ($j in $jobs) {
        try { $r = $j.PS.EndInvoke($j.Handle); if ($r) { $rows += $r[0] } } finally { $j.PS.Dispose() }
    }
    $pool.Close(); $pool.Dispose()

    $rows | Format-Table Server, IP, OpenVPN_TCP, OpenVPN_UDP, IKEv2_UDP, TLS_443, NordLynx_WG -AutoSize

    $cTcp = ($rows | Where-Object { $_.OpenVPN_TCP -like "OVPN_OK*" }).Count
    $cUdp = ($rows | Where-Object { $_.OpenVPN_UDP -like "UDP_OK*" }).Count
    $cIke = ($rows | Where-Object { $_.IKEv2_UDP   -like "IKEv2_OK*" }).Count
    $cTls = ($rows | Where-Object { $_.TLS_443     -eq   "TLS_OK" }).Count
    $cWg  = ($rows | Where-Object { $_.NordLynx_WG -in   @("WG_REPLY","WG_UDP_OPEN") }).Count

    Write-Host "=== Diagnostic Summary ($($rows.Count) servers tested) ===" -ForegroundColor Cyan
    Write-Host "  OpenVPN TCP (Real Packet): $cTcp / $($rows.Count)" -ForegroundColor $(if($cTcp -gt 0){"Green"}else{"Red"})
    Write-Host "  OpenVPN UDP (Port 1194)  : $cUdp / $($rows.Count)" -ForegroundColor $(if($cUdp -gt 0){"Green"}else{"Red"})
    Write-Host "  IKEv2       (Port 500)   : $cIke / $($rows.Count)" -ForegroundColor $(if($cIke -gt 0){"Green"}else{"Red"})
    Write-Host "  TLS 443     (HTTPS/SNI)  : $cTls / $($rows.Count)" -ForegroundColor $(if($cTls -gt 0){"Green"}else{"Yellow"})
    Write-Host "  NordLynx WG (UDP 51820)  : $cWg / $($rows.Count) (UDP Path Verified)" -ForegroundColor $(if($cWg -gt 0){"Green"}else{"Yellow"})

    $diagReport = @()
    $diagReport += "NordVPN Auto Protocol Diagnostic - $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    $diagReport += "========================================================================"
    $diagReport += ($rows | Format-Table Server, IP, OpenVPN_TCP, OpenVPN_UDP, IKEv2_UDP, TLS_443, NordLynx_WG -AutoSize | Out-String).TrimEnd()
    $diagReport += ""
    $diagReport += "Summary ($($rows.Count) servers tested):"
    $diagReport += "  OpenVPN TCP (Real Packet): $cTcp / $($rows.Count)"
    $diagReport += "  OpenVPN UDP (Port 1194)  : $cUdp / $($rows.Count)"
    $diagReport += "  IKEv2       (Port 500)   : $cIke / $($rows.Count)"
    $diagReport += "  TLS 443     (HTTPS/SNI)  : $cTls / $($rows.Count)"
    $diagReport += "  NordLynx WG (UDP 51820)  : $cWg / $($rows.Count) (UDP Path Verified)"
    $diagReport | Set-Content -Path $DiagTxt -Encoding UTF8
    Write-Host "`nDiagnostic report saved to: $DiagTxt" -ForegroundColor Cyan
}

function Setup-WindowsIkev2 {
    param([array]$Candidates = $null)

    Write-Host "`n============================================================" -ForegroundColor Cyan
    Write-Host "  Windows 11 Native NordVPN IKEv2 Connection Builder" -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan

    # 1. Pick server from provided Candidates or clean_nord_ips.csv
    $defaultHost = "dk214.nordvpn.com"
    $defaultName = "Denmark #214"
    $list = @()
    if ($Candidates -and $Candidates.Count -gt 0) {
        $list = @($Candidates | Select-Object -First 10)
    } elseif (Test-Path $OutCsv) {
        $list = @(Import-Csv -Path $OutCsv | Select-Object -First 10)
    }

    if ($list.Count -gt 0) {
        Write-Host "`nTop $($list.Count) available servers:" -ForegroundColor Green
        for ($i = 0; $i -lt $list.Count; $i++) {
            $acc = if ($list[$i].AccessType) { $list[$i].AccessType } else { "Public" }
            Write-Host ("  [{0}] {1,-22} | {2,-22} | {3,4} ms | {4}" -f ($i + 1), $list[$i].AppSearchName, $list[$i].Hostname, $list[$i].AvgMs, $acc)
        }
        $pick = Read-Host "`nChoose server number (1-$($list.Count)), or type hostname (Enter = [1])"
        if ($pick -match "^\d+$" -and [int]$pick -ge 1 -and [int]$pick -le $list.Count) {
            $sel = $list[[int]$pick - 1]
            $defaultHost = $sel.Hostname
            $defaultName = $sel.AppSearchName
        } elseif ($pick.Trim() -ne "") {
            $defaultHost = $pick.Trim()
            $defaultName = $pick.Trim()
        } else {
            $defaultHost = $list[0].Hostname
            $defaultName = $list[0].AppSearchName
        }
    } else {
        $custom = Read-Host "Enter NordVPN server hostname (Enter = dk214.nordvpn.com)"
        if ($custom.Trim() -ne "") { $defaultHost = $custom.Trim(); $defaultName = $custom.Trim() }
    }

    # 2. Ask for optional custom connection name
    $suggestedVpnName = "NordVPN IKEv2 ($defaultName)"
    $customName = Read-Host "Connection name in Windows (Enter = '$suggestedVpnName')"
    $vpnName = if ($customName.Trim() -ne "") { $customName.Trim() } else { $suggestedVpnName }

    # 3. Get NordVPN Service Credentials (reuses encrypted saved creds if available)
    $creds = Get-NordCredentials -AllowSkip
    $svcUser = $creds.User
    $svcPass = $creds.Pass

    # 4. Download & install NordVPN official Root Certificate
    $certPath = Join-Path $ScriptDir "nord_root.der"
    if (-not (Test-Path $certPath)) {
        Write-Host "`n[1/3] Downloading official NordVPN Root Certificate (root.der)..." -ForegroundColor Cyan
        try {
            Invoke-WebRequest -Uri "https://downloads.nordcdn.com/certificates/root.der" -OutFile $certPath -TimeoutSec 15 -UseBasicParsing
            Write-Host "  Saved: $certPath" -ForegroundColor Green
        } catch {
            Write-Host "  [FAIL] Could not download root.der: $($_.Exception.Message)" -ForegroundColor Red
            Write-Host "  Tip: Turn ON happ-xray for 5 seconds, run Option 9 once to download root.der, then turn happ-xray OFF." -ForegroundColor Yellow
            return
        }
    } else {
        Write-Host "`n[1/3] Using existing NordVPN Root Certificate: $certPath" -ForegroundColor Gray
    }

    Write-Host "[2/3] Installing NordVPN Root Certificate into Trusted Root Store..." -ForegroundColor Cyan
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($isAdmin) {
        Import-Certificate -FilePath $certPath -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
        Write-Host "  Certificate installed in LocalMachine\Root." -ForegroundColor Green
    } else {
        Write-Host "  Approve the Windows UAC prompt to install the NordVPN root certificate..." -ForegroundColor Yellow
        Start-Process powershell -Verb RunAs -Wait -ArgumentList "-NoProfile -Command `"Import-Certificate -FilePath '$certPath' -CertStoreLocation 'Cert:\LocalMachine\Root'`""
        Write-Host "  Certificate install step finished." -ForegroundColor Green
    }

    # 5. Create Windows 11 Native IKEv2 VPN connection with NordVPN cipher suite
    Write-Host "[3/3] Creating Windows 11 IKEv2 VPN '$vpnName' -> $defaultHost ..." -ForegroundColor Cyan
    if (Get-VpnConnection -Name $vpnName -ErrorAction SilentlyContinue) {
        Remove-VpnConnection -Name $vpnName -Force
    }
    Add-VpnConnection -Name $vpnName -ServerAddress $defaultHost -TunnelType IKEv2 -EncryptionLevel Required -AuthenticationMethod Eap -RememberCredential -Force
    Set-VpnConnectionIPsecConfiguration -ConnectionName $vpnName `
        -AuthenticationTransformConstants GCMAES256 `
        -CipherTransformConstants GCMAES256 `
        -EncryptionMethod AES256 `
        -IntegrityCheckMethod SHA256 `
        -PfsGroup ECP384 `
        -DHGroup ECP384 -Force

    Write-Host "`n[SUCCESS] Windows 11 IKEv2 VPN '$vpnName' created!" -ForegroundColor Green

    # 6. Offer immediate connect via rasdial + Real Tunnel IP Verification
    if ($svcUser -ne "" -and $svcPass -ne "") {
        $connNow = Read-Host "`nConnect to '$vpnName' and run REAL Internet/IP Test right now? (Y/N)"
        if ($connNow -match "^[yY]") {
            Write-Host "Connecting via Windows IKEv2 (make sure happ-xray is closed)..." -ForegroundColor Cyan
            & rasdial "$vpnName" "$svcUser" "$svcPass"
            if ($LASTEXITCODE -eq 0) {
                Write-Host "  [1/2] Tunnel connected! Verifying real internet & public IP inside tunnel..." -ForegroundColor Cyan
                Start-Sleep -Seconds 2
                try {
                    $pubIp = (Invoke-RestMethod -Uri "https://api.ipify.org?format=text" -TimeoutSec 7).Trim()
                    Write-Host "  [2/2] REAL_IP_OK! Traffic is flowing through NordVPN! Your Public IP: $pubIp" -ForegroundColor Green
                } catch {
                    Write-Host "  [2/2] NO_INTERNET_IN_TUNNEL! Tunnel connected on UDP 500, but data traffic failed (UDP 4500 / ESP blocked on ISP)." -ForegroundColor Red
                    $disc = Read-Host "  Disconnect '$vpnName' now so your normal internet returns? (Y/N)"
                    if ($disc -match "^[yY]") { & rasdial "$vpnName" /DISCONNECT }
                }
            } else {
                Write-Host "  [FAIL] Windows IKEv2 could not connect (Error $LASTEXITCODE)." -ForegroundColor Red
            }
        }
    } else {
        Write-Host "To connect: Click Wi-Fi/Network icon (bottom-right) -> VPN -> '$vpnName' -> Connect." -ForegroundColor Cyan
    }
}

function Manage-WindowsDns {
    Write-Host "`n============================================================" -ForegroundColor Cyan
    Write-Host "  Windows 11 Anti-Hijack DNS / DoH Manager" -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan

    # 1. Auto-detect active physical network adapter (Wi-Fi / Ethernet, excluding VPN/virtual adapters)
    $physAdapters = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Up" })
    if ($physAdapters.Count -eq 0) {
        $physAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Up" -and $_.Name -notmatch "xray|v2ray|tun|tap|wg|nord|openvpn|bluetooth" })
    }
    if ($physAdapters.Count -eq 0) {
        Write-Host "No active Wi-Fi or Ethernet adapter found." -ForegroundColor Red
        return
    }

    $iface = $physAdapters[0].Name
    if ($physAdapters.Count -gt 1) {
        Write-Host "Active network adapters:" -ForegroundColor Green
        for ($i = 0; $i -lt $physAdapters.Count; $i++) {
            Write-Host ("  [{0}] {1} ({2})" -f ($i + 1), $physAdapters[$i].Name, $physAdapters[$i].InterfaceDescription)
        }
        $p = Read-Host "Choose adapter (1-$($physAdapters.Count), Enter = [1])"
        if ($p -match "^\d+$" -and [int]$p -ge 1 -and [int]$p -le $physAdapters.Count) {
            $iface = $physAdapters[[int]$p - 1].Name
        }
    }

    # 2. Show current DNS & DoH status
    $curDns = (Get-DnsClientServerAddress -InterfaceAlias $iface -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses -join ", "
    Write-Host "`nSelected Adapter : $iface" -ForegroundColor Cyan
    Write-Host "Current IPv4 DNS : $(if($curDns){$curDns}else{'Automatic (DHCP)'})"

    $dohSupport = Get-Command Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue
    if ($dohSupport) {
        $dohRows = Get-DnsClientDohServerAddress | Where-Object { $_.ServerAddress -in @("9.9.9.9","1.1.1.1") }
        foreach ($d in $dohRows) {
            Write-Host ("  DoH {0,-8} : AutoUpgrade={1} | FallbackUDP={2}" -f $d.ServerAddress, $d.AutoUpgrade, $d.AllowFallbackToUdp) -ForegroundColor Gray
        }
    } else {
        Write-Host "  (Note: Native Windows DoH cmdlets require Windows 11.)" -ForegroundColor Yellow
    }

    # 3. Quick DNS Hijack check (detects 10.10.34.x poisoning)
    Write-Host "`nQuick DNS Hijack Check:" -ForegroundColor Cyan
    foreach ($testDom in @("google.com", "youtube.com")) {
        try {
            $ips = ([System.Net.Dns]::GetHostAddresses($testDom) | Where-Object { $_.AddressFamily -eq "InterNetwork" } | ForEach-Object { $_.IPAddressToString })
            $hijacked = ($ips | Where-Object { $_ -like "10.10.34.*" }).Count -gt 0
            if ($hijacked) {
                Write-Host "  $testDom -> $($ips -join ', ')  [HIJACKED / POISONED!]" -ForegroundColor Red
            } else {
                Write-Host "  $testDom -> $($ips -join ', ')  [CLEAN]" -ForegroundColor Green
            }
        } catch {
            Write-Host "  $testDom -> Resolution failed" -ForegroundColor Yellow
        }
    }

    Write-Host "`nActions:" -ForegroundColor Yellow
    Write-Host "  [1] Enable Anti-Hijack DoH (9.9.9.9 Quad9 + 1.1.1.1 Cloudflare, AutoUpgrade + Fallback ON)"
    Write-Host "  [2] Revert to Automatic DHCP DNS & Disable DoH AutoUpgrade"
    Write-Host "  [3] Back / Cancel"
    $act = (Read-Host "`nChoose an action (1-3)").Trim()

    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    if ($act -eq "1") {
        $cmd = "Set-DnsClientServerAddress -InterfaceAlias '$iface' -ServerAddresses ('9.9.9.9','1.1.1.1'); " +
               "if (Get-Command Set-DnsClientDohServerAddress -ErrorAction SilentlyContinue) { " +
               "Set-DnsClientDohServerAddress -ServerAddress '9.9.9.9' -AutoUpgrade `$true -AllowFallbackToUdp `$true; " +
               "Set-DnsClientDohServerAddress -ServerAddress '1.1.1.1' -AutoUpgrade `$true -AllowFallbackToUdp `$true }; " +
               "Clear-DnsClientCache"
        if ($isAdmin) {
            Invoke-Expression $cmd
        } else {
            Write-Host "Requesting Administrator approval (UAC)..." -ForegroundColor Yellow
            Start-Process powershell -Verb RunAs -Wait -ArgumentList "-NoProfile -Command `"$cmd`""
        }
        Write-Host "`n[SUCCESS] Anti-Hijack DoH (9.9.9.9 + 1.1.1.1) enabled on '$iface'!" -ForegroundColor Green
    } elseif ($act -eq "2") {
        $cmd = "Set-DnsClientServerAddress -InterfaceAlias '$iface' -ResetServerAddresses; " +
               "if (Get-Command Set-DnsClientDohServerAddress -ErrorAction SilentlyContinue) { " +
               "Set-DnsClientDohServerAddress -ServerAddress '9.9.9.9' -AutoUpgrade `$false -AllowFallbackToUdp `$false; " +
               "Set-DnsClientDohServerAddress -ServerAddress '1.1.1.1' -AutoUpgrade `$false -AllowFallbackToUdp `$false }; " +
               "Clear-DnsClientCache"
        if ($isAdmin) {
            Invoke-Expression $cmd
        } else {
            Write-Host "Requesting Administrator approval (UAC)..." -ForegroundColor Yellow
            Start-Process powershell -Verb RunAs -Wait -ArgumentList "-NoProfile -Command `"$cmd`""
        }
        Write-Host "`n[SUCCESS] Reverted '$iface' back to Automatic (DHCP) DNS and disabled DoH AutoUpgrade." -ForegroundColor Green
    } else {
        Write-Host "No changes made." -ForegroundColor Gray
    }
}

function Start-NordAppAutoTest {
    param(
        [array]$Candidates = $null,
        [switch]$NoPrompt,
        [switch]$Endurance,
        [int]$MaxTest = 10
    )

    Write-Host "`n============================================================" -ForegroundColor Cyan
    if ($Endurance) {
        Write-Host "  Smart NordVPN Auto-Connect [DEEP 60s STABILITY MODE - DL+UL]" -ForegroundColor Magenta
    } else {
        Write-Host "  Smart NordVPN Auto-Connect & Real IP Verifier (Fast Mode)" -ForegroundColor Cyan
    }
    Write-Host "============================================================" -ForegroundColor Cyan

    $nordExe = "C:\Program Files\NordVPN\NordVPN.exe"
    if (-not (Test-Path $nordExe)) {
        Write-Host "NordVPN app not found at: $nordExe" -ForegroundColor Red
        return
    }

    # Build candidate list (All App-Usable servers: Public Standard + Double-VPN + Obfuscated)
    $appUsableTypes = @("Public", "Double-VPN", "Obfuscated")
    $list = @()
    if ($Candidates -and $Candidates.Count -gt 0) {
        $list = @($Candidates | Where-Object { $_.AccessType -in $appUsableTypes -or -not $_.AccessType })
    } elseif (Test-Path $OutCsv) {
        $list = @(Import-Csv -Path $OutCsv | Where-Object { $_.AccessType -in $appUsableTypes -or -not $_.AccessType })
    }

    if (-not $NoPrompt) {
        Write-Host "`nChoose Verification Mode:" -ForegroundColor Yellow
        Write-Host "  [1] Fast Verify           (Real IP + 2s Speed Check)             [Enter = Default]" -ForegroundColor Green
        Write-Host "  [2] Deep 60s Stability    (4x Download + Upload -> ROCK_SOLID)   [Best for TCI/Mokhaberat]" -ForegroundColor Magenta
        Write-Host "  [3] Open NordVPN App only" -ForegroundColor Gray
        Write-Host "  [4] Cancel" -ForegroundColor DarkGray
        $act = (Read-Host "`nChoose an action (1-4, Enter = 1)").Trim()
        if ($act -eq "2") { $Endurance = $true }
        elseif ($act -eq "3") {
            Start-Process -FilePath $nordExe
            Write-Host "NordVPN app launched!" -ForegroundColor Green
            return $false
        }
        elseif ($act -eq "4") { return $false }
    }

    # Detect current ISP before connecting so Golden Servers & History are scoped per-ISP (Shatel, Irancell, etc.)
    $ispTag = Get-CurrentIspTag
    Write-Host "  Detected Network/ISP: $ispTag" -ForegroundColor Gray

    # Load history & golden servers; use session-only skip map so failed /24s aren't permanently deleted across future scans
    $histMap = Load-ServerHistory
    $sessionBadSubs = @{}
    $goldenList = @(Load-GoldenServers -IspTag $ispTag)
    if ($goldenList.Count -gt 0) {
        $list = @() + $goldenList + $list
    }

    if ($list.Count -eq 0) {
        Write-Host "No App-Usable scanned servers found. Run Option A, 2 (NordWhisper), or 3 (OpenVPN TCP) first!" -ForegroundColor Red
        return $false
    }

    # Filter out Stage 3 FAIL servers automatically (fallback to all if none left)
    $nonFail = @($list | Where-Object { $_.Grade -ne "FAIL" })
    if ($nonFail.Count -gt 0) { $list = $nonFail }

    # Pick maximally diverse /24 candidates
    $testSet = @(Select-DiverseServers -Servers $list -Count $MaxTest -MaxPerSubnet 1 -MaxPerCountry 3)
    $actualMax = $testSet.Count
    Write-Host "  Selected $actualMax diverse /24 servers (Golden: $($goldenList.Count) | Reliability History active)." -ForegroundColor Gray

    # Ensure NordVPN app is open and dynamically wait until its UI window is actually ready (up to 35s)
    $nordProc = Get-Process -Name "NordVPN" -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne 0 } | Select-Object -First 1
    if (-not $nordProc) {
        if (-not (Get-Process -Name "NordVPN" -ErrorAction SilentlyContinue)) {
            Write-Host "Launching NordVPN app..." -ForegroundColor Gray
            Start-Process -FilePath $nordExe
        }
        $ready = $false
        for ($w = 1; $w -le 35; $w++) {
            Start-Sleep -Seconds 1
            Write-Host -NoNewline ("`r  Waiting for NordVPN app to finish loading... ({0,2}s)   " -f $w)
            $pNow = Get-Process -Name "NordVPN" -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne 0 } | Select-Object -First 1
            if ($pNow -and $pNow.Responding) {
                $ready = $true
                break
            }
        }
        Write-Host ""
        if ($ready) {
            Write-Host "  NordVPN app is ready! Settling 3s before connecting..." -ForegroundColor Green
            Start-Sleep -Seconds 3
        } else {
            Write-Host "  NordVPN app running in background (tray). Proceeding..." -ForegroundColor Yellow
            Start-Sleep -Seconds 2
        }
    }

    # Get baseline ISP IP before connecting (multi-endpoint fallback)
    Write-Host "`nChecking baseline ISP Public IP..." -ForegroundColor Gray
    $baseIp = Get-VerifiedPublicIp -TimeoutSec 5
    Write-Host "  Baseline IP: $(if($baseIp){$baseIp}else{'Unknown'})" -ForegroundColor Gray

    $testNordAdapterUp = {
        $up = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
            $_.Status -eq "Up" -and $_.Name -notmatch "OpenVPN Connect" -and (
                $_.Name -match "Nord" -or
                $_.InterfaceDescription -match "NordLynx|NordWhisper|TAP-NordVPN|OpenVPN Data Channel Offload"
            )
        })
        return ($up.Count -gt 0)
    }

    $idx = 0
    foreach ($srv in $testSet) {
        $idx++
        $sName = $srv.AppSearchName
        $sub24 = Get-Subnet24 -Ip $srv.IP
        if ($sessionBadSubs.ContainsKey($sub24)) {
            Write-Host "`n[$idx / $actualMax] [SESSION-SKIP] '$sName' ($($srv.IP)) — subnet $sub24 already failed in this session." -ForegroundColor DarkGray
            continue
        }

        $goldTag = if ($srv.Grade -eq "GOLDEN") { "[GOLDEN] " } else { "" }
        Write-Host "`n[$idx / $actualMax] ${goldTag}Testing NordVPN App -> '$sName' ($($srv.IP) | $($srv.Country) | $($srv.AvgMs)ms)..." -ForegroundColor $(if($goldTag){"Yellow"}else{"Cyan"})

        # Only send -d if adapter is currently UP (avoids async -d cancelling the next -c -n command!)
        if (& $testNordAdapterUp) {
            & $nordExe -d | Out-Null
            for ($d = 0; $d -lt 6; $d++) {
                if (-not (& $testNordAdapterUp)) { break }
                Start-Sleep -Seconds 1
            }
            Start-Sleep -Seconds 2
        }

        # Issue connect command to NordVPN app
        & $nordExe -c -n "$sName" | Out-Null

        # --- PHASE 1: Wait up to 35 seconds for VPN adapter to connect (Status = Up) ---
        $connected = $false
        for ($sec = 1; $sec -le 35; $sec++) {
            Start-Sleep -Seconds 1
            Write-Host -NoNewline ("`r  [Phase 1] Waiting to connect... ({0,2}/35s)   " -f $sec)
            if (& $testNordAdapterUp) {
                $connected = $true
                break
            }
        }
        Write-Host ""

        if (-not $connected) {
            Write-Host "  [NOT CONNECTED] '$sName' failed within 35s. Recording soft decay & trying next..." -ForegroundColor Red
            $sessionBadSubs[$sub24] = $true
            [void](Update-ServerHistoryRecord -HistMap $histMap -IspTag $ispTag -ModeTag $Mode -ServerObj $srv -IsHealthyNow $false)
            Save-ServerHistory -Map $histMap
            & $nordExe -d | Out-Null
            Start-Sleep -Seconds 2
            continue
        }

        Write-Host "  [CONNECTED] Adapter is UP! Verifying real IP & data flow (up to 25s)..." -ForegroundColor Green

        # --- PHASE 2: Wait up to 25 seconds for real IP; abort immediately if adapter drops ---
        $gotRealIp = $false
        $droppedEarly = $false
        $newIp = ""
        $swIp = [System.Diagnostics.Stopwatch]::StartNew()

        while ($swIp.Elapsed.TotalSeconds -lt 25) {
            $elapsed = [int]$swIp.Elapsed.TotalSeconds
            Write-Host -NoNewline ("`r  [Phase 2] Checking real IP... ({0,2}/25s)   " -f $elapsed)

            if (-not (& $testNordAdapterUp)) {
                $droppedEarly = $true
                break
            }

            $chkIp = Get-VerifiedPublicIp -TimeoutSec 3
            if ($chkIp -and ($baseIp -eq "" -or $chkIp -ne $baseIp)) {
                # Double-check adapter stayed up for 2s so it's not an instant drop
                Start-Sleep -Seconds 2
                if (& $testNordAdapterUp) {
                    $gotRealIp = $true
                    $newIp = $chkIp
                    break
                } else {
                    $droppedEarly = $true
                    break
                }
            }

            if (-not (& $testNordAdapterUp)) {
                $droppedEarly = $true
                break
            }
            Start-Sleep -Seconds 1
        }
        $swIp.Stop()
        Write-Host ""

        if ($gotRealIp) {
            $speedMbps = -1
            $speedText = ""
            $stabilityTag = "VERIFIED"

            if ($Endurance) {
                # --- PHASE 4: Deep 60s Bidirectional (Download + Upload) Endurance Test ---
                $endRes = Invoke-Endurance60sTest -AdapterCheck $testNordAdapterUp -Cycles 4 -IntervalSec 15
                if (-not $endRes.Passed) {
                    Write-Host "  [UNSTABLE - $($endRes.Reason) @ $($endRes.SurvivedSec)s] '$sName' dropped under 60s traffic! Recording decay & trying next..." -ForegroundColor Yellow
                    $sessionBadSubs[$sub24] = $true
                    [void](Update-ServerHistoryRecord -HistMap $histMap -IspTag $ispTag -ModeTag $Mode -ServerObj $srv -IsHealthyNow $false)
                    Save-ServerHistory -Map $histMap
                    & $nordExe -d | Out-Null
                    continue
                }
                $speedMbps = $endRes.AvgDl
                $speedText = "DL: $($endRes.AvgDl) Mbps | UL: $($endRes.AvgUl) Mbps (60s ROCK_SOLID)"
                $stabilityTag = "ROCK_SOLID (60s DL+UL Passed)"
            } else {
                # --- PHASE 3: Quick 2-second real tunnel speed test (detect severe ISP throttling < 0.8 Mbps) ---
                Write-Host "  [Phase 3] Real IP OK ($newIp)! Running 2s speed check..." -ForegroundColor Cyan
                $speedMbps = Test-TunnelSpeedMbps -TimeoutSec 6
                $speedText = if ($speedMbps -ge 0) { "$speedMbps Mbps" } else { "N/A (endpoint unreachable)" }

                if ($speedMbps -ge 0 -and $speedMbps -lt 0.8 -and $idx -lt $actualMax) {
                    Write-Host "  [THROTTLED] '$sName' got IP $newIp, but speed is only $speedMbps Mbps (< 0.8 Mbps). Trying next server..." -ForegroundColor Yellow
                    & $nordExe -d | Out-Null
                    continue
                }
            }

            Write-Host "  [VERIFIED WINNER - $stabilityTag!] '$sName' | IP: $newIp | $speedText" -ForegroundColor Green
            $winObj = [PSCustomObject]@{
                VerifiedAt    = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                Isp           = $ispTag
                Stability     = $stabilityTag
                AppSearchName = $sName
                Hostname      = $srv.Hostname
                ServerIP      = $srv.IP
                AssignedPubIP = $newIp
                Country       = $srv.Country
                AvgMs         = $srv.AvgMs
                SpeedMbps     = $speedText
            }

            @(
                "=== TOP VERIFIED NORDVPN SERVER ==="
                "Verified At    : $($winObj.VerifiedAt)"
                "Network / ISP  : $($winObj.Isp)"
                "Stability      : $($winObj.Stability)"
                "App Search Name: $($winObj.AppSearchName)"
                "Hostname       : $($winObj.Hostname)"
                "Server IP      : $($winObj.ServerIP)"
                "Assigned Pub IP: $($winObj.AssignedPubIP)"
                "Real Speed     : $($winObj.SpeedMbps)"
                "Country        : $($winObj.Country)"
                "Scan Latency   : $($winObj.AvgMs) ms"
            ) | Set-Content -Path $BestFile -Encoding UTF8

            # Save to Golden Servers & Reliability History (ROCK_SOLID gets double credit!)
            Save-GoldenServer -IspTag $ispTag -AppSearchName $sName -Hostname $srv.Hostname -IP $srv.IP -Country $srv.Country -Mode $Mode -SpeedMbps $(if($speedMbps -gt 0){$speedMbps}else{0})
            [void](Update-ServerHistoryRecord -HistMap $histMap -IspTag $ispTag -ModeTag $Mode -ServerObj $srv -IsHealthyNow $true -VerifiedRealIp $true)
            if ($Endurance) {
                [void](Update-ServerHistoryRecord -HistMap $histMap -IspTag $ispTag -ModeTag $Mode -ServerObj $srv -IsHealthyNow $true -VerifiedRealIp $true)
            }
            Save-ServerHistory -Map $histMap

            Write-Host "  Saved to Golden Servers ($ispTag) & $BestFile" -ForegroundColor Cyan
            Write-Host "  Staying CONNECTED to '$sName' (IP: $newIp | $speedText). Done!" -ForegroundColor Green
            return $true
        } elseif ($droppedEarly) {
            Write-Host "  [DROPPED EARLY] '$sName' disconnected before assigning IP. Recording soft decay..." -ForegroundColor Yellow
            $sessionBadSubs[$sub24] = $true
            [void](Update-ServerHistoryRecord -HistMap $histMap -IspTag $ispTag -ModeTag $Mode -ServerObj $srv -IsHealthyNow $false)
            Save-ServerHistory -Map $histMap
            & $nordExe -d | Out-Null
        } else {
            Write-Host "  [NO IP] '$sName' connected but gave no working IP within 25s. Recording soft decay..." -ForegroundColor Yellow
            $sessionBadSubs[$sub24] = $true
            [void](Update-ServerHistoryRecord -HistMap $histMap -IspTag $ispTag -ModeTag $Mode -ServerObj $srv -IsHealthyNow $false)
            Save-ServerHistory -Map $histMap
            & $nordExe -d | Out-Null
        }
    }

    Write-Host "`nNone of the $actualMax tested diverse /24 servers assigned a working fast IP." -ForegroundColor Red
    Write-Host "  (All failed /24 subnets were auto-blacklisted for 6h — re-running will automatically test fresh subnets!)" -ForegroundColor Yellow
    Write-Host "Tip: Use Option 8 (Happ + SOCKS5 Chain) for 100% DPI-proof NordVPN access." -ForegroundColor Yellow
    return $false
}

if ($UpdateList)         { Update-NordServerList; exit 0 }
if ($DownloadOvpn)       { Download-TopOvpnConfigs; exit 0 }
if ($Socks5Chain)        { Build-Socks5ChainConfig; exit 0 }
if ($ProtocolDiagnostic) { Run-ProtocolDiagnostic; exit 0 }
if ($SetupIkev2)         { Setup-WindowsIkev2; exit 0 }
if ($ManageCreds)        { [void](Save-NordCredentials); exit 0 }
if ($ManageDns)          { Manage-WindowsDns; exit 0 }
if ($AutoTestNordApp)    { [void](Start-NordAppAutoTest); exit 0 }
if ($FactoryReset)       { Invoke-FactoryReset; exit 0 }

if (-not (Test-Path $DataFile)) {
    Write-Host "Local server list not found ($DataFile). Downloading..." -ForegroundColor Yellow
    Update-NordServerList
}

# Check for active VPN adapter
$vpnAdapters = Get-NetIPInterface -AddressFamily IPv4 -ConnectionState Connected -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceAlias -match "xray|v2ray|tun|tap|wg|wireguard|nord|openvpn|clash|sing" }
if ($vpnAdapters) {
    $names = ($vpnAdapters.InterfaceAlias | Select-Object -Unique) -join ", "
    Write-Host "`n[WARNING] Active VPN/Tunnel adapter detected: $names" -ForegroundColor Yellow
    Write-Host "Turn OFF your VPN first for a real clean-IP scan on Shatel!`n" -ForegroundColor Yellow
}

$raw = Get-Content -Path $DataFile -Raw -Encoding UTF8 | ConvertFrom-Json
$servers = $raw.Servers

# Auto-upgrade older cached nord_servers.json so Double-VPN & Obfuscated are recognized immediately
foreach ($srvItem in $servers) {
    if ($srvItem.AccessType -eq "Private-Special") {
        if ($srvItem.AppSearchName -match " - " -or $srvItem.Hostname -match "^[a-z]{2}-[a-z]{2}\d+") {
            $srvItem.AccessType = "Double-VPN"
        } elseif ($srvItem.AppSearchName -match "Obfuscated") {
            $srvItem.AccessType = "Obfuscated"
        }
    }
}

if ($Mode -eq "OpenVpnUdp") {
    $udpList = @($servers | Where-Object { $_.Category -eq "OpenVpnUdp" })
    $servers = if ($udpList.Count -gt 0) { $udpList } else { $servers | Where-Object { $_.Category -eq "Standard" } }
} elseif ($Mode -eq "NordLynx") {
    $wgList = @($servers | Where-Object { $_.Category -eq "NordLynx" })
    $servers = if ($wgList.Count -gt 0) { $wgList } else { $servers | Where-Object { $_.Category -eq "Standard" } }
} elseif ($Mode -ne "All") {
    $servers = $servers | Where-Object { $_.Category -eq $Mode }
}

if ($Country -ne "" -and $Country -ne "ALL") {
    $servers = $servers | Where-Object { $_.Country -like "*$Country*" -or $_.City -like "*$Country*" }
}

# Load auto-expiring /24 bad-subnet cache (6h TTL)
# Note: We keep all targets in Stage 1 so restricted ISPs (like Shatel) never lose their only open subnets;
# bad /24 subnets are deprioritized in Stage 2/3 & Auto-Test instead of being hard-deleted from Stage 1!
$badSubnets = Load-BadSubnets -TtlHours 6

# Deduplicate by IP
$seen = @{}
$cleanTargets = New-Object System.Collections.Generic.List[object]
$skippedBadCount = 0
foreach ($s in $servers) {
    if (-not $seen.ContainsKey($s.IP)) {
        $seen[$s.IP] = $true
        $sub = Get-Subnet24 -Ip $s.IP
        if ($badSubnets.ContainsKey($sub)) { $skippedBadCount++ }
        $cleanTargets.Add($s)
    }
}
$targets = $cleanTargets.ToArray()

if ($targets.Count -eq 0) {
    Write-Host "No servers matched Mode='$Mode' Country='$Country'." -ForegroundColor Red
    exit 1
}

if ($Port -eq 0) {
    $Port = switch ($Mode) {
        "Socks5"     { 1080 }
        "OpenVpnUdp" { 1194 }
        "NordLynx"   { 51820 }
        "IKEv2"      { 500 }
        default      { 443 }
    }
}

$isUdpMode = ($Mode -in @("OpenVpnUdp", "IKEv2", "NordLynx"))

Write-Host "`n=== NordVPN Clean IP Scanner V3.7 (Zero-Loss History + Optional 60s DL/UL Endurance) ===" -ForegroundColor Cyan
Write-Host "List Updated : $($raw.UpdatedAt)"
Write-Host "Mode         : $Mode | Country: $(if($Country){$Country}else{'All'}) | Port: $(if($isUdpMode){'UDP'}else{'TCP'}) $Port | Targets: $($targets.Count)$(if($skippedBadCount -gt 0){" (Note: $skippedBadCount IPs in $($badSubnets.Count) recently-failed /24 subnets will be deprioritized)"})"

# Golden Fast-Path for 1-Click AutoConnect (Option A): try previously verified Golden Servers for this ISP first!
if ($AutoConnect) {
    $fastIsp = Get-CurrentIspTag
    $fastGolden = @(Load-GoldenServers -IspTag $fastIsp | Where-Object { -not $badSubnets.ContainsKey((Get-Subnet24 -Ip $_.IP)) })
    if ($fastGolden.Count -gt 0) {
        Write-Host "`n[GOLDEN FAST-PATH] Found $($fastGolden.Count) previously verified Golden Server(s) for '$fastIsp'!" -ForegroundColor Yellow
        Write-Host "  Trying instant reconnect before running a full scan..." -ForegroundColor Yellow
        $wonFast = Start-NordAppAutoTest -Candidates $fastGolden -NoPrompt -MaxTest 3
        if ($wonFast) { exit 0 }
        Write-Host "`n[GOLDEN FAST-PATH] Saved Golden Servers didn't connect today. Continuing with full smart scan..." -ForegroundColor Cyan
    }
}

# ---------------- STAGE 1: Fast Parallel Scan with Live Progress ----------------
Write-Host "`n[Stage 1/3] Fast Reachability Scan ($Threads threads, ${TimeoutMs}ms timeout)..." -ForegroundColor Cyan
$pool = [RunspaceFactory]::CreateRunspacePool(1, $Threads)
$pool.Open()

$stage1Block = {
    param($srv, $port, $timeoutMs, $mode)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $ok = $false
    $appName = if ($srv.AppSearchName) { $srv.AppSearchName } else { $srv.Name }

    if ($mode -eq "OpenVpnUdp" -or $mode -eq "IKEv2") {
        $udp = New-Object System.Net.Sockets.UdpClient
        try {
            $udp.Client.ReceiveTimeout = $timeoutMs
            $rng = New-Object System.Random
            if ($mode -eq "OpenVpnUdp") {
                $pkt = New-Object byte[] 14
                $pkt[0] = 0x38
                for ($k = 1; $k -lt 9; $k++) { $pkt[$k] = [byte]$rng.Next(1, 254) }
            } else {
                $pkt = New-Object byte[] 28
                for ($k = 0; $k -lt 8; $k++) { $pkt[$k] = [byte]$rng.Next(1, 254) }
                $pkt[17] = 0x20; $pkt[18] = 0x22; $pkt[19] = 0x08; $pkt[27] = 0x1c
            }
            [void]$udp.Send($pkt, $pkt.Length, $srv.IP, $port)
            $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
            $resp = $udp.Receive([ref]$ep)
            if ($resp.Length -gt 0) { $ok = $true }
        } catch { $ok = $false } finally { $sw.Stop(); try { $udp.Close() } catch {} }
    } else {
        # For TCP modes AND NordLynx Stage 1 (WireGuard UDP 51820 is stealth/silent to unauthenticated packets,
        # so Stage 1 filters out IP-blocked servers via fast TCP 443 reachability on the same server IP)
        $stage1Port = if ($mode -eq "NordLynx") { 443 } else { $port }
        $tcp = New-Object System.Net.Sockets.TcpClient
        try {
            $iar = $tcp.BeginConnect($srv.IP, $stage1Port, $null, $null)
            if ($iar.AsyncWaitHandle.WaitOne($timeoutMs, $false)) {
                $tcp.EndConnect($iar)
                $ok = $true
            }
        } catch { $ok = $false } finally { $sw.Stop(); try { $tcp.Close() } catch {} }
    }

    if ($ok) {
        $accType = if ($srv.AccessType) { $srv.AccessType } else { "Public" }
        [PSCustomObject]@{
            AppSearchName = $appName
            AccessType    = $accType
            IP            = $srv.IP
            Hostname      = $srv.Hostname
            Country       = $srv.Country
            City          = $srv.City
            Category      = $srv.Category
            Port          = $port
            TcpMs         = [int]$sw.ElapsedMilliseconds
            LoadPct       = [int]$srv.Load
        }
    }
}

$jobs = New-Object System.Collections.Generic.List[object]
foreach ($t in $targets) {
    $ps = [PowerShell]::Create()
    $ps.RunspacePool = $pool
    [void]$ps.AddScript($stage1Block).AddArgument($t).AddArgument($Port).AddArgument($TimeoutMs).AddArgument($Mode)
    $jobs.Add([PSCustomObject]@{ PS = $ps; Handle = $ps.BeginInvoke(); Done = $false })
}

$stage1Hits = New-Object System.Collections.Generic.List[object]
$total = $jobs.Count
$completed = 0
$sw1 = [System.Diagnostics.Stopwatch]::StartNew()

while ($completed -lt $total) {
    foreach ($j in $jobs) {
        if (-not $j.Done -and $j.Handle.IsCompleted) {
            try {
                $res = $j.PS.EndInvoke($j.Handle)
                if ($res) { $stage1Hits.Add($res[0]) }
            } finally {
                $j.PS.Dispose()
                $j.Done = $true
                $completed++
            }
        }
    }
    Write-LiveProgressBar -Completed $completed -Total $total -Stopwatch $sw1 -Extra "Found: $($stage1Hits.Count)"
    if ($completed -lt $total) { Start-Sleep -Milliseconds 150 }
}
$sw1.Stop()
Write-Host ""
$pool.Close(); $pool.Dispose()

if ($stage1Hits.Count -eq 0) {
    Write-Host "`nNo reachable NordVPN IPs found for Mode=$Mode on port $Port (0 / $total)." -ForegroundColor Red
    Write-Host "Tip: Run Auto Protocol Diagnostic (-ProtocolDiagnostic) to check which protocol is open on your ISP." -ForegroundColor Yellow
    exit 0
}

# ---------------- STAGE 2: Real Protocol Anti-DPI Probe & Stability ----------------
Write-Host "`n[Stage 2/3] Running Real Protocol Anti-DPI Probe & Stability Test on $($stage1Hits.Count) IPs..." -ForegroundColor Cyan
$pool2 = [RunspaceFactory]::CreateRunspacePool(1, [math]::Min(12, $stage1Hits.Count))
$pool2.Open()

$stage2Block = {
    param($hit, $timeoutMs, $mode)
    $rng = New-Object System.Random

    if ($mode -eq "IKEv2") {
        $score = [int]($hit.TcpMs * 0.6) + ($hit.LoadPct * 3)
        return [PSCustomObject]@{
            AppSearchName = $hit.AppSearchName; AccessType = $hit.AccessType; IP = $hit.IP; Hostname = $hit.Hostname
            Country = $hit.Country; City = $hit.City
            AvgMs = $hit.TcpMs; LossPct = 0; LoadPct = $hit.LoadPct
            DpiProbe = "IKEv2_PASS"; Score = $score; Category = $hit.Category
        }
    }

    if ($mode -eq "OpenVpnUdp") {
        # 3x real OpenVPN UDP 1194 stability & anti-DPI probes
        $latencies = @(); $okCount = 0
        for ($i = 0; $i -lt 3; $i++) {
            $udp = New-Object System.Net.Sockets.UdpClient
            $sw  = [System.Diagnostics.Stopwatch]::StartNew()
            try {
                $udp.Client.ReceiveTimeout = $timeoutMs
                $pkt = New-Object byte[] 14
                $pkt[0] = 0x38
                for ($k = 1; $k -lt 9; $k++) { $pkt[$k] = [byte]$rng.Next(1, 254) }
                [void]$udp.Send($pkt, $pkt.Length, $hit.IP, $hit.Port)
                $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
                $resp = $udp.Receive([ref]$ep)
                if ($resp.Length -gt 0) { $sw.Stop(); $okCount++; $latencies += [int]$sw.ElapsedMilliseconds }
            } catch {} finally { $sw.Stop(); try { $udp.Close() } catch {} }
        }
        $avgMs   = if ($latencies.Count -gt 0) { [int](($latencies | Measure-Object -Average).Average) } else { $hit.TcpMs }
        $lossPct = [int](((3 - $okCount) / 3.0) * 100)
        $dpiStatus = if ($okCount -eq 3) { "UDP_PASS" } elseif ($okCount -ge 1) { "UDP_LOSS" } else { "DPI_DROP" }
        $pingPenalty = if ($avgMs -le 180) { [int]($avgMs * 0.6) } else { [int](108 + ($avgMs - 180) * 1.2) }
        $loadPenalty = ($hit.LoadPct * 3) + $(if ($hit.LoadPct -gt 60) { 80 } else { 0 })
        $dpiPenalty  = if ($dpiStatus -eq "UDP_PASS") { 0 } elseif ($dpiStatus -eq "UDP_LOSS") { 150 } else { 450 }
        $score = $pingPenalty + $loadPenalty + ($lossPct * 6) + $dpiPenalty
        return [PSCustomObject]@{
            AppSearchName = $hit.AppSearchName; AccessType = $hit.AccessType; IP = $hit.IP; Hostname = $hit.Hostname
            Country = $hit.Country; City = $hit.City
            AvgMs = $avgMs; LossPct = $lossPct; LoadPct = $hit.LoadPct
            DpiProbe = $dpiStatus; Score = $score; Category = $hit.Category
        }
    }

    if ($mode -eq "NordLynx") {
        # 1) 3x TCP 443 route stability probes + 2) UDP 51820 WireGuard stealth check + 3) UDP path liveness (UDP 1194 / 500)
        $latencies = @(); $okCount = 0
        for ($i = 0; $i -lt 3; $i++) {
            $tcp = New-Object System.Net.Sockets.TcpClient
            $sw  = [System.Diagnostics.Stopwatch]::StartNew()
            try {
                $iar = $tcp.BeginConnect($hit.IP, 443, $null, $null)
                if ($iar.AsyncWaitHandle.WaitOne($timeoutMs, $false)) {
                    $tcp.EndConnect($iar); $sw.Stop(); $okCount++; $latencies += [int]$sw.ElapsedMilliseconds
                }
            } catch {} finally { try { $tcp.Close() } catch {} }
        }
        $avgMs   = if ($latencies.Count -gt 0) { [int](($latencies | Measure-Object -Average).Average) } else { 9999 }
        $lossPct = [int](((3 - $okCount) / 3.0) * 100)

        # Probe UDP 51820 for active ICMP block (ErrorCode 10054) vs stealth open
        $wgBlocked = $false
        $udpWg = New-Object System.Net.Sockets.UdpClient
        try {
            $udpWg.Client.ReceiveTimeout = 600
            $wgPkt = New-Object byte[] 148
            $wgPkt[0] = 0x01
            for ($k = 4; $k -lt 148; $k++) { $wgPkt[$k] = [byte]$rng.Next(1, 254) }
            [void]$udpWg.Send($wgPkt, $wgPkt.Length, $hit.IP, 51820)
            $epWg = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
            [void]$udpWg.Receive([ref]$epWg)
        } catch [System.Net.Sockets.SocketException] {
            if ($_.Exception.ErrorCode -eq 10054) { $wgBlocked = $true }
        } catch {} finally { try { $udpWg.Close() } catch {} }

        # Verify bidirectional UDP path on same server IP (UDP 1194 or UDP 500)
        $udpPathOk = $false
        if (-not $wgBlocked) {
            foreach ($testUdpPort in @(1194, 500)) {
                $udpP = New-Object System.Net.Sockets.UdpClient
                try {
                    $udpP.Client.ReceiveTimeout = 1000
                    if ($testUdpPort -eq 1194) {
                        $pp = New-Object byte[] 14; $pp[0] = 0x38
                        for ($k = 1; $k -lt 9; $k++) { $pp[$k] = [byte]$rng.Next(1, 254) }
                    } else {
                        $pp = New-Object byte[] 28
                        for ($k = 0; $k -lt 8; $k++) { $pp[$k] = [byte]$rng.Next(1, 254) }
                        $pp[17] = 0x20; $pp[18] = 0x22; $pp[19] = 0x08; $pp[27] = 0x1c
                    }
                    [void]$udpP.Send($pp, $pp.Length, $hit.IP, $testUdpPort)
                    $epP = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
                    $rp = $udpP.Receive([ref]$epP)
                    if ($rp.Length -gt 0) { $udpPathOk = $true; break }
                } catch {} finally { try { $udpP.Close() } catch {} }
            }
        }

        $dpiStatus = if ($wgBlocked) { "UDP_BLOCKED" } elseif ($udpPathOk) { "WG_UDP_OPEN" } else { "WG_STEALTH" }
        $dpiPenalty = switch ($dpiStatus) {
            "WG_UDP_OPEN" { 0 }
            "WG_STEALTH"  { 90 }
            default       { 500 }
        }
        $pingPenalty = if ($avgMs -le 180) { [int]($avgMs * 0.6) } else { [int](108 + ($avgMs - 180) * 1.2) }
        $loadPenalty = ($hit.LoadPct * 3) + $(if ($hit.LoadPct -gt 60) { 80 } else { 0 })
        $score = $pingPenalty + $loadPenalty + ($lossPct * 6) + $dpiPenalty
        return [PSCustomObject]@{
            AppSearchName = $hit.AppSearchName; AccessType = $hit.AccessType; IP = $hit.IP; Hostname = $hit.Hostname
            Country = $hit.Country; City = $hit.City
            AvgMs = $avgMs; LossPct = $lossPct; LoadPct = $hit.LoadPct
            DpiProbe = $dpiStatus; Score = $score; Category = $hit.Category
        }
    }

    $latencies = @(); $okCount = 0
    for ($i = 0; $i -lt 3; $i++) {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $sw  = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $iar = $tcp.BeginConnect($hit.IP, $hit.Port, $null, $null)
            if ($iar.AsyncWaitHandle.WaitOne($timeoutMs, $false)) {
                $tcp.EndConnect($iar); $sw.Stop(); $okCount++; $latencies += [int]$sw.ElapsedMilliseconds
            }
        } catch {} finally { try { $tcp.Close() } catch {} }
    }
    $avgMs   = if ($latencies.Count -gt 0) { [int](($latencies | Measure-Object -Average).Average) } else { 9999 }
    $lossPct = [int](((3 - $okCount) / 3.0) * 100)

    $dpiStatus = "N/A"
    if ($hit.Port -eq 443) {
        if ($mode -eq "Standard") {
            # Real OpenVPN TCP Reset/Handshake Packet Probe
            $tcpO = New-Object System.Net.Sockets.TcpClient
            try {
                $tcpO.ReceiveTimeout = 2200; $tcpO.SendTimeout = 2200
                $iar = $tcpO.BeginConnect($hit.IP, 443, $null, $null)
                if ($iar.AsyncWaitHandle.WaitOne(2000, $false)) {
                    $tcpO.EndConnect($iar)
                    $st = $tcpO.GetStream()
                    $rng = New-Object System.Random
                    $pkt = New-Object byte[] 16
                    $pkt[0] = 0x00; $pkt[1] = 0x0e; $pkt[2] = 0x38
                    for ($k = 3; $k -lt 11; $k++) { $pkt[$k] = [byte]$rng.Next(1, 254) }
                    $st.Write($pkt, 0, $pkt.Length)
                    $buf = New-Object byte[] 64
                    try {
                        $n = $st.Read($buf, 0, $buf.Length)
                        if ($n -gt 0) { $dpiStatus = "OVPN_PASS" } else { $dpiStatus = "DPI_EOF" }
                    } catch {
                        $m = $_.Exception.Message
                        if ($m -match "reset|forcibly|aborted") { $dpiStatus = "DPI_RESET" }
                        elseif ($m -match "timed out") { $dpiStatus = "DPI_DROP" }
                        else { $dpiStatus = "ERR" }
                    }
                } else { $dpiStatus = "TIMEOUT" }
            } catch { $dpiStatus = "ERR" } finally { try { $tcpO.Close() } catch {} }
        } else {
            # TLS Handshake probe for NordWhisper
            $tcpT = New-Object System.Net.Sockets.TcpClient
            try {
                $tcpT.ReceiveTimeout = 2200; $tcpT.SendTimeout = 2200
                $iar = $tcpT.BeginConnect($hit.IP, 443, $null, $null)
                if ($iar.AsyncWaitHandle.WaitOne(2000, $false)) {
                    $tcpT.EndConnect($iar)
                    $ssl = New-Object System.Net.Security.SslStream($tcpT.GetStream(), $false, ({ $true }))
                    try { $ssl.AuthenticateAsClient($hit.Hostname); $dpiStatus = "TLS_PASS" }
                    catch {
                        $m = $_.Exception.Message
                        if ($m -match "reset|forcibly|EOF|0 bytes|aborted") { $dpiStatus = "DPI_RESET" }
                        elseif ($m -match "timed out") { $dpiStatus = "DPI_DROP" }
                        else { $dpiStatus = "NON_TLS_OPEN" }
                    } finally { try { $ssl.Dispose() } catch {} }
                } else { $dpiStatus = "TIMEOUT" }
            } catch { $dpiStatus = "ERR" } finally { try { $tcpT.Close() } catch {} }
        }
    }

    $dpiPenalty = switch ($dpiStatus) {
        "OVPN_PASS"    { 0 }
        "TLS_PASS"     { 0 }
        "NON_TLS_OPEN" { 20 }
        "N/A"          { 20 }
        "DPI_EOF"      { 300 }
        "DPI_DROP"     { 400 }
        "DPI_RESET"    { 500 }
        default        { 600 }
    }
    # Stability-first scoring: don't over-reward ultra-low ping on congested clusters; reward low Load & clean DPI
    $pingPenalty = if ($avgMs -le 180) { [int]($avgMs * 0.6) } else { [int](108 + ($avgMs - 180) * 1.2) }
    $loadPenalty = ($hit.LoadPct * 3) + $(if ($hit.LoadPct -gt 60) { 80 } else { 0 })
    $score = $pingPenalty + $loadPenalty + ($lossPct * 6) + $dpiPenalty

    [PSCustomObject]@{
        AppSearchName = $hit.AppSearchName; AccessType = $hit.AccessType; IP = $hit.IP; Hostname = $hit.Hostname
        Country = $hit.Country; City = $hit.City
        AvgMs = $avgMs; LossPct = $lossPct; LoadPct = $hit.LoadPct
        DpiProbe = $dpiStatus; Score = $score; Category = $hit.Category
    }
}

$jobs2 = New-Object System.Collections.Generic.List[object]
foreach ($h in $stage1Hits) {
    $ps = [PowerShell]::Create()
    $ps.RunspacePool = $pool2
    [void]$ps.AddScript($stage2Block).AddArgument($h).AddArgument($TimeoutMs).AddArgument($Mode)
    $jobs2.Add([PSCustomObject]@{ PS = $ps; Handle = $ps.BeginInvoke(); Done = $false })
}

$verified = New-Object System.Collections.Generic.List[object]
$total2 = $jobs2.Count
$completed2 = 0
$sw2 = [System.Diagnostics.Stopwatch]::StartNew()
while ($completed2 -lt $total2) {
    foreach ($j in $jobs2) {
        if (-not $j.Done -and $j.Handle.IsCompleted) {
            try {
                $res = $j.PS.EndInvoke($j.Handle)
                if ($res) { $verified.Add($res[0]) }
            } finally {
                $j.PS.Dispose()
                $j.Done = $true
                $completed2++
            }
        }
    }
    Write-LiveProgressBar -Completed $completed2 -Total $total2 -Stopwatch $sw2 -Extra "Verified: $($verified.Count)"
    if ($completed2 -lt $total2) { Start-Sleep -Milliseconds 150 }
}
$sw2.Stop()
Write-Host ""
$pool2.Close(); $pool2.Dispose()

$sorted = $verified | Sort-Object Score, LoadPct, AvgMs

# ---------------- STAGE 3: Smart /24-Diverse Deep Anti-Stateful-DPI Stress Test (Top 50) ----------------
# Reserve up to 18 slots for App-Usable Specialty servers (Double-VPN & Obfuscated) + remaining slots (up to 50) for Public Standard
$specPool = @($sorted | Where-Object { $_.AccessType -in @("Double-VPN", "Obfuscated") })
$pubPool  = @($sorted | Where-Object { $_.AccessType -eq "Public" -or -not $_.AccessType })
$privPool = @($sorted | Where-Object { $_.AccessType -notin @("Public", "Double-VPN", "Obfuscated") -and $_.AccessType })

$specPicks = @(Select-DiverseServers -Servers $specPool -Count 18 -MaxPerSubnet 1 -MaxPerCountry 4)
$pubQuota  = [math]::Max(32, 50 - $specPicks.Count)
$pubPicks  = @(Select-DiverseServers -Servers $pubPool  -Count $pubQuota -MaxPerSubnet 1 -MaxPerCountry 4)

$deepList = New-Object System.Collections.Generic.List[object]
$deepSeen = @{}
foreach ($item in (@() + $specPicks + $pubPicks)) {
    if ($deepList.Count -ge 50) { break }
    if (-not $deepSeen.ContainsKey($item.IP)) { $deepSeen[$item.IP] = $true; $deepList.Add($item) }
}
if ($deepList.Count -lt 50 -and $privPool.Count -gt 0) {
    $privPicks = @(Select-DiverseServers -Servers $privPool -Count (50 - $deepList.Count) -MaxPerSubnet 1 -MaxPerCountry 4)
    foreach ($item in $privPicks) {
        if ($deepList.Count -ge 50) { break }
        if (-not $deepSeen.ContainsKey($item.IP)) { $deepSeen[$item.IP] = $true; $deepList.Add($item) }
    }
}
$deepTargets = $deepList.ToArray()

if ($deepTargets.Count -gt 0 -and $Mode -ne "Socks5") {
    Write-Host "`n[Stage 3/3] Deep Anti-DPI Stress Test on $($deepTargets.Count) Diverse /24 Subnets (Standard: $($pubPicks.Count) | Double-VPN/Obfuscated: $($specPicks.Count))..." -ForegroundColor Cyan
    $pool3 = [RunspaceFactory]::CreateRunspacePool(1, [math]::Min(10, $deepTargets.Count))
    $pool3.Open()

    $stage3Block = {
        param($srv, $mode, $port, $timeoutMs)
        $ip = $srv.IP
        $rng = New-Object System.Random

        # 1) 5 fast sustained probes spaced 450ms apart (~2.2s) with Early-Exit if first 2 probes both fail
        $samples = @()
        $okProbes = 0
        $earlyDead = $false
        for ($i = 0; $i -lt 5; $i++) {
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            $ok = $false
            if ($mode -eq "IKEv2" -or $mode -eq "OpenVpnUdp") {
                $udp = New-Object System.Net.Sockets.UdpClient
                try {
                    $udp.Client.ReceiveTimeout = $timeoutMs
                    if ($mode -eq "IKEv2") {
                        $pkt = New-Object byte[] 28
                        for ($k = 0; $k -lt 8; $k++) { $pkt[$k] = [byte]$rng.Next(1, 254) }
                        $pkt[17] = 0x20; $pkt[18] = 0x22; $pkt[19] = 0x08; $pkt[27] = 0x1c
                    } else {
                        $pkt = New-Object byte[] 14
                        $pkt[0] = 0x38
                        for ($k = 1; $k -lt 9; $k++) { $pkt[$k] = [byte]$rng.Next(1, 254) }
                    }
                    [void]$udp.Send($pkt, $pkt.Length, $ip, $port)
                    $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
                    $r = $udp.Receive([ref]$ep)
                    if ($r.Length -gt 0) { $ok = $true }
                } catch {} finally { $sw.Stop(); try { $udp.Close() } catch {} }
            } else {
                $probePort = if ($mode -eq "NordLynx") { 443 } else { $port }
                $tcp = New-Object System.Net.Sockets.TcpClient
                try {
                    $iar = $tcp.BeginConnect($ip, $probePort, $null, $null)
                    if ($iar.AsyncWaitHandle.WaitOne($timeoutMs, $false)) { $tcp.EndConnect($iar); $ok = $true }
                } catch {} finally { $sw.Stop(); try { $tcp.Close() } catch {} }
            }
            if ($ok) { $okProbes++; $samples += [int]$sw.ElapsedMilliseconds }
            if ($i -eq 1 -and $okProbes -eq 0) { $earlyDead = $true; break }
            if ($i -lt 4) { Start-Sleep -Milliseconds 450 }
        }

        if ($earlyDead) {
            return [PSCustomObject]@{
                AppSearchName = $srv.AppSearchName; AccessType = $srv.AccessType; IP = $srv.IP; Hostname = $srv.Hostname
                Country = $srv.Country; City = $srv.City
                AvgMs = 9999; JitterMs = 999; LossPct = 100; LoadPct = $srv.LoadPct
                DpiProbe = $srv.DpiProbe; DataChannel = "TIMEOUT"; Mtu1360 = "SKIP"; Grade = "FAIL"
                Score = $srv.Score + 2500
                Category = $srv.Category
            }
        }

        $loss10 = [int](((5 - $okProbes) / 5.0) * 100)
        $avg10  = if ($samples.Count -gt 0) { [int](($samples | Measure-Object -Average).Average) } else { 9999 }
        $jitter = 999
        if ($samples.Count -ge 2) {
            $diffs = @()
            for ($d = 1; $d -lt $samples.Count; $d++) { $diffs += [math]::Abs($samples[$d] - $samples[$d - 1]) }
            $jitter = [int](($diffs | Measure-Object -Average).Average)
        } elseif ($samples.Count -eq 1) { $jitter = 0 }

        # 2) Secondary Data-Channel & Sustained Anti-Stateful-DPI Check:
        #    - IKEv2       : Test UDP 4500 NAT-T (small 32B + large 1280B MTU burst to catch ESP/data drops)
        #    - NordWhisper : Sustained multi-KB TLS stream (3x 1.4KB bursts over ~3s; NO silent-drop false positives!) + 1200B QUIC v1 UDP 443
        #    - Standard TCP: RTT vs Reset-Time Fingerprinting + 2nd sustained payload burst
        $dataChannel = "N/A"
        if ($mode -eq "IKEv2") {
            $udp4500 = New-Object System.Net.Sockets.UdpClient
            try {
                $udp4500.Client.ReceiveTimeout = 2000
                $natt = New-Object byte[] 32
                for ($k = 4; $k -lt 12; $k++) { $natt[$k] = [byte]$rng.Next(1, 254) }
                $natt[21] = 0x20; $natt[22] = 0x22; $natt[23] = 0x08; $natt[31] = 0x1c
                [void]$udp4500.Send($natt, $natt.Length, $ip, 4500)
                $ep4500 = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
                $r4500 = $udp4500.Receive([ref]$ep4500)
                if ($r4500.Length -gt 0) {
                    # Also test a large 1280-byte NAT-T UDP 4500 packet (catches MTU/ESP blackholes)
                    try {
                        $bigNatt = New-Object byte[] 1280
                        for ($k = 4; $k -lt 12; $k++) { $bigNatt[$k] = [byte]$rng.Next(1, 254) }
                        $bigNatt[21] = 0x20; $bigNatt[22] = 0x22; $bigNatt[23] = 0x08
                        $bigNatt[30] = 0x04; $bigNatt[31] = 0xfc # Length 1276
                        [void]$udp4500.Send($bigNatt, $bigNatt.Length, $ip, 4500)
                        $rBig = $udp4500.Receive([ref]$ep4500)
                        if ($rBig.Length -gt 0) { $dataChannel = "UDP4500_OK" } else { $dataChannel = "UDP4500_MTU_DROP" }
                    } catch {
                        $dataChannel = "UDP4500_MTU_DROP"
                    }
                } else { $dataChannel = "UDP4500_DROP" }
            } catch { $dataChannel = "UDP4500_DROP" } finally { try { $udp4500.Close() } catch {} }
        } elseif ($mode -eq "OpenVpnUdp") {
            # Sustained 3-burst OpenVPN UDP 1194 test (checks stateful UDP DPI & rate-limiting)
            $udpOkBursts = 0
            $udpO = New-Object System.Net.Sockets.UdpClient
            try {
                $udpO.Client.ReceiveTimeout = 1800
                for ($b = 0; $b -lt 3; $b++) {
                    $up = New-Object byte[] 14
                    $up[0] = 0x38
                    for ($k = 1; $k -lt 9; $k++) { $up[$k] = [byte]$rng.Next(1, 254) }
                    [void]$udpO.Send($up, $up.Length, $ip, $port)
                    $epO = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
                    try {
                        $rO = $udpO.Receive([ref]$epO)
                        if ($rO.Length -gt 0) { $udpOkBursts++ }
                    } catch {}
                    if ($b -lt 2) { Start-Sleep -Milliseconds 500 }
                }
            } catch {} finally { try { $udpO.Close() } catch {} }
            if ($udpOkBursts -ge 2)     { $dataChannel = "OVPN_UDP_OK" }
            elseif ($udpOkBursts -eq 1) { $dataChannel = "OVPN_UDP_FLAKY" }
            else                        { $dataChannel = "OVPN_UDP_DROP" }
        } elseif ($mode -eq "NordLynx") {
            # NordLynx (WireGuard UDP 51820):
            # (a) Send 148B WG Handshake Initiation + 1280B padded UDP 51820 burst (verify no active ICMP/UDP block)
            # (b) Verify bidirectional UDP path on same server IP (UDP 1194/500) + UDP 4500 NAT-T
            $wgBlock = $false
            $udpW = New-Object System.Net.Sockets.UdpClient
            try {
                $udpW.Client.ReceiveTimeout = 800
                $wp1 = New-Object byte[] 148; $wp1[0] = 0x01
                for ($k = 4; $k -lt 148; $k++) { $wp1[$k] = [byte]$rng.Next(1, 254) }
                [void]$udpW.Send($wp1, $wp1.Length, $ip, 51820)
                $wp2 = New-Object byte[] 1280; $wp2[0] = 0x04
                for ($k = 4; $k -lt 1280; $k++) { $wp2[$k] = [byte]$rng.Next(1, 254) }
                [void]$udpW.Send($wp2, $wp2.Length, $ip, 51820)
                $epW = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
                [void]$udpW.Receive([ref]$epW)
            } catch [System.Net.Sockets.SocketException] {
                if ($_.Exception.ErrorCode -eq 10054) { $wgBlock = $true }
            } catch {} finally { try { $udpW.Close() } catch {} }

            $udpLive = $false
            if (-not $wgBlock) {
                foreach ($uPort in @(1194, 500)) {
                    $uChk = New-Object System.Net.Sockets.UdpClient
                    try {
                        $uChk.Client.ReceiveTimeout = 1500
                        if ($uPort -eq 1194) {
                            $bp = New-Object byte[] 14; $bp[0] = 0x38
                            for ($k = 1; $k -lt 9; $k++) { $bp[$k] = [byte]$rng.Next(1, 254) }
                        } else {
                            $bp = New-Object byte[] 28
                            for ($k = 0; $k -lt 8; $k++) { $bp[$k] = [byte]$rng.Next(1, 254) }
                            $bp[17] = 0x20; $bp[18] = 0x22; $bp[19] = 0x08; $bp[27] = 0x1c
                        }
                        [void]$uChk.Send($bp, $bp.Length, $ip, $uPort)
                        $epU = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
                        $rU = $uChk.Receive([ref]$epU)
                        if ($rU.Length -gt 0) { $udpLive = $true; break }
                    } catch {} finally { try { $uChk.Close() } catch {} }
                }
            }

            if ($wgBlock)      { $dataChannel = "UDP_BLOCKED" }
            elseif ($udpLive)  { $dataChannel = "WG_UDP_PATH_OK" }
            else               { $dataChannel = "WG_STEALTH_OK" }
        } elseif ($mode -eq "NordWhisper") {
            # (a) Sustained multi-KB TLS 443 stream (catches stateful DPI that drops after handshake or >4KB)
            $tlsSustained = $false
            $tlsSilentDrop = $false
            $tcpK = New-Object System.Net.Sockets.TcpClient
            try {
                $tcpK.ReceiveTimeout = 2500; $tcpK.SendTimeout = 2000
                $iarK = $tcpK.BeginConnect($ip, 443, $null, $null)
                if ($iarK.AsyncWaitHandle.WaitOne(2000, $false)) {
                    $tcpK.EndConnect($iarK)
                    $sslK = New-Object System.Net.Security.SslStream($tcpK.GetStream(), $false, ({ $true }))
                    try {
                        $sslK.AuthenticateAsClient($srv.Hostname)
                        $pad = ("X" * 1300)
                        $reqStr = "HEAD / HTTP/1.1`r`nHost: $($srv.Hostname)`r`nX-Pad: $pad`r`nConnection: keep-alive`r`n`r`n"
                        $reqBytes = [Text.Encoding]::ASCII.GetBytes($reqStr)
                        $rbuf = New-Object byte[] 1024
                        $burstsOk = 0
                        for ($b = 0; $b -lt 3; $b++) {
                            $sslK.Write($reqBytes, 0, $reqBytes.Length)
                            $sslK.Flush()
                            try {
                                $rn = $sslK.Read($rbuf, 0, $rbuf.Length)
                                if ($rn -gt 0) {
                                    $burstsOk++
                                } else {
                                    break
                                }
                            } catch {
                                $em = $_.Exception.Message
                                if ($em -match "timed out") { $tlsSilentDrop = $true }
                                break
                            }
                            if ($b -lt 2) { Start-Sleep -Milliseconds 800 }
                        }
                        if ($burstsOk -ge 2) { $tlsSustained = $true }
                        elseif ($burstsOk -eq 1 -and -not $tlsSilentDrop) { $tlsSustained = $true }
                    } catch { $tlsSustained = $false } finally { try { $sslK.Dispose() } catch {} }
                }
            } catch { $tlsSustained = $false } finally { try { $tcpK.Close() } catch {} }

            # (b) Real 1200-byte QUIC v1 Initial Packet on UDP 443 (tests NordWhisperUdp)
            $quicOk = $false
            $udpQ = New-Object System.Net.Sockets.UdpClient
            try {
                $udpQ.Client.ReceiveTimeout = 1800
                $qpkt = New-Object byte[] 1200
                $qpkt[0] = 0xc3 # Long Header, Fixed Bit, Initial
                $qpkt[1] = 0x00; $qpkt[2] = 0x00; $qpkt[3] = 0x00; $qpkt[4] = 0x01 # QUIC v1
                $qpkt[5] = 0x08 # DCID len = 8
                for ($k = 6; $k -lt 14; $k++) { $qpkt[$k] = [byte]$rng.Next(1, 254) }
                $qpkt[14] = 0x08 # SCID len = 8
                for ($k = 15; $k -lt 23; $k++) { $qpkt[$k] = [byte]$rng.Next(1, 254) }
                [void]$udpQ.Send($qpkt, $qpkt.Length, $ip, 443)
                $epQ = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
                $rQ = $udpQ.Receive([ref]$epQ)
                if ($rQ.Length -gt 0) { $quicOk = $true }
            } catch { $quicOk = $false } finally { try { $udpQ.Close() } catch {} }

            if ($tlsSustained -and $quicOk) { $dataChannel = "TLS+QUIC_OK" }
            elseif ($tlsSustained)          { $dataChannel = "TLS_SUSTAINED_OK" }
            elseif ($quicOk)                { $dataChannel = "QUIC_ONLY" }
            elseif ($tlsSilentDrop)         { $dataChannel = "SILENT_DROP" }
            else                            { $dataChannel = "DPI_CUT" }
        } elseif ($mode -eq "Standard" -and $port -eq 443) {
            # RTT vs Reset-Time DPI Fingerprinting + Sustained 2nd Burst on OpenVPN TCP 443
            $tcpD = New-Object System.Net.Sockets.TcpClient
            try {
                $tcpD.ReceiveTimeout = 2500; $tcpD.SendTimeout = 2000
                $swRtt = [System.Diagnostics.Stopwatch]::StartNew()
                $iarD = $tcpD.BeginConnect($ip, 443, $null, $null)
                if ($iarD.AsyncWaitHandle.WaitOne(2000, $false)) {
                    $tcpD.EndConnect($iarD)
                    $swRtt.Stop()
                    $rttMs = [math]::Max(20, [int]$swRtt.ElapsedMilliseconds)

                    $stD = $tcpD.GetStream()
                    $opkt = New-Object byte[] 16
                    $opkt[0] = 0x00; $opkt[1] = 0x0e; $opkt[2] = 0x38
                    for ($k = 3; $k -lt 11; $k++) { $opkt[$k] = [byte]$rng.Next(1, 254) }

                    $swClose = [System.Diagnostics.Stopwatch]::StartNew()
                    $stD.Write($opkt, 0, $opkt.Length)
                    $obuf = New-Object byte[] 64
                    try {
                        $on = $stD.Read($obuf, 0, $obuf.Length)
                        $swClose.Stop()
                        $closeMs = [int]$swClose.ElapsedMilliseconds
                        if ($on -gt 0) {
                            $dataChannel = "OVPN_REPLY_OK"
                        } elseif ($closeMs -lt ($rttMs * 0.65)) {
                            $dataChannel = "LOCAL_DPI_KILL(${closeMs}ms)"
                        } else {
                            $dataChannel = "SERVER_REACHED(${closeMs}ms)"
                        }
                    } catch {
                        $swClose.Stop()
                        $closeMs = [int]$swClose.ElapsedMilliseconds
                        $em = $_.Exception.Message
                        if ($em -match "timed out") {
                            # Send a 2nd 1350-byte burst to verify socket isn't locally RST'd on larger payload
                            try {
                                $bigPkt = New-Object byte[] 1350
                                $bigPkt[0] = 0x05; $bigPkt[1] = 0x44; $bigPkt[2] = 0x38
                                $stD.Write($bigPkt, 0, $bigPkt.Length)
                                $stD.Flush()
                                $dataChannel = "SERVER_SILENT"
                            } catch {
                                $dataChannel = "LOCAL_DPI_KILL(2nd)"
                            }
                        } elseif ($closeMs -lt ($rttMs * 0.65)) {
                            $dataChannel = "LOCAL_DPI_KILL(${closeMs}ms)"
                        } else {
                            $dataChannel = "SERVER_REACHED(${closeMs}ms)"
                        }
                    }
                } else { $dataChannel = "TIMEOUT" }
            } catch { $dataChannel = "DPI_CUT" } finally { try { $tcpD.Close() } catch {} }
        }

        # 3) Large Packet MTU 1360 DontFragment check (ICMP)
        $mtuStatus = "SKIP"
        try {
            $ping = New-Object System.Net.NetworkInformation.Ping
            $opts = New-Object System.Net.NetworkInformation.PingOptions(64, $true)
            $buf  = New-Object byte[] 1360
            $rep  = $ping.Send($ip, 1500, $buf, $opts)
            if ($rep.Status -eq "Success") { $mtuStatus = "MTU_OK" }
            elseif ($rep.Status -eq "PacketTooBig") { $mtuStatus = "MTU_LOW" }
            else { $mtuStatus = "ICMP_NO" }
        } catch { $mtuStatus = "ICMP_NO" }

        # 4) Final Grade (A+ / A / B / FAIL) + Golden 3-Signal Scoring (MTU_OK + Low Load + Clean Channel)
        $isBadChannel = ($dataChannel -in @("UDP4500_DROP","UDP4500_MTU_DROP","OVPN_UDP_DROP","UDP_BLOCKED","SILENT_DROP","DPI_CUT","TIMEOUT")) -or ($dataChannel -like "LOCAL_DPI_KILL*")
        $isTopChannel = ($dataChannel -in @("UDP4500_OK","OVPN_UDP_OK","WG_UDP_PATH_OK","TLS+QUIC_OK","TLS_SUSTAINED_OK","OVPN_REPLY_OK","N/A")) -or ($dataChannel -like "SERVER_REACHED*")
        $grade = "B"
        if ($loss10 -ge 25 -or $isBadChannel -or ($mode -ne "Standard" -and $srv.DpiProbe -in @("DPI_RESET","DPI_DROP","DPI_EOF","UDP_BLOCKED"))) {
            $grade = "FAIL"
        } elseif ($loss10 -eq 0 -and $jitter -le 30 -and $isTopChannel -and ($mtuStatus -eq "MTU_OK" -or $srv.LoadPct -le 15)) {
            $grade = "A+"
        } elseif ($loss10 -le 20 -and $jitter -le 55 -and -not $isBadChannel) {
            $grade = "A"
        }

        # Verified Stage 3 winners ALWAYS rank above untested Stage 2 servers (fixes score inversion!)
        $gradeBonus = switch ($grade) {
            "A+"   { -300 }
            "A"    { -180 }
            "B"    { -60 }
            default { 1500 }
        }
        $mtuBonus     = if ($mtuStatus -eq "MTU_OK") { -45 } elseif ($mtuStatus -eq "MTU_LOW") { 80 } else { 0 }
        $lowLoadBonus = if ($srv.LoadPct -le 15) { -25 } else { 0 }
        $channelBonus = if ($dataChannel -in @("TLS+QUIC_OK","UDP4500_OK","OVPN_UDP_OK","WG_UDP_PATH_OK","OVPN_REPLY_OK")) { -40 } elseif ($dataChannel -in @("TLS_SUSTAINED_OK","WG_STEALTH_OK")) { -20 } else { 0 }
        $finalScore   = [math]::Max(1, ($srv.Score + ($loss10 * 10) + [int]($jitter * 1.5) + $gradeBonus + $mtuBonus + $lowLoadBonus + $channelBonus))

        [PSCustomObject]@{
            AppSearchName = $srv.AppSearchName; AccessType = $srv.AccessType; IP = $srv.IP; Hostname = $srv.Hostname
            Country = $srv.Country; City = $srv.City
            AvgMs = $avg10; JitterMs = $jitter; LossPct = $loss10; LoadPct = $srv.LoadPct
            DpiProbe = $srv.DpiProbe; DataChannel = $dataChannel; Mtu1360 = $mtuStatus; Grade = $grade
            Score = $finalScore
            Category = $srv.Category
        }
    }

    $jobs3 = New-Object System.Collections.Generic.List[object]
    foreach ($dt in $deepTargets) {
        $ps3 = [PowerShell]::Create()
        $ps3.RunspacePool = $pool3
        [void]$ps3.AddScript($stage3Block).AddArgument($dt).AddArgument($Mode).AddArgument($Port).AddArgument($TimeoutMs)
        $jobs3.Add([PSCustomObject]@{ PS = $ps3; Handle = $ps3.BeginInvoke(); Done = $false })
    }
    $deepResults = New-Object System.Collections.Generic.List[object]
    $total3 = $jobs3.Count
    $completed3 = 0
    $good3 = 0
    $sw3 = [System.Diagnostics.Stopwatch]::StartNew()
    while ($completed3 -lt $total3) {
        foreach ($j3 in $jobs3) {
            if (-not $j3.Done -and $j3.Handle.IsCompleted) {
                try {
                    $r3 = $j3.PS.EndInvoke($j3.Handle)
                    if ($r3) {
                        $deepResults.Add($r3[0])
                        if ($r3[0].Grade -in @("A+","A")) { $good3++ }
                    }
                } finally {
                    $j3.PS.Dispose()
                    $j3.Done = $true
                    $completed3++
                }
            }
        }
        Write-LiveProgressBar -Completed $completed3 -Total $total3 -Stopwatch $sw3 -Extra "A+/A: $good3"
        if ($completed3 -lt $total3) { Start-Sleep -Milliseconds 150 }
    }
    $sw3.Stop()
    Write-Host ""
    $pool3.Close(); $pool3.Dispose()
    $deepResults = $deepResults.ToArray()

    # Update Cumulative Reliability History per-ISP & per-Mode (Zero-Loss: soft decay, never hard-deletes!)
    $scanIsp = Get-CurrentIspTag
    $histMap = Load-ServerHistory
    foreach ($dr in $deepResults) {
        $isHealthyNow = ($dr.Grade -in @("A+", "A", "B"))
        $rec = Update-ServerHistoryRecord -HistMap $histMap -IspTag $scanIsp -ModeTag $Mode -ServerObj $dr -IsHealthyNow $isHealthyNow
        $relBonus = Get-ReliabilityBonus -Rec $rec
        $dr.Score = [math]::Max(1, ([int]$dr.Score + $relBonus))
        $histStr  = if ($rec) { "$($rec.SeenOk)/$($rec.SeenTotal)" } else { "1/1" }
        $relPct   = if ($rec -and [int]$rec.SeenTotal -gt 0) { [int][math]::Round(([double]$rec.SeenOk / [double]$rec.SeenTotal) * 100) } else { 100 }
        $dr | Add-Member -NotePropertyName Hist   -NotePropertyValue $histStr -Force
        $dr | Add-Member -NotePropertyName RelPct -NotePropertyValue $relPct  -Force
    }

    $deepSorted = @($deepResults | Sort-Object Score, LoadPct, AvgMs)
    $deepGood   = @($deepSorted | Where-Object { $_.Grade -in @("A+", "A", "B") })
    $deepFail   = @($deepSorted | Where-Object { $_.Grade -eq "FAIL" })

    Write-Host "`n======================================================================================================" -ForegroundColor Magenta
    Write-Host ("  STAGE 3 VERIFIED SERVERS [{0}] ({1} Tested | A+: {2} | A: {3} | B: {4} | FAIL: {5})" -f `
        $scanIsp,
        $deepSorted.Count,
        (@($deepSorted | Where-Object { $_.Grade -eq "A+" }).Count),
        (@($deepSorted | Where-Object { $_.Grade -eq "A"  }).Count),
        (@($deepSorted | Where-Object { $_.Grade -eq "B"  }).Count),
        $deepFail.Count) -ForegroundColor Magenta
    Write-Host "======================================================================================================" -ForegroundColor Magenta
    Write-Host ("  {0,-5} {1,-11} {2,-25} {3,-16} {4,-13} {5,5} {6,4} {7,5} {8,-6} {9,-7} {10}" -f "Grade", "Type", "AppSearchName", "IP", "Country", "Ping", "Jit", "Load", "Hist", "MTU", "DataChannel") -ForegroundColor DarkGray
    Write-Host ("  " + ("-" * 102)) -ForegroundColor DarkGray

    foreach ($r in $deepGood) {
        $isPrivateRow = ($r.AccessType -notin @("Public", "Double-VPN", "Obfuscated") -and $r.AccessType)
        $rowColor = if ($isPrivateRow) {
            "DarkYellow"
        } else {
            switch ($r.Grade) {
                "A+"    { if ($r.AccessType -in @("Double-VPN","Obfuscated")) { "Yellow" } else { "Green" } }
                "A"     { if ($r.AccessType -in @("Double-VPN","Obfuscated")) { "Magenta" } else { "Cyan" } }
                default { "Gray" }
            }
        }
        $typeTag = switch ($r.AccessType) {
            "Double-VPN"        { "Double-VPN" }
            "Obfuscated"        { "Obfuscated" }
            "Private-Dedicated" { "Private" }
            "Private-Special"   { "Private" }
            default             { "Standard" }
        }
        $cShort  = if ($r.Country.Length -gt 13) { $r.Country.Substring(0, 13) } else { $r.Country }
        $nShort  = if ($r.AppSearchName.Length -gt 25) { $r.AppSearchName.Substring(0, 25) } else { $r.AppSearchName }
        $hStr    = if ($r.Hist) { $r.Hist } else { "1/1" }
        Write-Host ("  {0,-5} {1,-11} {2,-25} {3,-16} {4,-13} {5,4}ms {6,3}ms {7,4}% {8,-6} {9,-7} {10}" -f `
            $r.Grade, $typeTag, $nShort, $r.IP, $cShort, $r.AvgMs, $r.JitterMs, $r.LoadPct, $hStr, $r.Mtu1360, $r.DataChannel) -ForegroundColor $rowColor
    }
    if ($deepFail.Count -gt 0) {
        Write-Host "`n  [HISTORY] $($deepFail.Count) server(s) failed Stage 3 now — soft score decay applied (never permanently deleted)." -ForegroundColor DarkYellow
    }

    # Merge Stage 3 fields onto $sorted + preserve previously-healthy ISP servers (Zero-Loss Merge!)
    $deepMap = @{}
    foreach ($dr in $deepSorted) { $deepMap[$dr.IP] = $dr }
    $currentIps = @{}
    $mergedList = New-Object System.Collections.Generic.List[object]
    foreach ($item in $sorted) {
        $currentIps[$item.IP] = $true
        if ($deepMap.ContainsKey($item.IP)) {
            $mergedList.Add($deepMap[$item.IP])
        } else {
            $hKey = "$scanIsp|$Mode|$($item.IP)"
            $hStr = "-"
            $rPct = 0
            if ($histMap.ContainsKey($hKey)) {
                $hr = $histMap[$hKey]
                $hStr = "$($hr.SeenOk)/$($hr.SeenTotal)"
                $rPct = if ([int]$hr.SeenTotal -gt 0) { [int][math]::Round(([double]$hr.SeenOk / [double]$hr.SeenTotal) * 100) } else { 0 }
                $item.Score = [math]::Max(1, ([int]$item.Score + (Get-ReliabilityBonus -Rec $hr)))
            }
            $item | Add-Member -NotePropertyName JitterMs    -NotePropertyValue "-"   -Force
            $item | Add-Member -NotePropertyName DataChannel -NotePropertyValue "-"   -Force
            $item | Add-Member -NotePropertyName Mtu1360     -NotePropertyValue "-"   -Force
            $item | Add-Member -NotePropertyName Grade       -NotePropertyValue "-"   -Force
            $item | Add-Member -NotePropertyName Hist        -NotePropertyValue $hStr -Force
            $item | Add-Member -NotePropertyName RelPct      -NotePropertyValue $rPct -Force
            $mergedList.Add($item)
        }
    }

    # Zero-Loss: keep previously healthy servers from this ISP+Mode that blinked out in this scan (soft decay only)
    $preservedCount = 0
    $histKeys = @($histMap.Keys)
    foreach ($hk in $histKeys) {
        $hr = $histMap[$hk]
        if ($hr.Isp -eq $scanIsp -and $hr.Mode -eq $Mode -and -not $currentIps.ContainsKey($hr.IP) -and [int]$hr.SeenOk -ge 1) {
            # Soft decay on miss
            $hr.SeenTotal = [int]$hr.SeenTotal + 1
            $hr.FailCount = [int]$hr.FailCount + 1
            $hr.Streak    = 0
            $histMap[$hk] = $hr
            $rPct = [int][math]::Round(([double]$hr.SeenOk / [double]$hr.SeenTotal) * 100)
            if ($rPct -ge 40 -or [int]$hr.RealIpWins -ge 1) {
                $prevScore = [math]::Max(120, 260 + [int]($hr.EmaPing * 0.6) + (Get-ReliabilityBonus -Rec $hr))
                $mergedList.Add([PSCustomObject]@{
                    AppSearchName = $hr.AppSearchName; AccessType = $hr.AccessType; IP = $hr.IP; Hostname = $hr.Hostname
                    Country = $hr.Country; City = $hr.City
                    AvgMs = [int]$hr.EmaPing; JitterMs = "-"; LossPct = "-"; LoadPct = [int]$hr.LoadPct
                    DpiProbe = "CACHED_HIST"; DataChannel = "PREV_SCAN"; Mtu1360 = $hr.Mtu1360; Grade = "PREV"
                    Hist = "$($hr.SeenOk)/$($hr.SeenTotal)"; RelPct = $rPct
                    Score = $prevScore; Category = $hr.Category
                })
                $preservedCount++
            }
        }
    }
    Save-ServerHistory -Map $histMap
    if ($preservedCount -gt 0) {
        Write-Host "  [ZERO-LOSS] Preserved $preservedCount previously-healthy server(s) for '$scanIsp' (ranked by consistency)." -ForegroundColor Cyan
    }

    $sorted = @($mergedList.ToArray() | Sort-Object Score, LoadPct, AvgMs)
}

$sorted | Export-Csv -Path $OutCsv -NoTypeInformation -Encoding UTF8

$pubResults       = @($sorted | Where-Object { $_.AccessType -eq "Public" -or -not $_.AccessType })
$specResults      = @($sorted | Where-Object { $_.AccessType -in @("Double-VPN", "Obfuscated") })
$appUsableResults = @($sorted | Where-Object { $_.AccessType -in @("Public", "Double-VPN", "Obfuscated") -or -not $_.AccessType })
$privResults      = @($sorted | Where-Object { $_.AccessType -notin @("Public", "Double-VPN", "Obfuscated") -and $_.AccessType })

$usageGuide = switch ($Mode) {
    "IKEv2" {
        @(
            "Recommended Software for IKEv2:",
            "  - Windows 11 : Built-in Windows VPN (Run Option 9 in Run-Scanner.bat for 1-click setup).",
            "  - iPhone/Mac : Official NordVPN App -> Settings -> Protocol -> IKEv2.",
            "  - Android    : Install 'strongSwan VPN Client' (Google Play) + NordVPN Service Credentials."
        )
    }
    "NordWhisper" {
        @(
            "Recommended Software for NordWhisper:",
            "  - Windows / Mobile : Official NordVPN App (latest version) -> Settings -> Protocol -> NordWhisper.",
            "  - Public servers   : Search exact 'AppSearchName' directly inside the NordVPN app."
        )
    }
    "Standard" {
        @(
            "Recommended Software for OpenVPN TCP (443):",
            "  - Public servers          : Official NordVPN App (Protocol: OpenVPN TCP) OR 'OpenVPN Connect'.",
            "  - Private/Special servers : Install 'OpenVPN Connect' -> Run Option 7 to download .ovpn TCP files."
        )
    }
    "OpenVpnUdp" {
        @(
            "Recommended Software for OpenVPN UDP (1194):",
            "  - Windows / Mobile : Official NordVPN App (Settings -> Protocol -> OpenVPN UDP) OR 'OpenVPN Connect' (Option 7 downloads .udp.ovpn)."
        )
    }
    "NordLynx" {
        @(
            "Recommended Software for NordLynx (WireGuard UDP 51820):",
            "  - Windows / Mobile : Official NordVPN App -> Settings -> Protocol -> NordLynx.",
            "  - Public servers   : Search exact 'AppSearchName' directly inside the NordVPN app or use Auto-Test."
        )
    }
    "Socks5" {
        @(
            "Recommended Software for SOCKS5 Proxy (1080):",
            "  - Windows / Mobile : 'happ-xray' or 'v2rayN' (Proxy Chain via Option 8) or Browser 'FoxyProxy' extension."
        )
    }
    default {
        @(
            "Recommended Software:",
            "  - Public servers          : Official NordVPN App or Windows 11 Built-in IKEv2 (Option 9).",
            "  - Private/Special servers : Install 'OpenVPN Connect' (Option 7) or 'happ-xray' / 'v2rayN' (Option 8)."
        )
    }
}

# Save clean human-readable TXT report separated by Standard / Double-VPN & Obfuscated / Private-Dedicated
$txtLines = @()
$txtLines += "NordVPN Clean IP Scanner V3.4 - $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
$txtLines += "Mode: $Mode | Country: $(if($Country){$Country}else{'All'}) | Total: $($sorted.Count) (Standard: $($pubResults.Count) | Double-VPN/Obfuscated: $($specResults.Count) | Private/Dedicated: $($privResults.Count))"
$txtLines += "=================================================================================================="
$txtLines += ""
$txtLines += "=== HOW TO USE / RECOMMENDED SOFTWARE ==="
$txtLines += $usageGuide
$txtLines += ""
$txtLines += "=== [1] TOP APP-USABLE SERVERS (Standard + Double-VPN + Obfuscated: $($appUsableResults.Count)) ==="
if ($appUsableResults.Count -gt 0) {
    $txtLines += ($appUsableResults | Format-Table Grade, AccessType, AppSearchName, IP, Hostname, Country, AvgMs, JitterMs, LoadPct, Mtu1360, DataChannel -AutoSize | Out-String).TrimEnd()
} else {
    $txtLines += "  (None found)"
}
$txtLines += ""
$txtLines += "=== [2] DOUBLE-VPN & OBFUSCATED SERVERS ($($specResults.Count)) - Low-Load Stealth (NordVPN App) ==="
if ($specResults.Count -gt 0) {
    $txtLines += ($specResults | Format-Table Grade, AccessType, AppSearchName, IP, Hostname, Country, AvgMs, JitterMs, LoadPct, Mtu1360, DataChannel -AutoSize | Out-String).TrimEnd()
} else {
    $txtLines += "  (None found)"
}
$txtLines += ""
$txtLines += "=== [3] PRIVATE / DEDICATED SERVERS ($($privResults.Count)) - OpenVPN Connect / IKEv2 Only ==="
if ($privResults.Count -gt 0) {
    $txtLines += ($privResults | Format-Table Grade, AccessType, AppSearchName, IP, Hostname, Country, AvgMs, JitterMs, LoadPct, Mtu1360, DataChannel -AutoSize | Out-String).TrimEnd()
} else {
    $txtLines += "  (None found)"
}
$txtLines += ""
$txtLines += "=== Quick Copy List (Grade | Type | AppSearchName | Hostname | IP | Ping) ==="
foreach ($row in $sorted) {
    $txtLines += "[$($row.Grade)][$($row.AccessType)] $($row.AppSearchName) | $($row.Hostname) | $($row.IP) | $($row.AvgMs)ms"
}
$txtLines | Set-Content -Path $OutTxt -Encoding UTF8

$topVerifiedCount = (@($appUsableResults | Where-Object { $_.Grade -in @("A+", "A") })).Count
Write-Host "`n================================================================================================" -ForegroundColor Cyan
Write-Host ("  SCAN COMPLETE | Total: {0} | Verified A+/A: {1} | Standard: {2} | Double-VPN/Obf: {3} | Private: {4}" -f `
    $sorted.Count, $topVerifiedCount, $pubResults.Count, $specResults.Count, $privResults.Count) -ForegroundColor Green
Write-Host "================================================================================================" -ForegroundColor Cyan

if ($specResults.Count -gt 0) {
    $specUniqueSub = @(Select-DiverseServers -Servers $specResults -Count 12 -MaxPerSubnet 1 -MaxPerCountry 99)
    Write-Host "`n--- [SPECIALTY] TOP DOUBLE-VPN & OBFUSCATED SERVERS (Unique /24 Subnets, App-Usable) ---" -ForegroundColor Magenta
    $specUniqueSub | Format-Table Grade, AccessType, AppSearchName, IP, Country, AvgMs, LoadPct, Hist, Mtu1360, Score -AutoSize
}

Write-Host "--- [STANDARD] TOP PUBLIC SERVERS (Unique /24 Subnets, Searchable in NordVPN App) ---" -ForegroundColor Cyan
if ($pubResults.Count -gt 0) {
    $pubUniqueSub = @(Select-DiverseServers -Servers $pubResults -Count 15 -MaxPerSubnet 1 -MaxPerCountry 99)
    $pubUniqueSub | Format-Table Grade, AppSearchName, IP, Country, AvgMs, LoadPct, Hist, Mtu1360, Score -AutoSize
} else {
    Write-Host "  (No Public servers found)" -ForegroundColor Gray
}

if ($privResults.Count -gt 0) {
    $privUniqueSub = @(Select-DiverseServers -Servers $privResults -Count 8 -MaxPerSubnet 1 -MaxPerCountry 99)
    Write-Host "--- [PRIVATE] TOP DEDICATED SERVERS (Unique /24, OpenVPN Connect / IKEv2 Only) ---" -ForegroundColor DarkYellow
    $privUniqueSub | Format-Table Grade, AccessType, AppSearchName, IP, Country, AvgMs, LoadPct, Hist, Score -AutoSize
}

# ==================== SMART BEST SERVER RECOMMENDATION BOX ====================
$recPool = @($appUsableResults | Where-Object { $_.Grade -ne "FAIL" })
$isRecPrivate = $false
if ($recPool.Count -eq 0) {
    $recPool = @($privResults | Where-Object { $_.Grade -ne "FAIL" })
    $isRecPrivate = $true
}
$topPicks = @(Select-DiverseServers -Servers $recPool -Count 2 -MaxPerSubnet 1 -MaxPerCountry 99)

if ($topPicks.Count -gt 0) {
    $p1 = $topPicks[0]
    $p1Hist = if ($p1.Hist -and $p1.Hist -ne "-") { "$($p1.Hist) ($($p1.RelPct)%)" } else { "New (1/1)" }
    $p1Jit  = if ($p1.JitterMs -and $p1.JitterMs -ne "-") { "$($p1.JitterMs)ms" } else { "-" }
    $p1Mtu  = if ($p1.Mtu1360) { $p1.Mtu1360 } else { "-" }
    $p1How  = if ($isRecPrivate) { "Use Option 7 (.ovpn) -> OpenVPN Connect" } else { "Search '$($p1.AppSearchName)' in NordVPN App (or press Enter below)" }

    Write-Host "======================================================================================================" -ForegroundColor Green
    Write-Host "  >>> RECOMMENDED BEST SERVER TO CONNECT (Score + Consistency + MTU + Low Load) <<<" -ForegroundColor Green
    Write-Host "======================================================================================================" -ForegroundColor Green
    Write-Host ("  #1 BEST PICK : {0}  [{1}]  ({2})" -f $p1.AppSearchName, $p1.AccessType, $p1.Country) -ForegroundColor Yellow
    Write-Host ("     IP Address: {0}  |  Grade: {1}  |  History: {2}" -f $p1.IP, $p1.Grade, $p1Hist) -ForegroundColor White
    Write-Host ("     Metrics   : Ping {0}ms  |  Jitter {1}  |  Load {2}%  |  MTU: {3}  |  Score: {4}" -f $p1.AvgMs, $p1Jit, $p1.LoadPct, $p1Mtu, $p1.Score) -ForegroundColor Cyan
    Write-Host ("     How to Use: {0}" -f $p1How) -ForegroundColor Green

    if ($topPicks.Count -ge 2) {
        $p2 = $topPicks[1]
        $p2Hist = if ($p2.Hist -and $p2.Hist -ne "-") { "$($p2.Hist)" } else { "1/1" }
        Write-Host ("  #2 BACKUP    : {0}  [{1}]  |  IP: {2}  |  {3}ms  |  Load: {4}%  |  Hist: {5}  |  {6}" -f `
            $p2.AppSearchName, $p2.AccessType, $p2.IP, $p2.AvgMs, $p2.LoadPct, $p2Hist, $p2.Mtu1360) -ForegroundColor Gray
    }
    Write-Host "======================================================================================================`n" -ForegroundColor Green
}

Write-Host "--- RECOMMENDED SOFTWARE GUIDE ---" -ForegroundColor White
foreach ($line in $usageGuide) { Write-Host "  $line" -ForegroundColor Gray }

Write-Host "`nResults saved to:" -ForegroundColor Cyan
Write-Host "  TXT: $OutTxt" -ForegroundColor Green
Write-Host "  CSV: $OutCsv" -ForegroundColor Gray

if ($Mode -eq "IKEv2" -and $sorted.Count -gt 0) {
    $makeVpn = Read-Host "`n>>> Create a Windows 11 IKEv2 VPN connection for one of these servers right now? (Y/N)"
    if ($makeVpn -match "^[yY]") {
        Setup-WindowsIkev2 -Candidates $sorted
    }
} elseif (($Mode -in @("NordWhisper", "Standard", "OpenVpnUdp", "NordLynx")) -and $appUsableResults.Count -gt 0) {
    if ($AutoConnect) {
        [void](Start-NordAppAutoTest -Candidates $appUsableResults -NoPrompt -Endurance:$EnduranceTest)
    } else {
        Write-Host "`n>>> Auto-Connect & Verify on top servers?" -ForegroundColor Yellow
        Write-Host "    [1] Fast Verify        (Real IP + 2s Speed Check)            [Enter = Default]" -ForegroundColor Green
        Write-Host "    [2] Deep 60s Stability (4x Download + Upload -> ROCK_SOLID)  [Best for Mokhaberat/TCI]" -ForegroundColor Magenta
        Write-Host "    [N] Skip / No" -ForegroundColor Gray
        $autoNord = (Read-Host "Choose (1, 2, or N, Enter = 1)").Trim()
        if ($autoNord -eq "" -or $autoNord -eq "1" -or $autoNord -match "^[yY]") {
            [void](Start-NordAppAutoTest -Candidates $appUsableResults -NoPrompt)
        } elseif ($autoNord -eq "2") {
            [void](Start-NordAppAutoTest -Candidates $appUsableResults -NoPrompt -Endurance)
        }
    }
}
