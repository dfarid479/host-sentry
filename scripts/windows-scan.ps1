#Requires -Version 5.1
<#
.SYNOPSIS
    host-sentry Windows companion scan.
    Runs on a schedule via Task Scheduler, POSTs findings to the WSL host-sentry API.

.NOTES
    Requires: host-sentry running in WSL on 127.0.0.1:8765
    Schedule: imported via windows-scan-task.xml (hourly)
    To run manually: powershell.exe -ExecutionPolicy Bypass -File windows-scan.ps1
#>

$API_URL    = "http://127.0.0.1:8765/windows-scan"
$API_KEY    = (Get-Content "$env:USERPROFILE\projects\host-sentry\.env.win" -ErrorAction SilentlyContinue |
               Where-Object { $_ -match "^API_SECRET_KEY=" } |
               ForEach-Object { ($_ -split "=", 2)[1] })

if (-not $API_KEY) {
    # Fallback: read from WSL path
    $API_KEY = (wsl.exe -d kali-linux -u tpkali -- bash -c "grep '^API_SECRET_KEY=' /mnt/c/Users/dfaridhtu/projects/host-sentry/.env | cut -d= -f2-" 2>$null)
}

$findings = [System.Collections.Generic.List[hashtable]]::new()

function Add-Finding {
    param([string]$severity, [string]$title, [string]$detail)
    $findings.Add(@{ severity = $severity; title = $title; detail = $detail })
}

# ---- 1. Windows Defender -------------------------------------------------------
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    if (-not $mp.RealTimeProtectionEnabled) {
        Add-Finding "critical" "Defender real-time protection DISABLED" `
            "RealTimeProtectionEnabled = False. Endpoint is unprotected."
    }
    if (-not $mp.AntivirusEnabled) {
        Add-Finding "critical" "Defender antivirus DISABLED" `
            "AntivirusEnabled = False."
    }
    if ($mp.AMServiceEnabled -eq $false) {
        Add-Finding "high" "Defender AM service not running" `
            "AMServiceEnabled = False."
    }
    # Recent detections
    $detections = Get-MpThreatDetection -ErrorAction SilentlyContinue |
                  Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddDays(-7) }
    foreach ($d in $detections) {
        $threat = Get-MpThreat -ThreatID $d.ThreatID -ErrorAction SilentlyContinue
        $name   = if ($threat) { $threat.ThreatName } else { "ThreatID $($d.ThreatID)" }
        Add-Finding "high" "Defender detection: $name" `
            "Detected: $($d.InitialDetectionTime)`nResources: $($d.Resources -join ', ')`nAction taken: $($d.ActionSuccess)"
    }
} catch {
    Add-Finding "info" "Defender status unavailable" "Error: $_"
}

# ---- 2. Listening ports (unexpected) -------------------------------------------
$allowedPorts   = @(80, 443, 8765, 8000, 8002, 9000, 3306, 5432, 22, 3389, 135, 445, 139)
$allowedAddrPfx = @("127.", "::1", "0.0.0.0")

try {
    $listeners = Get-NetTCPConnection -State Listen -ErrorAction Stop
    foreach ($l in $listeners) {
        $port = $l.LocalPort
        $addr = $l.LocalAddress
        if ($port -lt 1024) { continue }
        if ($port -in $allowedPorts) { continue }
        if ($addr -eq "127.0.0.1" -or $addr -eq "::1") { continue }

        try { $proc = Get-Process -Id $l.OwningProcess -ErrorAction Stop; $procName = $proc.ProcessName }
        catch { $procName = "pid $($l.OwningProcess)" }

        Add-Finding "medium" "Unexpected listener: ${addr}:${port} ($procName)" `
            "Address: $addr`nPort: $port`nProcess: $procName (pid $($l.OwningProcess))"
    }
} catch {
    Add-Finding "info" "Could not enumerate listeners" "Error: $_"
}

# ---- 3. Scheduled tasks (suspicious) -------------------------------------------
$knownGoodPatterns = @('MicrosoftEdge', 'OneDrive', 'GoogleUpdate', 'Adobe', 'Teams',
                        'Office', 'Windows Defender', 'Disk Cleanup', 'e2scrub',
                        'host-sentry', 'klite', 'NvTmRepOnConnected',
                        'SyncExternalDrive', 'Cellebrite', 'UFED')

try {
    $tasks = Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.State -eq 'Ready' }
    foreach ($t in $tasks) {
        $known = $false
        foreach ($pat in $knownGoodPatterns) {
            if ($t.TaskName -like "*$pat*" -or $t.TaskPath -like "*$pat*") { $known = $true; break }
        }
        if ($known) { continue }

        $action = $t.Actions | Select-Object -First 1
        $exe    = if ($action.Execute) { $action.Execute.ToLower() } else { "" }
        $args   = if ($action.Arguments) { $action.Arguments } else { "" }

        $suspicious = ($exe -match 'powershell|cmd\.exe|wscript|cscript|mshta|regsvr32|rundll32|certutil') -and
                      ($args -match '-enc|-encodedcommand|http|bypass|hidden|downloadstring|invoke-expression|iex')

        if ($suspicious) {
            Add-Finding "high" "Suspicious scheduled task: $($t.TaskName)" `
                "Path: $($t.TaskPath)$($t.TaskName)`nExecute: $exe`nArguments: $args"
        }
    }
} catch {
    Add-Finding "info" "Could not enumerate scheduled tasks" "Error: $_"
}

# ---- 4. Startup programs -------------------------------------------------------
try {
    $startups = Get-CimInstance Win32_StartupCommand -ErrorAction Stop
    $suspStartupPatterns = @('temp', 'appdata\roaming\[a-z]{8,}\.exe', 'http', 'powershell.*-enc',
                              'wscript', 'mshta', 'regsvr32', 'certutil')
    foreach ($s in $startups) {
        foreach ($pat in $suspStartupPatterns) {
            if ($s.Command -match $pat) {
                Add-Finding "high" "Suspicious startup item: $($s.Name)" `
                    "Name: $($s.Name)`nCommand: $($s.Command)`nLocation: $($s.Location)`nUser: $($s.User)"
                break
            }
        }
    }
} catch {
    Add-Finding "info" "Could not enumerate startup items" "Error: $_"
}

# ---- 5. Local admins -----------------------------------------------------------
$expectedAdmins = @("dfaridhtu", "Administrator")
try {
    $admins = Get-LocalGroupMember Administrators -ErrorAction Stop
    foreach ($a in $admins) {
        $name = $a.Name.Split('\')[-1]
        if ($name -notin $expectedAdmins) {
            Add-Finding "high" "Unexpected local admin: $($a.Name)" `
                "Account: $($a.Name)`nType: $($a.ObjectClass)`nSource: $($a.PrincipalSource)"
        }
    }
} catch {
    Add-Finding "info" "Could not enumerate local admins" "Error: $_"
}

# ---- 6. Port proxy rules (WSL exposure to LAN) ---------------------------------
try {
    $proxies = netsh.exe interface portproxy show all 2>$null
    if ($proxies -match '172\.18\.|172\.17\.|10\.0\.') {
        Add-Finding "high" "WSL port proxy rules detected" `
            "netsh portproxy rules found forwarding to WSL IP range.`nThis may expose WSL services to LAN.`n`n$proxies"
    }
} catch {}

# ---- 7. WSL config -------------------------------------------------------------
$wslConfig = "$env:USERPROFILE\.wslconfig"
if (Test-Path $wslConfig) {
    $cfg = Get-Content $wslConfig -Raw
    if ($cfg -match 'networkingMode\s*=\s*bridged') {
        Add-Finding "medium" "WSL networkingMode=bridged (LAN exposure)" `
            "WSL is in bridged network mode - WSL services are directly accessible on your LAN.`n$wslConfig"
    }
}

# ---- Heartbeat -----------------------------------------------------------------
try {
    Invoke-RestMethod -Uri "$($API_URL -replace '/windows-scan$', '/heartbeat/windows')" `
        -Method POST `
        -Headers @{ Authorization = "Bearer $API_KEY"; "Content-Type" = "application/json" } `
        -Body "{}" `
        -TimeoutSec 5 `
        -ErrorAction Stop | Out-Null
} catch {
    Write-Warning "host-sentry heartbeat failed: $_"
}

# ---- POST to host-sentry -------------------------------------------------------
if ($findings.Count -eq 0) {
    Write-Host "host-sentry windows-scan: no findings" -ForegroundColor Green
    exit 0
}

$payload = @{ findings = $findings.ToArray(); source = "windows"; ts = (Get-Date -Format o) } | ConvertTo-Json -Depth 5

try {
    $response = Invoke-RestMethod -Uri $API_URL `
        -Method POST `
        -Headers @{ Authorization = "Bearer $API_KEY"; "Content-Type" = "application/json" } `
        -Body $payload `
        -TimeoutSec 10 `
        -ErrorAction Stop
    Write-Host "host-sentry windows-scan: posted $($findings.Count) findings (ingested: $($response.ingested))" -ForegroundColor Cyan
} catch {
    # Write to a local fallback file if API unreachable
    $fallback = "$env:USERPROFILE\host-sentry-windows-fallback.json"
    $payload | Out-File $fallback -Encoding UTF8 -Force
    Write-Warning "host-sentry API unreachable - findings saved to $fallback"
}
