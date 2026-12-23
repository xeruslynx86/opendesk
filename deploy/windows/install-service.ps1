#Requires -RunAsAdministrator
param(
    [string]$ExecutablePath = "$env:ProgramFiles\OpenDesk\OpenDesk.exe",
    [string]$DataDir = "$env:ProgramData\OpenDesk",
    [string]$ServiceName = "OpenDeskService"
)

if (-not (Test-Path $ExecutablePath)) {
    Write-Error "OpenDesk executable not found at: $ExecutablePath"
    exit 1
}

$installDir = Split-Path -Parent $ExecutablePath
$serviceSource = Join-Path $PSScriptRoot "OpenDeskService.cs"
$serviceHostExe = Join-Path $installDir "OpenDeskServiceHost.exe"

if (-not (Test-Path $serviceSource)) {
    Write-Error "OpenDeskService.cs not found at: $serviceSource"
    exit 1
}

# Compile lightweight native Windows Session-0 Service Host using built-in .NET Framework 4 compiler
$cscCandidates = @(
    "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
    "$env:SystemRoot\Microsoft.NET\Framework\v4.0.30319\csc.exe"
)
$csc = $cscCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $csc) {
    Write-Error "Built-in .NET Framework csc.exe not found. Cannot compile OpenDeskServiceHost.exe."
    exit 1
}

# Stop existing service if upgrading
sc.exe stop $ServiceName 2>$null | Out-Null
Start-Sleep -Seconds 1
sc.exe delete $ServiceName 2>$null | Out-Null
Start-Sleep -Seconds 1

& $csc /nologo /optimize+ /target:exe /reference:System.ServiceProcess.dll "/out:$serviceHostExe" "$serviceSource"
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $serviceHostExe)) {
    Write-Error "Failed to compile OpenDeskServiceHost.exe (exit code $LASTEXITCODE)"
    exit 1
}

New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

# Allow SendSAS (Ctrl+Alt+Del) software Secure Attention Sequence policy for UAC & Lock Screen access
$policyKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
if (Test-Path $policyKey) {
    Set-ItemProperty -Path $policyKey -Name "SoftwareSASGeneration" -Value 3 -Type DWord
}

$binPath = "`"$serviceHostExe`" --exe `"$ExecutablePath`" --data-dir `"$DataDir`""
sc.exe create $ServiceName binPath= $binPath start= auto obj= LocalSystem DisplayName= "OpenDesk Remote Desktop Service"
sc.exe description $ServiceName "OpenDesk Session-0 SYSTEM service host: spawns the privileged interactive helper in the active console session for unattended reboot, UAC prompts, Lock Screen, and SendSAS (Ctrl+Alt+Del)."
sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/10000/restart/30000
sc.exe start $ServiceName

# Allow direct TCP TLS 1.3 and UDP LAN discovery through Windows Defender Firewall
New-NetFirewallRule -DisplayName "OpenDesk TLS Direct (TCP 47690)" -Direction Inbound -Protocol TCP -LocalPort 47690 -Action Allow -ErrorAction SilentlyContinue | Out-Null
New-NetFirewallRule -DisplayName "OpenDesk LAN Discovery (UDP 47692)" -Direction Inbound -Protocol UDP -LocalPort 47692 -Action Allow -ErrorAction SilentlyContinue | Out-Null

Write-Output "OpenDeskService (Session-0 SYSTEM host + Secure Desktop helper) installed and started."
