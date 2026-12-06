#Requires -RunAsAdministrator
param(
    [string]$ExecutablePath = "$env:ProgramFiles\OpenDesk\OpenDesk.exe",
    [string]$ServiceName = "OpenDeskService"
)

if (-not (Test-Path $ExecutablePath)) {
    Write-Error "OpenDesk executable not found at: $ExecutablePath"
    exit 1
}

# Allow SendSAS (Ctrl+Alt+Del) software Secure Attention Sequence policy
$policyKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
if (Test-Path $policyKey) {
    Set-ItemProperty -Path $policyKey -Name "SoftwareSASGeneration" -Value 3 -Type DWord
}

$binPath = "`"$ExecutablePath`" --service"
sc.exe create $ServiceName binPath= $binPath start= auto obj= LocalSystem DisplayName= "OpenDesk Remote Desktop Service"
sc.exe description $ServiceName "Open-source, zero-vendor-server OpenDesk privileged remote desktop & unattended access daemon."
sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/10000/restart/30000
sc.exe start $ServiceName

# Allow direct TCP TLS 1.3 and UDP LAN discovery through Windows Defender Firewall
New-NetFirewallRule -DisplayName "OpenDesk TLS Direct (TCP 47690)" -Direction Inbound -Protocol TCP -LocalPort 47690 -Action Allow -ErrorAction SilentlyContinue | Out-Null
New-NetFirewallRule -DisplayName "OpenDesk LAN Discovery (UDP 47692)" -Direction Inbound -Protocol UDP -LocalPort 47692 -Action Allow -ErrorAction SilentlyContinue | Out-Null

Write-Output "OpenDeskService installed and started."
