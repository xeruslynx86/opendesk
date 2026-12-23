#Requires -RunAsAdministrator
param(
    [string]$ExecutablePath = "$env:ProgramFiles\OpenDesk\OpenDesk.exe",
    [string]$ServiceName = "OpenDeskService"
)

sc.exe stop $ServiceName | Out-Null
Start-Sleep -Seconds 2
sc.exe delete $ServiceName | Out-Null

$installDir = Split-Path -Parent $ExecutablePath
$serviceHostExe = Join-Path $installDir "OpenDeskServiceHost.exe"
if (Test-Path $serviceHostExe) {
    Remove-Item -Force -ErrorAction SilentlyContinue $serviceHostExe
}

Remove-NetFirewallRule -DisplayName "OpenDesk TLS Direct (TCP 47690)" -ErrorAction SilentlyContinue | Out-Null
Remove-NetFirewallRule -DisplayName "OpenDesk LAN Discovery (UDP 47692)" -ErrorAction SilentlyContinue | Out-Null

Write-Output "OpenDeskService removed."
