<#
.SYNOPSIS
    CHIMERA Windows 10 Golden Image Provisioning Script (Stage 0)
.DESCRIPTION
    Run ONCE as Administrator inside the Windows 10 KVM/QEMU guest VM before
    shutting down and taking the read-only `clean` qcow2 snapshot.
    Configures "lived-in" artifacts to reduce sandbox evasion, installs the
    CHIMERA Rust Windows ETW agent (`chimera-windows-agent.exe`), and disables
    host-facing guest tools.
#>
param(
    [string]$AgentBinary = "C:\Chimera\chimera-windows-agent.exe",
    [string]$HostRelayAddr = "10.13.37.1:9100"
)

$ErrorActionPreference = "Stop"

Write-Host "[CHIMERA] Creating realistic lived-in workstation artifacts..."
$docs = "$env:USERPROFILE\Documents"
New-Item -ItemType Directory -Force -Path $docs | Out-Null
Set-Content -Path "$docs\Q4_Budget_2026.txt" -Value "Quarterly finance reconciliation notes."
Set-Content -Path "$docs\Project_Notes.txt" -Value "Internal engineering sprint milestones."

if (-not (Test-Path $AgentBinary)) {
    Write-Error "Copy compiled windows-agent.exe to $AgentBinary before running this script."
    exit 1
}

Write-Host "[CHIMERA] Registering ChimeraWindowsAgent scheduled task (runs as SYSTEM at boot)..."
$action = New-ScheduledTaskAction -Execute $AgentBinary `
    -Argument "--job-id default --tcp-addr $HostRelayAddr"
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName "ChimeraWindowsAgent" `
    -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null

Write-Host "[CHIMERA] Disabling Windows Defender real-time tampering interference inside isolated VM..."
Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction SilentlyContinue

Write-Host "[CHIMERA] Done. Shut down this VM, then on the KVM host run:"
Write-Host "  qemu-img snapshot -c clean /var/lib/chimera/images/chimera-win10-golden.qcow2"
Write-Host "  chmod 0444 /var/lib/chimera/images/chimera-win10-golden.qcow2"
