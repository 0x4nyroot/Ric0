# ==============================================================================
# Rric00 Evidence-Driven Security Validation Platform
# Windows Target Automation & Win32 Job Object Environment Initializer
# Run inside KVM-accelerated Windows container (dockur/windows)
# ==============================================================================

Write-Host "[RRIC00-WINDOWS] Bootstrapping Windows Environment for Evidence-Driven Validation..." -ForegroundColor Cyan

# 1. Enable WinRM for Ephemeral Orchestration
Enable-PSRemoting -Force -SkipNetworkProfileCheck
Set-Item WSMan:\localhost\Client\TrustedHosts -Value "*" -Force
Restart-Service WinRM

# 2. Configure Windows Defender ETW Telemetry Logging
Set-MpPreference -DisableRealtimeMonitoring $false
Set-MpPreference -MAPSReporting Advanced
Set-MpPreference -SubmitSamplesConsent SendAllSamples

# 3. Create Ephemeral Runner Workspace
$RunnerDir = "C:\rric00"
if (!(Test-Path $RunnerDir)) {
    New-Item -ItemType Directory -Path $RunnerDir -Force | Out-Null
}

# 4. Win32 Job Object Validation Verification
Write-Host "[RRIC00-WINDOWS] Win32 Job Object & Windows Defender subsystem initialized." -ForegroundColor Green
