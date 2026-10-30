#requires -RunAsAdministrator
<#
.SYNOPSIS
    Runs the opt-in administrator SCM lifecycle smoke test.

.DESCRIPTION
    This script assumes an already provisioned account, DPAPI blob, setup
    marker, runner image, local groups and Firewall policy. It deliberately
    does not create accounts or secrets. It installs the service, verifies
    starting -> ready, performs a clean stop (stopped marker), then kills the
    service process and verifies restart/recovery reaches ready again.

    A service that is already installed is rejected unless -ResetExisting is
    supplied. Run this only in an isolated test VM or test host.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = $env:SANDBOX_PROVISIONING_CONFIG,
    [string]$BrokerBinary = $env:SANDBOX_BROKER_EXE,
    [string]$ServiceName = 'WindowsAgentSandboxBroker',
    [int]$TimeoutSeconds = 90,
    [switch]$ResetExisting,
    [switch]$KeepInstalled
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    throw 'ConfigPath is required (set SANDBOX_PROVISIONING_CONFIG or pass -ConfigPath).'
}
if ([string]::IsNullOrWhiteSpace($BrokerBinary)) {
    throw 'BrokerBinary is required (set SANDBOX_BROKER_EXE or pass -BrokerBinary).'
}

function Resolve-Absolute([string]$Path, [string]$Name) {
    $resolved = [IO.Path]::GetFullPath($Path)
    if (-not [IO.Path]::IsPathRooted($resolved)) { throw "$Name must be absolute." }
    if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) { throw "$Name does not exist: $resolved" }
    return $resolved
}

function Invoke-Broker([string[]]$Arguments) {
    & $script:broker @Arguments
    if ($LASTEXITCODE -ne 0) { throw "sandbox-broker failed with exit code ${LASTEXITCODE}: $($Arguments -join ' ')" }
}

function Wait-Service([string]$Name, [string]$Desired) {
    $deadline = [DateTime]::UtcNow.AddSeconds($script:TimeoutSeconds)
    do {
        $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
        if ($null -eq $service) {
            if ($Desired -eq 'Absent') { return }
            throw "service disappeared while waiting for $Desired"
        }
        if ($service.Status.ToString() -eq $Desired) { return }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "timed out waiting for service $Name to become $Desired"
}

function Wait-Marker([string]$Path, [string]$Desired) {
    $deadline = [DateTime]::UtcNow.AddSeconds($script:TimeoutSeconds)
    do {
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            $state = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
            if ($state.lifecycle -eq $Desired) { return $state }
            if ($state.lifecycle -eq 'degraded') {
                throw "service marker is degraded at $($state.error_stage)/$($state.error_api) win32=$($state.error_win32_error): $($state.error_message)"
            }
        }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "timed out waiting for marker $Path to become $Desired"
}

$script:broker = Resolve-Absolute $BrokerBinary 'BrokerBinary'
$config = Resolve-Absolute $ConfigPath 'ConfigPath'
$configObject = Get-Content -LiteralPath $config -Raw | ConvertFrom-Json
$stateValue = if ($configObject.service_state) { $configObject.service_state } else { $configObject.serviceState }
$statePath = [IO.Path]::GetFullPath([string]$stateValue)
if (-not [IO.Path]::IsPathRooted($statePath)) { throw 'serviceState in provisioning config must be absolute.' }

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -ne $existing) {
    if (-not $ResetExisting) { throw "service $ServiceName already exists; pass -ResetExisting in an isolated test environment." }
    if ($existing.Status -ne 'Stopped') { Stop-Service -Name $ServiceName -Force; Wait-Service $ServiceName 'Stopped' }
    Invoke-Broker @('--uninstall-service', '--service-name', $ServiceName)
    Wait-Service $ServiceName 'Absent'
}

$installed = $false
try {
    Invoke-Broker @('--install-service', '--service-name', $ServiceName, '--config', $config)
    $installed = $true
    Start-Service -Name $ServiceName
    Wait-Service $ServiceName 'Running'
    $ready = Wait-Marker $statePath 'ready'
    Write-Host "startup ready: instance=$($ready.instance_id)"

    Stop-Service -Name $ServiceName
    Wait-Service $ServiceName 'Stopped'
    $stopped = Wait-Marker $statePath 'stopped'
    Write-Host "clean stop marker: instance=$($stopped.instance_id)"

    Start-Service -Name $ServiceName
    Wait-Service $ServiceName 'Running'
    Wait-Marker $statePath 'ready' | Out-Null
    $serviceProcess = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
    if ($serviceProcess.ProcessId -eq 0) { throw 'SCM reported Running but no service process id was available.' }
    Stop-Process -Id $serviceProcess.ProcessId -Force
    Wait-Service $ServiceName 'Stopped'

    # A crash leaves recovery.json and the service marker behind. Restart must
    # reconcile stale resources before advertising ready again.
    Start-Service -Name $ServiceName
    Wait-Service $ServiceName 'Running'
    $recovered = Wait-Marker $statePath 'ready'
    Write-Host "crash restart recovered: instance=$($recovered.instance_id)"
}
finally {
    if (-not $KeepInstalled -and $installed) {
        $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if ($null -ne $service -and $service.Status -ne 'Stopped') {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            Wait-Service $ServiceName 'Stopped'
        }
        & $script:broker '--uninstall-service' '--service-name' $ServiceName
    }
}

Write-Host 'SCM service lifecycle E2E passed.'
