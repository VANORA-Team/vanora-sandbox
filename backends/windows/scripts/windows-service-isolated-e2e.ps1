#requires -RunAsAdministrator
<#[.SYNOPSIS]
Runs the host-client Windows acceptance sequence against an already provisioned service.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = $env:SANDBOX_PROVISIONING_CONFIG,
    [string]$BrokerBinary = $env:SANDBOX_BROKER_EXE,
    [Parameter(Mandatory = $true)] [string]$Workspace,
    [string]$ServiceName = 'WindowsAgentSandboxBroker',
    [int]$TimeoutSeconds = 120,
    [switch]$ResetExisting,
    [switch]$SkipRustTests
)
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($ConfigPath)) { throw 'ConfigPath is required.' }
if ([string]::IsNullOrWhiteSpace($BrokerBinary)) { throw 'BrokerBinary is required.' }
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$serviceScript = Join-Path $PSScriptRoot 'windows-service-e2e.ps1'
$controlScript = Join-Path $PSScriptRoot 'windows-control-e2e.ps1'
$compatScript = Join-Path $PSScriptRoot 'windows-compatibility-e2e.ps1'
# The control and compatibility steps below need the service this step installs.
$serviceArgs = @('-ConfigPath', $ConfigPath, '-BrokerBinary', $BrokerBinary, '-ServiceName', $ServiceName, '-TimeoutSeconds', $TimeoutSeconds, '-KeepInstalled')
if ($ResetExisting) { $serviceArgs += '-ResetExisting' }
& $serviceScript @serviceArgs
if ($LASTEXITCODE -ne 0) { throw "service lifecycle failed with exit $LASTEXITCODE" }
& $controlScript -ConfigPath $ConfigPath -Workspace $Workspace -TimeoutSeconds $TimeoutSeconds
if ($LASTEXITCODE -ne 0) { throw "authenticated control-pipe host-client flow failed with exit $LASTEXITCODE" }
& $compatScript -ConfigPath $ConfigPath -Workspace $Workspace -BrokerBinary $BrokerBinary -TimeoutSeconds $TimeoutSeconds
if ($LASTEXITCODE -ne 0) { throw "registered tool compatibility failed with exit $LASTEXITCODE" }
if (-not $SkipRustTests) {
    Push-Location $root
    try { cargo test --workspace --locked --all-targets } finally { Pop-Location }
    if ($LASTEXITCODE -ne 0) { throw "Rust workspace tests failed with exit $LASTEXITCODE" }
}
Write-Host 'Host-client Windows service acceptance passed.'
