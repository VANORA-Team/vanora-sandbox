#requires -RunAsAdministrator
<#
.SYNOPSIS
    One-click administrator E2E for the Windows Service and public facade.
.DESCRIPTION
    Builds the broker, runner, facade and ignored facade test, then delegates
    account creation, policy registration, SCM install/start/stop, recovery,
    cleanup and evidence retention to windows-service-isolated-e2e.ps1.
    The delegated fixture creates only random, owned temporary accounts and
    removes them after the run. A failed cleanup retains its manifest.
#>
[CmdletBinding()]
param(
    [ValidateSet('app-container','snapshot-acl')][string]$ReadIsolationBackend = 'app-container',
    [ValidateSet('Offline','ProxyOnly')][string]$NetworkMode = 'Offline',
    [UInt16[]]$ProxyPort = @(),
    [string[]]$ReadRoot = @(),
    [string[]]$WriteRoot = @(),
    [switch]$InteractiveTerminal,
    [switch]$SkipFrontendAdapter,
    [ValidateSet('cmd','powershell')][string]$TerminalShell = 'cmd',
    [string]$ManifestPath
)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
Set-Location -LiteralPath $projectRoot
$buildArgs = @('build','--workspace','--bins','--tests','--locked')
& cargo @buildArgs
if ($LASTEXITCODE -ne 0) { throw "cargo build failed (exit $LASTEXITCODE)" }
$isolated = Join-Path $PSScriptRoot 'windows-service-isolated-e2e.ps1'
$args = @('-NoLogo','-NoProfile','-NonInteractive','-File',$isolated,'-Scope','Provisioned','-ReadIsolationBackend',$ReadIsolationBackend,'-NetworkMode',$NetworkMode,'-FrontendFacade')
foreach ($port in $ProxyPort) { $args += @('-ProxyPort',$port) }
foreach ($root in $ReadRoot) { $args += @('-ReadRoot',$root) }
foreach ($root in $WriteRoot) { $args += @('-WriteRoot',$root) }
if ($InteractiveTerminal) { $args += '-InteractiveTerminal' }
if ($SkipFrontendAdapter) { $args += '-SkipFrontendAdapter' }
if ($InteractiveTerminal) { $args += @('-TerminalShell',$TerminalShell) }
if ($ManifestPath) { $args += @('-ManifestPath',$ManifestPath) }
& (Get-Command powershell.exe).Source @args
if ($LASTEXITCODE -ne 0) { throw "Windows Service/facade E2E failed (exit $LASTEXITCODE)" }
Write-Host 'Windows Service HTTP/gRPC/WebSocket facade E2E passed.'
