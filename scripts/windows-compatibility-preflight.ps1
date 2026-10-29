[CmdletBinding()]
param(
    [string]$BrokerBinary = $env:SANDBOX_BROKER_EXE,
    [string]$OutputPath = $(Join-Path (Get-Location) 'compatibility-preflight.json')
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($BrokerBinary)) {
    throw 'BrokerBinary is required (set SANDBOX_BROKER_EXE or pass -BrokerBinary).'
}
$broker = [IO.Path]::GetFullPath($BrokerBinary)
if (-not [IO.Path]::IsPathRooted($broker) -or -not (Test-Path -LiteralPath $broker -PathType Leaf)) {
    throw "BrokerBinary must be an existing absolute file: $broker"
}

$json = & $broker '--print-compatibility-matrix'
if ($LASTEXITCODE -ne 0) { throw "failed to read compatibility matrix (exit $LASTEXITCODE)" }
$matrix = $json | ConvertFrom-Json
$results = foreach ($case in $matrix) {
    $resolved = $null
    foreach ($candidate in $case.executable_candidates) {
        $expanded = [Environment]::ExpandEnvironmentVariables([string]$candidate)
        if ([IO.Path]::IsPathRooted($expanded) -and (Test-Path -LiteralPath $expanded -PathType Leaf)) {
            $resolved = [IO.Path]::GetFullPath($expanded)
            break
        }
        $command = Get-Command $expanded -ErrorAction SilentlyContinue
        if ($null -ne $command -and $command.Path) {
            $resolved = [IO.Path]::GetFullPath($command.Path)
            break
        }
    }
    [pscustomobject]@{
        id = $case.id
        family = $case.family
        executable = $resolved
        available = $null -ne $resolved
        status = if ($null -ne $resolved) { 'ready-for-broker-e2e' } else { 'skipped-missing-host-tool' }
        reason = if ($null -ne $resolved) { $null } else { 'No candidate executable is installed on this host.' }
        expected_stdout = $case.expected_stdout
        notes = $case.notes
    }
}

$output = [IO.Path]::GetFullPath($OutputPath)
$parent = Split-Path -Parent $output
New-Item -ItemType Directory -Force -Path $parent | Out-Null
$results | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $output -Encoding UTF8
$results | Format-Table id, family, available, executable, status -AutoSize
Write-Host "Preflight report: $output"
Write-Host 'This command only resolves host prerequisites; it does not execute workloads outside the broker.'
