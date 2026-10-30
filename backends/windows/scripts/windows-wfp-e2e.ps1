#requires -RunAsAdministrator
<#
.SYNOPSIS
    Verifies persistent WFP metadata/stale reconciliation and local traffic.
.DESCRIPTION
    Uses random unassigned SIDs for metadata, and one temporary standard local
    account for traffic. No filters target the invoking user's SID. The traffic
    test creates short-lived loopback and own-host listeners, creates no user
    profile, joins all fixture processes, and checks account/rule cleanup.
    Reports contain ownership/cleanup details, never the temporary password.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$taskProjectRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
Push-Location -LiteralPath $taskProjectRoot
try {
    & cargo test --locked --test windows_firewall -- --nocapture
    if ($LASTEXITCODE -ne 0) { throw 'WFP metadata/stale reconciliation test failed.' }
    & cargo test --locked --test windows_wfp_traffic -- --ignored --nocapture
    if ($LASTEXITCODE -ne 0) { throw 'WFP traffic or cleanup failed; inspect target/windows-wfp-traffic.json.' }
    & cargo test --locked --lib owned_outbound_exemption_roundtrip_preserves_other_packages -- --ignored --nocapture
    if ($LASTEXITCODE -ne 0) { throw 'Owned AppContainer outbound loopback exemption roundtrip failed.' }
    $taskEvidenceRoot = Join-Path $taskProjectRoot 'target/windows-wfp-elevated'
    New-Item -ItemType Directory -Path $taskEvidenceRoot -Force | Out-Null
    foreach ($taskReport in @('windows-wfp-schema.json', 'windows-wfp-metadata.json', 'windows-wfp-traffic.json', 'windows-loopback-exemption.json')) {
        Copy-Item -LiteralPath (Join-Path $taskProjectRoot ('target/' + $taskReport)) -Destination $taskEvidenceRoot
    }
    [ordered]@{ status = 'passed'; completed_utc = [DateTime]::UtcNow.ToString('o'); scope = 'native-wfp-and-temporary-account-local-traffic' } |
        ConvertTo-Json | Set-Content -LiteralPath (Join-Path $taskEvidenceRoot 'run.json') -Encoding utf8
    Write-Host 'WFP metadata, stale reconciliation and temporary-account traffic passed.'
}
finally {
    Pop-Location
}
