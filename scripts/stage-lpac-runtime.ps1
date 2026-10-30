#requires -RunAsAdministrator
<##
.SYNOPSIS
    Stages an explicit, administrator-owned LPAC runtime dependency manifest.

.DESCRIPTION
    LPAC cannot rely on the ambient ALL APPLICATION PACKAGES grant. This
    provisioning helper copies exactly the files named by an administrator
    manifest into a dedicated root and records the resulting SHA-256 values.
    It never searches PATH, copies an entire System32 tree, or silently adds a
    fallback root. The service configuration must point lpac_runtime_roots at
    the resulting directory before LPAC mode is enabled.

    The manifest format is intentionally explicit:

      { "schema_version": 1, "files": [
          { "source": "C:\\staging\\sandbox-runner.exe",
            "relative_path": "sandbox-runner.exe" }
      ] }

    `relative_path` must stay below the destination root. A missing source,
    reparse point, hash mismatch, duplicate destination, or unsafe destination
    leaves the operation failed closed.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ManifestPath,
    [Parameter(Mandatory = $true)]
    [string]$DestinationRoot,
    [string]$OutputManifest
)

$ErrorActionPreference = 'Stop'

function Resolve-SafeFullPath([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { throw 'path is empty.' }
    $full = [IO.Path]::GetFullPath($Path)
    if (-not [IO.Path]::IsPathFullyQualified($full)) { throw "path is not absolute: $Path" }
    return $full
}

function Assert-NoReparse([string]$Path, [bool]$AllowMissingLeaf, [bool]$RequireLeaf = $true) {
    $full = Resolve-SafeFullPath $Path
    $root = [IO.Path]::GetPathRoot($full)
    $cursor = $full
    while ($cursor -and $cursor -ne $root) {
        $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "reparse point is not allowed in staged path: $full"
        }
        if ($item) { $cursor = Split-Path -LiteralPath $cursor -Parent } else { break }
    }
    if (-not $AllowMissingLeaf -and -not (Test-Path -LiteralPath $full)) {
        throw "staged source is missing: $full"
    }
    if ($RequireLeaf -and -not (Test-Path -LiteralPath $full -PathType Leaf)) {
        throw "staged path is not a file: $full"
    }
    return $full
}

$manifestPath = Assert-NoReparse (Resolve-SafeFullPath $ManifestPath) $false
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ([int]$manifest.schema_version -ne 1) { throw 'unsupported LPAC runtime manifest schema.' }
$entries = @($manifest.files)
if ($entries.Count -eq 0) { throw 'LPAC runtime manifest has no files.' }

$destination = Resolve-SafeFullPath $DestinationRoot
if (Test-Path -LiteralPath $destination) {
    Assert-NoReparse $destination $false $false | Out-Null
    if (-not (Get-Item -LiteralPath $destination).PSIsContainer) { throw 'destination root is not a directory.' }
} else {
    New-Item -ItemType Directory -Path $destination -Force | Out-Null
    Assert-NoReparse $destination $false $false | Out-Null
}

$seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$staged = [Collections.Generic.List[object]]::new()
foreach ($entry in $entries) {
    if (-not [IO.Path]::IsPathFullyQualified([string]$entry.source)) {
        throw "source must be an absolute path: $($entry.source)"
    }
    $source = Assert-NoReparse ([string]$entry.source) $false
    $relative = [string]$entry.relative_path
    if ([string]::IsNullOrWhiteSpace($relative) -or [IO.Path]::IsPathFullyQualified($relative) -or $relative.Contains([char]0)) {
        throw "relative_path is unsafe: $relative"
    }
    $target = [IO.Path]::GetFullPath((Join-Path $destination $relative))
    $prefix = $destination.TrimEnd('\') + '\'
    if (-not $target.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "relative_path escapes destination root: $relative"
    }
    if (-not $seen.Add($target)) { throw "duplicate staged destination: $relative" }
    $parent = Split-Path -LiteralPath $target -Parent
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
    Assert-NoReparse $parent $false $false | Out-Null
    $temporary = "$target.$([Guid]::NewGuid().ToString('N')).tmp"
    try {
        Copy-Item -LiteralPath $source -Destination $temporary -Force
        Assert-NoReparse $temporary $false | Out-Null
        $hash = (Get-FileHash -LiteralPath $temporary -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($entry.sha256 -and ([string]$entry.sha256).ToLowerInvariant() -ne $hash) {
            throw "source hash does not match manifest: $relative"
        }
        Move-Item -LiteralPath $temporary -Destination $target -Force
        $targetHash = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($targetHash -ne $hash) { throw "staged hash verification failed: $relative" }
        $staged.Add([ordered]@{ relative_path = $relative; sha256 = $hash })
    } finally {
        if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force }
    }
}

if (-not $OutputManifest) { $OutputManifest = Join-Path $destination 'lpac-runtime-manifest.json' }
$output = Resolve-SafeFullPath $OutputManifest
if (-not $output.StartsWith($destination.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'output manifest must be below destination root.'
}
$outputParent = Split-Path -LiteralPath $output -Parent
New-Item -ItemType Directory -Path $outputParent -Force | Out-Null
Assert-NoReparse $outputParent $false $false | Out-Null
$record = [ordered]@{
    schema_version = 1
    destination_root = $destination
    files = $staged.ToArray()
    generated_utc = [DateTime]::UtcNow.ToString('o')
}
$temporaryOutput = "$output.$([Guid]::NewGuid().ToString('N')).tmp"
try {
    [IO.File]::WriteAllText($temporaryOutput, ($record | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $temporaryOutput -Destination $output -Force
} finally {
    if (Test-Path -LiteralPath $temporaryOutput) { Remove-Item -LiteralPath $temporaryOutput -Force }
}
Write-Output ("Staged {0} LPAC runtime files under {1}." -f $staged.Count, $destination)
