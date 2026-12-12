# Verify Microsoft's signed MXC v1.2.0 distribution before staging the one-shot
# ProcessContainer helper. Never search PATH or fetch an executable at runtime.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('x86_64-pc-windows-msvc','aarch64-pc-windows-msvc')][string]$Target,
    [Parameter(Mandatory)][string]$Destination,
    [string]$Archive
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$backend = Split-Path $PSScriptRoot
$digests = @{}
foreach ($line in Get-Content (Join-Path $backend 'mxc.sha256')) {
    $hash, $name = $line -split '\s+', 2
    $digests[$name] = $hash
}
function Assert-MxcDigest([string]$File, [string]$Key) {
    if ((Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash -ne $digests[$Key]) {
        throw "MXC v1.2.0 SHA-256 mismatch for $Key"
    }
}
$arch = if ($Target -eq 'aarch64-pc-windows-msvc') { 'arm64' } else { 'x64' }
$name = "$arch/wxc-exec.exe"
$work = Join-Path ([IO.Path]::GetTempPath()) ("mxc-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
try {
    if (!$Archive) {
        $Archive = Join-Path $work 'mxc-release-binaries.zip'
        $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -Uri 'https://github.com/microsoft/mxc/releases/download/v1.2.0/mxc-release-binaries.zip' -OutFile $Archive
    }
    Assert-MxcDigest $Archive 'mxc-release-binaries.zip'
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $helper = Join-Path $work 'wxc-exec.exe'
    $zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $Archive).Path)
    try {
        [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry($name), $helper)
    } finally {
        $zip.Dispose()
    }
    Assert-MxcDigest $helper $name
    $signature = Get-AuthenticodeSignature -LiteralPath $helper
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(^|, )CN=Microsoft Corporation(,|$)') {
        throw "Invalid Microsoft signature for $name"
    }
    $output = Join-Path $Destination 'mxc'
    New-Item -ItemType Directory -Force -Path $output | Out-Null
    Copy-Item -LiteralPath (Join-Path $backend 'MXC-LICENSE.md') -Destination $output
    Copy-Item -LiteralPath $helper -Destination $output
    Assert-MxcDigest (Join-Path $output 'wxc-exec.exe') $name
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force
}
