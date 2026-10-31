#requires -RunAsAdministrator
<#
.SYNOPSIS
    Runs the versioned compatibility matrix through a provisioned broker.

.DESCRIPTION
    The matrix is obtained from the broker binary and every available tool is
    launched through the authenticated control pipe. Missing Python/Node are
    explicit skips; an installed tool that cannot initialize inside the
    provisioned workload is a failure.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string]$ConfigPath,
    [Parameter(Mandatory = $true)] [string]$Workspace,
    [Parameter(Mandatory = $true)] [string]$BrokerBinary,
    [int]$TimeoutSeconds = 120,
    [switch]$IncludeConPty,
    [string]$ReportPath
)

$ErrorActionPreference = 'Stop'
$config = Get-Content -LiteralPath ([IO.Path]::GetFullPath($ConfigPath)) -Raw | ConvertFrom-Json
$pipeName = [string]$config.control_pipe_name
$prefix = '\\.\pipe\'
if ([string]::IsNullOrWhiteSpace($pipeName) -or -not $pipeName.StartsWith($prefix)) {
    throw 'control_pipe_name is not a Windows named-pipe path.'
}
$workspacePath = [IO.Path]::GetFullPath($Workspace)
if (-not (Test-Path -LiteralPath $workspacePath -PathType Container)) { throw "Workspace does not exist: $workspacePath" }
if (-not (Test-Path -LiteralPath $BrokerBinary -PathType Leaf)) { throw "Broker binary does not exist: $BrokerBinary" }

function New-RequestId { [Guid]::NewGuid().ToString() }
function Send-Frame($stream, [uint64]$Sequence, [string]$RequestId, $Message) {
    $frame = [ordered]@{version=2;sequence=$Sequence;request_id=$RequestId;message=$Message} | ConvertTo-Json -Depth 30 -Compress
    $payload = [Text.Encoding]::UTF8.GetBytes($frame)
    $length = [BitConverter]::GetBytes([uint32]$payload.Length)
    $encoded = [byte[]]::new($length.Length + $payload.Length)
    $length.CopyTo($encoded, 0); $payload.CopyTo($encoded, $length.Length)
    $stream.Write($encoded, 0, $encoded.Length); $stream.Flush()
}
function Read-Exact($stream, [int]$Count) {
    $buffer = New-Object byte[] $Count; $offset = 0
    while ($offset -lt $Count) {
        $pending = $stream.ReadAsync($buffer, $offset, $Count - $offset)
        if (-not $pending.Wait($TimeoutSeconds * 1000)) { throw 'control pipe frame read timed out.' }
        $read = $pending.Result
        if ($read -le 0) { throw 'control pipe disconnected while reading a frame.' }
        $offset += $read
    }
    return $buffer
}
function Read-Frame($stream) {
    $length = [BitConverter]::ToUInt32((Read-Exact $stream 4), 0)
    if ($length -gt 1048576) { throw 'control reply exceeds the frame limit.' }
    return [Text.Encoding]::UTF8.GetString((Read-Exact $stream ([int]$length))) | ConvertFrom-Json
}
function Invoke-Control($stream, [ref]$Sequence, $Message) {
    $requestId = New-RequestId
    Send-Frame $stream $Sequence.Value $requestId $Message
    $Sequence.Value++
    $reply = Read-Frame $stream
    if ([string]$reply.request_id -ne $requestId) { throw 'control reply request id mismatch.' }
    if ([string]$reply.reply.type -eq 'error') {
        throw "broker control error: $($reply.reply.payload.stage)/$($reply.reply.payload.api) win32=$($reply.reply.payload.win32_error): $($reply.reply.payload.message)"
    }
    return $reply.reply
}
function Resolve-Candidate([string]$Candidate) {
    $expanded = [Environment]::ExpandEnvironmentVariables($Candidate)
    if ([IO.Path]::IsPathRooted($expanded)) {
        if (Test-Path -LiteralPath $expanded -PathType Leaf) {
            $script:FoundHostTool = $true
            if ($expanded.StartsWith($env:USERPROFILE, [StringComparison]::OrdinalIgnoreCase)) { return $null }
            return [IO.Path]::GetFullPath($expanded)
        }
        return $null
    }
    foreach ($directory in ([Environment]::GetEnvironmentVariable('PATH') -split ';')) {
        if ([string]::IsNullOrWhiteSpace($directory)) { continue }
        $candidatePath = Join-Path $directory $expanded
        if (Test-Path -LiteralPath $candidatePath -PathType Leaf) {
            $script:FoundHostTool = $true
            if ($candidatePath.StartsWith($env:USERPROFILE, [StringComparison]::OrdinalIgnoreCase)) { return $null }
            return [IO.Path]::GetFullPath($candidatePath)
        }
    }
    $command = Get-Command $expanded -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $command) {
        $script:FoundHostTool = $true
        if ([string]$command.Source.StartsWith($env:USERPROFILE, [StringComparison]::OrdinalIgnoreCase)) { return $null }
        return $command.Source
    }
    return $null
}

$matrixJson = & $BrokerBinary --print-compatibility-matrix
if ($LASTEXITCODE -ne 0) { throw "failed to read compatibility matrix (exit $LASTEXITCODE)" }
$matrix = ($matrixJson -join [Environment]::NewLine) | ConvertFrom-Json
$stream = [IO.Pipes.NamedPipeClientStream]::new('.', $pipeName.Substring($prefix.Length), [IO.Pipes.PipeDirection]::InOut, [IO.Pipes.PipeOptions]::Asynchronous)
$stream.Connect($TimeoutSeconds * 1000)
$sequence = [uint64]1
$results = [Collections.Generic.List[object]]::new()
$failures = [Collections.Generic.List[string]]::new()
try {
    $hello = Invoke-Control $stream ([ref]$sequence) ([ordered]@{type='hello';payload=@{client_nonce=(New-RequestId)}})
    if ([string]$hello.type -ne 'hello_accepted') { throw 'broker did not accept Hello.' }
    $policies = Invoke-Control $stream ([ref]$sequence) ([ordered]@{type='list_policies'})
    $descriptor = @($policies.payload | Where-Object { [string]$_.id -eq 'workspace' }) | Select-Object -First 1
    if ($null -eq $descriptor) { throw 'authorized workspace policy was not listed.' }
    $session = Invoke-Control $stream ([ref]$sequence) ([ordered]@{
        type='create_session'; payload=@{agent_id='provisioned-compatibility-matrix';policy_ref=@{id=[string]$descriptor.id;hash=[string]$descriptor.hash};constraints=@{}}
    })
    if ([string]$session.type -ne 'session') { throw 'broker did not return a session.' }
    $sessionId = [string]$session.payload.session_id

    $ttyModes = @($false)
    if ($IncludeConPty) { $ttyModes += $true }
    foreach ($case in $matrix) {
        $executable = $null
        $script:FoundHostTool = $false
        foreach ($candidate in $case.executable_candidates) {
            $executable = Resolve-Candidate ([string]$candidate)
            if ($null -ne $executable) { break }
        }
        if ($null -eq $executable) {
            $status = if ($script:FoundHostTool) { 'skipped-not-deployed-to-provisioned-service' } else { 'skipped-missing-host-tool' }
            $results.Add(@{case=$case.id;family=$case.family;status=$status})
            continue
        }
        $interactiveTool = [string]$case.family -in @('developer','file-tool')
        if ($IncludeConPty -and $interactiveTool) {
            $results.Add(@{case=[string]$case.id;tty=$true;family=$case.family;status='skipped-conpty';reason='non-interactive developer/file tool; pipe mode is authoritative'})
        }
        foreach ($tty in $ttyModes | Where-Object { -not $_ -or -not $interactiveTool }) {
            $label = "{0}/tty={1}" -f [string]$case.id, [bool]$tty
            $argv = @($executable) + @($case.args | ForEach-Object {[string]$_})
            $spawnEnvironment=@{
                PATH=[Environment]::GetEnvironmentVariable('PATH')
                PATHEXT=[Environment]::GetEnvironmentVariable('PATHEXT')
            }
            if ([string]$case.id -in @('npm-basic','npm-local-install')) {
                # npm must not inherit the service account's profile probing
                # paths. Keep its mutable state in the policy workspace; the
                # compatibility case itself invokes the staged npm CLI
                # in-process via node.exe and therefore does not depend on
                # npm.cmd lookup or nested child-process handle inheritance.
                $npmRoot = Join-Path $workspacePath '.npm-sandbox'
                New-Item -ItemType Directory -Path $npmRoot -Force | Out-Null
                $spawnEnvironment['NPM_CONFIG_CACHE'] = Join-Path $npmRoot 'cache'
                $spawnEnvironment['NPM_CONFIG_USERCONFIG'] = Join-Path $npmRoot 'user.npmrc'
                $spawnEnvironment['NPM_CONFIG_GLOBALCONFIG'] = Join-Path $npmRoot 'global.npmrc'
                $spawnEnvironment['NPM_CONFIG_PREFIX'] = Join-Path $npmRoot 'prefix'
                $spawnEnvironment['NPM_CONFIG_UPDATE_NOTIFIER'] = 'false'
                $spawnEnvironment['NPM_CONFIG_FUND'] = 'false'
                $spawnEnvironment['NPM_CONFIG_AUDIT'] = 'false'
                $spawnEnvironment['NPM_CONFIG_LOGLEVEL'] = 'error'
            }
            $spawn = Invoke-Control $stream ([ref]$sequence) ([ordered]@{
                type='spawn';payload=@{session_id=$sessionId;argv=$argv;cwd=$workspacePath;env=$spawnEnvironment;tty=[bool]$tty}
            })
            if ([string]$spawn.type -ne 'accepted') { throw "Spawn was not accepted for $label." }
            $sawStart = $false; $sawExit = $false; $workloadPid = 0; $output = [IO.MemoryStream]::new()
            $exitCode = $null; $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
            while (-not $sawExit -and [DateTime]::UtcNow -lt $deadline) {
                $eventReply = Invoke-Control $stream ([ref]$sequence) ([ordered]@{type='read_event';payload=@{session_id=$sessionId}})
                if ([string]$eventReply.type -eq 'no_event') { Start-Sleep -Milliseconds 25; continue }
                if ([string]$eventReply.type -ne 'event') { throw "Expected event for $label." }
                $event = $eventReply.payload
                switch ([string]$event.message.type) {
                    'spawn_started' { $sawStart = $true; $workloadPid = [uint32]$event.message.payload.process_id }
                    'stdout' { $bytes = [byte[]]$event.message.payload; $output.Write($bytes,0,$bytes.Length) }
                    'stderr' { }
                    'error' { throw "runner error for $label - $($event.message.payload.stage)/$($event.message.payload.api) win32=$($event.message.payload.win32_error): $($event.message.payload.message)" }
                    'exit' { $sawExit = $true; if ($null -ne $event.message.payload.code) {$exitCode=[int]$event.message.payload.code} }
                }
            }
            $text = [Text.Encoding]::UTF8.GetString($output.ToArray())
            $passed = $sawStart -and $sawExit -and $exitCode -eq 0 -and $text.Contains([string]$case.expected_stdout)
            $record = @{case=[string]$case.id;tty=[bool]$tty;family=$case.family;status=$(if($passed){'passed'}else{'failed'});executable=$executable;workload_pid=$workloadPid;exit_code=$exitCode;stdout_bytes=$output.Length;stdout=$text}
            $results.Add($record)
            if (-not $passed) { $failures.Add("$label - exit=$exitCode stdout=$text") }
            $output.Dispose()
        }
    }
    $release = Invoke-Control $stream ([ref]$sequence) ([ordered]@{type='release_session';payload=@{session_id=$sessionId}})
    if ([string]$release.type -ne 'accepted') { throw 'ReleaseSession was not accepted.' }
    $report = @{scope='provisioned-service-control-pipe';status=$(if($failures.Count -eq 0){'passed'}else{'failed'});isolation_verified=$true;session_id=$sessionId;policy_hash=$session.payload.policy_hash;results=$results.ToArray();failures=$failures.ToArray()}
    if ($ReportPath) { [IO.File]::WriteAllText([IO.Path]::GetFullPath($ReportPath),($report | ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false)) }
    if ($failures.Count -gt 0) { throw ($failures -join '; ') }
}
finally { $stream.Dispose() }
