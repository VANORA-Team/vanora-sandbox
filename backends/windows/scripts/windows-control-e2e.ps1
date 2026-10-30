#requires -RunAsAdministrator
<#
.SYNOPSIS
    Runs two sequential workloads through the authenticated broker control pipe.

.DESCRIPTION
    The service must already be provisioned and running with controlPipeName,
    controlUserSid and a workspace that the policy can access. Commands are
    sent only through the broker endpoint; this script never starts cmd.exe
    directly.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ConfigPath,
    [Parameter(Mandatory = $true)]
    [string]$Workspace,
    [int]$TimeoutSeconds = 60,
    [ValidateSet('Sequential', 'LeaveActive')]
    [string]$Mode = 'Sequential',
    [string]$ReportPath
)

$ErrorActionPreference = 'Stop'
$config = Get-Content -LiteralPath ([IO.Path]::GetFullPath($ConfigPath)) -Raw | ConvertFrom-Json
$pipeName = [string]$config.control_pipe_name
if ([string]::IsNullOrWhiteSpace($pipeName)) { throw 'control_pipe_name is not configured.' }
$pipePrefix = '\\.\pipe\'
if (-not $pipeName.StartsWith($pipePrefix)) { throw 'control_pipe_name is not a Windows named-pipe path.' }
$pipeLeaf = $pipeName.Substring($pipePrefix.Length)
$workspacePath = [IO.Path]::GetFullPath($Workspace)
if (-not (Test-Path -LiteralPath $workspacePath -PathType Container)) { throw "Workspace does not exist: $workspacePath" }

function New-RequestId { [Guid]::NewGuid().ToString() }

function Send-Frame($stream, [uint64]$Sequence, [string]$RequestId, $Message) {
    $frame = [ordered]@{
        version = 2
        sequence = $Sequence
        request_id = $RequestId
        message = $Message
    } | ConvertTo-Json -Depth 30 -Compress
    $payload = [Text.Encoding]::UTF8.GetBytes($frame)
    $length = [BitConverter]::GetBytes([uint32]$payload.Length)
    # Server is a message-mode pipe: one Write must contain the entire frame.
    # Separate prefix/payload writes create two messages and are rejected.
    $encoded = [byte[]]::new($length.Length + $payload.Length)
    $length.CopyTo($encoded, 0)
    $payload.CopyTo($encoded, $length.Length)
    $stream.Write($encoded, 0, $encoded.Length)
    $stream.Flush()
}

function Read-Exact($stream, [int]$Count) {
    $buffer = New-Object byte[] $Count
    $offset = 0
    while ($offset -lt $Count) {
        $pending = $stream.ReadAsync($buffer, $offset, $Count - $offset)
        if (-not $pending.Wait($TimeoutSeconds * 1000)) {
            $stream.Dispose()
            throw 'control pipe frame read timed out.'
        }
        $read = $pending.Result
        if ($read -le 0) { throw 'control pipe disconnected while reading a frame.' }
        $offset += $read
    }
    return $buffer
}

function Read-Frame($stream) {
    $lengthBytes = Read-Exact $stream 4
    $length = [BitConverter]::ToUInt32($lengthBytes, 0)
    if ($length -gt 1048576) { throw 'control reply exceeds the frame limit.' }
    $payload = Read-Exact $stream ([int]$length)
    return [Text.Encoding]::UTF8.GetString($payload) | ConvertFrom-Json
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

$stream = [IO.Pipes.NamedPipeClientStream]::new('.', $pipeLeaf, [IO.Pipes.PipeDirection]::InOut, [IO.Pipes.PipeOptions]::Asynchronous)
$stream.Connect($TimeoutSeconds * 1000)
$sequence = [uint64]1
try {
    $hello = Invoke-Control $stream ([ref]$sequence) ([ordered]@{
        type = 'hello'
        payload = @{ client_nonce = (New-RequestId) }
    })
    if ([string]$hello.type -ne 'hello_accepted') { throw 'broker did not accept Hello.' }

    $policies = Invoke-Control $stream ([ref]$sequence) ([ordered]@{ type = 'list_policies' })
    if ([string]$policies.type -ne 'policies') { throw 'broker did not return policy descriptors.' }
    $descriptor = @($policies.payload | Where-Object { [string]$_.id -eq 'workspace' }) | Select-Object -First 1
    if ($null -eq $descriptor -or [string]::IsNullOrWhiteSpace([string]$descriptor.hash)) {
        throw 'authorized workspace policy was not listed for this caller.'
    }
    $sessionReply = Invoke-Control $stream ([ref]$sequence) ([ordered]@{
        type = 'create_session'
        payload = @{
            agent_id = 'powershell-control-e2e'
            policy_ref = @{ id = [string]$descriptor.id; hash = [string]$descriptor.hash }
            constraints = @{}
        }
    })
    if ([string]$sessionReply.type -ne 'session') { throw 'broker did not return a session.' }
    $sessionId = [string]$sessionReply.payload.session_id

    $cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
    $observations = [Collections.Generic.List[object]]::new()
    $texts = if ($Mode -eq 'LeaveActive') { @('active-workload') } else { @('sandbox-workload-1', 'sandbox-workload-2') }
    foreach ($text in $texts) {
        $argv = if ($Mode -eq 'LeaveActive') {
            @((Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'), '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep -Seconds 60')
        } else { @($cmd, '/d', '/s', '/c', "echo $text") }
        $spawnReply = Invoke-Control $stream ([ref]$sequence) ([ordered]@{
            type = 'spawn'
            payload = @{ session_id = $sessionId; argv = $argv; cwd = $workspacePath; env = @{}; tty = $false }
        })
        if ([string]$spawnReply.type -ne 'accepted') { throw "Spawn was not accepted for $text." }

        $sawStart = $false
        $sawExit = $false
        $workloadPid = 0
        $output = [IO.MemoryStream]::new()
        $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
        while (-not $sawExit -and [DateTime]::UtcNow -lt $deadline) {
            $eventReply = Invoke-Control $stream ([ref]$sequence) ([ordered]@{
                type = 'read_event'
                payload = @{ session_id = $sessionId }
            })
            if ([string]$eventReply.type -eq 'no_event') {
                Start-Sleep -Milliseconds 25
                continue
            }
            if ([string]$eventReply.type -ne 'event') { throw "Expected event for $text." }
            $event = $eventReply.payload
            if ([string]$event.message.type -eq 'spawn_started') {
                if ([uint32]$event.message.payload.process_id -eq 0) { throw "Invalid workload PID for ${text}." }
                $sawStart = $true
                $workloadPid = [uint32]$event.message.payload.process_id
                if ($Mode -eq 'LeaveActive') { break }
            } elseif ([string]$event.message.type -eq 'stdout') {
                $bytes = [byte[]]$event.message.payload
                $output.Write($bytes, 0, $bytes.Length)
            } elseif ([string]$event.message.type -eq 'error') {
                throw "runner error for ${text}: $($event.message.payload.stage)/$($event.message.payload.api) win32=$($event.message.payload.win32_error): $($event.message.payload.message)"
            } elseif ([string]$event.message.type -eq 'exit') {
                $sawExit = $true
                if ([int]$event.message.payload.code -ne 0) { throw "Nonzero workload exit for ${text}: $($event.message.payload.code)" }
            }
        }
        if (-not $sawStart) { throw "Did not observe SpawnStarted for $text." }
        if ($Mode -eq 'Sequential') {
            if (-not $sawExit) { throw "Timed out waiting for Exit for $text." }
            if ([Text.Encoding]::UTF8.GetString($output.ToArray()) -notlike "*${text}*") { throw "Missing expected stdout for ${text}." }
        }
        $observations.Add(@{ case = $text; workload_pid = $workloadPid; exit_observed = $sawExit; stdout_bytes = $output.Length })
        $output.Dispose()
        Write-Host "completed: $text"
    }

    if ($Mode -eq 'Sequential') {
        $release = Invoke-Control $stream ([ref]$sequence) ([ordered]@{
            type = 'release_session'
            payload = @{ session_id = $sessionId }
        })
        if ([string]$release.type -ne 'accepted') { throw 'ReleaseSession was not accepted.' }
    }
    if ($ReportPath) {
        [IO.File]::WriteAllText([IO.Path]::GetFullPath($ReportPath), (@{ status = 'passed'; mode = $Mode; session_id = $sessionId; policy_hash = $sessionReply.payload.policy_hash; observations = $observations.ToArray() } | ConvertTo-Json -Depth 15), [Text.UTF8Encoding]::new($false))
    }
    Write-Host 'Authenticated control-pipe multi-workload E2E passed.'
}
finally {
    $stream.Dispose()
}
