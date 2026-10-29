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
    [int]$TimeoutSeconds = 60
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
        version = 1
        sequence = $Sequence
        request_id = $RequestId
        message = $Message
    } | ConvertTo-Json -Depth 30 -Compress
    $payload = [Text.Encoding]::UTF8.GetBytes($frame)
    $length = [BitConverter]::GetBytes([uint32]$payload.Length)
    $stream.Write($length, 0, $length.Length)
    $stream.Write($payload, 0, $payload.Length)
    $stream.Flush()
}

function Read-Exact($stream, [int]$Count) {
    $buffer = New-Object byte[] $Count
    $offset = 0
    while ($offset -lt $Count) {
        $read = $stream.Read($buffer, $offset, $Count - $offset)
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
        throw "broker control error: $($reply.reply.payload.message)"
    }
    return $reply.reply
}

$stream = [IO.Pipes.NamedPipeClientStream]::new('.', $pipeLeaf, [IO.Pipes.PipeDirection]::InOut, [IO.Pipes.PipeOptions]::None)
$stream.Connect($TimeoutSeconds * 1000)
$sequence = [uint64]1
try {
    $hello = Invoke-Control $stream ([ref]$sequence) ([ordered]@{
        type = 'hello'
        payload = @{ client_nonce = (New-RequestId) }
    })
    if ([string]$hello.type -ne 'hello_accepted') { throw 'broker did not accept Hello.' }

    $policy = [ordered]@{
        workspace = $workspacePath
        readRoots = @($workspacePath)
        writeRoots = @($workspacePath)
        denyRead = @()
        denyWrite = @()
        network = @{ mode = 'offline'; proxyPorts = @(); allowLocalBinding = $false }
        process = @{ tty = $false; preserveDescendants = $false; maxProcesses = 8; maxOutputBytes = 1048576; timeoutMs = 60000 }
        environment = @{ allow = @() }
    }
    $sessionReply = Invoke-Control $stream ([ref]$sequence) ([ordered]@{
        type = 'create_session'
        payload = @{ agent_id = 'powershell-control-e2e'; policy = $policy }
    })
    if ([string]$sessionReply.type -ne 'session') { throw 'broker did not return a session.' }
    $sessionId = [string]$sessionReply.payload.session_id

    $cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
    foreach ($text in @('sandbox-workload-1', 'sandbox-workload-2')) {
        $spawnReply = Invoke-Control $stream ([ref]$sequence) ([ordered]@{
            type = 'spawn'
            payload = @{ session_id = $sessionId; argv = @($cmd, '/d', '/s', '/c', "echo $text"); cwd = $workspacePath; env = @{}; tty = $false }
        })
        if ([string]$spawnReply.type -ne 'accepted') { throw "Spawn was not accepted for $text." }

        $sawStart = $false
        $sawExit = $false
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
            } elseif ([string]$event.message.type -eq 'stdout') {
                $output = [Text.Encoding]::UTF8.GetString([byte[]]$event.message.payload)
                if ($output -notlike "*${text}*") { throw "Unexpected output for ${text}: $output" }
            } elseif ([string]$event.message.type -eq 'error') {
                throw "runner error for ${text}: $($event.message.payload.message)"
            } elseif ([string]$event.message.type -eq 'exit') {
                $sawExit = $true
            }
        }
        if (-not $sawStart) { throw "Did not observe SpawnStarted for $text." }
        if (-not $sawExit) { throw "Timed out waiting for Exit for $text." }
        Write-Host "completed: $text"
    }

    $release = Invoke-Control $stream ([ref]$sequence) ([ordered]@{
        type = 'release_session'
        payload = @{ session_id = $sessionId }
    })
    if ([string]$release.type -ne 'accepted') { throw 'ReleaseSession was not accepted.' }
    Write-Host 'Authenticated control-pipe multi-workload E2E passed.'
}
finally {
    $stream.Dispose()
}
