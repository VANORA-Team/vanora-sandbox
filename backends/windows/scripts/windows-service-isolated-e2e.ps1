#requires -RunAsAdministrator
<#
.SYNOPSIS
    Owns a fresh SCM deployment for timing, real provisioning and crash recovery.
.DESCRIPTION
    Never resets an existing service/account. Creates a protected ProgramData
    directory, random services and two temporary standard accounts. Credentials
    are DPAPI machine-protected, never argv/output. Failed cleanup retains the
    manifest and resources for diagnosis instead of forgetting recovery state.
#>
[CmdletBinding()]
param(
    [ValidateSet('All','Timing','Provisioned')][string]$Scope = 'All',
    [ValidateSet('app-container','snapshot-acl')][string]$ReadIsolationBackend = 'app-container',
    [ValidateSet('Offline','ProxyOnly')][string]$NetworkMode = 'Offline',
    [UInt16[]]$ProxyPort = @(),
    [string[]]$ReadRoot = @(),
    [string[]]$WriteRoot = @(),
    [switch]$FrontendFacade,
    [switch]$InteractiveTerminal,
    [switch]$SkipFrontendAdapter,
    [ValidateSet('cmd','powershell')][string]$TerminalShell = 'cmd',
    [switch]$CleanupOnly,
    [string]$ManifestPath
)
$ErrorActionPreference = 'Stop'
if ($FrontendFacade -and $Scope -ne 'Provisioned') { throw 'FrontendFacade requires Scope=Provisioned.' }
if ($FrontendFacade -and $ReadIsolationBackend -ne 'app-container') { throw 'FrontendFacade requires the app-container backend.' }
if ($InteractiveTerminal -and -not $FrontendFacade) { throw 'InteractiveTerminal requires FrontendFacade.' }
if ($NetworkMode -eq 'ProxyOnly' -and @($ProxyPort).Count -eq 0) { throw 'ProxyOnly requires at least one -ProxyPort.' }
# Windows PowerShell 5.1 does not always preload the assembly containing
# ProtectedData, while pwsh commonly does. Load the framework assembly before
# the DPAPI fixture is created so the same administrator script works in both.
try { Add-Type -AssemblyName System.Security.Cryptography.ProtectedData -ErrorAction Stop }
catch { Add-Type -AssemblyName System.Security -ErrorAction Stop }
function Convert-BytesToHex([byte[]]$Bytes) {
    # Windows PowerShell 5.1 has no [Convert]::ToHexString; keep the
    # administrator validation script compatible with both 5.1 and pwsh.
    return ([BitConverter]::ToString($Bytes) -replace '-', '').ToLowerInvariant()
}
function Read-Json([string]$Path) {
    return ([IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8) | ConvertFrom-Json)
}
function Resolve-TestRoot([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { throw 'test policy root is empty.' }
    $full=[IO.Path]::GetFullPath($Path)
    if (-not [IO.Path]::IsPathFullyQualified($full) -or -not (Test-Path -LiteralPath $full -PathType Container)) { throw "test policy root must be an existing directory: $Path" }
    $item=Get-Item -LiteralPath $full -Force
    if ($item.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) { throw "test policy root cannot be a reparse point: $full" }
    return $full
}
$taskProjectRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
$taskReportPath = if ($ManifestPath) {[IO.Path]::GetFullPath($ManifestPath)} else {Join-Path $taskProjectRoot 'target/windows-service-isolated-e2e.json'}
if ($ManifestPath -and -not $CleanupOnly) {throw 'ManifestPath is only supported for owned cleanup.'}

Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
public static class SandboxScmNative {
    [StructLayout(LayoutKind.Sequential)] public class State {
        public uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode, CheckPoint, WaitHint, ProcessId, ServiceFlags;
        public bool DeletionPending;
    }
    [StructLayout(LayoutKind.Sequential)] struct NativeState {
        public uint type,state,controls,exit,specific,checkpoint,hint,pid,flags;
    }
    [StructLayout(LayoutKind.Sequential)] struct FailureActions {
        public uint reset; public IntPtr reboot,command; public uint count; public IntPtr actions;
    }
    [StructLayout(LayoutKind.Sequential)] struct Action {public int type;public uint delay;}
    [StructLayout(LayoutKind.Sequential)] struct ObjectAttributes {
        public uint length;public IntPtr root,name;public uint attributes;public IntPtr sd,qos;
    }
    [StructLayout(LayoutKind.Sequential)] struct LsaString {public ushort length,max;public IntPtr buffer;}
    [StructLayout(LayoutKind.Sequential)] struct Blob {public uint size;public IntPtr data;}
    [StructLayout(LayoutKind.Sequential)] struct Display {public IntPtr name,description;}
    [StructLayout(LayoutKind.Sequential)] struct Provider {public Guid key;public Display display;public uint flags;public Blob data;public IntPtr service;}
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenSCManager(string machine,string database,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenService(IntPtr manager,string name,uint access);
    [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool QueryServiceStatusEx(IntPtr service,int level,out NativeState state,int size,out int needed);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool QueryServiceConfig2(IntPtr service,uint level,IntPtr buffer,uint size,out uint needed);
    [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(IntPtr name,ref ObjectAttributes attributes,uint access,out IntPtr policy);
    [DllImport("advapi32.dll")] static extern uint LsaAddAccountRights(IntPtr policy,byte[] sid,ref LsaString rights,uint count);
    [DllImport("advapi32.dll")] static extern uint LsaRemoveAccountRights(IntPtr policy,byte[] sid,bool all,ref LsaString rights,uint count);
    [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr policy);
    [DllImport("advapi32.dll")] static extern uint LsaNtStatusToWinError(uint status);
    [DllImport("fwpuclnt.dll",CharSet=CharSet.Unicode)] static extern uint FwpmEngineOpen0(string server,uint auth,IntPtr identity,IntPtr session,out IntPtr engine);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmProviderGetByKey0(IntPtr engine,ref Guid key,out IntPtr provider);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmProviderDeleteByKey0(IntPtr engine,ref Guid key);
    [DllImport("fwpuclnt.dll")] static extern void FwpmFreeMemory0(ref IntPtr pointer);
    [DllImport("userenv.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool DeleteProfile(string sid,string path,string computer);
    public static void DeleteOwnedUserProfile(string sid) {
        if(!DeleteProfile(sid,null,null) && Marshal.GetLastWin32Error()!=2)throw new Win32Exception(Marshal.GetLastWin32Error());
    }
    static void Check(bool ok) {if(!ok)throw new Win32Exception(Marshal.GetLastWin32Error());}
    static IntPtr Service(string name,uint rights) {
        IntPtr manager=OpenSCManager(null,null,1);if(manager==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());
        try{return OpenService(manager,name,rights);}finally{CloseServiceHandle(manager);}
    }
    public static State Status(string name) {
        IntPtr service=Service(name,4); if(service==IntPtr.Zero) {
            int error=Marshal.GetLastWin32Error();if(error==1060)return null;if(error==1072)return new State {DeletionPending=true};throw new Win32Exception(error);
        }
        try {NativeState value;int needed;Check(QueryServiceStatusEx(service,0,out value,Marshal.SizeOf(typeof(NativeState)),out needed));
            return new State {ServiceType=value.type,CurrentState=value.state,ControlsAccepted=value.controls,Win32ExitCode=value.exit,
                ServiceSpecificExitCode=value.specific,CheckPoint=value.checkpoint,WaitHint=value.hint,ProcessId=value.pid,ServiceFlags=value.flags};
        } finally {CloseServiceHandle(service);}
    }
    static IntPtr Config(IntPtr service,uint level) {
        uint needed;QueryServiceConfig2(service,level,IntPtr.Zero,0,out needed);
        if(needed==0)throw new Win32Exception(Marshal.GetLastWin32Error());
        IntPtr memory=Marshal.AllocHGlobal((int)needed);
        try{Check(QueryServiceConfig2(service,level,memory,needed,out needed));return memory;}catch{Marshal.FreeHGlobal(memory);throw;}
    }
    public static string Recovery(string name) {
        IntPtr service=Service(name,1);if(service==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            IntPtr memory=Config(service,2);string result;
            try {FailureActions data=(FailureActions)Marshal.PtrToStructure(memory,typeof(FailureActions));
                if(data.count!=3||data.reboot!=IntPtr.Zero||data.command!=IntPtr.Zero)throw new Exception("unexpected recovery action configuration");
                Action a=(Action)Marshal.PtrToStructure(data.actions,typeof(Action));
                Action b=(Action)Marshal.PtrToStructure(IntPtr.Add(data.actions,Marshal.SizeOf(typeof(Action))),typeof(Action));
                Action c=(Action)Marshal.PtrToStructure(IntPtr.Add(data.actions,2*Marshal.SizeOf(typeof(Action))),typeof(Action));
                result=data.reset+":"+a.type+":"+a.delay+":"+b.type+":"+b.delay+":"+c.type;
            }finally{Marshal.FreeHGlobal(memory);}
            memory=Config(service,4);try{return result+":"+Marshal.ReadInt32(memory);}finally{Marshal.FreeHGlobal(memory);}
        }finally{CloseServiceHandle(service);}
    }
    public static void BatchRight(string sid,bool add) {
        var securityId=new System.Security.Principal.SecurityIdentifier(sid);byte[] bytes=new byte[securityId.BinaryLength];securityId.GetBinaryForm(bytes,0);
        var attributes=new ObjectAttributes {length=(uint)Marshal.SizeOf(typeof(ObjectAttributes))};IntPtr policy;
        uint status=LsaOpenPolicy(IntPtr.Zero,ref attributes,0x810,out policy);if(status!=0)throw new Win32Exception((int)LsaNtStatusToWinError(status));
        IntPtr text=Marshal.StringToHGlobalUni("SeBatchLogonRight");
        try {var right=new LsaString {buffer=text,length=34,max=36};
            status=add?LsaAddAccountRights(policy,bytes,ref right,1):LsaRemoveAccountRights(policy,bytes,false,ref right,1);
            if(status!=0 && !( !add && status==0xc0000034))throw new Win32Exception((int)LsaNtStatusToWinError(status));
        }finally{Marshal.FreeHGlobal(text);LsaClose(policy);}
    }
    public static void DeleteEmptyNetworkNamespace(string group) {
        const string prefix="AgentSandbox-scm-e2e-";if(!group.StartsWith(prefix))throw new Exception("unowned test namespace");
        Guid.ParseExact(group.Substring(prefix.Length),"N");
        byte[] digest;using(var hash=SHA256.Create())digest=hash.ComputeHash(Encoding.UTF8.GetBytes("WindowsAgentSandbox/WFP/v1/"+group));
        Guid key=Guid.ParseExact(BitConverter.ToString(digest,0,16).Replace("-",""),"N");IntPtr engine;
        uint code=FwpmEngineOpen0(null,10,IntPtr.Zero,IntPtr.Zero,out engine);if(code!=0)throw new Win32Exception((int)code);
        try {IntPtr raw;code=FwpmProviderGetByKey0(engine,ref key,out raw);if(code==0x80320005)return;if(code!=0)throw new Win32Exception((int)code);
            try {Provider value=(Provider)Marshal.PtrToStructure(raw,typeof(Provider));if(Marshal.PtrToStringUni(value.display.name)!="WindowsAgentSandbox-WFP:"+group)throw new Exception("foreign provider");}
            finally{FwpmFreeMemory0(ref raw);}
            code=FwpmProviderDeleteByKey0(engine,ref key);if(code!=0)throw new Win32Exception((int)code);
        }finally{FwpmEngineClose0(engine);}
    }
}
'@

function Write-Json([string]$Path,$Value) { [IO.File]::WriteAllText($Path,($Value | ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false)) }
function Invoke-Binary([string]$Binary,[string[]]$Arguments) {
    & $Binary @Arguments
    if ($LASTEXITCODE -ne 0) { throw "native executable failed (exit $LASTEXITCODE)." }
}
function Wait-State([string]$Name,[uint32]$Desired,[int]$Seconds=90) {
    $deadline=[DateTime]::UtcNow.AddSeconds($Seconds)
    do {
        $status=[SandboxScmNative]::Status($Name)
        if ($Desired -eq 0 -and $null -eq $status) { return }
        if ($null -ne $status -and $status.CurrentState -eq $Desired) { return $status }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "SCM state timeout: $Name desired=$Desired"
}
function Wait-Ready([string]$Name,[string]$Path,[string]$PreviousInstance='') {
    $deadline=[DateTime]::UtcNow.AddSeconds(90)
    do {
        if (Test-Path -LiteralPath $Path) {
            $state=Read-Json $Path
            if ([string]$state.instance_id -ne $PreviousInstance) {
                if ($state.lifecycle -eq 'degraded') { throw "startup degraded: $($state.error_stage)/$($state.error_api) win32=$($state.error_win32_error)" }
                $scm=[SandboxScmNative]::Status($Name)
                if ($state.lifecycle -eq 'ready' -and $null -ne $scm -and $scm.CurrentState -eq 4) { return $state }
            }
        }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "fresh Ready timeout: $Name"
}
function New-TestAccount([string]$Name,[bool]$ProtectCredential) {
    if (Get-LocalUser -Name $Name -ErrorAction SilentlyContinue) { throw 'refusing existing account' }
    $secret=[Security.SecureString]::new()
    $random=[byte[]]::new(36);$password=[byte[]]::new(40)
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($random)
        [Text.Encoding]::ASCII.GetBytes('Aa9!').CopyTo($password,0)
        for ($i=0;$i -lt $random.Length;$i++) { $password[$i+4]=65+($random[$i] % 26) }
        foreach ($byte in $password) { $secret.AppendChar([char]$byte) }
        $secret.MakeReadOnly()
        $user=New-LocalUser -Name $Name -Password $secret -Description $taskOwner
        $record=[pscustomobject]@{name=$Name;sid=$user.SID.Value;owner=$taskOwner}
        $taskAccounts.Add($record)
        [SandboxScmNative]::BatchRight($record.sid,$true)
        if ($ProtectCredential) {
            [IO.File]::WriteAllBytes($taskPasswordPath,[Security.Cryptography.ProtectedData]::Protect($password,$null,[Security.Cryptography.DataProtectionScope]::LocalMachine))
        }
        return $record
    } finally { [Array]::Clear($password,0,$password.Length);[Array]::Clear($random,0,$random.Length);$secret.Dispose();$rng.Dispose() }
}
function Remove-TemporaryProfile($Owned) {
    # A crash can leave a hive loaded even after all account processes exit.
    # Preserve the failed manifest; do not force unload or remove profile files.
    [SandboxScmNative]::DeleteOwnedUserProfile($Owned.sid)
}
if ($CleanupOnly) {
    $saved=Read-Json $taskReportPath
    try {
    $id=[guid]::ParseExact($saved.id,'N').ToString('N')
    $expected=Join-Path ([IO.Path]::GetFullPath($env:ProgramData)) "sandbox-service-e2e-$id"
    if ([IO.Path]::GetFullPath($saved.root) -ne $expected -or $saved.owner -ne "AS-SCM-$id") { throw 'invalid cleanup manifest scope' }
    # Derive both names independently; an omitted/tampered manifest list must
    # never permit deleting a still-installed SYSTEM service's image path.
    foreach ($name in @("AgentSandboxTiming-$id","AgentSandboxProvisioned-$id")) {
        if ($null -ne [SandboxScmNative]::Status($name)) {throw 'owned service still exists'}
    }
    foreach ($service in $saved.services) {
        if ($service.name -notin @("AgentSandboxTiming-$id","AgentSandboxProvisioned-$id") -or $null -ne [SandboxScmNative]::Status($service.name)) { throw 'cleanup requires absent owned services' }
    }
    $recovery=Join-Path $expected 'state/recovery.json'
    if ((Test-Path -LiteralPath $recovery) -and @((Read-Json $recovery).leases).Count -ne 0) { throw 'live recovery records require broker reconciliation' }
    [SandboxScmNative]::DeleteEmptyNetworkNamespace("AgentSandbox-scm-e2e-$id")
    $hash=[Security.Cryptography.SHA256]::Create()
    try {$workspaceDigest=$hash.ComputeHash([Text.Encoding]::UTF8.GetBytes("workspace$([char]0)$((Join-Path $expected 'workspace').ToUpperInvariant())"))}finally{$hash.Dispose()}
    $workspaceName='AgentSandbox-workspace-'+(Convert-BytesToHex $workspaceDigest)
    $workspaceGroup=Get-LocalGroup -Name $workspaceName -ErrorAction SilentlyContinue
    if ($workspaceGroup) {
        if ($workspaceGroup.Description -ne 'windows-agent-sandbox capability') {throw 'workspace group ownership mismatch'}
        Remove-LocalGroup -SID $workspaceGroup.SID
    }
    foreach ($owned in ($saved.accounts | Sort-Object name -Descending)) {
        if ($owned.name -notin @(('ASOff'+$id.Substring(0,14)),('ASOn'+$id.Substring(0,14))) -or $owned.owner -ne $saved.owner) { throw 'invalid account cleanup manifest' }
        $user=Get-LocalUser -Name $owned.name -ErrorAction SilentlyContinue
        if ($user) {
            if ($user.SID.Value -ne $owned.sid -or $user.Description -ne $owned.owner) { throw 'account cleanup ownership mismatch' }
            Remove-TemporaryProfile $owned
            [SandboxScmNative]::BatchRight($owned.sid,$false)
            Remove-LocalUser -SID $user.SID
        }
    }
    if (Test-Path -LiteralPath $expected) {
        if ((Get-Item -LiteralPath $expected).Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) { throw 'cleanup root is a reparse point' }
        Remove-Item -LiteralPath $expected -Recurse -Force
    }
    $saved.cleanup_ok=$true;$saved.cleanup_errors=@()
    if ($null -eq $saved.failure) {$saved.status='passed'}
    $saved | Add-Member -NotePropertyName cleanup_completed_utc -NotePropertyValue ([DateTime]::UtcNow.ToString('o')) -Force
    Write-Json $taskReportPath $saved
    return
    } catch {
        $saved.status='failed';$saved.cleanup_ok=$false;$saved.cleanup_errors=@($_.Exception.Message)
        $saved | Add-Member -NotePropertyName cleanup_native_error -NotePropertyValue $_.Exception.InnerException.NativeErrorCode -Force
        $saved | Add-Member -NotePropertyName cleanup_retried_utc -NotePropertyValue ([DateTime]::UtcNow.ToString('o')) -Force
        Write-Json $taskReportPath $saved
        throw
    }
}

# Retain an earlier failed deployment manifest before starting a fresh run.
# Its protected fixture and account must remain discoverable across retries.
if (Test-Path -LiteralPath $taskReportPath) {
    $prior=Read-Json $taskReportPath
    if ($prior.cleanup_ok -eq $false) {
        $priorId=[guid]::ParseExact($prior.id,'N').ToString('N')
        $retained=Join-Path $taskProjectRoot 'target/windows-service-retained'
        New-Item -ItemType Directory -Path $retained -Force | Out-Null
        Copy-Item -LiteralPath $taskReportPath -Destination (Join-Path $retained "$priorId.json")
    }
}

$taskId=[guid]::NewGuid().ToString('N')
$taskOwner="AS-SCM-$taskId"
$taskEvidenceRoot=Join-Path $taskProjectRoot "target/windows-service-evidence/$taskId"
$null=New-Item -ItemType Directory -Path $taskEvidenceRoot -Force
$taskRoot=Join-Path $env:ProgramData "sandbox-service-e2e-$taskId"
$taskServices=[Collections.Generic.List[object]]::new()
$taskAccounts=[Collections.Generic.List[object]]::new()
$taskCases=[Collections.Generic.List[object]]::new()
$taskCleanupErrors=[Collections.Generic.List[string]]::new()
$taskFailure=$null
$taskNetworkGroup="AgentSandbox-scm-e2e-$taskId"
$taskWorkspace=Join-Path $taskRoot 'workspace'
$taskCanonicalWorkspace=$taskWorkspace.ToUpperInvariant()
$taskHash=[Security.Cryptography.SHA256]::Create()
try { $taskWorkspaceDigest=$taskHash.ComputeHash([Text.Encoding]::UTF8.GetBytes("workspace$([char]0)$taskCanonicalWorkspace")) }
finally { $taskHash.Dispose() }
$taskWorkspaceGroup='AgentSandbox-workspace-'+(Convert-BytesToHex $taskWorkspaceDigest)
if (Get-LocalGroup -Name $taskWorkspaceGroup -ErrorAction SilentlyContinue) { throw 'workspace capability group already exists' }
New-Item -ItemType Directory -Path $taskRoot | Out-Null
$taskAcl=[Security.AccessControl.DirectorySecurity]::new()
$taskAcl.SetAccessRuleProtection($true,$false)
$taskAdministrators=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$taskAcl.SetOwner($taskAdministrators)
foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
    $taskAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
}
Set-Acl -LiteralPath $taskRoot -AclObject $taskAcl
Write-Json $taskReportPath @{status='starting';scope=$Scope;root=$taskRoot;owner=$taskOwner;id=$taskId}
try {
    $taskBin=Join-Path $taskRoot 'bin'
    $taskState=Join-Path $taskRoot 'state'
    foreach ($path in @($taskBin,$taskState,$taskWorkspace,(Join-Path $taskRoot 'sandbox-temp'))) { New-Item -ItemType Directory -Path $path | Out-Null }
    $taskToolRoot=Join-Path $taskRoot 'tooling'
    $taskPythonRoot=Join-Path $taskToolRoot 'python'
    $taskNodeRoot=Join-Path $taskToolRoot 'node'
    $taskReadRoots=[Collections.Generic.List[string]]::new()
    $taskReadRoots.Add($taskWorkspace)
    foreach ($root in $ReadRoot) { $taskReadRoots.Add((Resolve-TestRoot $root)) }
    $taskWriteRoots=[Collections.Generic.List[string]]::new()
    $taskWriteRoots.Add($taskWorkspace)
    foreach ($root in $WriteRoot) { $taskWriteRoots.Add((Resolve-TestRoot $root)) }
    $pythonHost=Get-Command python.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $pythonHost -and (Test-Path -LiteralPath $pythonHost.Source -PathType Leaf)) {
        New-Item -ItemType Directory -Path $taskPythonRoot -Force | Out-Null
        Get-ChildItem -LiteralPath (Split-Path $pythonHost.Source -Parent) -Force |
            Copy-Item -Destination $taskPythonRoot -Recurse -Force
        $taskReadRoots.Add($taskPythonRoot)
    }
    $nodeHost=Get-Command node.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $nodeHost -and (Test-Path -LiteralPath $nodeHost.Source -PathType Leaf)) {
        New-Item -ItemType Directory -Path $taskNodeRoot -Force | Out-Null
        $nodeRoot=Split-Path $nodeHost.Source -Parent
        Get-ChildItem -LiteralPath $nodeRoot -Force | Copy-Item -Destination $taskNodeRoot -Recurse -Force
        $taskReadRoots.Add($taskNodeRoot)
    }
    $taskBroker=Join-Path $taskBin 'sandbox-broker.exe'
    $taskRunner=Join-Path $taskBin 'sandbox-runner.exe'
    $taskFacade=Join-Path $taskBin 'sandbox-frontend-server.exe'
    $taskTerminal=Join-Path $taskBin 'sandbox-terminal.exe'
    Copy-Item -LiteralPath (Join-Path $taskProjectRoot 'target/debug/sandbox-broker.exe') -Destination $taskBroker
    Copy-Item -LiteralPath (Join-Path $taskProjectRoot 'target/debug/sandbox-runner.exe') -Destination $taskRunner
    if ($FrontendFacade) {
        Copy-Item -LiteralPath (Join-Path $taskProjectRoot 'target/debug/sandbox-frontend-server.exe') -Destination $taskFacade
        if ($InteractiveTerminal) {
            Copy-Item -LiteralPath (Join-Path $taskProjectRoot 'target/debug/sandbox-terminal.exe') -Destination $taskTerminal
        }
    }
    if ($Scope -ne 'Provisioned') {
        $taskFixture=Join-Path $taskBin 'scm-lifecycle-fixture.exe'
        Copy-Item -LiteralPath (Join-Path $taskProjectRoot 'target/debug/examples/scm-lifecycle-fixture.exe') -Destination $taskFixture
        $taskSlowName="AgentSandboxTiming-$taskId"
        $taskSlowConfig=Join-Path $taskState 'timing.json'
        $taskSlowState=Join-Path $taskState 'timing-state.json'
        $taskSlowCleanup=Join-Path $taskState 'timing-cleanup.txt'
        Write-Json $taskSlowConfig @{state_path=$taskSlowState;cleanup_marker=$taskSlowCleanup;start_delay_ms=35000;stop_delay_ms=2500;fail_start=$false}
        if ($null -ne [SandboxScmNative]::Status($taskSlowName)) { throw 'timing service exists' }
        $taskServices.Add(@{name=$taskSlowName;binary=$taskFixture})
        Invoke-Binary $taskFixture @('--install-service','--service-name',$taskSlowName,'--config',$taskSlowConfig)
        if ([SandboxScmNative]::Recovery($taskSlowName) -ne '86400:1:5000:1:30000:0:0') { throw 'recovery policy readback mismatch' }
        & sc.exe start $taskSlowName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'timing service start failed' }
        $startCheckpoints=[Collections.Generic.HashSet[uint32]]::new()
        $deadline=[DateTime]::UtcNow.AddSeconds(60)
        do {
            $status=[SandboxScmNative]::Status($taskSlowName)
            if ($status.CurrentState -eq 2) { [void]$startCheckpoints.Add($status.CheckPoint) }
            if ($status.CurrentState -eq 4) { break }
            if ($status.CurrentState -eq 1) { throw "timing service stopped: $($status.Win32ExitCode)" }
            Start-Sleep -Milliseconds 200
        } while ([DateTime]::UtcNow -lt $deadline)
        if ($status.CurrentState -ne 4 -or $startCheckpoints.Count -lt 3) { throw 'long-start checkpoints not observed' }
        & sc.exe stop $taskSlowName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'timing service stop failed' }
        $stopCheckpoints=[Collections.Generic.HashSet[uint32]]::new()
        $deadline=[DateTime]::UtcNow.AddSeconds(20)
        do {
            $status=[SandboxScmNative]::Status($taskSlowName)
            if ($status.CurrentState -eq 3) { [void]$stopCheckpoints.Add($status.CheckPoint) }
            if ($status.CurrentState -eq 1) { break }
            Start-Sleep -Milliseconds 100
        } while ([DateTime]::UtcNow -lt $deadline)
        if ($status.CurrentState -ne 1 -or $stopCheckpoints.Count -lt 2 -or -not (Test-Path -LiteralPath $taskSlowCleanup)) { throw 'stop checkpoint/cleanup failure' }
        if ((Read-Json $taskSlowState).lifecycle -ne 'stopped') { throw 'missing stopped marker' }
        $taskCases.Add(@{case='long-start-and-stop';status='passed';start_checkpoints=@($startCheckpoints);stop_checkpoints=@($stopCheckpoints)})
    }
    if ($Scope -ne 'Timing') {
        $taskPasswordPath=Join-Path $taskState 'account.dpapi'
        $taskOffline=New-TestAccount ('ASOff'+$taskId.Substring(0,14)) $true
        $taskOnline=New-TestAccount ('ASOn'+$taskId.Substring(0,14)) $false
        $taskName="AgentSandboxProvisioned-$taskId"
        $taskConfigPath=Join-Path $taskState 'provisioning.json'
        $taskMarkerPath=Join-Path $taskState 'setup.json'
        $taskServiceState=Join-Path $taskState 'service-state.json'
        $taskRecoveryPath=Join-Path $taskState 'recovery.json'
        $taskCapabilityPath=Join-Path $taskState 'capabilities.json'
        $taskPolicyCatalogPath=Join-Path $taskState 'policies.json'
        $taskControllerSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $taskSetup=[ordered]@{schemaVersion=1;runtimeVersion='0.1.0';offlineAccount=$taskOffline.name;onlineAccount=$taskOnline.name;firewallRuleVersion='wfp-2';proxyPorts=@($ProxyPort);allowLocalBinding=$false;installedRunnerHash=('0'*64)}
        Write-Json $taskMarkerPath $taskSetup
        $taskPolicy=[ordered]@{
            workspace=$taskWorkspace
            readRoots=$taskReadRoots.ToArray()
             writeRoots=$taskWriteRoots.ToArray()
            denyRead=@()
            denyWrite=@()
             network=@{mode=($NetworkMode.ToLowerInvariant());proxyPorts=@($ProxyPort);allowLocalBinding=$false}
            process=@{tty=$true;preserveDescendants=$false;maxProcesses=8;maxOutputBytes=1048576;timeoutMs=60000}
             environment=@{allow=@('PATH','PATHEXT','SystemRoot','TEMP','TMP','COMSPEC')}
        }
        Write-Json $taskPolicyCatalogPath @{schema_version=1;policies=@(@{id='workspace';allowed_user_sids=@($taskControllerSid);policy=$taskPolicy})}
        Write-Json $taskConfigPath @{schema_version=2;runtime_version='0.1.0';marker_path=$taskMarkerPath;runner_path=$taskRunner;protected_password_path=$taskPasswordPath;account_name=$taskOffline.name;account_domain='.';temp_root=(Join-Path $taskRoot 'sandbox-temp');recovery_registry=$taskRecoveryPath;capability_registry=$taskCapabilityPath;service_state=$taskServiceState;firewall_group=$taskNetworkGroup;policy_catalog_path=$taskPolicyCatalogPath;control_pipe_name="\\.\pipe\agent-sandbox-scm-e2e-$taskId";control_user_sid=$taskControllerSid;control_min_integrity_level=8192;read_isolation_backend=$ReadIsolationBackend;read_isolation_interval_ms=100}
        if ($null -ne [SandboxScmNative]::Status($taskName)) { throw 'provisioned service already exists' }
        $taskServices.Add(@{name=$taskName;binary=$taskBroker})
        Invoke-Binary $taskBroker @('--install-service','--service-name',$taskName,'--config',$taskConfigPath)
        if ([SandboxScmNative]::Recovery($taskName) -ne '86400:1:5000:1:30000:0:0') { throw 'broker recovery policy readback mismatch' }
        & sc.exe start $taskName | Out-Null
        $failed=Wait-State $taskName 1
        $failedMarker=Read-Json $taskServiceState
        if ($failed.Win32ExitCode -eq 0 -or $failedMarker.lifecycle -ne 'degraded') { throw 'bad runner hash did not fail closed' }
        Start-Sleep -Seconds 6
        if (([SandboxScmNative]::Status($taskName)).CurrentState -ne 1) { throw 'configuration failure restarted unexpectedly' }
        $taskCases.Add(@{case='startup-failure-marker-no-restart';status='passed';api=$failedMarker.error_api;exit_code=$failed.Win32ExitCode})
        $taskSetup.installedRunnerHash=(Get-FileHash -LiteralPath $taskRunner -Algorithm SHA256).Hash.ToLowerInvariant()
        Write-Json $taskMarkerPath $taskSetup
        & sc.exe start $taskName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'provisioned service start failed' }
        $ready=Wait-Ready $taskName $taskServiceState $failedMarker.instance_id
        $auditJson=& $taskBroker '--audit-recovery' '--config' $taskConfigPath
        if ($LASTEXITCODE -ne 0) { throw 'recovery audit command failed' }
        $auditText=$auditJson -join [Environment]::NewLine
        if ($auditText -match 'temp_path|shared_acl_paths|password|command_line|protected_password') {
            throw 'recovery audit exposed a sensitive field'
        }
        $audit=$auditText | ConvertFrom-Json
        if ([int]$audit.lease_count -ne 0 -or [int]$audit.pending_acl_count -ne 0 -or [int]$audit.shared_grant_count -ne 0) {
            throw 'fresh Ready recovery audit was not empty'
        }
        $taskCases.Add(@{case='read-only-recovery-audit';status='passed';summary=$audit})
        if ($ReadIsolationBackend -eq 'app-container' -and -not $SkipFrontendAdapter) {
            $savedFrontendPipe=$env:SANDBOX_FRONTEND_CONTROL_PIPE
            $savedFrontendWorkspace=$env:SANDBOX_FRONTEND_WORKSPACE
            try {
                $env:SANDBOX_FRONTEND_CONTROL_PIPE="\\.\pipe\agent-sandbox-scm-e2e-$taskId"
                $env:SANDBOX_FRONTEND_WORKSPACE=$taskWorkspace
                $adapterLogPath=Join-Path $taskEvidenceRoot 'frontend-adapter-test.log'
                $adapterCommand="cargo test --locked --package windows-agent-sandbox --test windows_frontend_adapter -- --ignored --nocapture > `"$adapterLogPath`" 2>&1"
                & cmd.exe /d /c $adapterCommand
                $adapterExit = $LASTEXITCODE
                if ($adapterExit -ne 0) { throw "frontend adapter authenticated service E2E failed (exit $adapterExit)" }
            } finally {
                $env:SANDBOX_FRONTEND_CONTROL_PIPE=$savedFrontendPipe
                $env:SANDBOX_FRONTEND_WORKSPACE=$savedFrontendWorkspace
            }
            $taskCases.Add(@{case='frontend-adapter-control-pipe';status='passed';backend='windows';transport='authenticated-control-pipe'})
        } elseif ($SkipFrontendAdapter) {
            $taskCases.Add(@{case='frontend-adapter-control-pipe';status='skipped';reason='explicitly skipped for focused capability matrix'})
        } else {
            $taskCases.Add(@{case='frontend-adapter-control-pipe';status='skipped';reason='snapshot-acl restricted-token service adapter requires separate GUI/process compatibility gate'})
        }
        $postureJson=& $taskBroker '--print-security-posture' '--config' $taskConfigPath
        if ($LASTEXITCODE -ne 0) { throw 'security posture command failed' }
        $postureText=$postureJson -join [Environment]::NewLine
        if ($postureText -match 'marker_path|runner_path|account_name|user_sid|password|policy_catalog_path') {
            throw 'security posture exposed a sensitive field'
        }
        $posture=$postureText | ConvertFrom-Json
        if ([string]$posture.enforcement -ne 'partial' -or [string]$posture.read_isolation_backend -ne $ReadIsolationBackend -or [int]$posture.compatibility_case_count -lt 7) {
            throw 'security posture summary was incomplete'
        }
        $taskCases.Add(@{case='redacted-security-posture';status='passed';summary=$posture})
        $sequenceReport=Join-Path $taskState 'sequential-result.json'
        & (Join-Path $PSScriptRoot 'windows-control-e2e.ps1') -ConfigPath $taskConfigPath -Workspace $taskWorkspace -ReportPath $sequenceReport
        $taskCases.Add(@{case='provisioned-multi-workload';status='passed';result=(Read-Json $sequenceReport)})
        if ($FrontendFacade) {
            $facadeTokenBytes=[byte[]]::new(32)
            $facadeRng=[Security.Cryptography.RandomNumberGenerator]::Create()
            try { $facadeRng.GetBytes($facadeTokenBytes); $facadeToken=Convert-BytesToHex $facadeTokenBytes }
            finally { [Array]::Clear($facadeTokenBytes,0,$facadeTokenBytes.Length); $facadeRng.Dispose() }
            $facadeHttpPort=Get-Random -Minimum 20000 -Maximum 40000
            $facadeGrpcPort=$facadeHttpPort+1
            $facadeLogPath=Join-Path $taskEvidenceRoot 'frontend-facade-e2e.log'
            $savedFacadeEnvironment=@{
                SANDBOX_FRONTEND_CONTROL_PIPE=$env:SANDBOX_FRONTEND_CONTROL_PIPE
                SANDBOX_FRONTEND_WORKSPACE=$env:SANDBOX_FRONTEND_WORKSPACE
                SANDBOX_FRONTEND_BEARER_TOKEN=$env:SANDBOX_FRONTEND_BEARER_TOKEN
                SANDBOX_FRONTEND_POLICY_ID=$env:SANDBOX_FRONTEND_POLICY_ID
                SANDBOX_FRONTEND_POLICY_HASH=$env:SANDBOX_FRONTEND_POLICY_HASH
                SANDBOX_FACADE_SERVER_EXE=$env:SANDBOX_FACADE_SERVER_EXE
                SANDBOX_FACADE_HTTP_ADDR=$env:SANDBOX_FACADE_HTTP_ADDR
                SANDBOX_FACADE_GRPC_ADDR=$env:SANDBOX_FACADE_GRPC_ADDR
                AGENT_SANDBOX_BEARER_TOKEN=$env:AGENT_SANDBOX_BEARER_TOKEN
                AGENT_SANDBOX_POLICY_ID=$env:AGENT_SANDBOX_POLICY_ID
                AGENT_SANDBOX_POLICY_HASH=$env:AGENT_SANDBOX_POLICY_HASH
                AGENT_SANDBOX_WEBSOCKET_URL=$env:AGENT_SANDBOX_WEBSOCKET_URL
                AGENT_SANDBOX_TERMINAL_PATH=$env:AGENT_SANDBOX_TERMINAL_PATH
            }
            try {
                $env:SANDBOX_FRONTEND_CONTROL_PIPE="\\.\pipe\agent-sandbox-scm-e2e-$taskId"
                $env:SANDBOX_FRONTEND_WORKSPACE=$taskWorkspace
                $env:SANDBOX_FRONTEND_BEARER_TOKEN=$facadeToken
                $env:SANDBOX_FRONTEND_POLICY_ID='workspace'
                $env:SANDBOX_FRONTEND_POLICY_HASH=[string](Read-Json $sequenceReport).policy_hash
                $env:SANDBOX_FACADE_SERVER_EXE=$taskFacade
                $env:SANDBOX_FACADE_HTTP_ADDR="127.0.0.1:$facadeHttpPort"
                $env:SANDBOX_FACADE_GRPC_ADDR="127.0.0.1:$facadeGrpcPort"
                $facadeCommand="cargo test --locked --package agent-sandbox --test windows_frontend_facade -- --ignored --nocapture > `"$facadeLogPath`" 2>&1"
                & cmd.exe /d /c $facadeCommand
                $facadeExit=$LASTEXITCODE
                if ($facadeExit -ne 0) { throw "HTTP/gRPC/WebSocket facade E2E failed (exit $facadeExit)" }
            } finally {
                foreach ($name in $savedFacadeEnvironment.Keys) {
                    if ($null -eq $savedFacadeEnvironment[$name]) { Remove-Item -Path "Env:$name" -ErrorAction SilentlyContinue }
                    else { Set-Item -Path "Env:$name" -Value $savedFacadeEnvironment[$name] }
                }
            }
            $taskCases.Add(@{case='external-http-grpc-websocket-facade';status='passed';transports=@('http','grpc','websocket');evidence='frontend-facade-e2e.log'})
            if ($InteractiveTerminal) {
                $interactiveFacade=$null
                try {
                    $env:SANDBOX_FRONTEND_CONTROL_PIPE="\\.\pipe\agent-sandbox-scm-e2e-$taskId"
                    $env:SANDBOX_FRONTEND_WORKSPACE=$taskWorkspace
                    $env:SANDBOX_FRONTEND_BEARER_TOKEN=$facadeToken
                    $env:AGENT_SANDBOX_BEARER_TOKEN=$facadeToken
                    $env:AGENT_SANDBOX_POLICY_ID='workspace'
                    $env:AGENT_SANDBOX_POLICY_HASH=[string](Read-Json $sequenceReport).policy_hash
                    $env:AGENT_SANDBOX_WEBSOCKET_URL="ws://127.0.0.1:$facadeHttpPort/v1/stream"
                    $env:AGENT_SANDBOX_TERMINAL_PATH=(@($taskNodeRoot,$taskPythonRoot,(Join-Path $env:SystemRoot 'System32')) | Where-Object { Test-Path -LiteralPath $_ -PathType Container }) -join ';'
                    $env:SANDBOX_FRONTEND_POLICY_ID='workspace'
                    $env:SANDBOX_FRONTEND_POLICY_HASH=[string](Read-Json $sequenceReport).policy_hash
                    $env:SANDBOX_FACADE_SERVER_EXE=$taskFacade
                    $env:SANDBOX_FACADE_HTTP_ADDR="127.0.0.1:$facadeHttpPort"
                    $env:SANDBOX_FACADE_GRPC_ADDR="127.0.0.1:$facadeGrpcPort"
                    $interactiveFacade=Start-Process -FilePath $taskFacade -ArgumentList @('--pipe',$env:SANDBOX_FRONTEND_CONTROL_PIPE,'--http',$env:SANDBOX_FACADE_HTTP_ADDR,'--grpc',$env:SANDBOX_FACADE_GRPC_ADDR) -WindowStyle Hidden -PassThru
                    Start-Sleep -Milliseconds 500
                    $terminalArguments=@('--shell',$TerminalShell,'--cwd',$taskWorkspace,'--websocket',$env:AGENT_SANDBOX_WEBSOCKET_URL)
                    foreach ($root in $ReadRoot) { $terminalArguments += @('--read-root',(Resolve-TestRoot $root)) }
                    foreach ($root in $WriteRoot) { $terminalArguments += @('--write-root',(Resolve-TestRoot $root)) }
                    & $taskTerminal @terminalArguments
                    if ($LASTEXITCODE -ne 0) { throw "sandbox-terminal exited with code $LASTEXITCODE" }
                    $taskCases.Add(@{case='interactive-sandbox-terminal';status='passed';shell=$TerminalShell;transport='websocket'})
                } finally {
                    if ($null -ne $interactiveFacade) {
                        if (-not $interactiveFacade.HasExited) { $interactiveFacade.Kill() | Out-Null; $interactiveFacade.WaitForExit(5000) | Out-Null }
                        $interactiveFacade.Dispose()
                    }
                    foreach ($name in $savedFacadeEnvironment.Keys) {
                        if ($null -eq $savedFacadeEnvironment[$name]) { Remove-Item -Path "Env:$name" -ErrorAction SilentlyContinue }
                        else { Set-Item -Path "Env:$name" -Value $savedFacadeEnvironment[$name] }
                    }
                }
            }
        }
        $parallelReports=@(1,2 | ForEach-Object { Join-Path $taskState "parallel-$_.json" })
        $parallelClients=[Collections.Generic.List[object]]::new()
        for ($parallelIndex=0; $parallelIndex -lt $parallelReports.Count; $parallelIndex++) {
            $parallelClients.Add((Start-Process -FilePath (Get-Command pwsh.exe).Source -ArgumentList @(
                '-NoLogo','-NoProfile','-NonInteractive','-File',
                (Join-Path $PSScriptRoot 'windows-control-e2e.ps1'),
                '-ConfigPath',$taskConfigPath,'-Workspace',$taskWorkspace,
                '-ReportPath',$parallelReports[$parallelIndex]
            ) -WindowStyle Hidden -PassThru))
        }
        foreach ($client in $parallelClients) {
            if (-not $client.WaitForExit(120000) -or $client.ExitCode -ne 0) { throw 'parallel session client failed' }
            $client.Dispose()
        }
        $parallelResults=@($parallelReports | ForEach-Object { Read-Json $_ })
        if (@($parallelResults | Where-Object { $_.status -ne 'passed' }).Count -ne 0) { throw 'parallel session report failed' }
        $taskCases.Add(@{case='provisioned-parallel-sessions';status='passed';results=$parallelResults})
        $profileRecordPath=Join-Path $taskState 'service-state.profile-lease.json'
        $parallelActiveReports=@(1,2 | ForEach-Object { Join-Path $taskState "parallel-active-$_.json" })
        $parallelActiveClients=[Collections.Generic.List[object]]::new()
        for ($parallelIndex=0; $parallelIndex -lt $parallelActiveReports.Count; $parallelIndex++) {
            $parallelActiveClients.Add((Start-Process -FilePath (Get-Command pwsh.exe).Source -ArgumentList @(
                '-NoLogo','-NoProfile','-NonInteractive','-File',
                (Join-Path $PSScriptRoot 'windows-control-e2e.ps1'),
                '-ConfigPath',$taskConfigPath,'-Workspace',$taskWorkspace,
                '-Mode','LeaveActive','-ReportPath',$parallelActiveReports[$parallelIndex]
            ) -WindowStyle Hidden -PassThru))
        }
        foreach ($client in $parallelActiveClients) {
            if (-not $client.WaitForExit(120000) -or $client.ExitCode -ne 0) { throw 'parallel active client failed' }
            $client.Dispose()
        }
        $parallelActiveResults=@($parallelActiveReports | ForEach-Object { Read-Json $_ })
        $parallelActiveWorkloads=@($parallelActiveResults | ForEach-Object { Get-Process -Id $_.observations[0].workload_pid })
        $parallelJournal=Read-Json $taskRecoveryPath
        if (@($parallelJournal.leases).Count -ne 2) { throw 'expected two active recovery leases' }
        foreach ($parallelWorkload in $parallelActiveWorkloads) { [void]$parallelWorkload.Handle }
        $parallelProfile=Read-Json $profileRecordPath
        $parallelGuardian=Get-Process -Id $parallelProfile.guardian_pid
        [void]$parallelGuardian.Handle
        $parallelStatus=[SandboxScmNative]::Status($taskName)
        $parallelService=Get-Process -Id $parallelStatus.ProcessId
        [void]$parallelService.Handle
        $parallelService.Kill()
        if (-not $parallelService.WaitForExit(10000)) { throw 'parallel-session service crash did not complete' }
        $parallelService.Dispose()
        foreach ($parallelWorkload in $parallelActiveWorkloads) {
            if (-not $parallelWorkload.WaitForExit(10000)) { throw 'parallel workload survived service Job closure' }
            $parallelWorkload.Dispose()
        }
        if (-not $parallelGuardian.WaitForExit(30000) -or $parallelGuardian.ExitCode -ne 0) { throw 'parallel profile guardian did not unload' }
        $parallelGuardian.Dispose()
        $parallelRecovered=Wait-Ready $taskName $taskServiceState $ready.instance_id
        $parallelAfter=Read-Json $taskRecoveryPath
        if (@($parallelAfter.leases).Count -ne 0) { throw 'parallel stale leases survived recovery' }
        foreach ($parallelLease in $parallelJournal.leases) {
            if (Test-Path -LiteralPath $parallelLease.temp_path) { throw 'parallel stale temp survived recovery' }
        }
        $taskCases.Add(@{case='parallel-session-crash-recovery';status='passed';old_instance=$ready.instance_id;new_instance=$parallelRecovered.instance_id;session_ids=@($parallelActiveResults.session_id);guardian_pid=$parallelProfile.guardian_pid;guardian_unload_exit=0})
        $ready=$parallelRecovered
        $compatibilityReport=Join-Path $taskState 'compatibility-result.json'
        $savedPath=$env:PATH
        try {
            $env:PATH=(@($taskPythonRoot,$taskNodeRoot,$savedPath) -join ';')
            & (Join-Path $PSScriptRoot 'windows-compatibility-e2e.ps1') -ConfigPath $taskConfigPath -Workspace $taskWorkspace -BrokerBinary $taskBroker -IncludeConPty -ReportPath $compatibilityReport
        } finally { $env:PATH=$savedPath }
        $taskCases.Add(@{case='provisioned-compatibility-matrix';status='passed';result=(Read-Json $compatibilityReport)})
        $activeReport=Join-Path $taskState 'active-result.json'
        # The SCM recovery policy permits two automatic restarts. The first
        # restart was consumed by parallel-session-crash-recovery above, so
        # this loop contributes the second and final consecutive crash.
        foreach ($crashIteration in @(2)) {
        & (Join-Path $PSScriptRoot 'windows-control-e2e.ps1') -ConfigPath $taskConfigPath -Workspace $taskWorkspace -Mode LeaveActive -ReportPath $activeReport
        $active=Read-Json $activeReport
        $workload=Get-Process -Id $active.observations[0].workload_pid
        [void]$workload.Handle
        $journal=Read-Json $taskRecoveryPath
        if (@($journal.leases).Count -ne 1) { throw 'expected one active recovery lease' }
        $oldLease=$journal.leases[0]
        $profile=Read-Json $profileRecordPath
        if ($profile.phase -ne 'loaded' -or $profile.account_sid -ne $taskOffline.sid) {throw 'profile guardian was not loaded for the expected account'}
        $guardian=Get-Process -Id $profile.guardian_pid
        [void]$guardian.Handle
        if ($guardian.Path -ne $taskBroker) {throw 'guardian image mismatch'}
        if ([uint64]$guardian.StartTime.ToFileTimeUtc() -ne [uint64]$profile.guardian_creation_time_100ns) {throw 'guardian process-instance mismatch'}
        $status=[SandboxScmNative]::Status($taskName)
        $serviceProcess=Get-Process -Id $status.ProcessId
        [void]$serviceProcess.Handle
        if ($serviceProcess.Path -ne $taskBroker) { throw 'service process image mismatch' }
        $serviceProcess.Kill()
        if (-not $serviceProcess.WaitForExit(10000)) { throw 'service crash did not complete' }
        $serviceProcess.Dispose()
        if (-not $workload.WaitForExit(10000)) { throw 'workload survived service Job closure' }
        $workload.Dispose()
        if (-not $guardian.WaitForExit(30000) -or $guardian.ExitCode -ne 0) {throw 'guardian did not pair its profile unload after owner death'}
        $guardian.Dispose()
        $recovered=Wait-Ready $taskName $taskServiceState $ready.instance_id
        $after=Read-Json $taskRecoveryPath
        if (@($after.leases).Count -ne 0 -or (Test-Path -LiteralPath $oldLease.temp_path)) { throw 'stale resources survived recovery' }
        $taskCases.Add(@{case='automatic-crash-recovery-with-workload';iteration=$crashIteration;status='passed';old_instance=$ready.instance_id;new_instance=$recovered.instance_id;old_session=$active.session_id;profile_lease_id=$profile.lease_id;guardian_pid=$profile.guardian_pid;guardian_unload_exit=0})
        $ready=$recovered
        }
        & (Join-Path $PSScriptRoot 'windows-control-e2e.ps1') -ConfigPath $taskConfigPath -Workspace $taskWorkspace -ReportPath $sequenceReport
        $status=[SandboxScmNative]::Status($taskName)
        $finalProcess=Get-Process -Id $status.ProcessId
        [void]$finalProcess.Handle
        & sc.exe stop $taskName | Out-Null
        $stopped=Wait-State $taskName 1
        $state=Read-Json $taskServiceState
        if ($state.lifecycle -ne 'stopped' -or $stopped.Win32ExitCode -ne 0) { throw 'clean broker stop failed' }
        if (-not $finalProcess.WaitForExit(10000)) {throw 'clean stop process did not exit'}
        $finalProcess.Dispose()
        $profile=Read-Json $profileRecordPath
        if ($profile.phase -ne 'unloaded') {throw 'normal stop did not confirm profile unload'}
        $taskCases.Add(@{case='post-recovery-workloads-and-clean-stop';status='passed'})
    }
} catch { $taskFailure=$_.Exception.Message }
finally {
    foreach ($owned in $taskServices) {
        try {
            $status=[SandboxScmNative]::Status($owned.name)
            if ($null -ne $status) {
                Set-Service -Name $owned.name -StartupType Disabled
                if ($status.CurrentState -ne 1) { & sc.exe stop $owned.name | Out-Null; Wait-State $owned.name 1 40 | Out-Null }
                Invoke-Binary $owned.binary @('--uninstall-service','--service-name',$owned.name)
                Wait-State $owned.name 0 30 | Out-Null
            }
        } catch { $taskCleanupErrors.Add("service $($owned.name): $($_.Exception.Message)") }
    }
    # Preserve structured diagnostics before deleting fixtures. Never copy the
    # DPAPI credential or arbitrary files produced by a workload.
    New-Item -ItemType Directory -Path $taskEvidenceRoot -Force | Out-Null
    if ($taskState -and (Test-Path -LiteralPath $taskState)) {
        Get-ChildItem -LiteralPath $taskState -File | Where-Object { $_.Extension -in @('.json','.jsonl','.log') } | Copy-Item -Destination $taskEvidenceRoot
    }
    try {
        if ($taskCleanupErrors.Count -ne 0) { throw 'service cleanup incomplete; retaining owned resources' }
        if ($taskRecoveryPath -and (Test-Path -LiteralPath $taskRecoveryPath)) {
            if (@((Read-Json $taskRecoveryPath).leases).Count -ne 0) { throw 'recovery journal is nonempty; retaining owned credentials/resources' }
        }
        [SandboxScmNative]::DeleteEmptyNetworkNamespace($taskNetworkGroup)
        $workspaceGroup=Get-LocalGroup -Name $taskWorkspaceGroup -ErrorAction SilentlyContinue
        if ($workspaceGroup) {
            if ($workspaceGroup.Description -ne 'windows-agent-sandbox capability') { throw 'workspace group ownership mismatch' }
            Remove-LocalGroup -SID $workspaceGroup.SID
        }
        foreach ($owned in $taskAccounts) {
            $user=Get-LocalUser -Name $owned.name -ErrorAction SilentlyContinue
            if ($user) {
                if ($user.SID.Value -ne $owned.sid -or $user.Description -ne $owned.owner) { throw 'account ownership mismatch' }
                Remove-TemporaryProfile $owned
                [SandboxScmNative]::BatchRight($owned.sid,$false)
                Remove-LocalUser -SID $user.SID
                if (Get-LocalUser -Name $owned.name -ErrorAction SilentlyContinue) { throw 'account remains after delete' }
            }
        }
        $resolved=[IO.Path]::GetFullPath($taskRoot)
        $expected=Join-Path ([IO.Path]::GetFullPath($env:ProgramData)) "sandbox-service-e2e-$taskId"
        if ($resolved -ne $expected -or (Get-Item -LiteralPath $resolved).Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) { throw 'unsafe fixture cleanup path' }
        Remove-Item -LiteralPath $resolved -Recurse -Force
    } catch { $taskCleanupErrors.Add($_.Exception.Message) }
    $success=($null -eq $taskFailure -and $taskCleanupErrors.Count -eq 0)
    Write-Json $taskReportPath @{status=$(if($success){'passed'}else{'failed'});scope=$Scope;id=$taskId;root=$taskRoot;evidence_root=$taskEvidenceRoot;owner=$taskOwner;services=$taskServices.ToArray();accounts=$taskAccounts.ToArray();cases=$taskCases.ToArray();failure=$taskFailure;cleanup_ok=($taskCleanupErrors.Count -eq 0);cleanup_errors=$taskCleanupErrors.ToArray();completed_utc=[DateTime]::UtcNow.ToString('o')}
    Copy-Item -LiteralPath $taskReportPath -Destination (Join-Path $taskEvidenceRoot 'run.json')
}
if (-not $success) { throw 'SCM E2E or cleanup failed; inspect target/windows-service-isolated-e2e.json.' }
Write-Host "SCM isolated E2E passed: scope=$Scope cases=$($taskCases.Count)"
