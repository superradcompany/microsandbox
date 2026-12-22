#requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Binary,
    [Parameter(Mandatory)][string]$PrivateLogDirectory
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Binary = (Resolve-Path -LiteralPath $Binary).Path
$PrivateLogDirectory = [IO.Path]::GetFullPath($PrivateLogDirectory)
New-Item -ItemType Directory -Force -Path $PrivateLogDirectory | Out-Null

function Test-WhpExecutionStateCaptureSupport {
    $typeName = 'MsbWhpCapabilityProbe'
    if (-not ($typeName -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class MsbWhpCapabilityProbe {
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern IntPtr LoadLibraryA(string name);
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern IntPtr GetProcAddress(IntPtr module, string procName);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FreeLibrary(IntPtr module);
    public static bool SupportsVirtualProcessorState() {
        IntPtr module = LoadLibraryA("winhvplatform.dll");
        if (module == IntPtr.Zero) return false;
        try {
            return GetProcAddress(module, "WHvGetVirtualProcessorState") != IntPtr.Zero;
        } finally {
            FreeLibrary(module);
        }
    }
}
'@
    }
    return [MsbWhpCapabilityProbe]::SupportsVirtualProcessorState()
}

function Invoke-Msb {
    param([string]$Stage, [string[]]$Arguments, [int]$TimeoutSeconds = 120, [switch]$AllowFailure)

    $start = [Diagnostics.ProcessStartInfo]::new($Binary)
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.RedirectStandardInput = $true
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $start
    try {
        if (-not $process.Start()) { throw "$Stage could not start" }
        $process.StandardInput.Close()
        # Drain both streams concurrently so a failing child cannot fill a pipe
        # and deadlock the test. Raw output stays in a private local directory.
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            $process.Kill($true)
            throw "$Stage exceeded its deadline"
        }
        if (-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout, $stderr), 10000)) {
            throw "$Stage retained an output pipe after exit"
        }
        [IO.File]::WriteAllText((Join-Path $PrivateLogDirectory "$Stage.stdout.log"), $stdout.Result)
        [IO.File]::WriteAllText((Join-Path $PrivateLogDirectory "$Stage.stderr.log"), $stderr.Result)
        if ($AllowFailure) {
            return [pscustomobject]@{
                ExitCode = $process.ExitCode
                Stdout = $stdout.Result.Trim()
                Stderr = $stderr.Result.Trim()
            }
        }
        if ($process.ExitCode -ne 0) { throw "$Stage failed with exit code $($process.ExitCode)" }
        return $stdout.Result.Trim()
    } finally {
        $process.Dispose()
    }
}

function Test-MsbRedirectedAttach {
    param([string]$Directory, [string]$Name)

    # A normal cmd console supplies real console stdin. Only stdout and stderr
    # are redirected so msb still selects interactive attach.
    $batch = @'
@echo off
"%~1" exec --quiet %2 -- sh -c "test -t 0 && test -t 1 || exit 9; printf 'out-\342\234\223\n'; echo err >&2; exit 7" > attach.log 2>&1
exit /b %ERRORLEVEL%
'@
    Set-Content -LiteralPath (Join-Path $Directory 'attach.cmd') -Value $batch -Encoding ascii
    $process = Start-Process -FilePath $env:ComSpec -ArgumentList "/d /c attach.cmd `"$Binary`" $Name" `
        -WorkingDirectory $Directory -WindowStyle Hidden -PassThru
    try {
        if (-not $process.WaitForExit(30000)) {
            $process.Kill($true)
            throw 'CLI exec with redirected attach output exceeded its deadline'
        }
        $output = [IO.File]::ReadAllLines((Join-Path $Directory 'attach.log'))
        if ($process.ExitCode -ne 7 -or $output.Count -ne 2 -or $output[0] -cne "out-$([char]0x2713)" -or $output[1] -cne 'err') {
            throw "CLI exec did not capture the interactive guest output (exit $($process.ExitCode))"
        }
    } finally {
        $process.Dispose()
    }
}

$root = Join-Path ([IO.Path]::GetTempPath()) ('msb-windows-cli-' + [Guid]::NewGuid().ToString('N'))
$shared = Join-Path $root 'shared files'
$outside = Join-Path $root 'outside'
$junction = Join-Path $shared 'escape'
$name = 'windows-cli-' + [Guid]::NewGuid().ToString('N').Substring(0, 12)
$child = "$name-fork"
$previousHome = $env:MSB_HOME
New-Item -ItemType Directory -Path $shared, $outside | Out-Null
[IO.File]::WriteAllText((Join-Path $shared 'host.txt'), 'host-fixture')
[IO.File]::WriteAllText((Join-Path $outside 'sentinel.txt'), 'outside-fixture')
New-Item -ItemType Junction -Path $junction -Target $outside | Out-Null
$env:MSB_HOME = Join-Path $root 'state'
$attempted = $false
$childAttempted = $false
$failure = $null
$removed = $false
$childRemoved = $false

try {
    $attempted = $true
    Invoke-Msb 'create' @(
        'create', 'ghcr.io/superradcompany/ci/alpine:3.22', '--name', $name,
        '--cpus', '1', '--memory', '512', '--quiet',
        '--mount-dir', "${shared}:/work", '--mount-dir', "${shared}:/readonly:ro"
    ) | Out-Null
    $guest = @'
set -eu
test "$(cat /work/host.txt)" = host-fixture
test "$(ls -1 /work)" = host.txt
test ! -e /work/escape/sentinel.txt
printf guest-fixture > /work/guest.txt
if printf forbidden > /readonly/forbidden.txt 2>/dev/null; then exit 1; fi
printf fork-disk > /root/fork-disk.txt
printf fork-mem > /tmp/fork-mem.txt
printf windows-cli-ready
'@
    # Git checkouts on Windows may use CRLF; the Linux shell needs LF.
    $guest = $guest.Replace("`r`n", "`n")
    $output = Invoke-Msb 'exec' @('exec', $name, '--no-stdin', '--timeout', '30s', '--', 'sh', '-c', $guest)
    if ($output -ne 'windows-cli-ready') { throw 'CLI guest returned unexpected output' }
    Test-MsbRedirectedAttach -Directory $root -Name $name
    if ([IO.File]::ReadAllText((Join-Path $shared 'guest.txt')) -ne 'guest-fixture') {
        throw 'CLI bind mount did not preserve the guest write'
    }
    if (Test-Path -LiteralPath (Join-Path $shared 'forbidden.txt')) { throw 'CLI read-only mount accepted a write' }
    if ([IO.File]::ReadAllText((Join-Path $outside 'sentinel.txt')) -ne 'outside-fixture') {
        throw 'CLI junction changed a file outside the bind root'
    }
    if (Test-WhpExecutionStateCaptureSupport) {
        $childAttempted = $true
        Invoke-Msb 'fork' @('fork', $name, '--name', $child, '--quiet') 120 | Out-Null
        $childGuest = @'
set -eu
test "$(cat /root/fork-disk.txt)" = fork-disk
test "$(cat /tmp/fork-mem.txt)" = fork-mem
printf child-disk > /root/fork-disk.txt
printf child-mem > /tmp/fork-mem.txt
printf windows-cli-fork-ready
'@
        $childGuest = $childGuest.Replace("`r`n", "`n")
        $childOutput = Invoke-Msb 'fork-exec' @('exec', $child, '--no-stdin', '--timeout', '30s', '--', 'sh', '-c', $childGuest)
        if ($childOutput -ne 'windows-cli-fork-ready') { throw 'CLI fork child returned unexpected output' }
        $parentGuest = @'
set -eu
test "$(cat /root/fork-disk.txt)" = fork-disk
test "$(cat /tmp/fork-mem.txt)" = fork-mem
printf windows-cli-parent-isolated
'@
        $parentGuest = $parentGuest.Replace("`r`n", "`n")
        $parentOutput = Invoke-Msb 'fork-parent' @('exec', $name, '--no-stdin', '--timeout', '30s', '--', 'sh', '-c', $parentGuest)
        if ($parentOutput -ne 'windows-cli-parent-isolated') { throw 'CLI fork parent lost state isolation' }
        Invoke-Msb 'stop' @('stop', '--timeout', '30', '--quiet', $child, $name) 90 | Out-Null
        $branchDir = Join-Path $env:MSB_HOME 'cache\memory\branches'
        if (Test-Path -LiteralPath $branchDir) {
            $leftoverRam = @(Get-ChildItem -LiteralPath $branchDir -Filter '*.ram' -ErrorAction SilentlyContinue)
            if ($leftoverRam.Count -gt 0) {
                throw "CLI stop left $($leftoverRam.Count) branch memory file(s) behind"
            }
        }
        Invoke-Msb 'remove' @('remove', '--quiet', $child, $name) 60 | Out-Null
        $childRemoved = $true
        $removed = $true
        Write-Output 'PASS: Windows CLI boot, exec, mounts, confinement, fork, stop, memory cleanup, and remove'
    } else {
        # Windows 10 WHP lacks WHvGetVirtualProcessorState; fork must fail explicitly while
        # logging the rejection and keeping the source sandbox healthy.
        $forkResult = Invoke-Msb 'fork-unsupported' @('fork', $name, '--name', $child, '--quiet') 60 -AllowFailure
        if ($forkResult.ExitCode -eq 0) { throw 'CLI fork unexpectedly succeeded without WHvGetVirtualProcessorState' }
        if ($forkResult.Stderr -notmatch 'WHvGetVirtualProcessorState') {
            throw 'CLI fork rejection did not report missing WHvGetVirtualProcessorState'
        }
        $runtimeLog = Join-Path $env:MSB_HOME "sandboxes\$name\logs\runtime.log"
        if (-not (Test-Path -LiteralPath $runtimeLog) -or -not (Select-String -LiteralPath $runtimeLog -Pattern 'branch control request failed' -Quiet)) {
            throw 'CLI fork rejection was not recorded in runtime.log'
        }
        $afterFork = Invoke-Msb 'fork-source-healthy' @('exec', $name, '--no-stdin', '--timeout', '30s', '--', 'sh', '-c', 'cat /root/fork-disk.txt')
        if ($afterFork -ne 'fork-disk') { throw 'CLI source sandbox did not remain healthy after unsupported fork' }
        Invoke-Msb 'stop' @('stop', '--timeout', '30', '--quiet', $name) 60 | Out-Null
        Invoke-Msb 'remove' @('remove', '--quiet', $name) 60 | Out-Null
        $removed = $true
        Write-Output 'PASS: Windows CLI boot, exec, mounts, confinement, unsupported-fork diagnostics, stop, and remove'
    }
} catch {
    $failure = $_
    throw
} finally {
    try {
        if ($childAttempted -and -not $childRemoved) {
            try {
                Invoke-Msb 'cleanup-child' @('remove', '--force', '--quiet', $child) 60 | Out-Null
            } catch {
                if ($null -eq $failure) { throw }
                Write-Warning 'CLI fork child cleanup also failed; preserve the original test failure'
            }
        }
        if ($attempted -and -not $removed) {
            try {
                Invoke-Msb 'cleanup' @('remove', '--force', '--quiet', $name) 60 | Out-Null
            } catch {
                if ($null -eq $failure) { throw }
                Write-Warning 'CLI cleanup also failed; preserve the original test failure'
            }
        }
    } finally {
        $env:MSB_HOME = $previousHome
        # Unlink the junction explicitly before recursively deleting our fixture.
        # Cleanup must never traverse the synthetic outside-directory link.
        try {
            if (Test-Path -LiteralPath $junction) { [IO.Directory]::Delete($junction) }
            Remove-Item -LiteralPath $root -Recurse -Force
        } catch {
            if ($null -eq $failure) { throw }
            Write-Warning 'CLI fixture cleanup also failed; preserve the original test failure'
        }
    }
}
