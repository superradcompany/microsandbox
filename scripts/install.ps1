#Requires -Version 5.1
<#
.SYNOPSIS
Installs microsandbox on Windows.

.DESCRIPTION
Downloads the latest Windows release bundle from GitHub, verifies its SHA256 checksum, installs
msb.exe and libkrunfw.dll under $env:MSB_HOME or %USERPROFILE%\.microsandbox, and adds the bin
directory to the current user's PATH when it is not already present.

Usage:
  irm https://github.com/superradcompany/microsandbox/releases/latest/download/install.ps1 | iex

Environment overrides:
  MSB_HOME                 Install root. Defaults to %USERPROFILE%\.microsandbox.
  MSB_INSTALL_VERSION      Exact version or tag, such as 0.8.0-rc.1.
  MSB_INSTALL_CHANNEL      stable (default) or rc. Cannot be combined with VERSION.
  MSB_INSTALL_BASE_URL     Release asset base URL. Defaults to the selected GitHub release URL.
  MSB_INSTALL_NO_PATH=1    Do not add the install bin directory to user PATH.
  MSB_INSTALL_NO_DOCTOR=1  Do not run the post-install doctor check.
  MSB_INSTALL_NO_FIX=1     Do not offer to run msb doctor --fix after a failed doctor check.
  MSB_INSTALL_ASSUME_YES=1 Run the setup fix without prompting if the doctor check fails.
  MSB_INSTALL_RUNTIME      Runtime to install: vm, wasm, or all. Defaults to vm when
                           a Windows hypervisor is present, or wasm otherwise.
  MSB_INSTALL_WASM=1       Alias for MSB_INSTALL_RUNTIME=all.
#>

[CmdletBinding()]
param(
    [string]$Channel = $env:MSB_INSTALL_CHANNEL,
    [string]$Version = $env:MSB_INSTALL_VERSION,
    [string]$Runtime = $env:MSB_INSTALL_RUNTIME,
    [switch]$WithWasm = ($env:MSB_INSTALL_WASM -eq "1")
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

#--------------------------------------------------------------------------------------------------
# Constants
#--------------------------------------------------------------------------------------------------

$GitHubRepo = "superradcompany/microsandbox"
$LatestReleaseApiUrl = "https://api.github.com/repos/$GitHubRepo/releases/latest"

#--------------------------------------------------------------------------------------------------
# Functions
#--------------------------------------------------------------------------------------------------

function Write-Info {
    param([Parameter(Mandatory = $true)][string]$Message)
    Write-Host "info " -ForegroundColor Cyan -NoNewline
    Write-Host $Message
}

function Write-Success {
    param([Parameter(Mandatory = $true)][string]$Message)
    Write-Host "done " -ForegroundColor Green -NoNewline
    Write-Host $Message
}

function Write-WarningMessage {
    param([Parameter(Mandatory = $true)][string]$Message)
    Write-Host "warn " -ForegroundColor Yellow -NoNewline
    Write-Host $Message
}

function Resolve-InstallRoot {
    if (-not [string]::IsNullOrWhiteSpace($env:MSB_HOME)) {
        return [System.IO.Path]::GetFullPath($env:MSB_HOME)
    }

    if ([string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        throw "USERPROFILE is not set; set MSB_HOME to choose an install directory"
    }

    return [System.IO.Path]::GetFullPath((Join-Path $env:USERPROFILE ".microsandbox"))
}

function Resolve-Architecture {
    try {
        $architecture = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
        if ($null -ne $architecture) {
            return [string]$architecture
        }
    } catch {
        # Some Windows PowerShell/.NET Framework combinations do not expose
        # RuntimeInformation.OSArchitecture even though the rest of the
        # installer can run normally.
    }

    if (-not [string]::IsNullOrWhiteSpace($env:PROCESSOR_ARCHITEW6432)) {
        return $env:PROCESSOR_ARCHITEW6432
    }

    if (-not [string]::IsNullOrWhiteSpace($env:PROCESSOR_ARCHITECTURE)) {
        return $env:PROCESSOR_ARCHITECTURE
    }

    try {
        $operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        if ($null -ne $operatingSystem -and -not [string]::IsNullOrWhiteSpace($operatingSystem.OSArchitecture)) {
            return [string]$operatingSystem.OSArchitecture
        }
    } catch {
    }

    throw "could not determine Windows architecture"
}

function Resolve-Target {
    $architecture = Resolve-Architecture
    switch -Regex ($architecture.ToUpperInvariant()) {
        "^(ARM64|AARCH64)$" { return "windows-aarch64" }
        "^(X64|AMD64|X86_64|64-BIT)$" { return "windows-x86_64" }
        default { throw "unsupported Windows architecture: $architecture" }
    }
}

function ConvertTo-ReleaseTag {
    param([Parameter(Mandatory = $true)][string]$Value)

    $pattern = '^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$'
    if ($Value -cnotmatch $pattern -or $Value -match '[\r\n]') {
        throw "Invalid release version: $Value"
    }
    $prerelease = $Matches[4]
    if ($prerelease) {
        foreach ($part in $prerelease.Split('.')) {
            if ($part -match '^0[0-9]+$') { throw "Invalid release version: $Value" }
        }
    }
    return 'v' + ($Value -creplace '^v', '')
}

function Compare-ReleaseNumber {
    param([string]$Left, [string]$Right)
    # String comparison avoids Int32/Double limits on SemVer numeric fields.
    if ($Left.Length -ne $Right.Length) { return [Math]::Sign($Left.Length - $Right.Length) }
    return [Math]::Sign([String]::CompareOrdinal($Left, $Right))
}

function Compare-ReleaseCore {
    param([string]$Left, [string]$Right)
    $leftParts = ($Left.Substring(1) -split '[-+]')[0].Split('.')
    $rightParts = ($Right.Substring(1) -split '[-+]')[0].Split('.')
    for ($i = 0; $i -lt 3; $i++) {
        $comparison = Compare-ReleaseNumber $leftParts[$i] $rightParts[$i]
        if ($comparison -ne 0) { return $comparison }
    }
    return 0
}

function Resolve-Version {
    if ($script:Channel -and $script:Version) { throw 'Choose Channel or Version, not both' }
    if ($script:Channel -and $script:Channel -cnotin @('stable', 'rc')) {
        throw 'Channel must be stable or rc'
    }
    if ($script:Version) { return ConvertTo-ReleaseTag $script:Version }
    if ($script:Channel -cne 'rc') {
        Write-Info 'Resolving latest stable release...'
        $release = Invoke-RestMethod -Uri $LatestReleaseApiUrl -Headers @{ 'User-Agent' = 'microsandbox-installer' }
        $tag = ConvertTo-ReleaseTag $release.tag_name
        if (($tag -split '\+')[0].Contains('-')) { throw 'Latest release is not stable' }
        return $tag
    }

    Write-Info 'Resolving latest RC release...'
    $best = $null
    $stable = $null
    $number = '(0|[1-9][0-9]*)'
    for ($page = 1; $page -le 100; $page++) {
        $releases = Invoke-RestMethod -Uri "https://api.github.com/repos/$GitHubRepo/releases?per_page=100&page=$page" -Headers @{ 'User-Agent' = 'microsandbox-installer' }
        if ($null -eq $releases -or $releases -isnot [array]) { throw 'Invalid release list from GitHub' }
        foreach ($release in $releases) {
            if ($release.draft -isnot [bool] -or $release.prerelease -isnot [bool] -or $release.tag_name -isnot [string]) {
                throw 'Invalid release metadata from GitHub'
            }
            if ($release.draft) { continue }
            $tag = $release.tag_name
            if (-not $release.prerelease -and $tag -cmatch "^v$number\.$number\.$number(?:\+[0-9A-Za-z.-]+)?\z") {
                if (-not $stable -or (Compare-ReleaseCore $tag $stable) -gt 0) { $stable = $tag }
            } elseif ($release.prerelease -and $tag -cmatch "^v$number\.$number\.$number-rc\.$number\z") {
                $comparison = if ($best) { Compare-ReleaseCore $tag $best } else { 1 }
                if ($comparison -gt 0 -or ($comparison -eq 0 -and (Compare-ReleaseNumber ($tag -split '-rc\.')[1] ($best -split '-rc\.')[1]) -gt 0)) {
                    $best = $tag
                }
            }
        }
        if ($releases.Count -lt 100) { break }
    }
    if ($page -gt 100) { throw 'Release list exceeded pagination limit; use Version' }
    if (-not $best -or ($stable -and (Compare-ReleaseCore $best $stable) -le 0)) {
        throw 'No active RC release found; use Version to select an older candidate'
    }
    return $best
}

function Resolve-BaseUrl {
    param([Parameter(Mandatory = $true)][string]$Version)

    if (-not [string]::IsNullOrWhiteSpace($env:MSB_INSTALL_BASE_URL)) {
        return $env:MSB_INSTALL_BASE_URL.TrimEnd("/")
    }

    return "https://github.com/$GitHubRepo/releases/download/$Version"
}

function Invoke-Download {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$Destination
    )

    Write-Info "Downloading $(Split-Path -Leaf $Destination)..."
    Invoke-WebRequest -Uri $Url -OutFile $Destination -Headers @{ "User-Agent" = "microsandbox-installer" }
}

function Read-ExpectedHash {
    param(
        [Parameter(Mandatory = $true)][string]$ChecksumsPath,
        [Parameter(Mandatory = $true)][string]$BundleName
    )

    foreach ($line in Get-Content -LiteralPath $ChecksumsPath) {
        if ($line -match "^\s*([A-Fa-f0-9]{64})\s+\*?$([regex]::Escape($BundleName))\s*$") {
            return $matches[1].ToUpperInvariant()
        }
    }

    throw "checksums file does not contain an entry for $BundleName"
}

function Test-Checksum {
    param(
        [Parameter(Mandatory = $true)][string]$BundlePath,
        [Parameter(Mandatory = $true)][string]$ChecksumsPath
    )

    $bundleName = Split-Path -Leaf $BundlePath
    $expected = Read-ExpectedHash -ChecksumsPath $ChecksumsPath -BundleName $bundleName
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $BundlePath).Hash.ToUpperInvariant()
    if ($actual -ne $expected) {
        throw "checksum verification failed for $bundleName"
    }

    Write-Success "Checksum verified."
}

function Assert-ExecutableNotRunning {
    param([Parameter(Mandatory = $true)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return
    }

    $target = [System.IO.Path]::GetFullPath($Path).TrimEnd("\", "/")
    $name = [System.IO.Path]::GetFileName($Path)
    $processes = Get-CimInstance Win32_Process -Filter "name = '$name'" -ErrorAction SilentlyContinue |
        Where-Object {
            -not [string]::IsNullOrWhiteSpace($_.ExecutablePath) -and
                [System.IO.Path]::GetFullPath($_.ExecutablePath).TrimEnd("\", "/") -ieq $target
        }

    if ($processes) {
        $ids = ($processes | ForEach-Object { $_.ProcessId }) -join ", "
        throw "cannot replace $Path because it is still running (pid: $ids). Stop active sandboxes or msb processes, then rerun the installer."
    }
}

function Copy-InstalledFile {
    param(
        [Parameter(Mandatory = $true)][string]$Source,
        [Parameter(Mandatory = $true)][string]$Destination
    )

    $destinationDir = Split-Path -Parent $Destination
    New-Item -ItemType Directory -Force -Path $destinationDir | Out-Null

    # File.Replace can atomically overwrite an existing Windows file, unlike
    # Move-Item -Force, which still fails when the destination already exists.
    $tempDestination = "$Destination.$([Guid]::NewGuid().ToString('N')).tmp"
    $backupDestination = "$Destination.$([Guid]::NewGuid().ToString('N')).bak"
    try {
        Copy-Item -LiteralPath $Source -Destination $tempDestination -Force
        if (Test-Path -LiteralPath $Destination -PathType Leaf) {
            # Windows PowerShell's .NET Framework rejects a null backup path,
            # so use a unique same-directory backup and remove it immediately.
            [System.IO.File]::Replace($tempDestination, $Destination, $backupDestination)
        } else {
            [System.IO.File]::Move($tempDestination, $Destination)
        }
    } finally {
        Remove-Item -LiteralPath $tempDestination -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $backupDestination -Force -ErrorAction SilentlyContinue
    }
}

function Resolve-RuntimeSelection {
    $selected = $script:Runtime
    if ([string]::IsNullOrWhiteSpace($selected) -and $script:WithWasm) {
        $selected = "all"
    }
    if (-not [string]::IsNullOrWhiteSpace($selected)) {
        $normalized = $selected.Trim().ToLowerInvariant()
        if ($normalized -cnotin @("vm", "wasm", "all")) {
            throw "Runtime must be vm, wasm, or all (got '$selected')"
        }
        return $normalized
    }

    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        if ($null -ne $cs -and $cs.HypervisorPresent -eq $false) {
            Write-Info "No Windows hypervisor detected; defaulting to portable wasm runtime (override with -Runtime vm|all)"
            return "wasm"
        }
    } catch {
    }
    return "vm"
}

function Test-Node24Available {
    try {
        $nodeCmd = Get-Command node -ErrorAction Stop
        $ver = (& $nodeCmd.Source --version 2>$null)
        if ($ver -match '^v(\d+)\.') {
            return ([int]$Matches[1]) -ge 24
        }
    } catch {
    }
    return $false
}

function Install-MsbOnly {
    param(
        [Parameter(Mandatory = $true)][string]$MsbSource,
        [Parameter(Mandatory = $true)][string]$BinDir
    )

    $msbDestination = Join-Path $BinDir "msb.exe"
    $microsandboxDestination = Join-Path $BinDir "microsandbox.exe"

    Assert-ExecutableNotRunning -Path $msbDestination
    Assert-ExecutableNotRunning -Path $microsandboxDestination

    Copy-InstalledFile -Source $MsbSource -Destination $msbDestination
    Copy-InstalledFile -Source $MsbSource -Destination $microsandboxDestination

    Write-Success "Installed msb to $msbDestination"
    Write-Success "Installed microsandbox alias to $microsandboxDestination"

    return $msbDestination
}

function Install-Bundle {
    param(
        [Parameter(Mandatory = $true)][string]$ExtractDir,
        [Parameter(Mandatory = $true)][string]$BinDir,
        [Parameter(Mandatory = $true)][string]$LibDir
    )

    $msbSource = Join-Path $ExtractDir "msb.exe"
    $libkrunfwSource = Join-Path $ExtractDir "libkrunfw.dll"

    if (-not (Test-Path -LiteralPath $msbSource -PathType Leaf)) {
        throw "release bundle is missing msb.exe"
    }
    if (-not (Test-Path -LiteralPath $libkrunfwSource -PathType Leaf)) {
        throw "release bundle is missing libkrunfw.dll"
    }

    $msbDestination = Join-Path $BinDir "msb.exe"
    $microsandboxDestination = Join-Path $BinDir "microsandbox.exe"
    $libkrunfwDestination = Join-Path $LibDir "libkrunfw.dll"

    # Check every public executable before changing any installed artifact so
    # an active sandbox cannot leave the installation partially updated.
    Assert-ExecutableNotRunning -Path $msbDestination
    Assert-ExecutableNotRunning -Path $microsandboxDestination

    Copy-InstalledFile -Source $msbSource -Destination $msbDestination
    Copy-InstalledFile -Source $msbSource -Destination $microsandboxDestination
    Copy-InstalledFile -Source $libkrunfwSource -Destination $libkrunfwDestination

    Write-Success "Installed msb to $msbDestination"
    Write-Success "Installed microsandbox alias to $microsandboxDestination"
    Write-Success "Installed libkrunfw to $libkrunfwDestination"

    return $msbDestination
}

function Normalize-PathSegment {
    param([Parameter(Mandatory = $true)][string]$Path)

    return $Path.Trim().TrimEnd("\", "/")
}

function Add-UserPath {
    param([Parameter(Mandatory = $true)][string]$BinDir)

    if ($env:MSB_INSTALL_NO_PATH -eq "1") {
        Write-WarningMessage "Skipped PATH update because MSB_INSTALL_NO_PATH=1."
        return
    }

    $normalizedBinDir = Normalize-PathSegment -Path ([System.IO.Path]::GetFullPath($BinDir))
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $segments = @()
    if (-not [string]::IsNullOrWhiteSpace($userPath)) {
        $segments = $userPath -split ";" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    }

    # Keep the installed msb first so an older msb.exe elsewhere in PATH does
    # not shadow a freshly-installed release in new shells.
    $filteredSegments = @()
    foreach ($segment in $segments) {
        if ((Normalize-PathSegment -Path $segment) -ine $normalizedBinDir) {
            $filteredSegments += $segment
        }
    }

    $nextSegments = @($BinDir) + @($filteredSegments)
    $nextUserPath = ($nextSegments | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) -join ";"
    [Environment]::SetEnvironmentVariable("Path", $nextUserPath, "User")

    $currentSegments = $env:Path -split ";" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    $currentFilteredSegments = @()
    foreach ($segment in $currentSegments) {
        if ((Normalize-PathSegment -Path $segment) -ine $normalizedBinDir) {
            $currentFilteredSegments += $segment
        }
    }
    $env:Path = (@($BinDir) + @($currentFilteredSegments)) -join ";"

    Write-Success "Placed $BinDir first in the user PATH."
    Write-WarningMessage "Open a new terminal if this shell does not pick up the updated PATH."
}

function Invoke-Doctor {
    param([Parameter(Mandatory = $true)][string]$MsbPath)

    if ($env:MSB_INSTALL_NO_DOCTOR -eq "1") {
        Write-WarningMessage "Skipped doctor check because MSB_INSTALL_NO_DOCTOR=1."
        return
    }

    Write-Info "Running msb doctor..."
    & $MsbPath doctor
    if ($LASTEXITCODE -eq 0) {
        return
    }

    Write-WarningMessage "msb doctor reported setup work remains."
    Invoke-SetupFixPrompt -MsbPath $MsbPath
}

function Invoke-SetupFixPrompt {
    param([Parameter(Mandatory = $true)][string]$MsbPath)

    if ($env:MSB_INSTALL_NO_FIX -eq "1") {
        Write-WarningMessage "Skipped setup fix prompt because MSB_INSTALL_NO_FIX=1. Run 'msb doctor --fix' later."
        return
    }

    $shouldRunFix = $env:MSB_INSTALL_ASSUME_YES -eq "1"
    if (-not $shouldRunFix) {
        if (-not [Environment]::UserInteractive -or [Console]::IsInputRedirected) {
            Write-WarningMessage "Run 'msb doctor --fix' from an interactive terminal to enable Windows Hypervisor Platform."
            return
        }

        Write-Host ""
        Write-Host "Windows Hypervisor Platform may need to be enabled before local sandboxes can start."
        Write-Host "This opens an elevated PowerShell prompt and may require a reboot."
        $answer = Read-Host "Run 'msb doctor --fix' now? [Y/n]"
        $shouldRunFix = [string]::IsNullOrWhiteSpace($answer) -or $answer -match "^(y|yes)$"
    }

    if (-not $shouldRunFix) {
        Write-WarningMessage "Skipped setup fix. Run 'msb doctor --fix' later if local sandboxes fail to start."
        return
    }

    Write-Info "Opening setup fix..."
    & $MsbPath doctor --fix
    if ($LASTEXITCODE -ne 0) {
        Write-WarningMessage "Setup fix did not complete cleanly. A reboot may still be required; rerun 'msb doctor' after reboot."
    }
}

#--------------------------------------------------------------------------------------------------
# Main
#--------------------------------------------------------------------------------------------------

Write-Host ""
Write-Host "  Microsandbox Installer"
Write-Host ""

$target = Resolve-Target
$runtimeSelection = Resolve-RuntimeSelection
$version = Resolve-Version
$baseUrl = Resolve-BaseUrl -Version $version
$installRoot = Resolve-InstallRoot
$binDir = Join-Path $installRoot "bin"
$libDir = Join-Path $installRoot "lib"
$checksumsName = "checksums.sha256"

Write-Info "Detected platform: $target"
Write-Info "Selected runtime: $runtimeSelection"
Write-Info "Selected version: $version"
Write-Info "Install root: $installRoot"

$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("microsandbox-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tempDir | Out-Null

try {
    $checksumsPath = Join-Path $tempDir $checksumsName
    Invoke-Download -Url "$baseUrl/$checksumsName" -Destination $checksumsPath

    if ($runtimeSelection -ceq "wasm") {
        # Exclusive wasm install: download standalone msb.exe only (skip libkrunfw.dll).
        $msbAssetName = "msb-$target.exe"
        $msbAssetPath = Join-Path $tempDir $msbAssetName
        Invoke-Download -Url "$baseUrl/$msbAssetName" -Destination $msbAssetPath
        Test-Checksum -BundlePath $msbAssetPath -ChecksumsPath $checksumsPath
        $msbPath = Install-MsbOnly -MsbSource $msbAssetPath -BinDir $binDir
    } else {
        $bundleName = "microsandbox-$target.zip"
        $bundlePath = Join-Path $tempDir $bundleName
        $extractDir = Join-Path $tempDir "bundle"

        Invoke-Download -Url "$baseUrl/$bundleName" -Destination $bundlePath
        Test-Checksum -BundlePath $bundlePath -ChecksumsPath $checksumsPath

        Write-Info "Extracting..."
        Expand-Archive -LiteralPath $bundlePath -DestinationPath $extractDir -Force

        $msbPath = Install-Bundle -ExtractDir $extractDir -BinDir $binDir -LibDir $libDir
    }

    if ($runtimeSelection -ceq "wasm" -or $runtimeSelection -ceq "all") {
        if (Test-Node24Available) {
            $wasmBundleName = "msb-wasm-bundle.zip"
            Write-Info "Node.js >= 24 detected; downloading lean wasm bundle ($wasmBundleName)..."
        } else {
            $wasmBundleName = "msb-wasm-worker-$target.zip"
            Write-Info "Downloading standalone wasm worker ($wasmBundleName)..."
        }
        $wasmBundlePath = Join-Path $tempDir $wasmBundleName
        $wasmDir = Join-Path $installRoot "wasm"
        $wasmStageDir = Join-Path $installRoot (".wasm-stage-" + [Guid]::NewGuid().ToString("N"))
        Invoke-Download -Url "$baseUrl/$wasmBundleName" -Destination $wasmBundlePath
        Test-Checksum -BundlePath $wasmBundlePath -ChecksumsPath $checksumsPath
        New-Item -ItemType Directory -Force -Path $wasmStageDir | Out-Null
        Expand-Archive -LiteralPath $wasmBundlePath -DestinationPath $wasmStageDir -Force
        $backup = "$wasmStageDir-backup"
        $hadRuntime = Test-Path -LiteralPath $wasmDir
        if ($hadRuntime) {
            [IO.Directory]::Move($wasmDir, $backup)
        }
        try {
            [IO.Directory]::Move($wasmStageDir, $wasmDir)
        } catch {
            $publishError = $_
            if ($hadRuntime) {
                try {
                    [IO.Directory]::Move($backup, $wasmDir)
                } catch {
                    throw "Publication failed ($publishError). Rollback failed ($_). Previous runtime preserved at $backup"
                }
            }
            throw $publishError
        }
        if ($hadRuntime) {
            Remove-Item -LiteralPath $backup -Recurse -Force
        }
        Write-Success "Installed wasm runtime to $wasmDir"
    }
    Add-UserPath -BinDir $binDir
    Invoke-Doctor -MsbPath $msbPath

    Write-Success "Installation complete. Run 'msb --help' to get started."
    Write-Host ""
} finally {
    Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
}
