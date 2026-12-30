# Install the fi-auth binary from a GitHub Release.
#
#   irm https://fieldsintelligence.com/install/fi-auth.ps1 | iex
#
# Works on Windows PowerShell 5.1+ and PowerShell 7+ (pwsh), both as a
# downloaded script file and through the irm | iex one-liner.
#
# Optional environment:
#   FI_AUTH_VERSION      Pin a release tag such as v0.3.0. When unset, the
#                         latest GitHub Release tag is resolved by following
#                         the /releases/latest redirect.
#   FI_AUTH_INSTALL_DIR  Destination directory. Default:
#                         %LOCALAPPDATA%\Programs\fi-auth\bin
#                         (Join-Path $env:LOCALAPPDATA 'Programs\fi-auth\bin').
#                         If LOCALAPPDATA is unset, $HOME\.local\bin.
#
# Test seams (production defaults stay in force when these are unset):
#   FI_AUTH_ARCH, FI_AUTH_DOWNLOAD_BASE, FI_AUTH_LATEST_URL
#   FI_AUTH_INSTALL_LIB=1  Dot-source this file without running the installer.
#   FI_AUTH_ARCHIVE, FI_AUTH_SUMS  Local archive and SHA256SUMS.txt from
#                         --upgrade. When set, the installer re-checks the
#                         checksum and does not download the archive again.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Windows PowerShell 5.1 may still default to TLS 1.0. GitHub requires TLS 1.2+.
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    # PowerShell 7 uses HttpClient; TLS 1.2+ is already the default there.
}

$script:FiAuthDefaultDownloadBase = 'https://github.com/fieldsintelligence/fi-auth/releases/download'
$script:FiAuthDefaultLatestUrl = 'https://github.com/fieldsintelligence/fi-auth/releases/latest'
$script:FiAuthWindowsTarget = 'x86_64-pc-windows-msvc'
$script:FiAuthReleaseTagPattern = '^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$'
$script:FiAuthInvokedAsFile = -not [string]::IsNullOrEmpty($PSCommandPath)

function Stop-FiAuthInstall {
    param([Parameter(Mandatory = $true)][string]$Message)
    throw "fi-auth install: $Message"
}

function Test-FiAuthEnvSet {
    param([Parameter(Mandatory = $true)][string]$Name)
    # GetEnvironmentVariable returns $null when unset and '' when set empty.
    # Test-Path Env:NAME is false for an empty value on some hosts.
    return $null -ne [Environment]::GetEnvironmentVariable($Name, 'Process')
}

function Test-FiAuthReleaseTag {
    param([AllowNull()][string]$Tag)
    if ([string]::IsNullOrEmpty($Tag)) {
        return $false
    }
    return [regex]::IsMatch($Tag, $script:FiAuthReleaseTagPattern)
}

function Get-FiAuthHostArch {
    if (Test-FiAuthEnvSet 'FI_AUTH_ARCH') {
        return [string]$env:FI_AUTH_ARCH
    }
    # 32-bit PowerShell on 64-bit Windows reports the native CPU here.
    if (-not [string]::IsNullOrEmpty($env:PROCESSOR_ARCHITEW6432)) {
        return [string]$env:PROCESSOR_ARCHITEW6432
    }
    if (-not [string]::IsNullOrEmpty($env:PROCESSOR_ARCHITECTURE)) {
        return [string]$env:PROCESSOR_ARCHITECTURE
    }
    try {
        return [string][System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
    } catch {
        Stop-FiAuthInstall 'could not detect architecture'
    }
}

function Get-FiAuthTarget {
    param([Parameter(Mandatory = $true)][string]$Arch)
    switch -Regex ($Arch) {
        '^(x86_64|amd64|x64)$' {
            return $script:FiAuthWindowsTarget
        }
        default {
            Stop-FiAuthInstall "unsupported architecture: $Arch (supported: x86_64, AMD64)"
        }
    }
}

function Get-FiAuthDefaultInstallDir {
    if (-not [string]::IsNullOrEmpty($env:LOCALAPPDATA)) {
        return Join-Path $env:LOCALAPPDATA 'Programs\fi-auth\bin'
    }
    $homeDir = $HOME
    if ([string]::IsNullOrEmpty($homeDir)) {
        $homeDir = $env:USERPROFILE
    }
    if ([string]::IsNullOrEmpty($homeDir)) {
        Stop-FiAuthInstall 'LOCALAPPDATA is not set; set FI_AUTH_INSTALL_DIR to choose an install directory'
    }
    return Join-Path $homeDir '.local\bin'
}

function Get-FiAuthInstallDir {
    if (Test-FiAuthEnvSet 'FI_AUTH_INSTALL_DIR') {
        if ([string]::IsNullOrEmpty($env:FI_AUTH_INSTALL_DIR)) {
            Stop-FiAuthInstall 'FI_AUTH_INSTALL_DIR is empty'
        }
        return [string]$env:FI_AUTH_INSTALL_DIR
    }
    return Get-FiAuthDefaultInstallDir
}

# Parse the /tag/<tag> suffix from a GitHub Releases URL.
function Get-FiAuthTagFromUrl {
    param([Parameter(Mandatory = $true)][string]$Url)
    $trimmed = $Url
    $query = $trimmed.IndexOf('?')
    if ($query -ge 0) {
        $trimmed = $trimmed.Substring(0, $query)
    }
    $fragment = $trimmed.IndexOf('#')
    if ($fragment -ge 0) {
        $trimmed = $trimmed.Substring(0, $fragment)
    }
    $trimmed = $trimmed.TrimEnd('/')
    $marker = '/tag/'
    $idx = $trimmed.LastIndexOf($marker, [System.StringComparison]::OrdinalIgnoreCase)
    if ($idx -lt 0) {
        Stop-FiAuthInstall "could not parse a release tag from: $Url"
    }
    $tag = $trimmed.Substring($idx + $marker.Length)
    if ([string]::IsNullOrEmpty($tag) -or -not (Test-FiAuthReleaseTag $tag)) {
        Stop-FiAuthInstall "latest release URL did not contain a valid tag: $Url"
    }
    return $tag
}

function New-FiAuthHttpClient {
    Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue
    $handler = New-Object System.Net.Http.HttpClientHandler
    $handler.AllowAutoRedirect = $true
    $client = New-Object System.Net.Http.HttpClient($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(120)
    $client.DefaultRequestHeaders.UserAgent.ParseAdd('fi-auth-install')
    return $client
}

function Get-FiAuthLatestUrl {
    if (Test-FiAuthEnvSet 'FI_AUTH_LATEST_URL') {
        if ([string]::IsNullOrEmpty($env:FI_AUTH_LATEST_URL)) {
            Stop-FiAuthInstall 'FI_AUTH_LATEST_URL is empty'
        }
        return [string]$env:FI_AUTH_LATEST_URL
    }
    return $script:FiAuthDefaultLatestUrl
}

function Resolve-FiAuthLatestTag {
    $latestUrl = Get-FiAuthLatestUrl
    Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue
    $handler = New-Object System.Net.Http.HttpClientHandler
    # Follow Location by hand so Windows PowerShell 5.1 and PowerShell 7
    # both expose the final /releases/tag/<tag> URL.
    $handler.AllowAutoRedirect = $false
    $client = New-Object System.Net.Http.HttpClient($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(120)
    $client.DefaultRequestHeaders.UserAgent.ParseAdd('fi-auth-install')
    $response = $null
    try {
        $current = $latestUrl
        $final = $null
        for ($i = 0; $i -lt 8; $i++) {
            try {
                $response = $client.GetAsync($current).GetAwaiter().GetResult()
            } catch {
                Stop-FiAuthInstall "could not resolve the latest release from $latestUrl"
            }
            $code = [int]$response.StatusCode
            if ($code -ge 300 -and $code -lt 400) {
                $location = $response.Headers.Location
                $response.Dispose()
                $response = $null
                if ($null -eq $location) {
                    Stop-FiAuthInstall "could not resolve the latest release from $latestUrl"
                }
                if ($location.IsAbsoluteUri) {
                    $current = [string]$location.AbsoluteUri
                } else {
                    $current = [string](New-Object System.Uri((New-Object System.Uri($current)), $location)).AbsoluteUri
                }
                continue
            }
            if (-not $response.IsSuccessStatusCode) {
                Stop-FiAuthInstall "could not resolve the latest release from $latestUrl"
            }
            $final = $current
            break
        }
        if ([string]::IsNullOrEmpty($final)) {
            Stop-FiAuthInstall "could not resolve the latest release from $latestUrl"
        }
        return Get-FiAuthTagFromUrl $final
    } finally {
        if ($null -ne $response) {
            $response.Dispose()
        }
        $client.Dispose()
        $handler.Dispose()
    }
}

function Resolve-FiAuthVersion {
    if (Test-FiAuthEnvSet 'FI_AUTH_VERSION') {
        if ([string]::IsNullOrEmpty($env:FI_AUTH_VERSION) -or -not (Test-FiAuthReleaseTag $env:FI_AUTH_VERSION)) {
            Stop-FiAuthInstall 'FI_AUTH_VERSION must be a release tag such as v0.3.0'
        }
        return [string]$env:FI_AUTH_VERSION
    }
    return Resolve-FiAuthLatestTag
}

function Get-FiAuthDownloadBase {
    $base = $script:FiAuthDefaultDownloadBase
    if (Test-FiAuthEnvSet 'FI_AUTH_DOWNLOAD_BASE') {
        $base = [string]$env:FI_AUTH_DOWNLOAD_BASE
    }
    $base = $base.TrimEnd('/')
    if ([string]::IsNullOrEmpty($base)) {
        Stop-FiAuthInstall 'download base URL is empty'
    }
    return $base
}

function Save-FiAuthDownload {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$Destination
    )
    $client = New-FiAuthHttpClient
    $response = $null
    $stream = $null
    $file = $null
    try {
        try {
            $response = $client.GetAsync($Url).GetAwaiter().GetResult()
        } catch {
            Stop-FiAuthInstall "download failed: $Url"
        }
        if (-not $response.IsSuccessStatusCode) {
            Stop-FiAuthInstall "download failed: $Url"
        }
        $stream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
        $file = [System.IO.File]::Create($Destination)
        $buffer = New-Object byte[] 8192
        $total = [int64]0
        $limit = [int64]33554432
        while (($read = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            $total += $read
            if ($total -gt $limit) {
                Stop-FiAuthInstall "download exceeded size cap: $Url"
            }
            $file.Write($buffer, 0, $read)
        }
    } catch {
        if ($_.Exception.Message -like 'fi-auth install:*') {
            throw
        }
        Stop-FiAuthInstall "download failed: $Url"
    } finally {
        if ($null -ne $file) {
            $file.Dispose()
        }
        if ($null -ne $stream) {
            $stream.Dispose()
        }
        if ($null -ne $response) {
            $response.Dispose()
        }
        $client.Dispose()
    }
    if (-not (Test-Path -LiteralPath $Destination -PathType Leaf)) {
        Stop-FiAuthInstall "download did not produce a file: $Url"
    }
}

# Look up the SHA-256 hex digest for $WantName in a SHA256SUMS.txt file.
# Accepts the GNU coreutils format: "<hash>  <name>" or "<hash> *<name>".
function Get-FiAuthExpectedHash {
    param(
        [Parameter(Mandatory = $true)][string]$SumsFile,
        [Parameter(Mandatory = $true)][string]$WantName
    )
    if (-not (Test-Path -LiteralPath $SumsFile -PathType Leaf)) {
        return $null
    }
    $found = $null
    foreach ($line in [System.IO.File]::ReadAllLines($SumsFile)) {
        if ([string]::IsNullOrEmpty($line)) {
            continue
        }
        $hash = $line
        $name = ''
        $space = $line.IndexOfAny(@([char]' ', [char]"`t"))
        if ($space -ge 0) {
            $hash = $line.Substring(0, $space)
            $name = $line.Substring($space).TrimStart([char[]]@([char]' ', [char]"`t"))
        }
        if ($name.StartsWith('*')) {
            $name = $name.Substring(1)
        }
        if ($name -eq $WantName) {
            $found = $hash
            break
        }
    }
    if ([string]::IsNullOrEmpty($found)) {
        return $null
    }
    if ($found.Length -ne 64) {
        return $null
    }
    if ($found -notmatch '^[0123456789abcdefABCDEF]+$') {
        return $null
    }
    return $found.ToLowerInvariant()
}

function Test-FiAuthChecksum {
    param(
        [Parameter(Mandatory = $true)][string]$ArchivePath,
        [Parameter(Mandatory = $true)][string]$SumsPath,
        [Parameter(Mandatory = $true)][string]$ArchiveName
    )
    if (-not (Test-Path -LiteralPath $SumsPath -PathType Leaf)) {
        Stop-FiAuthInstall 'SHA256SUMS.txt is missing'
    }
    $expected = Get-FiAuthExpectedHash -SumsFile $SumsPath -WantName $ArchiveName
    if ([string]::IsNullOrEmpty($expected)) {
        Stop-FiAuthInstall "SHA256SUMS.txt has no SHA-256 entry for $ArchiveName"
    }
    try {
        $actual = (Get-FileHash -LiteralPath $ArchivePath -Algorithm SHA256).Hash
    } catch {
        Stop-FiAuthInstall "could not hash $ArchiveName"
    }
    if ([string]::IsNullOrEmpty($actual)) {
        Stop-FiAuthInstall "could not hash $ArchiveName"
    }
    if ($actual.ToLowerInvariant() -ne $expected) {
        Stop-FiAuthInstall "checksum mismatch for $ArchiveName"
    }
}

function Test-FiAuthPathContainsDir {
    param([Parameter(Mandatory = $true)][string]$Dir)
    $pathValue = $env:PATH
    if ([string]::IsNullOrEmpty($pathValue)) {
        $pathValue = $env:Path
    }
    if ([string]::IsNullOrEmpty($pathValue)) {
        return $false
    }
    try {
        $want = [System.IO.Path]::GetFullPath($Dir).TrimEnd('\', '/')
    } catch {
        $want = $Dir.TrimEnd('\', '/')
    }
    $comparison = [System.StringComparison]::OrdinalIgnoreCase
    foreach ($entry in $pathValue.Split([System.IO.Path]::PathSeparator)) {
        if ([string]::IsNullOrWhiteSpace($entry)) {
            continue
        }
        try {
            $full = [System.IO.Path]::GetFullPath($entry).TrimEnd('\', '/')
        } catch {
            $full = $entry.TrimEnd('\', '/')
        }
        if ([string]::Equals($full, $want, $comparison)) {
            return $true
        }
    }
    return $false
}

function Remove-FiAuthOldBinary {
    param([Parameter(Mandatory = $true)][string]$DestDir)
    $oldPath = Join-Path $DestDir 'fi-auth.exe.old'
    if (Test-Path -LiteralPath $oldPath) {
        Remove-Item -LiteralPath $oldPath -Force -ErrorAction SilentlyContinue
    }
}

function Install-FiAuthBinary {
    param(
        [Parameter(Mandatory = $true)][string]$Source,
        [Parameter(Mandatory = $true)][string]$DestDir
    )
    if (-not (Test-Path -LiteralPath $DestDir -PathType Container)) {
        New-Item -ItemType Directory -Path $DestDir -Force | Out-Null
    }
    Remove-FiAuthOldBinary -DestDir $DestDir
    $tmpName = '.fi-auth.' + [guid]::NewGuid().ToString('N') + '.tmp'
    $tmpPath = Join-Path $DestDir $tmpName
    $destPath = Join-Path $DestDir 'fi-auth.exe'
    $oldPath = Join-Path $DestDir 'fi-auth.exe.old'
    try {
        Copy-Item -LiteralPath $Source -Destination $tmpPath -Force
        if (Test-Path -LiteralPath $destPath -PathType Leaf) {
            # A running fi-auth.exe cannot be overwritten. Rename it aside,
            # place the new binary, and delete .old on the next run.
            if (Test-Path -LiteralPath $oldPath) {
                Remove-Item -LiteralPath $oldPath -Force
            }
            Move-Item -LiteralPath $destPath -Destination $oldPath -Force
            try {
                Move-Item -LiteralPath $tmpPath -Destination $destPath -Force
            } catch {
                if (-not (Test-Path -LiteralPath $destPath) -and (Test-Path -LiteralPath $oldPath)) {
                    Move-Item -LiteralPath $oldPath -Destination $destPath -Force -ErrorAction SilentlyContinue
                }
                throw
            }
        } else {
            Move-Item -LiteralPath $tmpPath -Destination $destPath -Force
        }
    } catch {
        if (Test-Path -LiteralPath $tmpPath) {
            Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
        }
        if ($_.Exception.Message -like 'fi-auth install:*') {
            throw
        }
        Stop-FiAuthInstall "could not install fi-auth.exe to $destPath"
    }
}

function Write-FiAuthPathGuidance {
    param([Parameter(Mandatory = $true)][string]$InstallDir)
    Write-Output ''
    Write-Output "$InstallDir is not on PATH."
    Write-Output 'Add it for this session:'
    Write-Output ''
    Write-Output ('  $env:Path = "' + $InstallDir + ';$env:Path"')
    Write-Output ''
    Write-Output 'To persist it for your user account, add that directory to the user PATH'
    Write-Output 'in Windows Settings, or run:'
    Write-Output ''
    Write-Output ('  [Environment]::SetEnvironmentVariable("Path", "' + $InstallDir + ';" + [Environment]::GetEnvironmentVariable("Path", "User"), "User")')
}

function Invoke-FiAuthInstall {
    $workdir = $null
    try {
        $arch = Get-FiAuthHostArch
        if ([string]::IsNullOrEmpty($arch)) {
            Stop-FiAuthInstall 'could not detect architecture'
        }
        $target = Get-FiAuthTarget $arch
        $tag = Resolve-FiAuthVersion
        $archive = "fi-auth-$tag-$target.zip"
        $base = Get-FiAuthDownloadBase
        $installDir = Get-FiAuthInstallDir

        $workdir = Join-Path ([System.IO.Path]::GetTempPath()) ('fi-auth-install-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $workdir | Out-Null

        $archivePath = Join-Path $workdir $archive
        $sumsPath = Join-Path $workdir 'SHA256SUMS.txt'
        if (Test-FiAuthEnvSet 'FI_AUTH_ARCHIVE') {
            if (-not (Test-FiAuthEnvSet 'FI_AUTH_SUMS')) {
                Stop-FiAuthInstall 'FI_AUTH_ARCHIVE requires FI_AUTH_SUMS'
            }
            if ([string]::IsNullOrEmpty($env:FI_AUTH_ARCHIVE) -or -not (Test-Path -LiteralPath $env:FI_AUTH_ARCHIVE -PathType Leaf)) {
                Stop-FiAuthInstall 'FI_AUTH_ARCHIVE is missing'
            }
            if ([string]::IsNullOrEmpty($env:FI_AUTH_SUMS) -or -not (Test-Path -LiteralPath $env:FI_AUTH_SUMS -PathType Leaf)) {
                Stop-FiAuthInstall 'FI_AUTH_SUMS is missing'
            }
            Copy-Item -LiteralPath $env:FI_AUTH_ARCHIVE -Destination $archivePath
            Copy-Item -LiteralPath $env:FI_AUTH_SUMS -Destination $sumsPath
        } else {
            Save-FiAuthDownload -Url "$base/$tag/$archive" -Destination $archivePath
            Save-FiAuthDownload -Url "$base/$tag/SHA256SUMS.txt" -Destination $sumsPath
        }
        Test-FiAuthChecksum -ArchivePath $archivePath -SumsPath $sumsPath -ArchiveName $archive

        $extractDir = Join-Path $workdir 'extract'
        New-Item -ItemType Directory -Path $extractDir | Out-Null
        try {
            Expand-Archive -LiteralPath $archivePath -DestinationPath $extractDir -Force
        } catch {
            Stop-FiAuthInstall "could not extract $archive"
        }
        $exePath = Join-Path $extractDir 'fi-auth.exe'
        if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
            Stop-FiAuthInstall "archive $archive did not contain fi-auth.exe at the archive root"
        }

        Install-FiAuthBinary -Source $exePath -DestDir $installDir

        Write-Output "Installed fi-auth $tag to $(Join-Path $installDir 'fi-auth.exe')"

        if (-not (Test-FiAuthPathContainsDir $installDir)) {
            Write-FiAuthPathGuidance $installDir
        }

        Write-Output ''
        Write-Output 'Next steps:'
        Write-Output '  fi-auth --login'
        Write-Output '  fi-auth --install grok'
        Write-Output '  fi-auth --install goose'
    } finally {
        if (-not [string]::IsNullOrEmpty($workdir) -and (Test-Path -LiteralPath $workdir)) {
            Remove-Item -LiteralPath $workdir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

if ($env:FI_AUTH_INSTALL_LIB -ne '1') {
    try {
        Invoke-FiAuthInstall
    } catch {
        $text = $_.Exception.Message
        if ($text -notlike 'fi-auth install:*') {
            $text = "fi-auth install: $text"
        }
        [Console]::Error.WriteLine($text)
        if ($script:FiAuthInvokedAsFile) {
            exit 1
        }
        throw
    }
}
