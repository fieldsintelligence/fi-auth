# Install the fi-token binary from a GitHub Release.
#
#   irm https://fieldsintelligence.com/install/fi-token.ps1 | iex
#
# Works on Windows PowerShell 5.1+ and PowerShell 7+ (pwsh), both as a
# downloaded script file and through the irm | iex one-liner.
#
# Optional environment:
#   FI_TOKEN_VERSION      Pin a release tag such as v0.3.0. When unset, the
#                         latest GitHub Release tag is resolved by following
#                         the /releases/latest redirect.
#   FI_TOKEN_INSTALL_DIR  Destination directory. Default:
#                         %LOCALAPPDATA%\Programs\fi-token\bin
#                         (Join-Path $env:LOCALAPPDATA 'Programs\fi-token\bin').
#                         If LOCALAPPDATA is unset, $HOME\.local\bin.
#
# Test seams (production defaults stay in force when these are unset):
#   FI_TOKEN_ARCH, FI_TOKEN_DOWNLOAD_BASE, FI_TOKEN_LATEST_URL
#   FI_TOKEN_INSTALL_LIB=1  Dot-source this file without running the installer.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Windows PowerShell 5.1 may still default to TLS 1.0. GitHub requires TLS 1.2+.
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    # PowerShell 7 uses HttpClient; TLS 1.2+ is already the default there.
}

$script:FiTokenDefaultDownloadBase = 'https://github.com/fieldsintelligence/fi-token/releases/download'
$script:FiTokenDefaultLatestUrl = 'https://github.com/fieldsintelligence/fi-token/releases/latest'
$script:FiTokenWindowsTarget = 'x86_64-pc-windows-msvc'
$script:FiTokenReleaseTagPattern = '^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$'
$script:FiTokenInvokedAsFile = -not [string]::IsNullOrEmpty($PSCommandPath)

function Stop-FiTokenInstall {
    param([Parameter(Mandatory = $true)][string]$Message)
    throw "fi-token install: $Message"
}

function Test-FiTokenEnvSet {
    param([Parameter(Mandatory = $true)][string]$Name)
    # GetEnvironmentVariable returns $null when unset and '' when set empty.
    # Test-Path Env:NAME is false for an empty value on some hosts.
    return $null -ne [Environment]::GetEnvironmentVariable($Name, 'Process')
}

function Test-FiTokenReleaseTag {
    param([AllowNull()][string]$Tag)
    if ([string]::IsNullOrEmpty($Tag)) {
        return $false
    }
    return [regex]::IsMatch($Tag, $script:FiTokenReleaseTagPattern)
}

function Get-FiTokenHostArch {
    if (Test-FiTokenEnvSet 'FI_TOKEN_ARCH') {
        return [string]$env:FI_TOKEN_ARCH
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
        Stop-FiTokenInstall 'could not detect architecture'
    }
}

function Get-FiTokenTarget {
    param([Parameter(Mandatory = $true)][string]$Arch)
    switch -Regex ($Arch) {
        '^(x86_64|amd64|x64)$' {
            return $script:FiTokenWindowsTarget
        }
        default {
            Stop-FiTokenInstall "unsupported architecture: $Arch (supported: x86_64, AMD64)"
        }
    }
}

function Get-FiTokenDefaultInstallDir {
    if (-not [string]::IsNullOrEmpty($env:LOCALAPPDATA)) {
        return Join-Path $env:LOCALAPPDATA 'Programs\fi-token\bin'
    }
    $homeDir = $HOME
    if ([string]::IsNullOrEmpty($homeDir)) {
        $homeDir = $env:USERPROFILE
    }
    if ([string]::IsNullOrEmpty($homeDir)) {
        Stop-FiTokenInstall 'LOCALAPPDATA is not set; set FI_TOKEN_INSTALL_DIR to choose an install directory'
    }
    return Join-Path $homeDir '.local\bin'
}

function Get-FiTokenInstallDir {
    if (Test-FiTokenEnvSet 'FI_TOKEN_INSTALL_DIR') {
        if ([string]::IsNullOrEmpty($env:FI_TOKEN_INSTALL_DIR)) {
            Stop-FiTokenInstall 'FI_TOKEN_INSTALL_DIR is empty'
        }
        return [string]$env:FI_TOKEN_INSTALL_DIR
    }
    return Get-FiTokenDefaultInstallDir
}

# Parse the /tag/<tag> suffix from a GitHub Releases URL.
function Get-FiTokenTagFromUrl {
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
        Stop-FiTokenInstall "could not parse a release tag from: $Url"
    }
    $tag = $trimmed.Substring($idx + $marker.Length)
    if ([string]::IsNullOrEmpty($tag) -or -not (Test-FiTokenReleaseTag $tag)) {
        Stop-FiTokenInstall "latest release URL did not contain a valid tag: $Url"
    }
    return $tag
}

function New-FiTokenHttpClient {
    Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue
    $handler = New-Object System.Net.Http.HttpClientHandler
    $handler.AllowAutoRedirect = $true
    $client = New-Object System.Net.Http.HttpClient($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(120)
    $client.DefaultRequestHeaders.UserAgent.ParseAdd('fi-token-install')
    return $client
}

function Get-FiTokenLatestUrl {
    if (Test-FiTokenEnvSet 'FI_TOKEN_LATEST_URL') {
        if ([string]::IsNullOrEmpty($env:FI_TOKEN_LATEST_URL)) {
            Stop-FiTokenInstall 'FI_TOKEN_LATEST_URL is empty'
        }
        return [string]$env:FI_TOKEN_LATEST_URL
    }
    return $script:FiTokenDefaultLatestUrl
}

function Resolve-FiTokenLatestTag {
    $latestUrl = Get-FiTokenLatestUrl
    Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue
    $handler = New-Object System.Net.Http.HttpClientHandler
    # Follow Location by hand so Windows PowerShell 5.1 and PowerShell 7
    # both expose the final /releases/tag/<tag> URL.
    $handler.AllowAutoRedirect = $false
    $client = New-Object System.Net.Http.HttpClient($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(120)
    $client.DefaultRequestHeaders.UserAgent.ParseAdd('fi-token-install')
    $response = $null
    try {
        $current = $latestUrl
        $final = $null
        for ($i = 0; $i -lt 8; $i++) {
            try {
                $response = $client.GetAsync($current).GetAwaiter().GetResult()
            } catch {
                Stop-FiTokenInstall "could not resolve the latest release from $latestUrl"
            }
            $code = [int]$response.StatusCode
            if ($code -ge 300 -and $code -lt 400) {
                $location = $response.Headers.Location
                $response.Dispose()
                $response = $null
                if ($null -eq $location) {
                    Stop-FiTokenInstall "could not resolve the latest release from $latestUrl"
                }
                if ($location.IsAbsoluteUri) {
                    $current = [string]$location.AbsoluteUri
                } else {
                    $current = [string](New-Object System.Uri((New-Object System.Uri($current)), $location)).AbsoluteUri
                }
                continue
            }
            if (-not $response.IsSuccessStatusCode) {
                Stop-FiTokenInstall "could not resolve the latest release from $latestUrl"
            }
            $final = $current
            break
        }
        if ([string]::IsNullOrEmpty($final)) {
            Stop-FiTokenInstall "could not resolve the latest release from $latestUrl"
        }
        return Get-FiTokenTagFromUrl $final
    } finally {
        if ($null -ne $response) {
            $response.Dispose()
        }
        $client.Dispose()
        $handler.Dispose()
    }
}

function Resolve-FiTokenVersion {
    if (Test-FiTokenEnvSet 'FI_TOKEN_VERSION') {
        if ([string]::IsNullOrEmpty($env:FI_TOKEN_VERSION) -or -not (Test-FiTokenReleaseTag $env:FI_TOKEN_VERSION)) {
            Stop-FiTokenInstall 'FI_TOKEN_VERSION must be a release tag such as v0.3.0'
        }
        return [string]$env:FI_TOKEN_VERSION
    }
    return Resolve-FiTokenLatestTag
}

function Get-FiTokenDownloadBase {
    $base = $script:FiTokenDefaultDownloadBase
    if (Test-FiTokenEnvSet 'FI_TOKEN_DOWNLOAD_BASE') {
        $base = [string]$env:FI_TOKEN_DOWNLOAD_BASE
    }
    $base = $base.TrimEnd('/')
    if ([string]::IsNullOrEmpty($base)) {
        Stop-FiTokenInstall 'download base URL is empty'
    }
    return $base
}

function Save-FiTokenDownload {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$Destination
    )
    $client = New-FiTokenHttpClient
    $response = $null
    $stream = $null
    $file = $null
    try {
        try {
            $response = $client.GetAsync($Url).GetAwaiter().GetResult()
        } catch {
            Stop-FiTokenInstall "download failed: $Url"
        }
        if (-not $response.IsSuccessStatusCode) {
            Stop-FiTokenInstall "download failed: $Url"
        }
        $stream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
        $file = [System.IO.File]::Create($Destination)
        $stream.CopyTo($file)
    } catch {
        if ($_.Exception.Message -like 'fi-token install:*') {
            throw
        }
        Stop-FiTokenInstall "download failed: $Url"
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
        Stop-FiTokenInstall "download did not produce a file: $Url"
    }
}

# Look up the SHA-256 hex digest for $WantName in a SHA256SUMS.txt file.
# Accepts the GNU coreutils format: "<hash>  <name>" or "<hash> *<name>".
function Get-FiTokenExpectedHash {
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

function Test-FiTokenChecksum {
    param(
        [Parameter(Mandatory = $true)][string]$ArchivePath,
        [Parameter(Mandatory = $true)][string]$SumsPath,
        [Parameter(Mandatory = $true)][string]$ArchiveName
    )
    if (-not (Test-Path -LiteralPath $SumsPath -PathType Leaf)) {
        Stop-FiTokenInstall 'SHA256SUMS.txt is missing'
    }
    $expected = Get-FiTokenExpectedHash -SumsFile $SumsPath -WantName $ArchiveName
    if ([string]::IsNullOrEmpty($expected)) {
        Stop-FiTokenInstall "SHA256SUMS.txt has no SHA-256 entry for $ArchiveName"
    }
    try {
        $actual = (Get-FileHash -LiteralPath $ArchivePath -Algorithm SHA256).Hash
    } catch {
        Stop-FiTokenInstall "could not hash $ArchiveName"
    }
    if ([string]::IsNullOrEmpty($actual)) {
        Stop-FiTokenInstall "could not hash $ArchiveName"
    }
    if ($actual.ToLowerInvariant() -ne $expected) {
        Stop-FiTokenInstall "checksum mismatch for $ArchiveName"
    }
}

function Test-FiTokenPathContainsDir {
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

function Install-FiTokenBinary {
    param(
        [Parameter(Mandatory = $true)][string]$Source,
        [Parameter(Mandatory = $true)][string]$DestDir
    )
    if (-not (Test-Path -LiteralPath $DestDir -PathType Container)) {
        New-Item -ItemType Directory -Path $DestDir -Force | Out-Null
    }
    $tmpName = '.fi-token.' + [guid]::NewGuid().ToString('N') + '.tmp'
    $tmpPath = Join-Path $DestDir $tmpName
    $destPath = Join-Path $DestDir 'fi-token.exe'
    try {
        Copy-Item -LiteralPath $Source -Destination $tmpPath -Force
        Move-Item -LiteralPath $tmpPath -Destination $destPath -Force
    } catch {
        if (Test-Path -LiteralPath $tmpPath) {
            Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
        }
        if ($_.Exception.Message -like 'fi-token install:*') {
            throw
        }
        Stop-FiTokenInstall "could not install fi-token.exe to $destPath"
    }
}

function Write-FiTokenPathGuidance {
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

function Invoke-FiTokenInstall {
    $workdir = $null
    try {
        $arch = Get-FiTokenHostArch
        if ([string]::IsNullOrEmpty($arch)) {
            Stop-FiTokenInstall 'could not detect architecture'
        }
        $target = Get-FiTokenTarget $arch
        $tag = Resolve-FiTokenVersion
        $archive = "fi-token-$tag-$target.zip"
        $base = Get-FiTokenDownloadBase
        $installDir = Get-FiTokenInstallDir

        $workdir = Join-Path ([System.IO.Path]::GetTempPath()) ('fi-token-install-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $workdir | Out-Null

        $archivePath = Join-Path $workdir $archive
        $sumsPath = Join-Path $workdir 'SHA256SUMS.txt'
        Save-FiTokenDownload -Url "$base/$tag/$archive" -Destination $archivePath
        Save-FiTokenDownload -Url "$base/$tag/SHA256SUMS.txt" -Destination $sumsPath
        Test-FiTokenChecksum -ArchivePath $archivePath -SumsPath $sumsPath -ArchiveName $archive

        $extractDir = Join-Path $workdir 'extract'
        New-Item -ItemType Directory -Path $extractDir | Out-Null
        try {
            Expand-Archive -LiteralPath $archivePath -DestinationPath $extractDir -Force
        } catch {
            Stop-FiTokenInstall "could not extract $archive"
        }
        $exePath = Join-Path $extractDir 'fi-token.exe'
        if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
            Stop-FiTokenInstall "archive $archive did not contain fi-token.exe at the archive root"
        }

        Install-FiTokenBinary -Source $exePath -DestDir $installDir

        Write-Output "Installed fi-token $tag to $(Join-Path $installDir 'fi-token.exe')"

        if (-not (Test-FiTokenPathContainsDir $installDir)) {
            Write-FiTokenPathGuidance $installDir
        }

        Write-Output ''
        Write-Output 'Next steps:'
        Write-Output '  fi-token login'
        Write-Output '  fi-token install grok'
        Write-Output '  fi-token install goose'
    } finally {
        if (-not [string]::IsNullOrEmpty($workdir) -and (Test-Path -LiteralPath $workdir)) {
            Remove-Item -LiteralPath $workdir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

if ($env:FI_TOKEN_INSTALL_LIB -ne '1') {
    try {
        Invoke-FiTokenInstall
    } catch {
        $text = $_.Exception.Message
        if ($text -notlike 'fi-token install:*') {
            $text = "fi-token install: $text"
        }
        [Console]::Error.WriteLine($text)
        if ($script:FiTokenInvokedAsFile) {
            exit 1
        }
        throw
    }
}
