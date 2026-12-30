# Tests for the Windows installer at ./install.ps1.
# Hermetic: no GitHub network. Uses architecture/URL overrides and a
# loopback HTTP server for downloads and latest-tag redirect parsing.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $PSScriptRoot
$InstallPs1 = Join-Path $Root 'install.ps1'
$WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ('fi-auth-install-tests-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $WorkDir | Out-Null

$script:Server = $null
$script:ServerPowerShell = $null
$script:ServerHandle = $null
$script:ServerState = $null
$script:DownloadBase = $null
$script:LatestUrl = $null
$PinTag = 'v0.3.0'
$WindowsTarget = 'x86_64-pc-windows-msvc'
$ArchiveName = "fi-auth-$PinTag-$WindowsTarget.zip"
$PwshPath = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName

function Stop-TestServer {
    if ($null -ne $script:ServerState) {
        $script:ServerState.Stop = $true
    }
    if ($null -ne $script:Server) {
        try { $script:Server.Stop() } catch { }
        try { $script:Server.Close() } catch { }
        $script:Server = $null
    }
    if ($null -ne $script:ServerPowerShell) {
        try { $script:ServerPowerShell.Stop() } catch { }
        try { $script:ServerPowerShell.Dispose() } catch { }
        $script:ServerPowerShell = $null
        $script:ServerHandle = $null
    }
}

function Cleanup-Tests {
    Stop-TestServer
    if (Test-Path -LiteralPath $WorkDir) {
        Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Fail-Test {
    param([string]$Message)
    throw "FAIL: $Message"
}

function Pass-Test {
    param([string]$Message)
    Write-Output "ok: $Message"
}

function Assert-Eq {
    param($Got, $Want, [string]$Message)
    if ("$Got" -ne "$Want") {
        Fail-Test "$Message (got '$Got', want '$Want')"
    }
}

function Assert-Contains {
    param([string]$Haystack, [string]$Needle, [string]$Message)
    if (-not $Haystack.Contains($Needle)) {
        Fail-Test "$Message (missing '$Needle' in: $Haystack)"
    }
}

function Assert-NotContains {
    param([string]$Haystack, [string]$Needle, [string]$Message)
    if ($Haystack.Contains($Needle)) {
        Fail-Test "$Message (unexpected '$Needle' in: $Haystack)"
    }
}

function Clear-FiAuthTestEnv {
    foreach ($name in @(
            'FI_AUTH_VERSION',
            'FI_AUTH_INSTALL_DIR',
            'FI_AUTH_ARCH',
            'FI_AUTH_DOWNLOAD_BASE',
            'FI_AUTH_LATEST_URL',
            'FI_AUTH_INSTALL_LIB',
            'FI_AUTH_ARCHIVE',
            'FI_AUTH_SUMS'
        )) {
        if (Test-Path -LiteralPath "Env:$name") {
            Remove-Item -LiteralPath "Env:$name"
        }
    }
}

# Call an installer function in a child process so a terminating error
# cannot abort this script.
function Invoke-Lib {
    param(
        [Parameter(Mandatory = $true)][string]$Command,
        [hashtable]$EnvVars
    )
    $prev = @{}
    foreach ($name in @(
            'FI_AUTH_VERSION',
            'FI_AUTH_INSTALL_DIR',
            'FI_AUTH_ARCH',
            'FI_AUTH_DOWNLOAD_BASE',
            'FI_AUTH_LATEST_URL',
            'FI_AUTH_INSTALL_LIB',
            'FI_AUTH_ARCHIVE',
            'FI_AUTH_SUMS',
            'LOCALAPPDATA'
        )) {
        if (Test-Path -LiteralPath "Env:$name") {
            $prev[$name] = [string](Get-Item -LiteralPath "Env:$name").Value
        } else {
            $prev[$name] = $null
        }
    }
    try {
        Clear-FiAuthTestEnv
        $env:FI_AUTH_INSTALL_LIB = '1'
        if ($null -ne $EnvVars) {
            foreach ($key in $EnvVars.Keys) {
                Set-Item -LiteralPath "Env:$key" -Value ([string]$EnvVars[$key])
            }
        }
        $wrapper = Join-Path $WorkDir ('lib-' + [guid]::NewGuid().ToString('N') + '.ps1')
        $escapedInstall = $InstallPs1.Replace("'", "''")
        $lines = @(
            'Set-StrictMode -Version Latest'
            '$ErrorActionPreference = ''Stop'''
            "`$env:FI_AUTH_INSTALL_LIB = '1'"
        )
        if ($null -ne $EnvVars) {
            foreach ($key in $EnvVars.Keys) {
                $escapedVal = ([string]$EnvVars[$key]).Replace("'", "''")
                $lines += "`$env:$key = '$escapedVal'"
            }
        }
        $lines += ". '$escapedInstall'"
        $lines += $Command
        $lines | Set-Content -LiteralPath $wrapper -Encoding utf8
        $stdoutFile = Join-Path $WorkDir ('lib-out-' + [guid]::NewGuid().ToString('N') + '.txt')
        $stderrFile = Join-Path $WorkDir ('lib-err-' + [guid]::NewGuid().ToString('N') + '.txt')
        $proc = Start-Process -FilePath $PwshPath -ArgumentList @('-NoProfile', '-File', $wrapper) -Wait -PassThru -NoNewWindow -RedirectStandardOutput $stdoutFile -RedirectStandardError $stderrFile
        $stdout = ''
        $stderr = ''
        if (Test-Path -LiteralPath $stdoutFile) {
            $stdout = [System.IO.File]::ReadAllText($stdoutFile)
        }
        if (Test-Path -LiteralPath $stderrFile) {
            $stderr = [System.IO.File]::ReadAllText($stderrFile)
        }
        return @{
            ExitCode = $proc.ExitCode
            StdOut   = $stdout.TrimEnd()
            StdErr   = $stderr.TrimEnd()
            Combined = (($stdout + $stderr).TrimEnd())
        }
    } finally {
        foreach ($name in $prev.Keys) {
            if ($null -eq $prev[$name]) {
                if (Test-Path -LiteralPath "Env:$name") {
                    Remove-Item -LiteralPath "Env:$name"
                }
            } else {
                Set-Item -LiteralPath "Env:$name" -Value $prev[$name]
            }
        }
    }
}

function Invoke-Installer {
    param([hashtable]$EnvVars)
    $prev = @{}
    $names = @(
        'FI_AUTH_VERSION',
        'FI_AUTH_INSTALL_DIR',
        'FI_AUTH_ARCH',
        'FI_AUTH_DOWNLOAD_BASE',
        'FI_AUTH_LATEST_URL',
        'FI_AUTH_INSTALL_LIB',
        'FI_AUTH_ARCHIVE',
        'FI_AUTH_SUMS',
        'PATH',
        'LOCALAPPDATA'
    )
    foreach ($name in $names) {
        if (Test-Path -LiteralPath "Env:$name") {
            $prev[$name] = [string](Get-Item -LiteralPath "Env:$name").Value
        } else {
            $prev[$name] = $null
        }
    }
    try {
        Clear-FiAuthTestEnv
        if ($null -ne $EnvVars) {
            foreach ($key in $EnvVars.Keys) {
                if ($null -eq $EnvVars[$key]) {
                    if (Test-Path -LiteralPath "Env:$key") {
                        Remove-Item -LiteralPath "Env:$key"
                    }
                } else {
                    Set-Item -LiteralPath "Env:$key" -Value ([string]$EnvVars[$key])
                }
            }
        }
        $stdoutFile = Join-Path $WorkDir ('inst-out-' + [guid]::NewGuid().ToString('N') + '.txt')
        $stderrFile = Join-Path $WorkDir ('inst-err-' + [guid]::NewGuid().ToString('N') + '.txt')
        $proc = Start-Process -FilePath $PwshPath -ArgumentList @('-NoProfile', '-File', $InstallPs1) -Wait -PassThru -NoNewWindow -RedirectStandardOutput $stdoutFile -RedirectStandardError $stderrFile
        $stdout = ''
        $stderr = ''
        if (Test-Path -LiteralPath $stdoutFile) {
            $stdout = [System.IO.File]::ReadAllText($stdoutFile)
        }
        if (Test-Path -LiteralPath $stderrFile) {
            $stderr = [System.IO.File]::ReadAllText($stderrFile)
        }
        return @{
            ExitCode = $proc.ExitCode
            StdOut   = $stdout.TrimEnd()
            StdErr   = $stderr.TrimEnd()
            Combined = (($stdout + $stderr).TrimEnd())
        }
    } finally {
        foreach ($name in $prev.Keys) {
            if ($null -eq $prev[$name]) {
                if (Test-Path -LiteralPath "Env:$name") {
                    Remove-Item -LiteralPath "Env:$name"
                }
            } else {
                Set-Item -LiteralPath "Env:$name" -Value $prev[$name]
            }
        }
    }
}

function Start-TestServer {
    param(
        [Parameter(Mandatory = $true)][string]$ReleaseRoot,
        [Parameter(Mandatory = $true)][string]$LatestTag
    )
    Stop-TestServer
    $tcp = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $tcp.Start()
    $port = ([System.Net.IPEndPoint]$tcp.LocalEndpoint).Port
    $tcp.Stop()

    $listener = [System.Net.HttpListener]::new()
    $prefix = "http://127.0.0.1:$port/"
    $listener.Prefixes.Add($prefix)
    $listener.Start()

    $state = [hashtable]::Synchronized(@{
            Stop        = $false
            ReleaseRoot = $ReleaseRoot
            LatestTag   = $LatestTag
        })

    $rs = [runspacefactory]::CreateRunspace()
    $rs.Open()
    $ps = [powershell]::Create()
    $ps.Runspace = $rs
    [void]$ps.AddScript({
            param($Listener, $State)
            while (-not $State.Stop) {
                $ctx = $null
                try {
                    $ctx = $Listener.GetContext()
                } catch {
                    break
                }
                try {
                    $path = $ctx.Request.Url.AbsolutePath.TrimEnd('/')
                    if ([string]::IsNullOrEmpty($path)) { $path = '/' }
                    if ($path -eq '/releases/latest') {
                        $ctx.Response.StatusCode = 302
                        $ctx.Response.RedirectLocation = '/releases/tag/' + $State.LatestTag
                        $ctx.Response.Close()
                        continue
                    }
                    if ($path -eq ('/releases/tag/' + $State.LatestTag)) {
                        $bytes = [System.Text.Encoding]::ASCII.GetBytes('ok')
                        $ctx.Response.StatusCode = 200
                        $ctx.Response.ContentType = 'text/plain'
                        $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
                        $ctx.Response.Close()
                        continue
                    }
                    $prefix = '/releases/download/'
                    if ($path.StartsWith($prefix)) {
                        $rel = $path.Substring($prefix.Length).Replace('/', [System.IO.Path]::DirectorySeparatorChar)
                        $file = Join-Path $State.ReleaseRoot $rel
                        if (Test-Path -LiteralPath $file -PathType Leaf) {
                            $bytes = [System.IO.File]::ReadAllBytes($file)
                            $ctx.Response.StatusCode = 200
                            $ctx.Response.ContentType = 'application/octet-stream'
                            $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
                            $ctx.Response.Close()
                            continue
                        }
                    }
                    $ctx.Response.StatusCode = 404
                    $ctx.Response.Close()
                } catch {
                    try { $ctx.Response.StatusCode = 500; $ctx.Response.Close() } catch { }
                }
            }
        }).AddArgument($listener).AddArgument($state)

    $script:Server = $listener
    $script:ServerPowerShell = $ps
    $script:ServerHandle = $ps.BeginInvoke()
    $script:ServerState = $state
    $script:DownloadBase = "http://127.0.0.1:$port/releases/download"
    $script:LatestUrl = "http://127.0.0.1:$port/releases/latest"

    $ok = $false
    for ($i = 0; $i -lt 50; $i++) {
        try {
            $probe = [System.Net.HttpWebRequest]::Create($script:LatestUrl)
            $probe.AllowAutoRedirect = $false
            $probe.Timeout = 1000
            $resp = $probe.GetResponse()
            $resp.Close()
            $ok = $true
            break
        } catch [System.Net.WebException] {
            if ($_.Exception.Response) {
                $_.Exception.Response.Close()
                $ok = $true
                break
            }
            Start-Sleep -Milliseconds 100
        } catch {
            Start-Sleep -Milliseconds 100
        }
    }
    if (-not $ok) {
        Fail-Test 'redirect server did not start'
    }
}

function New-StubArchive {
    param(
        [Parameter(Mandatory = $true)][string]$DestDir,
        [Parameter(Mandatory = $true)][string]$Tag,
        [Parameter(Mandatory = $true)][string]$Target,
        [Parameter(Mandatory = $true)][string]$Marker
    )
    $stage = Join-Path $WorkDir ("stage-$Tag-$Target")
    if (Test-Path -LiteralPath $stage) {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
    New-Item -ItemType Directory -Path $stage | Out-Null
    Set-Content -LiteralPath (Join-Path $stage 'fi-auth.exe') -Value "fi-auth-stub $Marker" -Encoding ascii
    Set-Content -LiteralPath (Join-Path $stage 'LICENSE') -Value 'license' -Encoding ascii
    Set-Content -LiteralPath (Join-Path $stage 'README.md') -Value 'readme' -Encoding ascii
    if (-not (Test-Path -LiteralPath $DestDir)) {
        New-Item -ItemType Directory -Path $DestDir | Out-Null
    }
    $archive = Join-Path $DestDir "fi-auth-$Tag-$Target.zip"
    if (Test-Path -LiteralPath $archive) {
        Remove-Item -LiteralPath $archive -Force
    }
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $archive -Force
}

function Write-Sums {
    param([Parameter(Mandatory = $true)][string]$Dir)
    $lines = @()
    Get-ChildItem -LiteralPath $Dir -Filter 'fi-auth-*.zip' | ForEach-Object {
        $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $lines += "$hash  $($_.Name)"
    }
    Set-Content -LiteralPath (Join-Path $Dir 'SHA256SUMS.txt') -Value $lines -Encoding ascii
}

function Setup-ReleaseTree {
    $releaseRoot = Join-Path $WorkDir 'releases\download'
    $tagDir = Join-Path $releaseRoot $PinTag
    if (Test-Path -LiteralPath $releaseRoot) {
        Remove-Item -LiteralPath $releaseRoot -Recurse -Force
    }
    New-Item -ItemType Directory -Path $tagDir | Out-Null
    New-StubArchive -DestDir $tagDir -Tag $PinTag -Target $WindowsTarget -Marker 'windows-x86'
    Write-Sums $tagDir
    Start-TestServer -ReleaseRoot $releaseRoot -LatestTag $PinTag
}

# ---------------------------------------------------------------- header

function Test-ScriptHeader {
    if (-not (Test-Path -LiteralPath $InstallPs1 -PathType Leaf)) {
        Fail-Test 'install.ps1 is missing'
    }
    $tokens = $null
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($InstallPs1, [ref]$tokens, [ref]$parseErrors)
    if ($null -ne $parseErrors -and $parseErrors.Count -gt 0) {
        Fail-Test ('install.ps1 parse errors: ' + (($parseErrors | ForEach-Object { $_.Message }) -join '; '))
    }
    $text = [System.IO.File]::ReadAllText($InstallPs1)
    Assert-Contains $text 'Set-StrictMode -Version Latest' 'strict mode'
    Assert-Contains $text '$ErrorActionPreference = ''Stop''' 'stop on errors'
    Assert-Contains $text '[Net.SecurityProtocolType]::Tls12' 'TLS 1.2+'
    Assert-Contains $text 'FI_AUTH_INSTALL_LIB' 'library seam'
    Assert-Contains $text 'x86_64-pc-windows-msvc' 'windows target'
    Assert-Contains $text 'Programs\fi-auth\bin' 'default install directory'
    Pass-Test 'install.ps1 parses with StrictMode, Stop, and TLS 1.2'
}

# ---------------------------------------------------------------- mapping

function Test-ArchMapping {
    $r = Invoke-Lib -Command 'Get-FiAuthTarget ''x86_64'''
    Assert-Eq $r.ExitCode 0 'x86_64 exit'
    Assert-Eq $r.StdOut $WindowsTarget 'x86_64 maps to windows msvc'
    $r = Invoke-Lib -Command 'Get-FiAuthTarget ''AMD64'''
    Assert-Eq $r.ExitCode 0 'AMD64 exit'
    Assert-Eq $r.StdOut $WindowsTarget 'AMD64 maps to windows msvc'
    $r = Invoke-Lib -Command 'Get-FiAuthTarget ''amd64'''
    Assert-Eq $r.ExitCode 0 'amd64 exit'
    Assert-Eq $r.StdOut $WindowsTarget 'amd64 maps to windows msvc'
    Pass-Test 'architecture mapping for the supported Windows target'
}

function Test-UnsupportedArch {
    $r = Invoke-Lib -Command 'Get-FiAuthTarget ''ARM64'''
    if ($r.ExitCode -eq 0) {
        Fail-Test 'unsupported ARM64 should fail'
    }
    Assert-Contains $r.Combined 'unsupported architecture' 'unsupported ARM64 message'
    $r = Invoke-Lib -Command 'Get-FiAuthTarget ''i686'''
    if ($r.ExitCode -eq 0) {
        Fail-Test 'unsupported i686 should fail'
    }
    Assert-Contains $r.Combined 'unsupported architecture' 'unsupported i686 message'

    Setup-ReleaseTree
    $installDir = Join-Path $WorkDir 'unsupported-install'
    $r = Invoke-Installer -EnvVars @{
        FI_AUTH_ARCH          = 'ARM64'
        FI_AUTH_VERSION       = $PinTag
        FI_AUTH_DOWNLOAD_BASE = $script:DownloadBase
        FI_AUTH_INSTALL_DIR   = $installDir
        PATH                   = '/usr/bin:/bin'
    }
    if ($r.ExitCode -eq 0) {
        Fail-Test 'installer should exit non-zero on unsupported architecture'
    }
    Assert-Contains $r.Combined 'unsupported architecture' 'installer unsupported arch message'
    if (Test-Path -LiteralPath (Join-Path $installDir 'fi-auth.exe')) {
        Fail-Test 'unsupported architecture must not install a binary'
    }
    Pass-Test 'unsupported architecture fails closed'
}

# ---------------------------------------------------------------- version

function Test-ParseReleaseTag {
    $r = Invoke-Lib -Command 'Get-FiAuthTagFromUrl ''https://github.com/fieldsintelligence/fi-auth/releases/tag/v0.3.0'''
    Assert-Eq $r.ExitCode 0 'plain tag URL exit'
    Assert-Eq $r.StdOut 'v0.3.0' 'plain tag URL'
    $r = Invoke-Lib -Command 'Get-FiAuthTagFromUrl ''https://github.com/fieldsintelligence/fi-auth/releases/tag/v0.3.0/'''
    Assert-Eq $r.StdOut 'v0.3.0' 'trailing slash'
    $r = Invoke-Lib -Command 'Get-FiAuthTagFromUrl ''https://github.com/fieldsintelligence/fi-auth/releases/tag/v1.2.3-rc.1'''
    Assert-Eq $r.StdOut 'v1.2.3-rc.1' 'pre-release tag'
    $r = Invoke-Lib -Command 'Get-FiAuthTagFromUrl ''https://github.com/fieldsintelligence/fi-auth/releases/latest'''
    if ($r.ExitCode -eq 0) {
        Fail-Test 'URL without /tag/ should fail'
    }
    Assert-Contains $r.Combined 'could not parse a release tag' 'missing tag suffix'
    $r = Invoke-Lib -Command 'Get-FiAuthTagFromUrl ''https://github.com/fieldsintelligence/fi-auth/releases/tag/latest'''
    if ($r.ExitCode -eq 0) {
        Fail-Test 'invalid tag in URL should fail'
    }
    Assert-Contains $r.Combined 'valid tag' 'invalid tag in URL'
    Pass-Test 'version resolution parses the /tag/<tag> redirect suffix'
}

function Test-VersionPinningAndInvalid {
    $r = Invoke-Lib -Command 'Resolve-FiAuthVersion' -EnvVars @{ FI_AUTH_VERSION = 'v0.3.0' }
    Assert-Eq $r.ExitCode 0 'pinned version exit'
    Assert-Eq $r.StdOut 'v0.3.0' 'pinned version'
    $r = Invoke-Lib -Command 'Resolve-FiAuthVersion' -EnvVars @{ FI_AUTH_VERSION = 'v1.2.3-rc.1' }
    Assert-Eq $r.StdOut 'v1.2.3-rc.1' 'pinned pre-release'
    $r = Invoke-Lib -Command 'Resolve-FiAuthVersion' -EnvVars @{
        FI_AUTH_VERSION    = ''
        FI_AUTH_LATEST_URL = 'http://127.0.0.1:1/releases/latest'
    }
    if ($r.ExitCode -eq 0) {
        Fail-Test 'empty FI_AUTH_VERSION should fail'
    }
    # Windows can keep an empty process environment variable; some Unix hosts
    # unset it. Either way the installer must fail closed and must not succeed.
    if ($r.Combined.Contains('FI_AUTH_VERSION must be a release tag')) {
        Assert-Contains $r.Combined 'FI_AUTH_VERSION must be a release tag' 'empty pin'
    } else {
        Assert-Contains $r.Combined 'could not resolve the latest release' 'empty pin falls through only to a failing latest lookup'
    }
    $r = Invoke-Lib -Command 'Resolve-FiAuthVersion' -EnvVars @{
        FI_AUTH_VERSION    = '0.3.0'
        FI_AUTH_LATEST_URL = 'http://127.0.0.1:1/releases/latest'
    }
    if ($r.ExitCode -eq 0) {
        Fail-Test 'tag without v should fail'
    }
    Assert-Contains $r.Combined 'FI_AUTH_VERSION must be a release tag' 'missing v prefix'
    $r = Invoke-Lib -Command 'Resolve-FiAuthVersion' -EnvVars @{
        FI_AUTH_VERSION    = 'latest'
        FI_AUTH_LATEST_URL = 'http://127.0.0.1:1/releases/latest'
    }
    if ($r.ExitCode -eq 0) {
        Fail-Test 'non-tag pin should fail'
    }
    Assert-Contains $r.Combined 'FI_AUTH_VERSION must be a release tag' 'latest is not a tag'
    $r = Invoke-Lib -Command 'Resolve-FiAuthVersion' -EnvVars @{
        FI_AUTH_VERSION    = 'v0.3.0;id'
        FI_AUTH_LATEST_URL = 'http://127.0.0.1:1/releases/latest'
    }
    if ($r.ExitCode -eq 0) {
        Fail-Test 'tag with junk should fail'
    }
    Pass-Test 'FI_AUTH_VERSION pinning and invalid/empty failure'
}

function Test-ReleaseTagValidation {
    $r = Invoke-Lib -Command 'Test-FiAuthReleaseTag ''v0.3.0'''
    Assert-Eq $r.StdOut 'True' 'v0.3.0 is valid'
    $r = Invoke-Lib -Command 'Test-FiAuthReleaseTag ''v1.2.3-rc.1'''
    Assert-Eq $r.StdOut 'True' 'pre-release is valid'
    $r = Invoke-Lib -Command 'Test-FiAuthReleaseTag ''v1.2.3+build'''
    Assert-Eq $r.StdOut 'False' 'plus is not in the release tag pattern'
    $r = Invoke-Lib -Command 'Test-FiAuthReleaseTag ''latest'''
    Assert-Eq $r.StdOut 'False' 'latest is invalid'
    Pass-Test 'release tag validation matches the release workflow pattern'
}

# ---------------------------------------------------------------- checksums

function Test-ChecksumPassAndFailClosed {
    $sums = Join-Path $WorkDir 'sums-ok'
    New-Item -ItemType Directory -Path $sums | Out-Null
    $archivePath = Join-Path $sums $ArchiveName
    Set-Content -LiteralPath $archivePath -Value 'payload' -Encoding ascii
    $hash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash
    Set-Content -LiteralPath (Join-Path $sums 'SHA256SUMS.txt') -Value "$hash  $ArchiveName" -Encoding ascii
    $sumsFile = Join-Path $sums 'SHA256SUMS.txt'
    $cmd = "Test-FiAuthChecksum -ArchivePath '$archivePath' -SumsPath '$sumsFile' -ArchiveName '$ArchiveName'"
    $r = Invoke-Lib -Command $cmd
    if ($r.ExitCode -ne 0) {
        Fail-Test "matching checksum should pass: $($r.Combined)"
    }
    Pass-Test 'checksum verification accepts a matching SHA256SUMS.txt entry'

    Set-Content -LiteralPath $sumsFile -Value ("0000000000000000000000000000000000000000000000000000000000000000  $ArchiveName") -Encoding ascii
    $r = Invoke-Lib -Command $cmd
    if ($r.ExitCode -eq 0) {
        Fail-Test 'checksum mismatch should fail'
    }
    Assert-Contains $r.Combined 'checksum mismatch' 'mismatch message'

    Set-Content -LiteralPath $sumsFile -Value "$hash  some-other-file.zip" -Encoding ascii
    $r = Invoke-Lib -Command $cmd
    if ($r.ExitCode -eq 0) {
        Fail-Test 'missing checksum entry should fail'
    }
    Assert-Contains $r.Combined 'no SHA-256 entry' 'missing entry message'
    Pass-Test 'checksum verification fails closed on mismatch and missing entry'
}

function Test-UpgradeLocalArchiveSkipsDownload {
    Setup-ReleaseTree
    $installDir = Join-Path $WorkDir 'prefix-local-upgrade\bin'
    $tagDir = Join-Path $WorkDir "releases\download\$PinTag"
    $archive = Join-Path $tagDir $ArchiveName
    $sums = Join-Path $tagDir 'SHA256SUMS.txt'
    $pathWithoutInstall = [System.IO.Path]::GetTempPath().TrimEnd('\', '/')
    $r = Invoke-Installer -EnvVars @{
        FI_AUTH_VERSION       = $PinTag
        FI_AUTH_ARCH          = 'x86_64'
        FI_AUTH_DOWNLOAD_BASE = 'http://127.0.0.1:1/should-not-be-called'
        FI_AUTH_INSTALL_DIR   = $installDir
        FI_AUTH_ARCHIVE       = $archive
        FI_AUTH_SUMS          = $sums
        PATH                  = $pathWithoutInstall
    }
    if ($r.ExitCode -ne 0) {
        Fail-Test "local archive install failed: $($r.Combined)"
    }
    $bin = Join-Path $installDir 'fi-auth.exe'
    if (-not (Test-Path -LiteralPath $bin -PathType Leaf)) {
        Fail-Test 'local archive install did not produce fi-auth.exe'
    }
    $got = [System.IO.File]::ReadAllText($bin)
    Assert-Contains $got 'windows-x86' 'local archive install used FI_AUTH_ARCHIVE'
    Pass-Test 'FI_AUTH_ARCHIVE installs without a second archive download'

    [System.IO.File]::AppendAllText($archive, 'tampered')
    $badDir = Join-Path $WorkDir 'prefix-local-mismatch\bin'
    $r = Invoke-Installer -EnvVars @{
        FI_AUTH_VERSION       = $PinTag
        FI_AUTH_ARCH          = 'x86_64'
        FI_AUTH_DOWNLOAD_BASE = 'http://127.0.0.1:1/should-not-be-called'
        FI_AUTH_INSTALL_DIR   = $badDir
        FI_AUTH_ARCHIVE       = $archive
        FI_AUTH_SUMS          = $sums
        PATH                  = $pathWithoutInstall
    }
    if ($r.ExitCode -eq 0) {
        Fail-Test 'checksum mismatch on the local archive should fail closed'
    }
    Assert-Contains $r.Combined 'checksum mismatch' 'local archive mismatch message'
    if (Test-Path -LiteralPath (Join-Path $badDir 'fi-auth.exe')) {
        Fail-Test 'mismatched local archive must not install'
    }
    Pass-Test 'FI_AUTH_ARCHIVE checksum mismatch fails closed'
}

# ---------------------------------------------------------------- install

function Test-LocalArchiveInstall {
    Setup-ReleaseTree
    $installDir = Join-Path $WorkDir 'prefix\bin'
    $pathWithoutInstall = [System.IO.Path]::GetTempPath().TrimEnd('\', '/')
    $r = Invoke-Installer -EnvVars @{
        FI_AUTH_VERSION       = $PinTag
        FI_AUTH_ARCH          = 'AMD64'
        FI_AUTH_DOWNLOAD_BASE = $script:DownloadBase
        FI_AUTH_INSTALL_DIR   = $installDir
        FI_AUTH_LATEST_URL    = 'http://127.0.0.1:1/should-not-be-called'
        PATH                   = $pathWithoutInstall
    }
    if ($r.ExitCode -ne 0) {
        Fail-Test "local archive install failed: $($r.Combined)"
    }
    $bin = Join-Path $installDir 'fi-auth.exe'
    if (-not (Test-Path -LiteralPath $bin -PathType Leaf)) {
        Fail-Test 'installed binary is missing'
    }
    $got = [System.IO.File]::ReadAllText($bin)
    Assert-Contains $got 'windows-x86' 'installed stub came from the windows x86_64 archive'
    Assert-Contains $r.StdOut "Installed fi-auth $PinTag" 'prints installed version'
    Assert-Contains $r.StdOut 'fi-auth --login' 'next step login'
    Assert-Contains $r.StdOut 'fi-auth --install grok' 'next step grok'
    Assert-Contains $r.StdOut 'fi-auth --install goose' 'next step goose'
    Assert-Contains $r.StdOut 'is not on PATH' 'PATH guidance when install dir is absent from PATH'
    Assert-Contains $r.StdOut $installDir 'PATH guidance names the install directory'

    $tagDir = Join-Path $WorkDir "releases\download\$PinTag"
    New-StubArchive -DestDir $tagDir -Tag $PinTag -Target $WindowsTarget -Marker 'windows-x86-replaced'
    Write-Sums $tagDir
    $pathWithInstall = $installDir + [System.IO.Path]::PathSeparator + $pathWithoutInstall
    $r = Invoke-Installer -EnvVars @{
        FI_AUTH_VERSION       = $PinTag
        FI_AUTH_ARCH          = 'x86_64'
        FI_AUTH_DOWNLOAD_BASE = $script:DownloadBase
        FI_AUTH_INSTALL_DIR   = $installDir
        PATH                   = $pathWithInstall
    }
    if ($r.ExitCode -ne 0) {
        Fail-Test "atomic replace install failed: $($r.Combined)"
    }
    $got = [System.IO.File]::ReadAllText($bin)
    Assert-Contains $got 'windows-x86-replaced' 'atomic replace installs the new binary'
    $leftover = @(Get-ChildItem -LiteralPath $installDir -Force -Filter '.fi-auth.*' -ErrorAction SilentlyContinue)
    Assert-Eq $leftover.Count 0 'no leftover install temp file'
    Assert-NotContains $r.StdOut 'is not on PATH' 'no PATH guidance when install dir is already on PATH'
    Pass-Test 'local archive install, atomic replace, and PATH guidance'
}

function Test-InstallChecksumMismatchDoesNotInstall {
    Setup-ReleaseTree
    $tagDir = Join-Path $WorkDir "releases\download\$PinTag"
    Set-Content -LiteralPath (Join-Path $tagDir 'SHA256SUMS.txt') -Value ("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff  $ArchiveName") -Encoding ascii
    $installDir = Join-Path $WorkDir 'bad-sum-install'
    $r = Invoke-Installer -EnvVars @{
        FI_AUTH_VERSION       = $PinTag
        FI_AUTH_ARCH          = 'x86_64'
        FI_AUTH_DOWNLOAD_BASE = $script:DownloadBase
        FI_AUTH_INSTALL_DIR   = $installDir
        PATH                   = [System.IO.Path]::GetTempPath()
    }
    if ($r.ExitCode -eq 0) {
        Fail-Test 'install with a bad checksum should fail'
    }
    Assert-Contains $r.Combined 'checksum mismatch' 'install mismatch message'
    if (Test-Path -LiteralPath (Join-Path $installDir 'fi-auth.exe')) {
        Fail-Test 'checksum mismatch must not install a binary'
    }
    Pass-Test 'install fails closed on checksum mismatch and leaves no binary'
}

function Test-InstallChecksumMismatchLeavesExistingBinary {
    Setup-ReleaseTree
    $installDir = Join-Path $WorkDir 'bad-sum-keep'
    $r = Invoke-Installer -EnvVars @{
        FI_AUTH_VERSION       = $PinTag
        FI_AUTH_ARCH          = 'x86_64'
        FI_AUTH_DOWNLOAD_BASE = $script:DownloadBase
        FI_AUTH_INSTALL_DIR   = $installDir
        PATH                   = [System.IO.Path]::GetTempPath()
    }
    if ($r.ExitCode -ne 0) {
        Fail-Test "initial install failed: $($r.Combined)"
    }
    $bin = Join-Path $installDir 'fi-auth.exe'
    $before = [System.IO.File]::ReadAllText($bin)
    Assert-Contains $before 'windows-x86' 'existing binary is present before the failed upgrade'
    $tagDir = Join-Path $WorkDir "releases\download\$PinTag"
    Set-Content -LiteralPath (Join-Path $tagDir 'SHA256SUMS.txt') -Value ("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff  $ArchiveName") -Encoding ascii
    $r = Invoke-Installer -EnvVars @{
        FI_AUTH_VERSION       = $PinTag
        FI_AUTH_ARCH          = 'x86_64'
        FI_AUTH_DOWNLOAD_BASE = $script:DownloadBase
        FI_AUTH_INSTALL_DIR   = $installDir
        PATH                   = [System.IO.Path]::GetTempPath()
    }
    if ($r.ExitCode -eq 0) {
        Fail-Test 'upgrade install with a bad checksum should fail'
    }
    Assert-Contains $r.Combined 'checksum mismatch' 'upgrade mismatch message'
    $after = [System.IO.File]::ReadAllText($bin)
    Assert-Eq $after $before 'checksum mismatch leaves the old binary working'
    Pass-Test 'checksum mismatch fails closed and leaves the old binary working'
}

function Test-LockedExeRenameAside {
    Setup-ReleaseTree
    $installDir = Join-Path $WorkDir 'locked-exe-install'
    New-Item -ItemType Directory -Path $installDir | Out-Null
    $bin = Join-Path $installDir 'fi-auth.exe'
    $old = Join-Path $installDir 'fi-auth.exe.old'
    [System.IO.File]::WriteAllText($bin, 'locked-old-binary')

    # A running Windows executable typically allows rename/delete sharing.
    $share = [System.IO.FileShare]::Read -bor [System.IO.FileShare]::Delete
    $lock = [System.IO.File]::Open(
        $bin,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read,
        $share
    )
    try {
        $r = Invoke-Installer -EnvVars @{
            FI_AUTH_VERSION       = $PinTag
            FI_AUTH_ARCH          = 'x86_64'
            FI_AUTH_DOWNLOAD_BASE = $script:DownloadBase
            FI_AUTH_INSTALL_DIR   = $installDir
            PATH                   = [System.IO.Path]::GetTempPath()
        }
        if ($r.ExitCode -ne 0) {
            Fail-Test "locked exe install failed: $($r.Combined)"
        }
        $got = [System.IO.File]::ReadAllText($bin)
        Assert-Contains $got 'windows-x86' 'locked install places the new binary'
        if (-not (Test-Path -LiteralPath $old -PathType Leaf)) {
            Fail-Test "locked install must move the existing fi-auth.exe aside to fi-auth.exe.old: $($r.Combined)"
        }
        $aside = [System.IO.File]::ReadAllText($old)
        Assert-Eq $aside 'locked-old-binary' 'rename-aside keeps the previous binary bytes'
    } finally {
        $lock.Dispose()
    }

    $r = Invoke-Installer -EnvVars @{
        FI_AUTH_VERSION       = $PinTag
        FI_AUTH_ARCH          = 'x86_64'
        FI_AUTH_DOWNLOAD_BASE = $script:DownloadBase
        FI_AUTH_INSTALL_DIR   = $installDir
        PATH                   = [System.IO.Path]::GetTempPath()
    }
    if ($r.ExitCode -ne 0) {
        Fail-Test "second install after unlock failed: $($r.Combined)"
    }
    if (Test-Path -LiteralPath $old -PathType Leaf) {
        $aside = [System.IO.File]::ReadAllText($old)
        if ($aside -eq 'locked-old-binary') {
            Fail-Test 'the next installer run must delete the leftover fi-auth.exe.old'
        }
    }
    Pass-Test 'Windows locked exe is renamed aside and .old is deleted on the next run'
}

function Test-InstallMissingChecksumDoesNotInstall {
    Setup-ReleaseTree
    $tagDir = Join-Path $WorkDir "releases\download\$PinTag"
    Set-Content -LiteralPath (Join-Path $tagDir 'SHA256SUMS.txt') -Value 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  some-other-file.zip' -Encoding ascii
    $installDir = Join-Path $WorkDir 'missing-sum-install'
    $r = Invoke-Installer -EnvVars @{
        FI_AUTH_VERSION       = $PinTag
        FI_AUTH_ARCH          = 'x86_64'
        FI_AUTH_DOWNLOAD_BASE = $script:DownloadBase
        FI_AUTH_INSTALL_DIR   = $installDir
        PATH                   = [System.IO.Path]::GetTempPath()
    }
    if ($r.ExitCode -eq 0) {
        Fail-Test 'install with a missing checksum entry should fail'
    }
    Assert-Contains $r.Combined 'no SHA-256 entry' 'install missing entry message'
    if (Test-Path -LiteralPath (Join-Path $installDir 'fi-auth.exe')) {
        Fail-Test 'missing checksum entry must not install a binary'
    }
    Pass-Test 'install fails closed on missing checksum entry and leaves no binary'
}

function Test-LatestRedirect {
    Setup-ReleaseTree
    $installDir = Join-Path $WorkDir 'latest-install'
    $r = Invoke-Installer -EnvVars @{
        FI_AUTH_ARCH          = 'x86_64'
        FI_AUTH_LATEST_URL    = $script:LatestUrl
        FI_AUTH_DOWNLOAD_BASE = $script:DownloadBase
        FI_AUTH_INSTALL_DIR   = $installDir
        PATH                   = [System.IO.Path]::GetTempPath()
    }
    if ($r.ExitCode -ne 0) {
        Fail-Test "latest redirect install failed: $($r.Combined)"
    }
    Assert-Contains $r.StdOut "Installed fi-auth $PinTag" 'latest redirect resolved the pin tag'
    $got = [System.IO.File]::ReadAllText((Join-Path $installDir 'fi-auth.exe'))
    Assert-Contains $got 'windows-x86' 'latest install used the resolved tag archive'
    Pass-Test 'latest version is resolved by following the releases/latest redirect'
}

function Test-VersionPinningInstall {
    Setup-ReleaseTree
    $installDir = Join-Path $WorkDir 'pin-install'
    $r = Invoke-Installer -EnvVars @{
        FI_AUTH_VERSION       = $PinTag
        FI_AUTH_ARCH          = 'x86_64'
        FI_AUTH_LATEST_URL    = 'http://127.0.0.1:1/releases/latest'
        FI_AUTH_DOWNLOAD_BASE = $script:DownloadBase
        FI_AUTH_INSTALL_DIR   = $installDir
        PATH                   = [System.IO.Path]::GetTempPath()
    }
    if ($r.ExitCode -ne 0) {
        Fail-Test "pinned version install failed: $($r.Combined)"
    }
    Assert-Contains $r.StdOut "Installed fi-auth $PinTag" 'pinned install used FI_AUTH_VERSION'
    if (-not (Test-Path -LiteralPath (Join-Path $installDir 'fi-auth.exe') -PathType Leaf)) {
        Fail-Test 'pinned install did not write fi-auth.exe'
    }
    Pass-Test 'FI_AUTH_VERSION pinning skips latest-tag resolution'
}

function Test-DefaultInstallDir {
    $r = Invoke-Lib -Command 'Get-FiAuthDefaultInstallDir' -EnvVars @{ LOCALAPPDATA = (Join-Path $WorkDir 'LocalAppData') }
    Assert-Eq $r.ExitCode 0 'default dir with LOCALAPPDATA exit'
    $want = Join-Path (Join-Path $WorkDir 'LocalAppData') 'Programs\fi-auth\bin'
    Assert-Eq $r.StdOut $want 'default dir uses LOCALAPPDATA Programs\fi-auth\bin'
    Pass-Test 'default install directory uses LOCALAPPDATA when set'
}

try {
    Test-ScriptHeader
    Test-ArchMapping
    Test-UnsupportedArch
    Test-ParseReleaseTag
    Test-ReleaseTagValidation
    Test-VersionPinningAndInvalid
    Test-ChecksumPassAndFailClosed
    Test-LocalArchiveInstall
    Test-UpgradeLocalArchiveSkipsDownload
    Test-InstallChecksumMismatchDoesNotInstall
    Test-InstallChecksumMismatchLeavesExistingBinary
    Test-LockedExeRenameAside
    Test-InstallMissingChecksumDoesNotInstall
    Test-LatestRedirect
    Test-VersionPinningInstall
    Test-DefaultInstallDir
    Write-Output 'all install.ps1 tests passed'
    exit 0
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
} finally {
    Cleanup-Tests
}
