#Requires -Version 5.1
<#
.SYNOPSIS
  Hardened lite release bootstrap script for Windows runners.

.DESCRIPTION
  Public-Repo Safety Invariant:
  - Contains ZERO hardcoded private repository slugs, domains, bundle IDs, or secrets.
  - All coordinates and credentials are supplied via GitHub Actions vars/secrets:
      RELEASE_LIB_REPO, RELEASE_LIB_REF, RELEASE_LIB_SHA, RELEASE_LIB_DEPLOY_KEY,
      RELEASE_LIB_KNOWN_HOSTS, RELEASE_LIB_BIN_SHA256, RELEASE_LIB_BIN_URL,
      RELEASE_LIB_BIN_TOKEN, RELEASE_LIB_BIN_REQUIRED, RELEASE_LIB_RUST_VERSION,
      RELEASE_LIB_OCI_IMAGE, RELEASE_LIB_OCI_TAG, RELEASE_LIB_OCI_USERNAME,
      RELEASE_LIB_OCI_TOKEN, SOURCE_REPO, SOURCE_DEPLOY_KEY, SOURCE_KNOWN_HOSTS.
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$NoSource,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$CliArgs
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($env:RUNNER_DEBUG -eq '1' -or $env:ACTIONS_STEP_DEBUG -eq 'true' -or $env:ACTIONS_RUNNER_DEBUG -eq 'true') {
    Write-Error '[bootstrap] Debug logging is not allowed.'
    exit 1
}

try {
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12 -bor 12288
} catch {
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
}

$ShaRe = '^[0-9a-f]{40}$'
$Sha256Re = '^[0-9a-f]{64}$'
$RustVerRe = '^[0-9]+\.[0-9]+\.[0-9]+$'
$RefRe = '^(v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?|[0-9a-f]{40}|[A-Za-z0-9][A-Za-z0-9._/-]{0,127})$'
$SshScpRe = '^git@[A-Za-z0-9][A-Za-z0-9._-]*:[A-Za-z0-9._/-]+(\.git)?$'
$SshUrlRe = '^ssh://git@[A-Za-z0-9][A-Za-z0-9._-]*(:[0-9]+)?/[A-Za-z0-9._/-]+(\.git)?$'
$OciImageRe = '^[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._/-]*$'
$OciTagRe = '^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$'
$OciDigestRe = '^sha256:[0-9a-f]{64}$'

function Test-UnsafeChars([string]$Value) {
    foreach ($ch in $Value.ToCharArray()) {
        $code = [int]$ch
        if ($code -lt 0x21 -or $code -gt 0x7e -or $ch -eq '"' -or $ch -eq '\') { return $true }
    }
    return $false
}

function Test-Truthy([string]$Value) { return $Value -in @('1', 'true', 'TRUE', 'yes', 'YES') }

function Assert-SshUrl([string]$Value, [string]$Name) {
    if ([string]::IsNullOrWhiteSpace($Value)) { throw "Missing required variable $Name." }
    if ((Test-UnsafeChars $Value) -or $Value.Contains('..') -or (($Value -notmatch $SshScpRe) -and ($Value -notmatch $SshUrlRe))) {
        throw "Invalid SSH Git URL in $Name."
    }
}

function Assert-BinUrl([string]$Value, [string]$Name) {
    if ((Test-UnsafeChars $Value) -or $Value.Contains('..') -or $Value.Contains("'") -or $Value.Contains('`')) {
        throw "Invalid characters in $Name."
    }
    $uri = $null
    if (-not [System.Uri]::TryCreate($Value, [System.UriKind]::Absolute, [ref]$uri)) {
        throw "Malformed URL in $Name."
    }
    if (-not [string]::IsNullOrEmpty($uri.UserInfo)) {
        throw "$Name must not embed credentials."
    }
    if ($uri.Scheme -eq 'https') {
        return
    }
    if ($uri.Scheme -eq 'http' -and $env:RELEASE_LIB_ALLOW_LOOPBACK_HTTP -eq '1') {
        if (($uri.Host -in @('127.0.0.1', '::1', '[::1]')) -and $uri.Port -gt 0) {
            return
        }
        throw "Plaintext HTTP in $Name is restricted to loopback addresses."
    }
    throw "$Name must use https://."
}

function Resolve-OsArch {
    $arch = [string]$env:PROCESSOR_ARCHITECTURE
    if (-not [string]::IsNullOrEmpty($env:PROCESSOR_ARCHITEW6432)) {
        $arch = [string]$env:PROCESSOR_ARCHITEW6432
    }
    switch ($arch.ToUpperInvariant()) {
        'AMD64' { return 'windows-x86_64' }
        'X64'   { return 'windows-x86_64' }
        default { return $null }
    }
}

function Test-IsReparsePoint([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        return $false
    }
    $attr = [System.IO.File]::GetAttributes($Path)
    return (($attr -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Set-PrivateWindowsAcl([string]$Path, [bool]$IsDirectory) {
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    if ($IsDirectory) {
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        $acl.SetOwner($me)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $me,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.InheritanceFlags]::None,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $acl.SetAccessRule($rule)
        Set-Acl -LiteralPath $Path -AclObject $acl
    } else {
        $acl = New-Object System.Security.AccessControl.FileSecurity
        $acl.SetAccessRuleProtection($true, $false)
        $acl.SetOwner($me)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $me,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $acl.SetAccessRule($rule)
        Set-Acl -LiteralPath $Path -AclObject $acl
    }
}

function Test-PrivateWindowsAcl([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path) -or (Test-IsReparsePoint $Path)) {
        return $false
    }
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = Get-Acl -LiteralPath $Path
    if (-not $acl.AreAccessRulesProtected) {
        return $false
    }
    $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier])
    if ($ownerSid -ne $me) {
        return $false
    }
    foreach ($rule in $acl.Access) {
        if ($rule.IsInherited) {
            return $false
        }
        $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier])
        if ($sid -ne $me) {
            return $false
        }
    }
    return $true
}

function Scrub-File([string]$Path) {
    if ([string]::IsNullOrEmpty($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf) -or (Test-IsReparsePoint $Path)) {
        return
    }
    try {
        $len = (Get-Item -LiteralPath $Path).Length
        if ($len -gt 0) {
            $zeros = New-Object byte[] ([Math]::Min($len, 65536))
            $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write)
            try {
                $rem = $len
                while ($rem -gt 0) {
                    $chunk = [int][Math]::Min($rem, $zeros.Length)
                    $fs.Write($zeros, 0, $chunk)
                    $rem -= $chunk
                }
                $fs.Flush($true)
            } finally {
                $fs.Dispose()
            }
        }
    } catch { }
    Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
}

function Invoke-HardenedDownload([string]$Url, [string]$AuthScheme, [string]$AuthParam, [string]$Accept, [string]$OutFile) {
    Add-Type -AssemblyName System.Net.Http
    $handler = New-Object System.Net.Http.HttpClientHandler
    $handler.AllowAutoRedirect = $false
    $client = New-Object System.Net.Http.HttpClient($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(300)
    try {
        $originUri = [System.Uri]$Url
        $currentUrl = $Url
        for ($hop = 0; $hop -le 5; $hop++) {
            $req = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Get, $currentUrl)
            $req.Headers.TryAddWithoutValidation('User-Agent', 'omnisolo-bootstrap') | Out-Null
            if (-not [string]::IsNullOrEmpty($Accept)) {
                $req.Headers.TryAddWithoutValidation('Accept', $Accept) | Out-Null
                if ($Accept -eq 'application/vnd.github+json') {
                    $req.Headers.TryAddWithoutValidation('X-GitHub-Api-Version', '2022-11-28') | Out-Null
                }
            }
            $currUri = [System.Uri]$currentUrl
            $sameOrigin = ($currUri.Scheme -eq $originUri.Scheme) -and ($currUri.Host -eq $originUri.Host) -and ($currUri.Port -eq $originUri.Port)
            if (-not [string]::IsNullOrEmpty($AuthParam) -and $sameOrigin) {
                $req.Headers.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue($AuthScheme, $AuthParam)
            }
            $resp = $client.SendAsync($req).GetAwaiter().GetResult()
            $code = [int]$resp.StatusCode
            if ($code -in @(301, 302, 303, 307, 308)) {
                $loc = $resp.Headers.Location
                $resp.Dispose()
                $req.Dispose()
                if ($null -eq $loc) {
                    throw 'Redirect without Location header.'
                }
                $nextUri = if ($loc.IsAbsoluteUri) { $loc } else { New-Object System.Uri($currUri, $loc) }
                $currentUrl = $nextUri.AbsoluteUri
                Assert-BinUrl $currentUrl 'redirect target'
                continue
            }
            try {
                if (-not $resp.IsSuccessStatusCode) {
                    throw "HTTP status $code"
                }
                $bytes = $resp.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
                if (-not [string]::IsNullOrEmpty($OutFile)) {
                    [System.IO.File]::WriteAllBytes($OutFile, $bytes)
                    return $null
                }
                return [System.Text.Encoding]::UTF8.GetString($bytes)
            } finally {
                $resp.Dispose()
                $req.Dispose()
            }
        }
        throw 'Exceeded maximum HTTP redirects.'
    } finally {
        $client.Dispose()
        $handler.Dispose()
    }
}

if ([string]::IsNullOrEmpty($env:SOURCE_REPO) -and -not [string]::IsNullOrEmpty($env:SOURCE_REPOSITORY)) {
    $env:SOURCE_REPO = $env:SOURCE_REPOSITORY
}

$KnownHostsLib = if (-not [string]::IsNullOrEmpty($env:RELEASE_LIB_KNOWN_HOSTS)) {
    $env:RELEASE_LIB_KNOWN_HOSTS
} else {
    $env:SOURCE_KNOWN_HOSTS
}

$RustVersion = if (-not [string]::IsNullOrEmpty($env:RELEASE_LIB_RUST_VERSION)) { $env:RELEASE_LIB_RUST_VERSION } else { '1.95.0' }
if ((Test-UnsafeChars $RustVersion) -or ($RustVersion -notmatch $RustVerRe)) {
    throw 'Invalid RELEASE_LIB_RUST_VERSION format.'
}

$BinSha256 = [string]$env:RELEASE_LIB_BIN_SHA256
$BinUrl = [string]$env:RELEASE_LIB_BIN_URL
$BinToken = [string]$env:RELEASE_LIB_BIN_TOKEN
$BinRequired = Test-Truthy ([string]$env:RELEASE_LIB_BIN_REQUIRED)
$ApiBaseOverride = [string]$env:RELEASE_LIB_GITHUB_API_BASE
$OciImage = [string]$env:RELEASE_LIB_OCI_IMAGE
$OciTag = [string]$env:RELEASE_LIB_OCI_TAG
$OciUser = [string]$env:RELEASE_LIB_OCI_USERNAME
$OciToken = [string]$env:RELEASE_LIB_OCI_TOKEN
$OciRegOverride = [string]$env:RELEASE_LIB_OCI_REGISTRY_URL
$OciAuthOverride = [string]$env:RELEASE_LIB_OCI_AUTH_URL

if (-not [string]::IsNullOrEmpty($BinSha256)) {
    if ((Test-UnsafeChars $BinSha256) -or ($BinSha256 -notmatch $Sha256Re)) {
        throw 'RELEASE_LIB_BIN_SHA256 must be a 64-char lowercase hex SHA-256.'
    }
}
if (-not [string]::IsNullOrEmpty($BinUrl)) {
    if ([string]::IsNullOrEmpty($BinSha256)) {
        throw 'RELEASE_LIB_BIN_SHA256 is required when RELEASE_LIB_BIN_URL is set.'
    }
    Assert-BinUrl $BinUrl 'RELEASE_LIB_BIN_URL'
}
if (-not [string]::IsNullOrEmpty($BinToken) -and (Test-UnsafeChars $BinToken)) {
    throw 'RELEASE_LIB_BIN_TOKEN contains disallowed characters.'
}
if (-not [string]::IsNullOrEmpty($ApiBaseOverride)) {
    if ($env:RELEASE_LIB_ALLOW_LOOPBACK_HTTP -ne '1') {
        throw 'RELEASE_LIB_GITHUB_API_BASE override is only allowed in loopback test mode.'
    }
    Assert-BinUrl $ApiBaseOverride 'RELEASE_LIB_GITHUB_API_BASE'
}
if (-not [string]::IsNullOrEmpty($OciImage)) {
    if ([string]::IsNullOrEmpty($BinSha256) -or [string]::IsNullOrEmpty($OciTag)) {
        throw 'RELEASE_LIB_BIN_SHA256 and RELEASE_LIB_OCI_TAG are required with RELEASE_LIB_OCI_IMAGE.'
    }
    if ((Test-UnsafeChars $OciImage) -or $OciImage.Contains('..') -or $OciImage.Contains('//') -or $OciImage.EndsWith('/') -or ($OciImage -notmatch $OciImageRe)) {
        throw 'Invalid RELEASE_LIB_OCI_IMAGE format.'
    }
}
if (-not [string]::IsNullOrEmpty($OciTag)) {
    if ((Test-UnsafeChars $OciTag) -or $OciTag.Contains('..') -or ($OciTag -notmatch $OciTagRe)) {
        throw 'Invalid RELEASE_LIB_OCI_TAG format.'
    }
}
if (-not [string]::IsNullOrEmpty($OciUser) -and ((Test-UnsafeChars $OciUser) -or $OciUser.Contains(':'))) {
    throw 'RELEASE_LIB_OCI_USERNAME contains disallowed characters.'
}
if (-not [string]::IsNullOrEmpty($OciToken) -and (Test-UnsafeChars $OciToken)) {
    throw 'RELEASE_LIB_OCI_TOKEN contains disallowed characters.'
}
if ([string]::IsNullOrEmpty($OciUser) -ne [string]::IsNullOrEmpty($OciToken)) {
    throw 'RELEASE_LIB_OCI_USERNAME and RELEASE_LIB_OCI_TOKEN must be set together.'
}
foreach ($pair in @(@('RELEASE_LIB_OCI_REGISTRY_URL', $OciRegOverride), @('RELEASE_LIB_OCI_AUTH_URL', $OciAuthOverride))) {
    if (-not [string]::IsNullOrEmpty($pair[1])) {
        if ($env:RELEASE_LIB_ALLOW_LOOPBACK_HTTP -ne '1') { throw "$($pair[0]) override is only allowed in loopback test mode." }
        Assert-BinUrl $pair[1] $pair[0]
    }
}
if (-not [string]::IsNullOrEmpty($env:RELEASE_LIB_REPO)) { Assert-SshUrl $env:RELEASE_LIB_REPO 'RELEASE_LIB_REPO' }
if (-not [string]::IsNullOrEmpty($env:RELEASE_LIB_REF)) {
    if ((Test-UnsafeChars $env:RELEASE_LIB_REF) -or $env:RELEASE_LIB_REF.Contains('..') -or ($env:RELEASE_LIB_REF -notmatch $RefRe)) { throw 'Invalid RELEASE_LIB_REF format.' }
}
if (-not [string]::IsNullOrEmpty($env:RELEASE_LIB_SHA)) {
    if ((Test-UnsafeChars $env:RELEASE_LIB_SHA) -or ($env:RELEASE_LIB_SHA -notmatch $ShaRe)) { throw 'RELEASE_LIB_SHA must be a 40-char lowercase hex SHA.' }
}

if ($DryRun) {
    if ([string]::IsNullOrEmpty($BinSha256) -or (-not $BinRequired -and -not [string]::IsNullOrEmpty($env:RELEASE_LIB_DEPLOY_KEY))) {
        foreach ($tool in @('git', 'ssh', 'cargo')) {
            if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { throw "Missing required tool: $tool" }
        }
    }
    if (-not $NoSource -and -not [string]::IsNullOrEmpty($env:SOURCE_REPO)) { Assert-SshUrl $env:SOURCE_REPO 'SOURCE_REPO' }
    Write-Output "[bootstrap] Dry-run checks passed (require_source=$(-not $NoSource))."
    exit 0
}

function Test-HasSourceLibCreds {
    return (-not [string]::IsNullOrWhiteSpace($env:RELEASE_LIB_REPO)) -and (-not [string]::IsNullOrWhiteSpace($env:RELEASE_LIB_REF)) -and (-not [string]::IsNullOrWhiteSpace($env:RELEASE_LIB_SHA)) -and (-not [string]::IsNullOrWhiteSpace($env:RELEASE_LIB_DEPLOY_KEY)) -and (-not [string]::IsNullOrWhiteSpace($KnownHostsLib))
}

if ([string]::IsNullOrEmpty($BinSha256)) {
    Assert-SshUrl $env:RELEASE_LIB_REPO 'RELEASE_LIB_REPO'
    if ([string]::IsNullOrWhiteSpace($env:RELEASE_LIB_REF)) { throw 'Missing required variable RELEASE_LIB_REF.' }
    if ([string]::IsNullOrWhiteSpace($env:RELEASE_LIB_SHA)) { throw 'Missing required pinned RELEASE_LIB_SHA.' }
    if ([string]::IsNullOrWhiteSpace($env:RELEASE_LIB_DEPLOY_KEY)) { throw 'Missing required secret RELEASE_LIB_DEPLOY_KEY.' }
    if ([string]::IsNullOrWhiteSpace($KnownHostsLib)) { throw 'Missing required secret RELEASE_LIB_KNOWN_HOSTS.' }
} elseif ([string]::IsNullOrEmpty($BinUrl) -and [string]::IsNullOrEmpty($OciImage) -and -not [string]::IsNullOrEmpty($BinToken)) {
    if ([string]::IsNullOrWhiteSpace($env:RELEASE_LIB_REPO) -or [string]::IsNullOrWhiteSpace($env:RELEASE_LIB_REF)) { throw 'RELEASE_LIB_REPO and RELEASE_LIB_REF are required for release asset lookup.' }
}

if (-not $NoSource) {
    Assert-SshUrl $env:SOURCE_REPO 'SOURCE_REPO'
    if ([string]::IsNullOrWhiteSpace($env:SOURCE_DEPLOY_KEY)) { throw 'Missing required secret SOURCE_DEPLOY_KEY.' }
    if ([string]::IsNullOrWhiteSpace($env:SOURCE_KNOWN_HOSTS)) { throw 'Missing required secret SOURCE_KNOWN_HOSTS.' }
}

$BaseTmp = if (-not [string]::IsNullOrEmpty($env:RUNNER_TEMP)) { $env:RUNNER_TEMP } else { [System.IO.Path]::GetTempPath() }
$BootDir = Join-Path $BaseTmp ("omnisolo-boot-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $BootDir -Force | Out-Null
Set-PrivateWindowsAcl $BootDir $true

$KeyPath = Join-Path $BootDir 'lib_k'
$KhPath = Join-Path $BootDir 'lib_kh'
$LibDir = Join-Path $BootDir 'lib'
$CargoHome = Join-Path $BootDir 'cargo-home'
$TargetDir = Join-Path $BootDir 'target'

$OsArch = Resolve-OsArch
$CacheArch = if ($OsArch) { $OsArch } else { 'windows-unknown' }
$CacheShaId = if (-not [string]::IsNullOrEmpty($env:RELEASE_LIB_SHA)) { $env:RELEASE_LIB_SHA } else { $BinSha256 }
$ExpectedBinding = if (-not [string]::IsNullOrEmpty($BinSha256)) { "archive:$BinSha256" } else { "source:$($env:RELEASE_LIB_SHA)" }

$BinPath = $null
$BinCacheDir = $null
$CacheUsable = $false
$CachedBin = $null
$CachedSha = $null

if (-not [string]::IsNullOrEmpty($env:RUNNER_TEMP) -and (Test-Path -LiteralPath $env:RUNNER_TEMP -PathType Container) -and -not (Test-IsReparsePoint $env:RUNNER_TEMP) -and -not [string]::IsNullOrEmpty($CacheShaId)) {
    $RunnerCanon = [System.IO.Path]::GetFullPath($env:RUNNER_TEMP)
    $BinCacheDir = Join-Path $RunnerCanon 'omni-release-bin'
    $CachedBin = Join-Path $BinCacheDir "omni-release-$CacheShaId-$CacheArch.exe"
    $CachedSha = "$CachedBin.sha256"

    if (Test-IsReparsePoint $BinCacheDir) {
        $BinCacheDir = $null
    } elseif (Test-Path -LiteralPath $BinCacheDir) {
        if ((Test-Path -LiteralPath $BinCacheDir -PathType Container) -and (Test-PrivateWindowsAcl $BinCacheDir)) {
            $CacheUsable = $true
        } else {
            $BinCacheDir = $null
        }
    } else {
        $CacheUsable = $true
    }

    if ($CacheUsable) {
        if ((Test-IsReparsePoint $CachedBin) -or (Test-IsReparsePoint $CachedSha)) {
            $CacheUsable = $false
            $BinCacheDir = $null
        } elseif ((Test-Path -LiteralPath $CachedBin -PathType Leaf) -and (Test-Path -LiteralPath $CachedSha -PathType Leaf) -and (Test-PrivateWindowsAcl $CachedBin) -and (Test-PrivateWindowsAcl $CachedSha)) {
            $lines = @((Get-Content -LiteralPath $CachedSha -ErrorAction SilentlyContinue) | ForEach-Object { $_.Trim() })
            if ($lines.Count -ge 2 -and ($lines[0] -match $Sha256Re) -and ($lines[1] -eq $ExpectedBinding)) {
                $actualBinSha = (Get-FileHash -LiteralPath $CachedBin -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($actualBinSha -eq $lines[0]) {
                    $BinPath = $CachedBin
                }
            }
        }
    }
}

function Save-CachedBinary([string]$SourceExe, [string]$Binding) {
    if (-not $CacheUsable -or [string]::IsNullOrEmpty($BinCacheDir)) {
        return $null
    }
    if (Test-IsReparsePoint $BinCacheDir) { return $null }
    if (-not (Test-Path -LiteralPath $BinCacheDir)) {
        New-Item -ItemType Directory -Path $BinCacheDir -Force | Out-Null
        Set-PrivateWindowsAcl $BinCacheDir $true
    }
    if (-not (Test-Path -LiteralPath $BinCacheDir -PathType Container) -or -not (Test-PrivateWindowsAcl $BinCacheDir)) {
        return $null
    }
    if ((Test-IsReparsePoint $CachedBin) -or (Test-IsReparsePoint $CachedSha)) {
        return $null
    }
    $binSha = (Get-FileHash -LiteralPath $SourceExe -Algorithm SHA256).Hash.ToLowerInvariant()
    $tmpBin = Join-Path $BinCacheDir ('.tmp-bin-' + [System.Guid]::NewGuid().ToString('N'))
    $tmpSha = Join-Path $BinCacheDir ('.tmp-sha-' + [System.Guid]::NewGuid().ToString('N'))
    try {
        Copy-Item -LiteralPath $SourceExe -Destination $tmpBin -Force
        Set-PrivateWindowsAcl $tmpBin $false
        [System.IO.File]::WriteAllText($tmpSha, "$binSha`n$Binding`n")
        Set-PrivateWindowsAcl $tmpSha $false
        Move-Item -LiteralPath $tmpBin -Destination $CachedBin -Force
        Move-Item -LiteralPath $tmpSha -Destination $CachedSha -Force
        return $CachedBin
    } catch {
        Remove-Item -LiteralPath $tmpBin, $tmpSha -Force -ErrorAction SilentlyContinue
        return $null
    }
}

function Read-ExactBytes([System.IO.Stream]$Stream, [byte[]]$Buf, [int]$Count) {
    $off = 0
    while ($off -lt $Count) {
        $n = $Stream.Read($Buf, $off, $Count - $off)
        if ($n -le 0) { return $off }
        $off += $n
    }
    return $off
}

function Expand-HardenedTarGz([string]$ArchivePath, [string]$ExtractDir) {
    $extractCanon = [System.IO.Path]::GetFullPath($ExtractDir) + [System.IO.Path]::DirectorySeparatorChar
    $targetExe = Join-Path $ExtractDir 'omni-release.exe'
    $found = $false
    $fs = [System.IO.File]::OpenRead($ArchivePath)
    $gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionMode]::Decompress)
    try {
        $hdr = New-Object byte[] 512
        while ((Read-ExactBytes $gz $hdr 512) -eq 512) {
            if (-not ($hdr | Where-Object { $_ -ne 0 })) { break }
            $chkStr = ([System.Text.Encoding]::ASCII.GetString($hdr, 148, 8)).Trim("`0", ' ')
            $expectedChk = [Convert]::ToInt64($chkStr, 8)
            $sum = 0
            for ($i = 0; $i -lt 512; $i++) { $sum += if ($i -ge 148 -and $i -lt 156) { 32 } else { [int]$hdr[$i] } }
            if ($sum -ne $expectedChk) { throw 'Corrupt tar header checksum.' }
            $tf = [char]$hdr[156]
            if ($tf -notin @('0', [char]0, '5')) { throw 'Refusing tar entry with link or special type.' }
            $name = ([System.Text.Encoding]::ASCII.GetString($hdr, 0, 100)).Split("`0")[0]
            $prefix = ([System.Text.Encoding]::ASCII.GetString($hdr, 345, 155)).Split("`0")[0]
            $full = if ($prefix) { "$prefix/$name" } else { $name }
            if ([string]::IsNullOrEmpty($full) -or $full.StartsWith('/') -or $full.StartsWith('\') -or $full.Contains('\') -or $full.Contains(':') -or ($full.Split('/') -contains '..')) {
                throw 'Refusing prebuilt tar archive with unsafe path.'
            }
            $sizeStr = ([System.Text.Encoding]::ASCII.GetString($hdr, 124, 12)).Trim("`0", ' ')
            $size = if ($sizeStr) { [Convert]::ToInt64($sizeStr, 8) } else { 0 }
            $data = if ($size -gt 0) { New-Object byte[] $size } else { [byte[]]@() }
            if ($size -gt 0 -and (Read-ExactBytes $gz $data ([int]$size)) -ne $size) { throw 'Truncated tar entry.' }
            $pad = (512 - ($size % 512)) % 512
            if ($pad -gt 0) {
                $pbuf = New-Object byte[] $pad
                if ((Read-ExactBytes $gz $pbuf ([int]$pad)) -ne $pad) { throw 'Truncated tar padding.' }
            }
            if (($tf -in @('0', [char]0)) -and ($full -in @('omni-release.exe', './omni-release.exe'))) {
                $destCanon = [System.IO.Path]::GetFullPath($targetExe)
                if (-not $destCanon.StartsWith($extractCanon, [System.StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe tar destination.' }
                [System.IO.File]::WriteAllBytes($targetExe, $data)
                $found = $true
            }
        }
    } finally {
        $gz.Dispose()
        $fs.Dispose()
    }
    if (-not $found) { throw 'Prebuilt tar archive missing omni-release.exe.' }
    return $targetExe
}

try {
    if (-not $BinPath -and -not [string]::IsNullOrEmpty($BinSha256)) {
        $isOci = ([string]::IsNullOrEmpty($BinUrl) -and -not [string]::IsNullOrEmpty($OciImage))
        $archivePath = Join-Path $BootDir $(if ($isOci) { 'archive.tar.gz' } else { 'archive.zip' })
        $extractDir = Join-Path $BootDir 'extract'
        $targetUrl = $null
        $authScheme = 'Bearer'
        $authToken = $BinToken
        $useGhAccept = $false
        $prebuiltFetchFailed = $false

        if ($OsArch -ne 'windows-x86_64') {
            $prebuiltFetchFailed = $true
        } elseif (-not [string]::IsNullOrEmpty($BinUrl)) {
            $targetUrl = $BinUrl
        } elseif ($isOci) {
            $ociAuthHost = 'auth.docker.io'
            $ociRegHost = 'registry-1.docker.io'
            $ociSvc = 'registry.docker.io'
            $authBase = if ($env:RELEASE_LIB_ALLOW_LOOPBACK_HTTP -eq '1' -and -not [string]::IsNullOrEmpty($OciAuthOverride)) { $OciAuthOverride.TrimEnd('/') } else { "https://$ociAuthHost" }
            $regBase = if ($env:RELEASE_LIB_ALLOW_LOOPBACK_HTTP -eq '1' -and -not [string]::IsNullOrEmpty($OciRegOverride)) { $OciRegOverride.TrimEnd('/') } else { "https://$ociRegHost" }
            $tokUrl = "$authBase/token?service=$ociSvc&scope=repository:${OciImage}:pull"
            $basicParam = if (-not [string]::IsNullOrEmpty($OciUser)) { [Convert]::ToBase64String([System.Text.Encoding]::ASCII.GetBytes("${OciUser}:${OciToken}")) } else { '' }
            try {
                $tokJson = (Invoke-HardenedDownload $tokUrl 'Basic' $basicParam 'application/json' '') | ConvertFrom-Json
                $ociBearer = if ($tokJson.PSObject.Properties['token'] -and -not [string]::IsNullOrEmpty([string]$tokJson.token)) { [string]$tokJson.token } elseif ($tokJson.PSObject.Properties['access_token'] -and -not [string]::IsNullOrEmpty([string]$tokJson.access_token)) { [string]$tokJson.access_token } else { '' }
                if ([string]::IsNullOrEmpty($ociBearer) -or (Test-UnsafeChars $ociBearer)) { throw 'Missing OCI bearer token.' }
                $acceptOci = 'application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'
                $mObj = (Invoke-HardenedDownload "$regBase/v2/$OciImage/manifests/$OciTag" 'Bearer' $ociBearer $acceptOci '') | ConvertFrom-Json
                if ($mObj.PSObject.Properties['manifests'] -and $null -ne $mObj.manifests) {
                    $platHit = @($mObj.manifests | Where-Object {
                        $_ -and $_.PSObject.Properties['platform'] -and $null -ne $_.platform `
                            -and $_.platform.PSObject.Properties['os'] -and ($_.platform.os -eq 'windows') `
                            -and $_.platform.PSObject.Properties['architecture'] -and ($_.platform.architecture -eq 'amd64')
                    }) | Select-Object -First 1
                    if ($null -eq $platHit -or -not $platHit.PSObject.Properties['digest'] -or ([string]$platHit.digest -notmatch $OciDigestRe)) { throw 'Missing matching OCI platform manifest.' }
                    $mObj = (Invoke-HardenedDownload "$regBase/v2/$OciImage/manifests/$($platHit.digest)" 'Bearer' $ociBearer $acceptOci '') | ConvertFrom-Json
                }
                if (-not $mObj.PSObject.Properties['layers'] -or @($mObj.layers).Count -ne 1) { throw 'OCI manifest must resolve to a single layer.' }
                $firstLayer = @($mObj.layers)[0]
                if ($null -eq $firstLayer -or -not $firstLayer.PSObject.Properties['digest']) { throw 'OCI layer digest mismatch.' }
                $layerDigest = [string]$firstLayer.digest
                if ($layerDigest -notmatch $OciDigestRe -or $layerDigest -ne "sha256:$BinSha256") { throw 'OCI layer digest mismatch.' }
                $targetUrl = "$regBase/v2/$OciImage/blobs/$layerDigest"
                $authToken = $ociBearer
            } catch {
                if ($_.Exception.Message -in @('Missing matching OCI platform manifest.', 'OCI manifest must resolve to a single layer.', 'OCI layer digest mismatch.')) { throw }
                $prebuiltFetchFailed = $true
            }
        } elseif (-not [string]::IsNullOrEmpty($BinToken) -and $env:RELEASE_LIB_REF.StartsWith('v')) {
            $ghHost = 'github.com'
            $cleanRepo = $env:RELEASE_LIB_REPO -replace '\.git$', ''
            $ghScpRe = "^git@$([regex]::Escape($ghHost)):([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)$"
            $ghUrlRe = "^ssh://git@$([regex]::Escape($ghHost))(:[0-9]+)?/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)$"
            $owner = $null; $repo = $null
            if ($cleanRepo -match $ghScpRe) { $owner = $Matches[1]; $repo = $Matches[2] }
            elseif ($cleanRepo -match $ghUrlRe) { $owner = $Matches[2]; $repo = $Matches[3] }
            if ($owner -and $repo) {
                $apiHost = 'api.github.com'
                $useLoopApi = ($env:RELEASE_LIB_ALLOW_LOOPBACK_HTTP -eq '1' -and -not [string]::IsNullOrEmpty($ApiBaseOverride))
                $apiBase = if ($useLoopApi) { $ApiBaseOverride.TrimEnd('/') } else { "https://$apiHost" }
                $expectedPrefixRe = if ($useLoopApi) { '^http://(127\.0\.0\.1|\[::1\]):[0-9]{1,5}' } else { '^https://api\.github\.com' }
                $metaUrl = "$apiBase/repos/$owner/$repo/releases/tags/$($env:RELEASE_LIB_REF)"
                try {
                    $metaText = Invoke-HardenedDownload $metaUrl 'Bearer' $BinToken 'application/vnd.github+json' ''
                    $metaObj = $metaText | ConvertFrom-Json
                    $assetName = "omni-release-$($env:RELEASE_LIB_REF)-$OsArch.zip"
                    $assetsList = if ($metaObj -and $metaObj.PSObject.Properties['assets'] -and $null -ne $metaObj.assets) { @($metaObj.assets) } else { @() }
                    $hit = @($assetsList | Where-Object { $_ -and $_.PSObject.Properties['name'] -and ($_.name -eq $assetName) }) | Select-Object -First 1
                    if ($null -eq $hit -or -not $hit.PSObject.Properties['url'] -or [string]::IsNullOrEmpty([string]$hit.url)) {
                        $prebuiltFetchFailed = $true
                    } else {
                        $candUrl = [string]$hit.url
                        $assetRe = "$expectedPrefixRe/repos/$([regex]::Escape($owner))/$([regex]::Escape($repo))/releases/assets/[0-9]+$"
                        if ((Test-UnsafeChars $candUrl) -or $candUrl.Contains('..') -or ($candUrl -notmatch $assetRe)) {
                            throw 'Release metadata asset URL failed origin/repository validation.'
                        }
                        $targetUrl = $candUrl; $useGhAccept = $true
                    }
                } catch {
                    if ($_.Exception.Message -eq 'Release metadata asset URL failed origin/repository validation.') { throw }
                    $prebuiltFetchFailed = $true
                }
            } else { $prebuiltFetchFailed = $true }
        } else { $prebuiltFetchFailed = $true }

        if (-not $prebuiltFetchFailed -and $targetUrl) {
            try {
                $accept = if ($useGhAccept) { 'application/octet-stream' } else { '' }
                Invoke-HardenedDownload $targetUrl $authScheme $authToken $accept $archivePath | Out-Null
            } catch {
                Remove-Item -LiteralPath $archivePath -Force -ErrorAction SilentlyContinue
                $prebuiltFetchFailed = $true
            }
        }

        if ($prebuiltFetchFailed) {
            if ($BinRequired) {
                throw 'Required prebuilt release CLI download failed.'
            }
            if (Test-HasSourceLibCreds) { Write-Warning '[bootstrap] WARN: Prebuilt release CLI unavailable; falling back to pinned-SHA source build.' } else { throw 'Prebuilt release CLI unavailable and source fallback credentials are missing.' }
        } else {
            $actSha = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actSha -ne $BinSha256) { Remove-Item -LiteralPath $archivePath -Force -ErrorAction SilentlyContinue; throw 'Prebuilt release CLI archive SHA-256 mismatch.' }
            Add-Type -AssemblyName System.IO.Compression
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
            Set-PrivateWindowsAcl $extractDir $true
            if ($isOci) {
                $targetExe = Expand-HardenedTarGz $archivePath $extractDir
            } else {
                $extractCanon = [System.IO.Path]::GetFullPath($extractDir) + [System.IO.Path]::DirectorySeparatorChar
                $targetExe = Join-Path $extractDir 'omni-release.exe'
                $zip = [System.IO.Compression.ZipFile]::OpenRead($archivePath)
                try {
                    $exeEntry = $null
                    foreach ($entry in $zip.Entries) {
                        $fn = $entry.FullName
                        if ([string]::IsNullOrEmpty($fn) -or $fn.StartsWith('/') -or $fn.StartsWith('\') -or $fn.Contains('\') -or $fn.Contains(':') -or ($fn.Split('/') -contains '..')) { throw 'Refusing prebuilt zip archive with unsafe entry path.' }
                        $unixType = (($entry.ExternalAttributes -shr 16) -band 0xF000)
                        if ($unixType -eq 0xA000 -or (($entry.ExternalAttributes -band 0x400) -ne 0)) { throw 'Refusing prebuilt zip archive containing symbolic link or reparse point.' }
                        if ($fn -eq 'omni-release.exe') { $exeEntry = $entry }
                    }
                    if ($null -eq $exeEntry) { throw 'Prebuilt zip archive missing omni-release.exe.' }
                    if (-not [System.IO.Path]::GetFullPath($targetExe).StartsWith($extractCanon, [System.StringComparison]::OrdinalIgnoreCase)) { throw 'Refusing extracted path outside staging directory.' }
                    $inStream = $exeEntry.Open()
                    try {
                        $outStream = [System.IO.File]::Create($targetExe)
                        try { $inStream.CopyTo($outStream) } finally { $outStream.Dispose() }
                    } finally { $inStream.Dispose() }
                } finally { $zip.Dispose() }
            }
            Remove-Item -LiteralPath $archivePath -Force -ErrorAction SilentlyContinue

            $saved = Save-CachedBinary $targetExe "archive:$BinSha256"
            if ($saved) {
                $BinPath = $saved
            } else {
                $bootBinDir = Join-Path $BootDir 'bin'
                New-Item -ItemType Directory -Path $bootBinDir -Force | Out-Null
                $bootExe = Join-Path $bootBinDir 'omni-release.exe'
                Move-Item -LiteralPath $targetExe -Destination $bootExe -Force
                $BinPath = $bootExe
            }
            Remove-Item -LiteralPath $extractDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    if (-not $BinPath) {
        Assert-SshUrl $env:RELEASE_LIB_REPO 'RELEASE_LIB_REPO'
        if ([string]::IsNullOrWhiteSpace($env:RELEASE_LIB_REF) -or [string]::IsNullOrWhiteSpace($env:RELEASE_LIB_SHA) -or [string]::IsNullOrWhiteSpace($env:RELEASE_LIB_DEPLOY_KEY) -or [string]::IsNullOrWhiteSpace($KnownHostsLib)) {
            throw 'Missing release library source coordinates or credentials.'
        }

        New-Item -ItemType Directory -Path $LibDir, $CargoHome, $TargetDir -Force | Out-Null
        [System.IO.File]::WriteAllText($KeyPath, ($env:RELEASE_LIB_DEPLOY_KEY -replace "`r", "") + "`n")
        [System.IO.File]::WriteAllText($KhPath, ($KnownHostsLib -replace "`r", "") + "`n")

        $FetchSpec = if ($env:RELEASE_LIB_REF -match $ShaRe) {
            $env:RELEASE_LIB_REF
        } elseif ($env:RELEASE_LIB_REF.StartsWith('v')) {
            "refs/tags/$($env:RELEASE_LIB_REF):refs/tags/$($env:RELEASE_LIB_REF)"
        } else {
            "refs/heads/$($env:RELEASE_LIB_REF)"
        }

        $KeyPosix = $KeyPath -replace '\\', '/'
        $KhPosix = $KhPath -replace '\\', '/'
        $SshCmd = "ssh -F NUL -i '$KeyPosix' -o IdentitiesOnly=yes -o IdentityAgent=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile='$KhPosix' -o GlobalKnownHostsFile=NUL -o BatchMode=yes -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o ForwardAgent=no -o ClearAllForwardings=yes -o ControlMaster=no -o TCPKeepAlive=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o ConnectTimeout=30"

        $gitArgsBase = @(
            '-c', 'protocol.allow=never',
            '-c', 'protocol.ssh.allow=always',
            '-c', 'core.hooksPath=NUL',
            '-c', 'submodule.recurse=false',
            '-c', 'core.symlinks=false',
            '-c', 'transfer.fsckObjects=true',
            '-c', 'http.lowSpeedLimit=1000',
            '-c', 'http.lowSpeedTime=60'
        )

        $origSsh = $env:GIT_SSH_COMMAND
        $origPrompt = $env:GIT_TERMINAL_PROMPT
        try {
            $env:GIT_SSH_COMMAND = $SshCmd
            $env:GIT_TERMINAL_PROMPT = '0'
            & git @gitArgsBase init -q $LibDir | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'git init failed' }
            $fetched = $false
            for ($attempt = 1; $attempt -le 3; $attempt++) {
                & git -C $LibDir @gitArgsBase fetch --no-tags --depth=1 -- $env:RELEASE_LIB_REPO $FetchSpec 2>$null
                if ($LASTEXITCODE -eq 0) {
                    $fetched = $true
                    break
                }
                if ($attempt -lt 3) {
                    Start-Sleep -Seconds $attempt
                }
            }
            if (-not $fetched) { throw 'Release library fetch failed' }
            $ResolvedSha = (& git -C $LibDir rev-parse --verify 'FETCH_HEAD^{commit}').Trim()
            if ($ResolvedSha -ne $env:RELEASE_LIB_SHA) {
                throw 'Release library commit SHA pin mismatch.'
            }
            $tree = & git -C $LibDir ls-tree -r FETCH_HEAD
            if ($tree | Select-String -Pattern '^(120000|160000) ') {
                throw 'Refusing release library tree with symlinks or submodules.'
            }
            & git -C $LibDir @gitArgsBase checkout --detach --force FETCH_HEAD 2>$null
            if ($LASTEXITCODE -ne 0) { throw 'Release library checkout failed' }
        } finally {
            $env:GIT_SSH_COMMAND = $origSsh
            $env:GIT_TERMINAL_PROMPT = $origPrompt
        }

        Remove-Item -LiteralPath (Join-Path $LibDir '.git') -Recurse -Force -ErrorAction SilentlyContinue
        Scrub-File $KeyPath
        Scrub-File $KhPath
        Remove-Item Env:RELEASE_LIB_DEPLOY_KEY -ErrorAction SilentlyContinue

        $hasRustup = $null -ne (Get-Command rustup -ErrorAction SilentlyContinue)
        if ($hasRustup) {
            $rustEsc = [regex]::Escape($RustVersion)
            $installed = & rustup toolchain list 2>$null | Select-String -Pattern "^$rustEsc(-|$)"
            if (-not $installed) {
                & rustup toolchain install $RustVersion --profile minimal --no-self-update 2>$null | Out-Null
                if ($LASTEXITCODE -ne 0) { throw 'Rust toolchain installation failed.' }
            }
        }

        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = if ($hasRustup) { 'rustup' } else { 'cargo' }
        $cargoSubArgs = "build --locked --release --bin omni-release --manifest-path `"$(Join-Path $LibDir 'Cargo.toml')`""
        $psi.Arguments = if ($hasRustup) { "run $RustVersion cargo $cargoSubArgs" } else { $cargoSubArgs }
        $psi.UseShellExecute = $false
        $psi.EnvironmentVariables.Clear()
        foreach ($k in @('PATH', 'SYSTEMROOT', 'WINDIR', 'SYSTEMDRIVE', 'COMSPEC', 'USERPROFILE', 'RUSTUP_HOME', 'PROGRAMFILES', 'PROGRAMFILES(X86)', 'PROGRAMDATA', 'LOCALAPPDATA', 'APPDATA')) {
            $v = [System.Environment]::GetEnvironmentVariable($k)
            if (-not [string]::IsNullOrEmpty($v)) { $psi.EnvironmentVariables[$k] = $v }
        }
        $psi.EnvironmentVariables['TEMP'] = $BootDir
        $psi.EnvironmentVariables['TMP'] = $BootDir
        $psi.EnvironmentVariables['CARGO_HOME'] = $CargoHome
        $psi.EnvironmentVariables['CARGO_TARGET_DIR'] = $TargetDir
        $psi.EnvironmentVariables['CARGO_NET_RETRY'] = '5'
        $proc = [System.Diagnostics.Process]::Start($psi)
        $proc.WaitForExit()
        if ($proc.ExitCode -ne 0) { throw 'Release CLI compilation failed.' }
        $builtExe = Join-Path $TargetDir 'release\omni-release.exe'
        if (-not (Test-Path -LiteralPath $builtExe -PathType Leaf)) { throw 'Compiled release CLI binary missing.' }
        Remove-Item -LiteralPath $LibDir -Recurse -Force -ErrorAction SilentlyContinue

        $saved = Save-CachedBinary $builtExe "source:$($env:RELEASE_LIB_SHA)"
        if ($saved) {
            $BinPath = $saved
        } else {
            $bootBinDir = Join-Path $BootDir 'bin'
            New-Item -ItemType Directory -Path $bootBinDir -Force | Out-Null
            $bootExe = Join-Path $bootBinDir 'omni-release.exe'
            Move-Item -LiteralPath $builtExe -Destination $bootExe -Force
            $BinPath = $bootExe
        }
        Remove-Item -LiteralPath $TargetDir, $CargoHome -Recurse -Force -ErrorAction SilentlyContinue
    }

    Remove-Item Env:RELEASE_LIB_REPO, Env:RELEASE_LIB_REF, Env:RELEASE_LIB_SHA, Env:RELEASE_LIB_DEPLOY_KEY, Env:RELEASE_LIB_KNOWN_HOSTS, Env:RELEASE_LIB_BIN_TOKEN, Env:RELEASE_LIB_BIN_URL, Env:RELEASE_LIB_BIN_SHA256, Env:RELEASE_LIB_BIN_REQUIRED, Env:RELEASE_LIB_RUST_VERSION, Env:RELEASE_LIB_GITHUB_API_BASE, Env:RELEASE_LIB_ALLOW_LOOPBACK_HTTP, Env:RELEASE_LIB_OCI_IMAGE, Env:RELEASE_LIB_OCI_TAG, Env:RELEASE_LIB_OCI_USERNAME, Env:RELEASE_LIB_OCI_TOKEN, Env:RELEASE_LIB_OCI_REGISTRY_URL, Env:RELEASE_LIB_OCI_AUTH_URL -ErrorAction SilentlyContinue
    if ($NoSource) {
        Remove-Item Env:SOURCE_DEPLOY_KEY, Env:SOURCE_KNOWN_HOSTS, Env:SOURCE_REPO -ErrorAction SilentlyContinue
    }

    if (-not $CliArgs -or $CliArgs.Count -eq 0) {
        throw 'No omni-release subcommand provided.'
    }
    $env:OMNISOLO_RELEASE_BIN = $BinPath
    & $BinPath @CliArgs
    exit $LASTEXITCODE
} finally {
    Scrub-File $KeyPath
    Scrub-File $KhPath
    Remove-Item -LiteralPath $BootDir -Recurse -Force -ErrorAction SilentlyContinue
}
