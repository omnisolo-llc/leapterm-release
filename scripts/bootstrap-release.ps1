#Requires -Version 5.1
<#
.SYNOPSIS
  Hardened lite release bootstrap script for Windows runners.

.DESCRIPTION
  Public-Repo Safety Invariant:
  - Contains ZERO hardcoded private repository slugs, domains, bundle IDs, or secrets.
  - All coordinates and credentials are supplied via GitHub Actions vars/secrets:
      RELEASE_LIB_REPO, RELEASE_LIB_REF, RELEASE_LIB_SHA, RELEASE_LIB_DEPLOY_KEY,
      RELEASE_LIB_KNOWN_HOSTS, SOURCE_REPO, SOURCE_DEPLOY_KEY, SOURCE_KNOWN_HOSTS.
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

$ShaRe = '^[0-9a-f]{40}$'
$RefRe = '^(v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?|[0-9a-f]{40}|[A-Za-z0-9][A-Za-z0-9._/-]{0,127})$'
$SshScpRe = '^git@[A-Za-z0-9][A-Za-z0-9._-]*:[A-Za-z0-9._/-]+(\.git)?$'
$SshUrlRe = '^ssh://git@[A-Za-z0-9][A-Za-z0-9._-]*(:[0-9]+)?/[A-Za-z0-9._/-]+(\.git)?$'

function Assert-SshUrl([string]$Value, [string]$Name) {
    if ([string]::IsNullOrWhiteSpace($Value)) {
        throw "Missing required variable $Name."
    }
    if ($Value.Contains('..') -or (($Value -notmatch $SshScpRe) -and ($Value -notmatch $SshUrlRe))) {
        throw "Invalid SSH Git URL in $Name."
    }
}

function Scrub-File([string]$Path) {
    if ([string]::IsNullOrEmpty($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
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

if ([string]::IsNullOrEmpty($env:SOURCE_REPO) -and -not [string]::IsNullOrEmpty($env:SOURCE_REPOSITORY)) {
    $env:SOURCE_REPO = $env:SOURCE_REPOSITORY
}

$KnownHostsLib = if (-not [string]::IsNullOrEmpty($env:RELEASE_LIB_KNOWN_HOSTS)) {
    $env:RELEASE_LIB_KNOWN_HOSTS
} else {
    $env:SOURCE_KNOWN_HOSTS
}

if ($DryRun) {
    foreach ($tool in @('git', 'ssh', 'cargo')) {
        if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
            throw "Missing required tool: $tool"
        }
    }
    if (-not [string]::IsNullOrEmpty($env:RELEASE_LIB_REPO)) {
        Assert-SshUrl $env:RELEASE_LIB_REPO 'RELEASE_LIB_REPO'
    }
    if (-not [string]::IsNullOrEmpty($env:RELEASE_LIB_REF) -and ($env:RELEASE_LIB_REF -notmatch $RefRe)) {
        throw 'Invalid RELEASE_LIB_REF format.'
    }
    if (-not [string]::IsNullOrEmpty($env:RELEASE_LIB_SHA) -and ($env:RELEASE_LIB_SHA -notmatch $ShaRe)) {
        throw 'RELEASE_LIB_SHA must be a 40-char lowercase hex SHA.'
    }
    if (-not $NoSource -and -not [string]::IsNullOrEmpty($env:SOURCE_REPO)) {
        Assert-SshUrl $env:SOURCE_REPO 'SOURCE_REPO'
    }
    Write-Output "[bootstrap] Dry-run checks passed (require_source=$(-not $NoSource))."
    exit 0
}

Assert-SshUrl $env:RELEASE_LIB_REPO 'RELEASE_LIB_REPO'
if ([string]::IsNullOrWhiteSpace($env:RELEASE_LIB_REF) -or ($env:RELEASE_LIB_REF -notmatch $RefRe) -or $env:RELEASE_LIB_REF.Contains('..')) {
    throw 'Missing or invalid RELEASE_LIB_REF.'
}
if ([string]::IsNullOrWhiteSpace($env:RELEASE_LIB_SHA) -or ($env:RELEASE_LIB_SHA -notmatch $ShaRe)) {
    throw 'Missing or invalid pinned RELEASE_LIB_SHA.'
}
if ([string]::IsNullOrWhiteSpace($env:RELEASE_LIB_DEPLOY_KEY)) {
    throw 'Missing required secret RELEASE_LIB_DEPLOY_KEY.'
}
if ([string]::IsNullOrWhiteSpace($KnownHostsLib)) {
    throw 'Missing required secret RELEASE_LIB_KNOWN_HOSTS.'
}
if (-not $NoSource) {
    Assert-SshUrl $env:SOURCE_REPO 'SOURCE_REPO'
    if ([string]::IsNullOrWhiteSpace($env:SOURCE_DEPLOY_KEY)) {
        throw 'Missing required secret SOURCE_DEPLOY_KEY.'
    }
    if ([string]::IsNullOrWhiteSpace($env:SOURCE_KNOWN_HOSTS)) {
        throw 'Missing required secret SOURCE_KNOWN_HOSTS.'
    }
}

$BaseTmp = if (-not [string]::IsNullOrEmpty($env:RUNNER_TEMP)) { $env:RUNNER_TEMP } else { [System.IO.Path]::GetTempPath() }
$BootDir = Join-Path $BaseTmp ("omnisolo-boot-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $BootDir -Force | Out-Null

$KeyPath = Join-Path $BootDir 'lib_k'
$KhPath = Join-Path $BootDir 'lib_kh'
$LibDir = Join-Path $BootDir 'lib'
$CargoHome = Join-Path $BootDir 'cargo-home'
$TargetDir = Join-Path $BootDir 'target'

try {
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
    $SshCmd = "ssh -F NUL -i '$KeyPosix' -o IdentitiesOnly=yes -o IdentityAgent=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile='$KhPosix' -o GlobalKnownHostsFile=NUL -o BatchMode=yes -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o ForwardAgent=no -o ClearAllForwardings=yes -o ControlMaster=no -o ConnectTimeout=30"

    $gitArgsBase = @(
        '-c', 'protocol.allow=never',
        '-c', 'protocol.ssh.allow=always',
        '-c', 'core.hooksPath=NUL',
        '-c', 'submodule.recurse=false',
        '-c', 'core.symlinks=false',
        '-c', 'transfer.fsckObjects=true'
    )

    $origSsh = $env:GIT_SSH_COMMAND
    $origPrompt = $env:GIT_TERMINAL_PROMPT
    try {
        $env:GIT_SSH_COMMAND = $SshCmd
        $env:GIT_TERMINAL_PROMPT = '0'
        & git @gitArgsBase init -q $LibDir | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'git init failed' }
        & git -C $LibDir @gitArgsBase fetch --no-tags --depth=1 -- $env:RELEASE_LIB_REPO $FetchSpec 2>$null
        if ($LASTEXITCODE -ne 0) { throw 'Release library fetch failed' }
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

    # Build inside an isolated child process with no app/source secrets in environment.
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'cargo'
    $psi.Arguments = "build --locked --release --bin omnisolo-release --manifest-path `"$(Join-Path $LibDir 'Cargo.toml')`""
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
    if ($proc.ExitCode -ne 0) {
        throw 'Release CLI compilation failed.'
    }

    $BinPath = Join-Path $TargetDir 'release\omnisolo-release.exe'
    if (-not (Test-Path -LiteralPath $BinPath -PathType Leaf)) {
        throw 'Compiled release CLI binary missing.'
    }
    Remove-Item -LiteralPath $LibDir -Recurse -Force -ErrorAction SilentlyContinue

    if (-not $CliArgs -or $CliArgs.Count -eq 0) {
        throw 'No omnisolo-release subcommand provided.'
    }
    $env:OMNISOLO_RELEASE_BIN = $BinPath
    & $BinPath @CliArgs
    exit $LASTEXITCODE
} finally {
    Scrub-File $KeyPath
    Scrub-File $KhPath
    Remove-Item -LiteralPath $BootDir -Recurse -Force -ErrorAction SilentlyContinue
}
