param(
    [ValidateSet('start', 'stop', 'account', 'monitor')][string]$Action = 'start',
    [ValidatePattern('^[a-zA-Z0-9_.-]{3,64}$')][string]$Username = 'local-owner',
    [string]$Python = 'python'
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$launcher = Join-Path $PSScriptRoot 'local_platform.py'
$venv = Join-Path $repo '.venv'
$runtime = Join-Path $venv 'Scripts/python.exe'
$root = Join-Path $env:LOCALAPPDATA 'ZEROVANT'
$vault = Join-Path $root 'app-registration'
$data = Join-Path $vault 'phase8-local'
$user = [Security.Principal.WindowsIdentity]::GetCurrent().User

function Verify-PrivateDirectory([string]$Path) {
    $item = Get-Item -LiteralPath $Path
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected a regular local platform directory.'
    }
    $acl = Get-Acl -LiteralPath $Path
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $user.Value) {
        throw 'The local platform directory must be owned by the current user.'
    }
    foreach ($rule in $acl.Access) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -ne $user.Value) {
            throw 'The local platform directory must allow access only to the current user.'
        }
    }
}

if (-not (Test-Path -LiteralPath $vault)) {
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($user)
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $user, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    New-Item -ItemType Directory -Path $vault | Out-Null
    Set-Acl -LiteralPath $vault -AclObject $acl
}
Verify-PrivateDirectory $vault
New-Item -ItemType Directory -Path $data -Force | Out-Null
Verify-PrivateDirectory $data

function Find-PlatformListener {
    $listeners = @(Get-NetTCPConnection -State Listen -LocalPort 5086 -ErrorAction SilentlyContinue)
    foreach ($listener in $listeners) {
        $owner = Get-CimInstance Win32_Process -Filter "ProcessId = $($listener.OwningProcess)"
        if ($listener.LocalAddress -ne '127.0.0.1' -or $null -eq $owner -or
            $owner.Name -notin @('python.exe', 'python3.11.exe') -or
            $owner.CommandLine -notmatch ([regex]::Escape($launcher) + '"?\s+serve\s*$')) {
            throw 'Port 5086 is in use. Stop the Phase 8 launcher or free the port before retrying.'
        }
        $listener
    }
}

function Invoke-Platform {
    & $runtime $launcher @args
    if ($LASTEXITCODE) { throw 'Local platform command failed. Review its status and configuration.' }
}

if ($Action -eq 'start') {
    $listener = Find-PlatformListener
    if (-not (Test-Path -LiteralPath $runtime)) {
        & $Python -m venv $venv
        if ($LASTEXITCODE) { throw 'Install CPython 3.11 or pass its executable with -Python.' }
    }
    $bootstrap = Join-Path $PSScriptRoot 'requirements-bootstrap.txt'
    $stamp = (Get-FileHash -LiteralPath $bootstrap -Algorithm SHA256).Hash
    $installMarker = Join-Path $venv "zerovant-local-installed-$stamp"
    if (-not (Test-Path -LiteralPath $installMarker)) {
        & $runtime -m pip --isolated install --index-url https://pypi.org/simple -r $bootstrap
        if ($LASTEXITCODE) { throw 'Could not install the pinned packaging tools.' }
        & $runtime -m pip --isolated install --index-url https://pypi.org/simple "$repo[postgres]"
        if ($LASTEXITCODE) { throw 'Verify local connectivity and retry dependency installation.' }
        New-Item -ItemType File -Path $installMarker | Out-Null
    }
    if (-not $listener) {
        Invoke-Platform setup
        Start-Process -FilePath $runtime -ArgumentList ('"{0}" serve' -f $launcher) -WindowStyle Hidden -RedirectStandardOutput "$data/platform.stdout.log" -RedirectStandardError "$data/platform.stderr.log"
    }
    Invoke-Platform health
    Find-PlatformListener | Out-Null
    Write-Output 'Open https://localhost:5086/'
} else {
    if (-not (Test-Path -LiteralPath $runtime)) { throw 'Run the start command first.' }
    if ($Action -eq 'stop') {
        foreach ($listener in @(Find-PlatformListener)) {
            $process = Get-Process -Id $listener.OwningProcess
            $null = $process.Handle
            Stop-Process -InputObject $process
            if (-not $process.WaitForExit(5000)) { throw 'The ZEROVANT server did not stop.' }
        }
        Invoke-Platform stop
    } elseif ($Action -eq 'monitor') {
        Invoke-Platform monitor
    } else {
        Invoke-Platform account add $Username
    }
}
