<#
 Starts RansomGuard (dashboard at http://127.0.0.1:8081). Needs only Python 3.10+; nothing to install.
 Run from an elevated (Administrator) PowerShell so RansomGuard is allowed to stop a malicious process.
   Set-ExecutionPolicy -Scope Process Bypass -Force
   .\start.ps1                              # then add a folder in the dashboard
   .\start.ps1 -Folder C:\RG_TestZone       # protect a folder immediately
 Stop with Ctrl+C.
#>
param([string[]]$Folder = @(), [int]$Port = 8081, [switch]$NoBrowser)

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

function Find-Python {
    foreach ($c in @(@{ Exe = 'py'; Args = @('-3') }, @{ Exe = 'python'; Args = @() }, @{ Exe = 'python3'; Args = @() })) {
        if (-not (Get-Command $c.Exe -ErrorAction SilentlyContinue)) { continue }
        $out = & $c.Exe @($c.Args) -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
        if ($LASTEXITCODE -eq 0 -and "$out" -match '^(\d+)\.(\d+)$' -and ([int]$Matches[1] -gt 3 -or ([int]$Matches[1] -eq 3 -and [int]$Matches[2] -ge 10))) { return $c }
    }
    return $null
}

$py = Find-Python
if (-not $py) {
    Write-Host '[ERROR] Python 3.10 or newer was not found. Install it from https://www.python.org/downloads/ (tick "Add python.exe to PATH"), then open a NEW PowerShell window.' -ForegroundColor Red
    exit 1
}
$busy = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
if ($busy) {
    Write-Host "[ERROR] Port $Port is already in use (PID $($busy.OwningProcess)). Use -Port <other number>." -ForegroundColor Red
    exit 1
}
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host 'WARNING: not running as Administrator. RansomGuard will detect attacks, but Windows may refuse to let it stop some processes.' -ForegroundColor Yellow
}
$argsList = @($py.Args) + @('-m', 'ransomguard', 'serve', '--port', "$Port")
foreach ($f in $Folder) { $argsList += @('--folder', $f) }
if ($NoBrowser) { $argsList += '--no-browser' }
& $py.Exe @argsList
