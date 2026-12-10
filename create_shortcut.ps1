<#
 Puts a "RansomGuard" shortcut on your Desktop (and Start menu) that starts the program without a console window.
   Set-ExecutionPolicy -Scope Process Bypass -Force
   .\create_shortcut.ps1
#>
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$pyw = $null
foreach ($n in @('pythonw.exe')) { $c = Get-Command $n -ErrorAction SilentlyContinue | Where-Object { $_.Source -notlike '*WindowsApps*' } | Select-Object -First 1; if ($c) { $pyw = $c.Source } }
if (-not $pyw) {
    $py = Get-Command py -ErrorAction SilentlyContinue
    if ($py) { $pyw = (& py -3 -c "import sys,os; print(os.path.join(os.path.dirname(sys.executable),'pythonw.exe'))").Trim() }
}
if (-not $pyw -or -not (Test-Path $pyw)) { Write-Host '[ERROR] pythonw.exe not found. Install Python 3.10+ from python.org first.' -ForegroundColor Red; exit 1 }
$ws = New-Object -ComObject WScript.Shell
foreach ($dir in @([Environment]::GetFolderPath('Desktop'), (Join-Path ([Environment]::GetFolderPath('Programs')) ''))) {
    $lnk = $ws.CreateShortcut((Join-Path $dir 'RansomGuard.lnk'))
    $lnk.TargetPath = $pyw
    $lnk.Arguments = '"' + (Join-Path $Root 'RansomGuard.pyw') + '"'
    $lnk.WorkingDirectory = $Root
    $lnk.IconLocation = "$env:SystemRoot\System32\shell32.dll,48"
    $lnk.Description = 'RansomGuard - ransomware detection and recovery'
    $lnk.Save()
}
Write-Host 'Done: "RansomGuard" shortcut created on your Desktop and in the Start menu.' -ForegroundColor Green
