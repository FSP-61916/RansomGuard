<#
 RansomGuard helper: which processes wrote the most bytes during the next N seconds?
 Read-only. Prints a JSON array [{pid,name,exe,bytes}] sorted by bytes written.
#>
param([int]$Seconds = 1)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)   # UTF-8 without BOM

function Get-Sample {
    $h = @{}
    foreach ($p in (Get-CimInstance -ClassName Win32_Process)) {
        $h[[int]$p.ProcessId] = @{ name = [string]$p.Name; exe = [string]$p.ExecutablePath; bytes = [int64]$p.WriteTransferCount }
    }
    return $h
}
$a = Get-Sample
Start-Sleep -Seconds $Seconds
$b = Get-Sample
$rows = New-Object System.Collections.Generic.List[object]
foreach ($k in $b.Keys) {
    if ($a.ContainsKey($k)) {
        $d = $b[$k].bytes - $a[$k].bytes
        if ($d -gt 0) { $rows.Add([ordered]@{ pid = $k; name = $b[$k].name; exe = $b[$k].exe; bytes = $d }) }
    }
}
$sorted = @($rows | Sort-Object -Property bytes -Descending | Select-Object -First 8)
Write-Output (ConvertTo-Json -InputObject $sorted -Compress)
exit 0
