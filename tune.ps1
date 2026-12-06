<#
For a computer that already has the Wazuh agent: raises the queues that hold events while
the server cannot be reached, then restarts the agent. Safe to run again.

Run in PowerShell as Administrator:
  & ([scriptblock]::Create((irm <raw-url>/tune.ps1)))
#>
$ErrorActionPreference = 'Stop'
$Dir = 'C:\Program Files (x86)\ossec-agent'
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this in PowerShell as Administrator.' }
if (-not (Test-Path (Join-Path $Dir 'ossec.conf'))) { throw 'No Wazuh agent found on this computer.' }

# Keep up to 100000 events while the server cannot be reached. With the defaults the agent
# holds only about 1000 and drops the rest. Both settings are needed.
function Set-WazuhOfflineQueue([string]$AgentDir) {
  $conf = Join-Path $AgentDir 'ossec.conf'
  $text = [IO.File]::ReadAllText($conf)
  $new = ([regex]'(<client_buffer>[\s\S]*?<queue_size>)\d+(</queue_size>)').Replace($text, '${1}100000${2}', 1)
  if ($new -notmatch '<queue_size>100000</queue_size>') { Write-Host 'Note: could not raise the agent buffer in ossec.conf.' -ForegroundColor Yellow }
  elseif ($new -ne $text) { Copy-Item $conf "$conf.before-queue" -Force; [IO.File]::WriteAllText($conf, $new) }
  $lio = Join-Path $AgentDir 'local_internal_options.conf'
  $cur = if (Test-Path $lio) { [IO.File]::ReadAllText($lio) } else { '' }
  if ($cur -match '(?m)^logcollector\.queue_size=') {
    [IO.File]::WriteAllText($lio, ([regex]'(?m)^logcollector\.queue_size=.*$').Replace($cur, 'logcollector.queue_size=100000'))
  } else {
    [IO.File]::AppendAllText($lio, "`r`nlogcollector.queue_size=100000`r`n")
  }
}

Set-WazuhOfflineQueue $Dir
Restart-Service WazuhSvc
Start-Sleep 5
Write-Host "Agent service: $((Get-Service WazuhSvc).Status)"
Select-String -Path (Join-Path $Dir 'ossec.conf') -Pattern '<queue_size>' | ForEach-Object { $_.Line.Trim() }
Select-String -Path (Join-Path $Dir 'local_internal_options.conf') -Pattern '^logcollector\.queue_size' | ForEach-Object { $_.Line }
