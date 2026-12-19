<#
Lets your Wazuh server ask this computer to update itself, when the server's owner says so.
Nothing here runs on a schedule, and the script never restarts the computer. A program's own
installer can still do that: the ones known to (see "apps" below) are left for you.

Run in PowerShell as Administrator:
  & ([scriptblock]::Create((irm <raw-url>/patch.ps1)))
To take it off again:
  & ([scriptblock]::Create((irm <raw-url>/patch.ps1))) -Remove

What it installs:
  active-response\bin\siem-patch.cmd, siem-patch.ps1   what the Wazuh agent starts when the
                              server sends the command "!siem-patch.cmd" with one word
  active-response\bin\siem-patch-worker.ps1            does the work
  the scheduled task "SIEM Patch"                      runs the worker as SYSTEM, only on demand

The one word decides what happens; anything else is refused:
  check        list programs and Windows updates that are out of date. Changes nothing.
  app.<Id>     update one program (winget Id, for example app.Mozilla.Firefox)
  apps         update the programs winget can update, one at a time, reporting after each.
               Left alone, and reported as skipped: drivers and firmware, programs whose
               installer restarts the computer or needs someone at the screen, the Wazuh
               agent, and every Id you list in C:\ProgramData\siem-patch\hold.txt (one per
               line). app.<Id> still updates one of those when you ask for it by name.
  windows      install the Windows updates that Windows Update would install by itself
               (no drivers, no previews, no optional updates)
Results are written as lines beginning "siem-patch:" to the agent's active-responses.log,
which the agent already sends to the server.
#>
param([switch]$Remove)
$ErrorActionPreference = 'Stop'
$Agent = 'C:\Program Files (x86)\ossec-agent'
$Bin   = Join-Path $Agent 'active-response\bin'
$Data  = Join-Path $env:ProgramData 'siem-patch'
$Task  = 'SIEM Patch'

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this in PowerShell as Administrator.' }
if (-not (Test-Path (Join-Path $Agent 'ossec.conf'))) { throw 'No Wazuh agent found on this computer.' }

if ($Remove) {
  Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
  foreach ($f in 'siem-patch.cmd', 'siem-patch.ps1', 'siem-patch-worker.ps1') { Remove-Item (Join-Path $Bin $f) -Force -ErrorAction SilentlyContinue }
  Remove-Item $Data -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host 'Removed. The Wazuh server can no longer start updates on this computer.'
  return
}

# ---- 1. what the agent starts: hands the request to the scheduled task and returns at once ----
$launcher = @'
@echo off
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0siem-patch.ps1"
'@

$entry = @'
# Started by the Wazuh agent. Reads the server's message, checks the one word in it, leaves
# it for the scheduled task "SIEM Patch" and starts that task. Prints nothing: the agent
# waits on this script's output, and the real work must not hold the agent up.
$ErrorActionPreference = 'Stop'
$Data = Join-Path $env:ProgramData 'siem-patch'
$Log  = Join-Path (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)) 'active-responses.log'
function Say([string]$kind, [string]$text) {
  $o = [ordered]@{ kind = $kind; text = $text }
  $line = '{0} siem-patch: {1}' -f (Get-Date -Format 'yyyy/MM/dd HH:mm:ss'), ($o | ConvertTo-Json -Compress)
  for ($i = 0; $i -lt 5; $i++) { try { [IO.File]::AppendAllText($Log, $line + "`r`n", (New-Object Text.UTF8Encoding $false)); break } catch { Start-Sleep -Milliseconds 300 } }
}
try {
  $msg = [Console]::In.ReadLine() | ConvertFrom-Json
  $word = [string]@($msg.parameters.extra_args)[0]
  if ($word -cnotmatch '^(check|apps|windows|app\.[A-Za-z0-9][A-Za-z0-9._+-]{1,80})$') { Say 'refused' 'not one of: check, apps, windows, app.<Id>'; exit 1 }
  $t = Get-ScheduledTask -TaskName 'SIEM Patch'
  if ($t.State -eq 'Running') { Say 'refused' "busy with an earlier request; '$word' was not started"; exit 1 }
  [IO.File]::WriteAllText((Join-Path $Data 'request.txt'), $word)
  Start-ScheduledTask -TaskName 'SIEM Patch'
  Say 'accepted' $word
} catch { Say 'error' $_.Exception.Message; exit 1 }
'@

# ---- 2. the worker: runs as SYSTEM from the scheduled task ----
$worker = @'
# Does one request (see request.txt) and writes what happened to the agent's
# active-responses.log, one short line per fact. Never restarts the computer itself.
$ErrorActionPreference = 'Stop'
$Data = Join-Path $env:ProgramData 'siem-patch'
$Log  = Join-Path (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)) 'active-responses.log'
$Run  = [guid]::NewGuid().ToString('N').Substring(0, 8)
$Action = ''
if ($env:SIEM_PATCH_TEST) { $Log = $env:SIEM_PATCH_TEST }      # for trying it out by hand: write to another file
$Dry = [bool]$env:SIEM_PATCH_DRY                               # for trying it out by hand: update nothing, say what would be

function Say([string]$kind, [hashtable]$fields) {
  $o = [ordered]@{ run = $Run; action = $Action; kind = $kind }
  foreach ($k in ($fields.Keys | Sort-Object)) { $o[$k] = $fields[$k] }
  $line = '{0} siem-patch: {1}' -f (Get-Date -Format 'yyyy/MM/dd HH:mm:ss'), ($o | ConvertTo-Json -Compress -Depth 3)
  for ($i = 0; $i -lt 5; $i++) { try { [IO.File]::AppendAllText($Log, $line + "`r`n", (New-Object Text.UTF8Encoding $false)); break } catch { Start-Sleep -Milliseconds 300 } }
}
function Short([string]$s, [int]$n) { $s = ($s -replace '\s+', ' ').Trim(); if ($s.Length -gt $n) { $s.Substring(0, $n) } else { $s } }
function Whole([string[]]$ids, [int]$n) {
  # as many whole Ids as fit, then how many more there are: never half an Id
  $out = @(); $len = 0
  foreach ($x in $ids) { if (($len + $x.Length + 1) -gt $n) { break }; $out += $x; $len += $x.Length + 1 }
  $s = $out -join ' '
  if ($out.Count -lt @($ids).Count) { $s = ("$s (+$(@($ids).Count - $out.Count) more)").Trim() }
  return $s
}

# ---------- programs (winget) ----------
function Find-Winget {
  # SYSTEM has no "winget" on its path; the program itself sits in the app's folder.
  $dirs = Get-ChildItem (Join-Path $env:ProgramFiles 'WindowsApps') -Directory -Filter 'Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe' -ErrorAction SilentlyContinue |
          Where-Object { Test-Path (Join-Path $_.FullName 'winget.exe') } | Sort-Object { [version]($_.Name.Split('_')[1]) }
  if ($dirs) { return (Join-Path @($dirs)[-1].FullName 'winget.exe') }
  $c = Get-Command winget.exe -ErrorAction SilentlyContinue
  if ($c) { return $c.Source }
  return $null
}
function Run-Winget([string[]]$a) {
  $ErrorActionPreference = 'Continue'          # winget's own messages must not stop the script
  try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
  Push-Location (Split-Path -Parent $script:Winget)
  try { $out = & $script:Winget @a 2>&1 | ForEach-Object { "$_" }; $code = $LASTEXITCODE } finally { Pop-Location }
  # a progress spinner redraws its line; keep what stands after the last carriage return
  $lines = @($out | ForEach-Object { ($_ -split "`r")[-1] })
  return @{ code = $code; lines = $lines }
}
function Get-Upgrades {
  # Reads winget's table "Name  Id  Version  Available  Source" by the columns of its header.
  $r = Run-Winget @('upgrade', '--accept-source-agreements', '--disable-interactivity')
  $items = @(); $cols = $null; $inRows = $false
  foreach ($l in $r.lines) {
    if ($l -match '^(.*?)Name\s+Id\s+Version\s+Available') {
      $off = $Matches[1].Length; $h = $l.Substring($off)
      $cols = @{ id = $h.IndexOf(' Id') + 1; ver = $h.IndexOf(' Version') + 1; av = $h.IndexOf(' Available') + 1; src = $h.IndexOf(' Source') + 1 }
      $inRows = $false; continue
    }
    if ($cols -and $l -match '^-{10,}') { $inRows = $true; continue }
    if (-not $inRows) { continue }
    if ($l.Trim() -eq '' -or $l.Length -le $cols.av -or $l -match '^\d+ (upgrades|package)') { $inRows = $false; continue }
    $end = $l.Length; if ($cols.src -gt 0 -and $cols.src -lt $l.Length) { $end = $cols.src }
    $items += @{ name = $l.Substring(0, $cols.id).Trim(); id = $l.Substring($cols.id, $cols.ver - $cols.id).Trim()
                 have = $l.Substring($cols.ver, $cols.av - $cols.ver).Trim(); want = $l.Substring($cols.av, $end - $cols.av).Trim() }
  }
  return @{ code = $r.code; items = $items; tail = @($r.lines | Where-Object { $_.Trim() } | Select-Object -Last 2 | ForEach-Object { Short $_ 160 }) }
}
# "apps" leaves these alone. Their installers restart the computer, cut its screens or its
# network, or wait for someone at the screen, whatever they are told. The agent must not get
# ahead of its server. Asked for by name (app.<Id>), any of them is still updated.
$HoldIds  = @{ 'ElectronicArts.EADesktop' = 'its installer restarts the computer'
               'Adobe.CreativeCloud'      = 'its installer needs someone at the screen' }
$HoldLike = '(?i)(driver|firmware|chipset|\bbios)'
function Get-OwnerHold {
  $f = Join-Path $Data 'hold.txt'
  if (-not (Test-Path $f)) { return @() }
  return @(Get-Content $f -ErrorAction SilentlyContinue | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch '^#' })
}
function Held($p) {
  if ($HoldIds.ContainsKey($p.id)) { return $HoldIds[$p.id] }
  if ($p.id -match '(?i)^Wazuh\.') { return 'the agent must match its server' }
  if ($p.id -match $HoldLike -or $p.name -match $HoldLike) { return 'driver or firmware' }
  if ($script:OwnerHold -contains $p.id) { return 'on the hold list of this computer' }
  return $null
}
function Update-One($p) {
  # One program, then one line about it at once: if its installer takes the computer down,
  # the lines before it are already with the server and the last one names it.
  Say 'trying' @{ id = $p.id; have = $p.have; want = $p.want }
  if ($Dry) { Say 'program' @{ name = (Short $p.name 60); id = $p.id; have = $p.have; want = $p.want; updated = $false; text = 'dry run: nothing was changed' }; return $true }
  $r = Run-Winget (@('upgrade', '--id', $p.id, '--exact', '--silent', '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity'))
  $f = @{ name = (Short $p.name 60); id = $p.id; have = $p.have; want = $p.want; updated = ($r.code -eq 0); exit = $r.code }
  if ($r.code -ne 0) { $f.text = (@($r.lines | Where-Object { $_.Trim() } | Select-Object -Last 2 | ForEach-Object { Short $_ 160 }) -join ' | ') }
  Say 'program' $f
  return ($r.code -eq 0)
}
function Do-Programs([string]$what) {
  $script:Winget = Find-Winget
  if (-not $script:Winget) { Say 'programs' @{ ok = $false; text = 'winget is not installed on this computer' }; return }
  $script:OwnerHold = Get-OwnerHold
  $before = Get-Upgrades
  if ($what -eq 'check') {
    foreach ($p in $before.items) {
      $f = @{ name = (Short $p.name 60); id = $p.id; have = $p.have; want = $p.want }
      $why = Held $p; if ($why) { $f.held = $why }
      Say 'program' $f
    }
    Say 'programs' @{ ok = $true; outdated = $before.items.Count; held = @($before.items | Where-Object { Held $_ }).Count; text = ($before.tail -join ' | ') }
    return
  }
  $done = 0; $failed = 0; $skipped = 0
  if ($what -eq 'apps') {
    foreach ($p in $before.items) {
      $why = Held $p
      if ($why) { Say 'program' @{ name = (Short $p.name 60); id = $p.id; have = $p.have; want = $p.want; updated = $false; skipped = $why }; $skipped++; continue }
      if (Update-One $p) { $done++ } else { $failed++ }
    }
  } else {
    $id = $what.Substring(4)
    $p = @($before.items | Where-Object { $_.id -eq $id })[0]
    if (-not $p) { $p = @{ name = $id; id = $id; have = ''; want = '' } }      # not listed as out of date: winget says why
    if (Update-One $p) { $done++ } else { $failed++ }
  }
  $after = Get-Upgrades
  $f = @{ ok = ($failed -eq 0); updated = $done; failed = $failed; skipped = $skipped
          outdated_before = $before.items.Count; outdated_after = $after.items.Count
          still = (Whole @($after.items | ForEach-Object { $_.id }) 1500) }
  if ($Dry) { $f.updated = 0; $f.text = 'dry run: nothing was changed' }
  Say 'programs' $f
}

# ---------- Windows itself (Windows Update) ----------
function Do-Windows([bool]$install) {
  $session = New-Object -ComObject Microsoft.Update.Session
  $found = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  $wanted = New-Object -ComObject Microsoft.Update.UpdateColl
  foreach ($u in $found.Updates) {
    if ($u.BrowseOnly -or $u.Title -match 'Preview') { continue }     # optional and preview updates are left alone
    [void]$wanted.Add($u)
    if (-not $install) { Say 'update' @{ title = (Short $u.Title 150); kb = (@($u.KBArticleIDs) -join ','); size_mb = [int]($u.MaxDownloadSize / 1MB) } }
  }
  if (-not $install -or $wanted.Count -eq 0) { Say 'windows' @{ ok = $true; waiting = $wanted.Count }; return }
  foreach ($u in $wanted) { if (-not $u.EulaAccepted) { $u.AcceptEula() } }
  $dl = $session.CreateUpdateDownloader(); $dl.Updates = $wanted; [void]$dl.Download()
  $ready = New-Object -ComObject Microsoft.Update.UpdateColl
  foreach ($u in $wanted) { if ($u.IsDownloaded) { [void]$ready.Add($u) } }
  if ($ready.Count -eq 0) { Say 'windows' @{ ok = $false; waiting = $wanted.Count; text = 'nothing could be downloaded' }; return }
  $inst = $session.CreateUpdateInstaller(); $inst.Updates = $ready
  $res = $inst.Install()
  $names = @{ 2 = 'installed'; 3 = 'installed with errors'; 4 = 'failed'; 5 = 'aborted' }
  for ($i = 0; $i -lt $ready.Count; $i++) {
    $code = $res.GetUpdateResult($i).ResultCode
    Say 'update' @{ title = (Short $ready.Item($i).Title 150); kb = (@($ready.Item($i).KBArticleIDs) -join ','); result = "$($names[[int]$code])"; code = [int]$code }
  }
  Say 'windows' @{ ok = ($res.ResultCode -eq 2); installed = $ready.Count; waiting_before = $wanted.Count; restart_needed = [bool]$res.RebootRequired }
}

function Restart-Pending {
  (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
  (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
}

try {
  if ($args.Count -gt 0) { $Action = [string]$args[0] } else { $Action = ([IO.File]::ReadAllText((Join-Path $Data 'request.txt'))).Trim() }
  if ($Action -cnotmatch '^(check|apps|windows|app\.[A-Za-z0-9][A-Za-z0-9._+-]{1,80})$') { $bad = Short $Action 40; $Action = 'refused'; throw "not a known request: $bad" }
  Say 'start' @{ computer = $env:COMPUTERNAME; as = [Security.Principal.WindowsIdentity]::GetCurrent().Name; script = 10 }
  if ($Action -eq 'check') { Do-Programs 'check'; Do-Windows $false }
  elseif ($Action -eq 'windows') { Do-Windows $true }
  else { Do-Programs $Action }
  Say 'done' @{ ok = $true; restart_needed = [bool](Restart-Pending) }
} catch {
  Say 'done' @{ ok = $false; text = (Short $_.Exception.Message 300); at = "$($_.InvocationInfo.ScriptLineNumber)" }
}
'@

# ---- 3. install ----
New-Item -ItemType Directory -Path $Data -Force | Out-Null
# only SYSTEM and Administrators may read or write the request folder
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
foreach ($who in 'S-1-5-18', 'S-1-5-32-544') {
  $sid = New-Object Security.Principal.SecurityIdentifier $who
  $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
}
Set-Acl -Path $Data -AclObject $acl

$ascii = New-Object Text.ASCIIEncoding
[IO.File]::WriteAllText((Join-Path $Bin 'siem-patch.cmd'), ($launcher -replace "`r?`n", "`r`n") + "`r`n", $ascii)
[IO.File]::WriteAllText((Join-Path $Bin 'siem-patch.ps1'), ($entry -replace "`r?`n", "`r`n") + "`r`n", $ascii)
[IO.File]::WriteAllText((Join-Path $Bin 'siem-patch-worker.ps1'), ($worker -replace "`r?`n", "`r`n") + "`r`n", $ascii)

$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$act = New-ScheduledTaskAction -Execute $ps -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}"' -f (Join-Path $Bin 'siem-patch-worker.ps1'))
$who = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$set = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 3) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $Task -Action $act -Principal $who -Settings $set -Force `
  -Description 'Updates this computer when the Wazuh server asks for it. Runs only on demand.' | Out-Null
Write-Host 'Installed. Trying it out with "check" (lists what is out of date, changes nothing). This can take a few minutes.'

# ---- 4. try it: the same path the server uses, minus the agent ----
$log = Join-Path $Agent 'active-response\active-responses.log'
$from = 0; if (Test-Path $log) { $from = @(Get-Content $log).Count }
[IO.File]::WriteAllText((Join-Path $Data 'request.txt'), 'check')
Start-ScheduledTask -TaskName $Task
$deadline = (Get-Date).AddMinutes(10)
do { Start-Sleep 3; $new = @(Get-Content $log -ErrorAction SilentlyContinue | Select-Object -Skip $from | Where-Object { $_ -match 'siem-patch: ' }) }
until (($new -match '"kind":"done"') -or (Get-Date) -gt $deadline)
$new | ForEach-Object { Write-Host $_ }
if ($new -match '"kind":"done","ok":true') { Write-Host 'OK: this computer can now be updated from the Wazuh server.' -ForegroundColor Green }
else { Write-Host 'The trial run did not finish cleanly. Send the lines above to whoever set this up.' -ForegroundColor Yellow }
