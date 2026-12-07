<#
For a Windows computer with the Wazuh agent that is sometimes away from home (a laptop):
gives the agent a second address for its server, which it uses when the first one does not
answer. The second address is a relay you set up with relay.sh. Safe to run again.

Run in PowerShell as Administrator, with the address relay.sh printed:
  & ([scriptblock]::Create((irm <raw-url>/roam.ps1))) -Relay ADDRESS
To see how the agent is connected right now, without changing anything:
  & ([scriptblock]::Create((irm <raw-url>/roam.ps1))) -Check
To take the second address out again:
  & ([scriptblock]::Create((irm <raw-url>/roam.ps1))) -Remove

What it does: adds one <server> entry (ADDRESS, port 1514, TCP) after the existing one in the
agent's configuration, between two marker comments, and restarts the agent. The agent keeps
trying its first server first. Nothing else is changed; the agent's key stays the same. If
the agent does not start with the change, the earlier configuration is put back.
#>
param([string]$Relay, [int]$Port = 1514, [switch]$Remove, [switch]$Check)
$ErrorActionPreference = 'Stop'
$Agent = 'C:\Program Files (x86)\ossec-agent'
$Begin = '<!-- siem-roam begin -->'
$End   = '<!-- siem-roam end -->'
$conf  = Join-Path $Agent 'ossec.conf'

function Test-Admin {
  $me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
  return $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Test-Port([string]$name, [int]$port, [int]$ms = 6000) {
  $c = New-Object Net.Sockets.TcpClient
  try {
    $a = $c.BeginConnect($name, $port, $null, $null)
    if (-not $a.AsyncWaitHandle.WaitOne($ms)) { return $false }
    $c.EndConnect($a)
    return $c.Connected
  } catch { return $false } finally { $c.Close() }
}
function Remove-RoamBlock([string]$text) {
  return [regex]::Replace($text, '\r?\n[ \t]*' + [regex]::Escape($Begin) + '[\s\S]*?' + [regex]::Escape($End), '')
}
function Get-Servers([string]$text) {
  # The addresses of the <server> entries in the agent's <client> section, in order.
  $m = [regex]::Match($text, '<client>[\s\S]*?</client>')
  if (-not $m.Success) { return @() }
  return @([regex]::Matches($m.Value, '<server>[\s\S]*?</server>') | ForEach-Object {
    $a = [regex]::Match($_.Value, '<address>\s*([^<\s]+)\s*</address>')
    if ($a.Success) { $a.Groups[1].Value }
  })
}
function Add-RoamBlock([string]$text, [string]$address, [int]$port) {
  $text = Remove-RoamBlock $text
  $m = [regex]::Match($text, '<client>[\s\S]*?</client>')
  if (-not $m.Success) { throw 'The agent configuration has no <client> section.' }
  $i = $m.Value.LastIndexOf('</server>')
  if ($i -lt 0) { throw 'The agent configuration has no <server> entry to add a second one to.' }
  $at = $m.Index + $i + '</server>'.Length
  $nl = if ($text.Contains("`r`n")) { "`r`n" } else { "`n" }
  $block = "$nl    $Begin$nl    <server>$nl      <address>$address</address>$nl      <port>$port</port>$nl      <protocol>tcp</protocol>$nl    </server>$nl    $End"
  return $text.Substring(0, $at) + $block + $text.Substring($at)
}
function Get-AgentLink([datetime]$since) {
  # What the agent itself says: its state file, and the last "Connected to the server" line in its log.
  $r = @{ status = 'unknown'; server = '' }
  try {
    foreach ($l in (Get-Content (Join-Path $Agent 'wazuh-agent.state') -ErrorAction Stop)) {
      if ($l -match "^status='([^']*)'") { $r.status = $Matches[1] }
    }
  } catch { }
  try {
    foreach ($l in (Get-Content (Join-Path $Agent 'ossec.log') -Tail 600 -ErrorAction Stop)) {
      if ($l -notmatch '^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) .*Connected to the server \(\[?([^\]\)/]+)\]?:\d+') { continue }
      $server = $Matches[2]
      $when = [datetime]::ParseExact($Matches[1], 'yyyy/MM/dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
      if ($when -ge $since) { $r.server = $server }
    }
  } catch { }
  return $r
}

# ---------------------------------------------------------------- -Check: change nothing
if ($Check) {
  Write-Host "Administrator: $(Test-Admin)   Wazuh agent present: $(Test-Path $conf)"
  $sample = "<ossec_config>`r`n  <client>`r`n    <server>`r`n      <address>192.0.2.10</address>`r`n      <port>1514</port>`r`n      <protocol>tcp</protocol>`r`n    </server>`r`n    <crypto_method>aes</crypto_method>`r`n  </client>`r`n</ossec_config>`r`n"
  $one = Add-RoamBlock $sample '192.0.2.20' 1514
  $two = Add-RoamBlock $one '192.0.2.20' 1514
  try { [void][xml]$two; $xmlOk = $true } catch { $xmlOk = $false }
  $selfOk = $xmlOk -and ($one -eq $two) -and ((Remove-RoamBlock $two) -eq $sample) -and ((Get-Servers $two) -join ',') -eq '192.0.2.10,192.0.2.20'
  Write-Host "Configuration change on a sample: well-formed=$xmlOk  same when run twice=$($one -eq $two)  removable=$((Remove-RoamBlock $two) -eq $sample)"
  $text = $null
  try { $text = [IO.File]::ReadAllText($conf) } catch { Write-Host 'The agent configuration can only be read as Administrator; run -Check as Administrator to see the rest.' }
  if ($text) {
    $all = @(Get-Servers $text); $own = @(Get-Servers (Remove-RoamBlock $text))
    foreach ($s in $all) {
      $kind = if ($own -contains $s) { 'server' } else { 'second server (added by this script)' }
      Write-Host ("   {0} {1}: {2}" -f $kind, $s, $(if (Test-Port $s $Port) { 'answers from here' } else { 'does not answer from here' }))
    }
    if ($Relay -and $all -notcontains $Relay) { Write-Host ("   {0} (not added yet): {1}" -f $Relay, $(if (Test-Port $Relay $Port) { 'answers from here' } else { 'does not answer from here' })) }
    $link = Get-AgentLink ([datetime]::MinValue)
    Write-Host "The agent says: $($link.status)$(if ($link.server) { "; it last connected through $($link.server)" })"
  }
  if ($selfOk) { Write-Host 'CHECK OK: nothing was changed.' -ForegroundColor Green }
  else { Write-Host 'CHECK FAILED: do not use this yet; send these lines to whoever set this up.' -ForegroundColor Yellow }
  return
}

if (-not (Test-Admin)) { throw 'Run this in PowerShell as Administrator.' }
if (-not (Test-Path $conf)) { throw 'No Wazuh agent found on this computer.' }
$utf8 = New-Object Text.UTF8Encoding $false
$text = [IO.File]::ReadAllText($conf)

function Restart-Agent([string]$backup) {
  Restart-Service WazuhSvc
  Start-Sleep 8
  if ((Get-Service WazuhSvc).Status -eq 'Running') { return $true }
  Copy-Item $backup $conf -Force
  Start-Service WazuhSvc -ErrorAction SilentlyContinue
  return $false
}
function Wait-Connected([datetime]$since, [int]$seconds) {
  # The agent tries its first server several times before it moves on, so this can take minutes.
  $until = (Get-Date).AddSeconds($seconds)
  while ((Get-Date) -lt $until) {
    $link = Get-AgentLink $since
    if ($link.status -eq 'connected' -and $link.server) { return $link.server }
    Write-Host '.' -NoNewline
    Start-Sleep 5
  }
  return ''
}

# ---------------------------------------------------------------- -Remove
if ($Remove) {
  $new = Remove-RoamBlock $text
  if ($new -eq $text) { Write-Host 'There was no second server to take out. Nothing changed.'; return }
  Copy-Item $conf "$conf.before-roam-remove" -Force
  [IO.File]::WriteAllText($conf, $new, $utf8)
  if (Restart-Agent "$conf.before-roam-remove") { Write-Host "Removed. The agent now only knows: $((Get-Servers $new) -join ', ')" }
  else { Write-Host 'The agent did not start with the changed configuration; the earlier one was put back.' -ForegroundColor Yellow }
  return
}

# ---------------------------------------------------------------- add the second server
if ($Relay -notmatch '^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$') { throw 'Give the address of the relay:  -Relay ADDRESS   (the address relay.sh printed)' }
if ($Port -lt 1 -or $Port -gt 65535) { throw 'The port must be a number from 1 to 65535.' }
$own = @(Get-Servers (Remove-RoamBlock $text))
if (-not $own.Count) { throw 'The agent configuration has no server entry; this agent is not set up in the usual way.' }
if ($own -contains $Relay) { Write-Host "$Relay is already this agent's own server. Nothing changed."; return }
if (-not (Test-Port $Relay $Port)) { throw "This computer cannot reach ${Relay}:$Port right now (if the relay listens on Tailscale: is Tailscale connected here?). Nothing was changed." }
Write-Host "1. ${Relay}:$Port answers from here."

$new = Add-RoamBlock $text $Relay $Port
$since = (Get-Date).AddSeconds(-2)
if ($new -eq $text) { Write-Host '2. The agent already has this second server.'; $since = [datetime]::MinValue }
else {
  Copy-Item $conf "$conf.before-roam" -Force
  [IO.File]::WriteAllText($conf, $new, $utf8)
  if (-not (Restart-Agent "$conf.before-roam")) { throw 'The agent did not start with the changed configuration; the earlier one was put back.' }
  Write-Host "2. Second server added; the agent knows: $((Get-Servers $new) -join ', '). Agent restarted."
}
Write-Host '3. Waiting for the agent to connect (up to 5 minutes; it tries the first server first) ' -NoNewline
$through = Wait-Connected $since 300
Write-Host ''
if ($through) { Write-Host "OK: the agent is connected to its server through $through." -ForegroundColor Green }
else {
  $link = Get-AgentLink ([datetime]::MinValue)
  Write-Host "The agent is not connected yet (it says: $($link.status)). The second server stays in place. Look again in a few minutes with -Check; the agent's own messages are in $Agent\ossec.log" -ForegroundColor Yellow
}
