<#
Wazuh agent installer for Windows. Installs one exact agent version, checked by
signature and SHA-256, and enrols it with your Wazuh server.

Run in PowerShell as Administrator:
  & ([scriptblock]::Create((irm <raw-url>/install.ps1)))
  & ([scriptblock]::Create((irm <raw-url>/install.ps1))) -Manager <server-address>

It asks for the server address (if not given), the agent name and the enrolment password.
Nothing about your network and no secret is stored in this file.
#>
param(
  [string]$Manager,
  [string]$Name
)
$ErrorActionPreference = 'Stop'
$Version = '4.14.11-1'
$Url = "https://packages.wazuh.com/4.x/windows/wazuh-agent-$Version.msi"
$Sha256 = '6927D6579A87C8AD2DE09DEC99BFBFB233271260BC670FBA6199555313EBBB4B'
$Dir = 'C:\Program Files (x86)\ossec-agent'

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this in PowerShell as Administrator.' }
if (-not $Manager) { $Manager = Read-Host 'Address of your Wazuh server' }
if ($Manager -notmatch '^[A-Za-z0-9.:-]{1,253}$') { throw "Server address looks wrong: $Manager" }
if (Get-Service WazuhSvc -ErrorAction SilentlyContinue) { throw 'A Wazuh agent is already installed on this computer.' }

# name: shown in the Wazuh dashboard, so make it one you will recognise
while ($true) {
  if (-not $Name) {
    $Name = Read-Host "Name for this computer in Wazuh [$env:COMPUTERNAME]"
    if (-not $Name) { $Name = $env:COMPUTERNAME }
  }
  if ($Name -match '^[A-Za-z0-9._-]{2,64}$') { break }
  Write-Host 'Use 2-64 letters, digits, dot, dash or underscore.'; $Name = $null
}

$sec = Read-Host 'Wazuh enrolment password' -AsSecureString
$pw = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
if ($pw -notmatch '^[A-Za-z0-9_-]{8,}$') { throw 'The password should only contain letters, digits, dash and underscore.' }

$msi = Join-Path $env:TEMP "wazuh-agent-$Version.msi"
try {
  Write-Host "Downloading wazuh-agent $Version..."
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  Invoke-WebRequest -UseBasicParsing $Url -OutFile $msi
  if ((Get-FileHash $msi -Algorithm SHA256).Hash -ne $Sha256) { throw 'Checksum mismatch: the download is not the reviewed package.' }
  $sig = Get-AuthenticodeSignature $msi
  if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Wazuh') { throw 'The installer is not validly signed by Wazuh.' }
  Write-Host 'Checksum and signature OK.'

  $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/i `"$msi`" /q WAZUH_MANAGER=$Manager WAZUH_AGENT_NAME=$Name WAZUH_REGISTRATION_PASSWORD=$pw"
  if ($p.ExitCode -ne 0) { throw "The installer failed with exit code $($p.ExitCode)." }
} finally {
  Remove-Variable pw, sec -ErrorAction SilentlyContinue
  Remove-Item $msi -ErrorAction SilentlyContinue
}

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

Start-Service WazuhSvc
Write-Host "Waiting for the agent to enrol as '$Name'..."
$ok = $false
foreach ($i in 1..20) {
  Start-Sleep 3
  $keys = Join-Path $Dir 'client.keys'
  if ((Test-Path $keys) -and (Get-Item $keys).Length -gt 0 -and
      (Select-String -Path (Join-Path $Dir 'ossec.log') -Pattern 'Connected to the server' -Quiet)) { $ok = $true; break }
}
if ($ok) {
  # the enrolment password is only needed once; do not leave it on this computer
  Remove-Item (Join-Path $Dir 'authd.pass') -ErrorAction SilentlyContinue
  Write-Host "DONE: '$Name' is enrolled and connected to $Manager." -ForegroundColor Green
} else {
  Write-Host 'NOT CONNECTED YET. Last agent messages:' -ForegroundColor Yellow
  Select-String -Path (Join-Path $Dir 'ossec.log') -Pattern 'ERROR|WARN|enroll|Connected|Valid key' | Select-Object -Last 8 | ForEach-Object { $_.Line }
  Write-Host 'Common causes: wrong password, this network is not allowed to reach the server, or the name is already taken.'
}
