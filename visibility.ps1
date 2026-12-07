<#
For a Windows computer that already has the Wazuh agent: makes it report much more of what
happens on it. Safe to run again.

Run in PowerShell as Administrator:
  & ([scriptblock]::Create((irm <raw-url>/visibility.ps1)))
To see what it would do and whether it would work, without changing anything (no Administrator needed):
  & ([scriptblock]::Create((irm <raw-url>/visibility.ps1))) -Check
To take it off again:
  & ([scriptblock]::Create((irm <raw-url>/visibility.ps1))) -Remove

What it does:
  1. Installs Sysmon (Microsoft Sysinternals, downloaded from Microsoft and checked for
     Microsoft's signature) with the configuration below. Sysmon records: every program that
     starts (with its command line and file hash), network connections of everything except
     web browsers, DNS lookups, new drivers, code injected into other programs, access to the
     password store (lsass), new program and script files, changes to autostart places in the
     registry, downloaded files, and WMI persistence. It does NOT record keystrokes, the
     clipboard, file contents or deleted files.
  2. Switches on PowerShell script logging (Windows then records the PowerShell code that runs).
     Note: this includes anything typed into a PowerShell command, so do not type passwords
     into commands.
  3. Switches on a few Windows audit settings that are off by default: changes to user
     accounts and groups, new scheduled tasks, changes to the audit settings themselves.
  4. Tells the Wazuh agent to also send these Windows logs: Sysmon, PowerShell, Microsoft
     Defender, firewall rule changes, Remote Desktop sessions. Tells it to stop sending four
     kinds of Security log events that Sysmon makes redundant or that are only noise (5154,
     5158, 4688, 4689). Then restarts the agent.
#>
param([switch]$Remove, [switch]$Check)
$ErrorActionPreference = 'Stop'
$Agent = 'C:\Program Files (x86)\ossec-agent'
$Data  = Join-Path $env:ProgramData 'siem-visibility'
$Begin = '<!-- siem-visibility begin -->'
$End   = '<!-- siem-visibility end -->'

$SysmonConfig = @'
<Sysmon schemaversion="4.50">
  <HashAlgorithms>md5,sha256,IMPHASH</HashAlgorithms>
  <CheckRevocation/>
  <EventFiltering>

    <!-- 1: every program start, except the console window helper Windows starts next to each command-line program -->
    <RuleGroup name="" groupRelation="or">
      <ProcessCreate onmatch="exclude">
        <CommandLine condition="is">\??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1</CommandLine>
      </ProcessCreate>
    </RuleGroup>

    <!-- 2: changed file creation times: not recorded -->
    <RuleGroup name="" groupRelation="or">
      <FileCreateTime onmatch="include">
      </FileCreateTime>
    </RuleGroup>

    <!-- 3: network connections, except web browsers, the usual chat and sync programs, this computer talking to
         itself, Windows' own name lookups (those are recorded as event 22), name discovery on the local network,
         and the Tailscale service -->
    <RuleGroup name="" groupRelation="or">
      <NetworkConnect onmatch="exclude">
        <Image condition="end with">\chrome.exe</Image>
        <Image condition="end with">\msedge.exe</Image>
        <Image condition="end with">\msedgewebview2.exe</Image>
        <Image condition="end with">\firefox.exe</Image>
        <Image condition="end with">\brave.exe</Image>
        <Image condition="end with">\opera.exe</Image>
        <Image condition="end with">\OneDrive.exe</Image>
        <Image condition="end with">\Teams.exe</Image>
        <Image condition="end with">\ms-teams.exe</Image>
        <Image condition="end with">\slack.exe</Image>
        <Image condition="end with">\Zoom.exe</Image>
        <Image condition="end with">\Spotify.exe</Image>
        <Image condition="end with">\Discord.exe</Image>
        <Image condition="end with">\steam.exe</Image>
        <Image condition="end with">\steamwebhelper.exe</Image>
        <Image condition="end with">\wazuh-agent.exe</Image>
        <Image condition="is">C:\Program Files\Tailscale\tailscaled.exe</Image>
        <Rule groupRelation="and">
          <Image condition="is">C:\Windows\System32\svchost.exe</Image>
          <DestinationPort condition="is">53</DestinationPort>
        </Rule>
        <DestinationPort condition="is">137</DestinationPort>
        <DestinationPort condition="is">138</DestinationPort>
        <DestinationPort condition="is">1900</DestinationPort>
        <DestinationPort condition="is">5353</DestinationPort>
        <DestinationPort condition="is">5355</DestinationPort>
        <DestinationIp condition="begin with">127.</DestinationIp>
        <DestinationIp condition="is">::1</DestinationIp>
        <DestinationIp condition="is">0:0:0:0:0:0:0:1</DestinationIp>
        <DestinationIp condition="begin with">fe80:</DestinationIp>
      </NetworkConnect>
    </RuleGroup>

    <!-- 5: program exits: not recorded -->
    <RuleGroup name="" groupRelation="or">
      <ProcessTerminate onmatch="include">
      </ProcessTerminate>
    </RuleGroup>

    <!-- 6: drivers, except the ones signed by Microsoft -->
    <RuleGroup name="" groupRelation="or">
      <DriverLoad onmatch="exclude">
        <Signature condition="begin with">Microsoft</Signature>
      </DriverLoad>
    </RuleGroup>

    <!-- 7: every loaded library: not recorded (far too many) -->
    <RuleGroup name="" groupRelation="or">
      <ImageLoad onmatch="include">
      </ImageLoad>
    </RuleGroup>

    <!-- 8: one program starting code inside another, except Windows' own doing so -->
    <RuleGroup name="" groupRelation="or">
      <CreateRemoteThread onmatch="exclude">
        <SourceImage condition="is">C:\Windows\System32\csrss.exe</SourceImage>
        <SourceImage condition="is">C:\Windows\System32\wininit.exe</SourceImage>
        <SourceImage condition="is">C:\Windows\System32\winlogon.exe</SourceImage>
        <SourceImage condition="is">C:\Windows\System32\services.exe</SourceImage>
        <SourceImage condition="is">C:\Windows\System32\svchost.exe</SourceImage>
        <SourceImage condition="is">C:\Windows\System32\wbem\WmiPrvSE.exe</SourceImage>
        <SourceImage condition="is">C:\Windows\System32\dwm.exe</SourceImage>
      </CreateRemoteThread>
    </RuleGroup>

    <!-- 9: raw disk reads: not recorded -->
    <RuleGroup name="" groupRelation="or">
      <RawAccessRead onmatch="include">
      </RawAccessRead>
    </RuleGroup>

    <!-- 10: programs opening the password store (lsass) -->
    <RuleGroup name="" groupRelation="or">
      <ProcessAccess onmatch="include">
        <TargetImage condition="is">C:\Windows\System32\lsass.exe</TargetImage>
      </ProcessAccess>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <ProcessAccess onmatch="exclude">
        <SourceImage condition="is">C:\Windows\System32\csrss.exe</SourceImage>
        <SourceImage condition="is">C:\Windows\System32\wininit.exe</SourceImage>
        <SourceImage condition="is">C:\Windows\System32\services.exe</SourceImage>
        <SourceImage condition="is">C:\Windows\System32\svchost.exe</SourceImage>
        <SourceImage condition="is">C:\Windows\System32\wbem\WmiPrvSE.exe</SourceImage>
        <SourceImage condition="end with">\MsMpEng.exe</SourceImage>
        <SourceImage condition="end with">\MsSense.exe</SourceImage>
        <SourceImage condition="begin with">C:\Program Files (x86)\ossec-agent\</SourceImage>
      </ProcessAccess>
    </RuleGroup>

    <!-- 11: new program and script files, and anything put into the autostart and task folders -->
    <RuleGroup name="" groupRelation="or">
      <FileCreate onmatch="include">
        <TargetFilename condition="end with">.exe</TargetFilename>
        <TargetFilename condition="end with">.sys</TargetFilename>
        <TargetFilename condition="end with">.scr</TargetFilename>
        <TargetFilename condition="end with">.msi</TargetFilename>
        <TargetFilename condition="end with">.ps1</TargetFilename>
        <TargetFilename condition="end with">.bat</TargetFilename>
        <TargetFilename condition="end with">.cmd</TargetFilename>
        <TargetFilename condition="end with">.vbs</TargetFilename>
        <TargetFilename condition="end with">.js</TargetFilename>
        <TargetFilename condition="end with">.jse</TargetFilename>
        <TargetFilename condition="end with">.hta</TargetFilename>
        <TargetFilename condition="end with">.iso</TargetFilename>
        <TargetFilename condition="contains">\Start Menu\Programs\Startup\</TargetFilename>
        <TargetFilename condition="begin with">C:\Windows\System32\Tasks\</TargetFilename>
        <TargetFilename condition="begin with">C:\Windows\Tasks\</TargetFilename>
      </FileCreate>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <FileCreate onmatch="exclude">
        <Image condition="is">C:\Windows\servicing\TrustedInstaller.exe</Image>
        <Image condition="end with">\TiWorker.exe</Image>
        <!-- the empty test file PowerShell writes and deletes every time it starts -->
        <TargetFilename condition="contains">\__PSScriptPolicyTest_</TargetFilename>
        <TargetFilename condition="begin with">C:\Windows\SoftwareDistribution\</TargetFilename>
        <TargetFilename condition="begin with">C:\Windows\WinSxS\</TargetFilename>
      </FileCreate>
    </RuleGroup>

    <!-- 12-14: registry: the places that make programs start by themselves, and Defender's own settings -->
    <RuleGroup name="" groupRelation="or">
      <RegistryEvent onmatch="include">
        <TargetObject condition="contains">\CurrentVersion\Run</TargetObject>
        <TargetObject condition="contains">\CurrentVersion\Winlogon\</TargetObject>
        <TargetObject condition="contains">\Image File Execution Options\</TargetObject>
        <TargetObject condition="contains">\CurrentVersion\Windows\AppInit_DLLs</TargetObject>
        <TargetObject condition="contains">\Explorer\Shell Folders\Startup</TargetObject>
        <TargetObject condition="contains">\Explorer\User Shell Folders\Startup</TargetObject>
        <TargetObject condition="contains">\Control\Lsa\</TargetObject>
        <TargetObject condition="contains">\Microsoft\Windows Defender\Exclusions\</TargetObject>
        <TargetObject condition="contains">\Policies\Microsoft\Windows Defender\</TargetObject>
        <TargetObject condition="end with">\ImagePath</TargetObject>
        <TargetObject condition="end with">\ServiceDll</TargetObject>
      </RegistryEvent>
    </RuleGroup>

    <!-- 15: files that arrived from the internet -->
    <RuleGroup name="" groupRelation="or">
      <FileCreateStreamHash onmatch="include">
        <TargetFilename condition="end with">.exe</TargetFilename>
        <TargetFilename condition="end with">.msi</TargetFilename>
        <TargetFilename condition="end with">.scr</TargetFilename>
        <TargetFilename condition="end with">.ps1</TargetFilename>
        <TargetFilename condition="end with">.bat</TargetFilename>
        <TargetFilename condition="end with">.cmd</TargetFilename>
        <TargetFilename condition="end with">.vbs</TargetFilename>
        <TargetFilename condition="end with">.js</TargetFilename>
        <TargetFilename condition="end with">.hta</TargetFilename>
        <TargetFilename condition="end with">.lnk</TargetFilename>
        <TargetFilename condition="end with">.iso</TargetFilename>
        <TargetFilename condition="end with">.zip</TargetFilename>
        <TargetFilename condition="end with">.docm</TargetFilename>
        <TargetFilename condition="end with">.xlsm</TargetFilename>
      </FileCreateStreamHash>
    </RuleGroup>

    <!-- 17, 18: named pipes: not recorded -->
    <RuleGroup name="" groupRelation="or">
      <PipeEvent onmatch="include">
      </PipeEvent>
    </RuleGroup>

    <!-- 19-21: WMI subscriptions (a way to make code start by itself): all -->
    <RuleGroup name="" groupRelation="or">
      <WmiEvent onmatch="exclude">
      </WmiEvent>
    </RuleGroup>

    <!-- 22: DNS lookups: all, except the ones Sysmon itself makes -->
    <RuleGroup name="" groupRelation="or">
      <DnsQuery onmatch="exclude">
        <Image condition="is">C:\Windows\Sysmon64.exe</Image>
        <Image condition="is">C:\Windows\Sysmon.exe</Image>
      </DnsQuery>
    </RuleGroup>

    <!-- 23: deleted files: not recorded (Sysmon would keep copies of them) -->
    <RuleGroup name="" groupRelation="or">
      <FileDelete onmatch="include">
      </FileDelete>
    </RuleGroup>

    <!-- 24: clipboard: never recorded -->
    <RuleGroup name="" groupRelation="or">
      <ClipboardChange onmatch="include">
      </ClipboardChange>
    </RuleGroup>

    <!-- 25: a program whose code was swapped while starting, except browsers (they do this to themselves) -->
    <RuleGroup name="" groupRelation="or">
      <ProcessTampering onmatch="exclude">
        <Image condition="end with">\chrome.exe</Image>
        <Image condition="end with">\msedge.exe</Image>
        <Image condition="end with">\msedgewebview2.exe</Image>
        <Image condition="end with">\firefox.exe</Image>
        <Image condition="end with">\brave.exe</Image>
        <Image condition="end with">\opera.exe</Image>
      </ProcessTampering>
    </RuleGroup>

  </EventFiltering>
</Sysmon>
'@

# Windows logs the agent should send as well: name, and (optionally) which events of it
$Channels = @(
  @{ name = 'Microsoft-Windows-Sysmon/Operational' },
  @{ name = 'Microsoft-Windows-PowerShell/Operational'; query = 'Event/System[EventID=4104 or EventID=4103]' },
  @{ name = 'Microsoft-Windows-Windows Defender/Operational' },
  @{ name = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall' },
  @{ name = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational' },
  @{ name = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' }
)
# Events of the Security log the agent should stop sending once Sysmon runs: 5158 and 5154 (a program
# was allowed to use a local port: thousands, no use), 4688 and 4689 (program start and exit: Sysmon
# records every start with command line and hash)
$QuietSecurity = 5158, 5154, 4688, 4689
# Windows audit settings to switch on (by their fixed identifiers, so that this works in every language)
$Audit = @(
  @{ name = 'User Account Management';    id = '{0CCE9235-69AE-11D9-BED3-505054503030}'; failure = $true },
  @{ name = 'Security Group Management';  id = '{0CCE9237-69AE-11D9-BED3-505054503030}'; failure = $false },
  @{ name = 'Other Object Access Events'; id = '{0CCE9227-69AE-11D9-BED3-505054503030}'; failure = $false },
  @{ name = 'Audit Policy Change';        id = '{0CCE922F-69AE-11D9-BED3-505054503030}'; failure = $false }
)

function Get-SysmonFile([string]$dir) {
  # Downloads Sysmon from Microsoft and returns the path of the program for this computer,
  # after checking that Microsoft signed it.
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  New-Item -ItemType Directory -Path $dir -Force | Out-Null
  $zip = Join-Path $dir 'Sysmon.zip'
  $old = $ProgressPreference; $ProgressPreference = 'SilentlyContinue'
  try { Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip -UseBasicParsing } finally { $ProgressPreference = $old }
  $out = Join-Path $dir 'Sysmon'
  if (Test-Path $out) { Remove-Item $out -Recurse -Force }
  Expand-Archive -Path $zip -DestinationPath $out -Force
  $name = 'Sysmon64.exe'
  if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -or $env:PROCESSOR_ARCHITEW6432 -eq 'ARM64') { $name = 'Sysmon64a.exe' }
  elseif (-not [Environment]::Is64BitOperatingSystem) { $name = 'Sysmon.exe' }
  $exe = Join-Path $out $name
  if (-not (Test-Path $exe)) { throw "The download from Microsoft does not contain $name." }
  $sig = Get-AuthenticodeSignature $exe
  if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
    throw "The downloaded Sysmon is not signed by Microsoft (status: $($sig.Status)). Nothing was installed."
  }
  return $exe
}

function Read-ToolOutput([string]$file) {
  # Sysinternals programs write 16-bit text when their output goes to a file; others write 8-bit.
  $b = [IO.File]::ReadAllBytes($file)
  if ($b.Length -ge 2 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE) { return [Text.Encoding]::Unicode.GetString($b, 2, $b.Length - 2) }
  if ($b.Length -ge 4 -and $b[1] -eq 0 -and $b[3] -eq 0) { return [Text.Encoding]::Unicode.GetString($b) }
  return [Text.Encoding]::UTF8.GetString($b)
}

function Run-Tool([string]$exe, [string[]]$arguments, [int]$seconds) {
  # Runs a console program, gives up after $seconds; returns its exit code and what it printed.
  $o = [IO.Path]::GetTempFileName(); $e = [IO.Path]::GetTempFileName()
  try {
    $p = Start-Process -FilePath $exe -ArgumentList $arguments -NoNewWindow -PassThru -RedirectStandardOutput $o -RedirectStandardError $e
    $null = $p.Handle                    # without this, Windows PowerShell 5.1 loses the exit code
    if (-not $p.WaitForExit($seconds * 1000)) { try { $p.Kill() } catch { }; return @{ code = -1; text = "no answer within $seconds seconds" } }
    $p.WaitForExit()
    return @{ code = $p.ExitCode; text = ((Read-ToolOutput $o) + (Read-ToolOutput $e)) }
  } finally { Remove-Item $o, $e -Force -ErrorAction SilentlyContinue }
}

function Test-SysmonConfig([string]$exe, [string]$configText) {
  # Compares the configuration with what this Sysmon version says it understands.
  # Returns a list of problems (empty when there are none).
  $problems = @()
  try { $cfg = [xml]$configText } catch { return @("the configuration is not valid XML: $($_.Exception.Message)") }
  $r = Run-Tool $exe @('-accepteula', '-s') 60
  $i = $r.text.IndexOf('<manifest'); $j = $r.text.LastIndexOf('</manifest>')
  if ($i -lt 0 -or $j -lt $i) { return @("Sysmon did not print its schema (exit code $($r.code)): " + $((($r.text -replace '\s+', ' ').Trim() + (' ' * 300)).Substring(0, 300).Trim())) }
  try { $schema = [xml]$r.text.Substring($i, $j + 11 - $i) } catch { return @("Sysmon's schema could not be read: $($_.Exception.Message)") }
  $have = [version]$schema.manifest.schemaversion; $want = [version]$cfg.Sysmon.schemaversion
  if ($want -gt $have) { $problems += "the configuration is written for schema $want, this Sysmon knows $have" }
  $fields = @{}
  foreach ($ev in $schema.manifest.events.event) {
    if (-not $ev.rulename) { continue }
    if (-not $fields.ContainsKey($ev.rulename)) { $fields[$ev.rulename] = @{} }
    foreach ($d in $ev.data) { $fields[$ev.rulename][$d.name] = $true }
  }
  $conds = 'is', 'is not', 'contains', 'contains any', 'contains all', 'excludes', 'excludes any', 'excludes all', 'begin with', 'not begin with', 'end with', 'not end with', 'less than', 'more than', 'image', 'is any'
  foreach ($g in $cfg.Sysmon.EventFiltering.RuleGroup) {
    foreach ($ev in $g.ChildNodes) {
      if ($ev.NodeType -ne 'Element') { continue }
      if (-not $fields.ContainsKey($ev.LocalName)) { $problems += "this Sysmon does not know the event type $($ev.LocalName)"; continue }
      if ($ev.onmatch -notin 'include', 'exclude') { $problems += "$($ev.LocalName): onmatch must be include or exclude" }
      foreach ($n in $ev.ChildNodes) {
        if ($n.NodeType -ne 'Element') { continue }
        $leaves = @($n)
        if ($n.LocalName -eq 'Rule') {            # several conditions that must hold together
          if ($n.groupRelation -notin 'and', 'or') { $problems += "$($ev.LocalName)/Rule: groupRelation must be and or or" }
          if ($have -lt [version]'4.22') { $problems += "$($ev.LocalName)/Rule: this Sysmon is too old for grouped conditions" }
          $leaves = @($n.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })
        }
        foreach ($f in $leaves) {
          if (-not $fields[$ev.LocalName].ContainsKey($f.LocalName)) { $problems += "$($ev.LocalName): this Sysmon does not know the field $($f.LocalName)" }
          if ($f.condition -notin $conds) { $problems += "$($ev.LocalName)/$($f.LocalName): unknown condition '$($f.condition)'" }
        }
      }
    }
  }
  return $problems
}

function Get-AgentBlock([string]$confText) {
  # The lines to add to the agent's configuration; channels it already reads elsewhere are left out.
  $outside = [regex]::Replace($confText, [regex]::Escape($Begin) + '[\s\S]*?' + [regex]::Escape($End), '')
  $b = "$Begin`r`n<ossec_config>`r`n"
  foreach ($c in $Channels) {
    if ($outside -match ('<location>\s*' + [regex]::Escape($c.name) + '\s*</location>')) { continue }
    $b += "  <localfile>`r`n    <location>$($c.name)</location>`r`n    <log_format>eventchannel</log_format>`r`n"
    if ($c.query) { $b += "    <query>$($c.query)</query>`r`n" }
    $b += "  </localfile>`r`n"
  }
  return $b + "</ossec_config>`r`n$End"
}
function Set-AgentBlock([string]$confText, [string]$block) {
  # Returns the configuration with our block replaced, added (when $block is given) or removed (when it is empty).
  $rx = '\r?\n?' + [regex]::Escape($Begin) + '[\s\S]*?' + [regex]::Escape($End) + '\r?\n?'
  $text = [regex]::Replace($confText, $rx, "`r`n").TrimEnd()
  if ($block) { $text += "`r`n`r`n" + $block }
  return $text + "`r`n"
}

function Set-SecurityQuery([string]$confText, [bool]$quiet) {
  # In the agent's entry for the Security log: adds "and EventID != N" for the events in $QuietSecurity
  # ($quiet) or takes exactly those out again. An entry written in another form is left as it is.
  $rx = [regex]'<localfile>(?:(?!</localfile>)[\s\S])*?<location>\s*Security\s*</location>(?:(?!</localfile>)[\s\S])*?<query>\s*Event/System\[([^\]]*)\]\s*</query>'
  $m = $rx.Match($confText)
  if (-not $m.Success) { return $confText }
  $q = $m.Groups[1].Value
  foreach ($id in $QuietSecurity) { $q = [regex]::Replace($q, '\s+and\s+EventID\s*!=\s*' + $id + '(?!\d)', '') }
  if ($quiet) {
    foreach ($id in $QuietSecurity) { if ($q -notmatch ('EventID\s*!=\s*' + $id + '(?!\d)')) { $q = $q.TrimEnd() + " and EventID != $id" } }
  }
  return $confText.Substring(0, $m.Groups[1].Index) + $q + $confText.Substring($m.Groups[1].Index + $m.Groups[1].Length)
}

function Test-Admin {
  $me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
  return $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Get-SysmonService { Get-Service -Name 'Sysmon64', 'Sysmon', 'Sysmon64a' -ErrorAction SilentlyContinue | Select-Object -First 1 }

# ---------------------------------------------------------------- -Check: change nothing
if ($Check) {
  $tmp = Join-Path $env:TEMP ('siem-visibility-check-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
  try {
    Write-Host "Administrator: $(Test-Admin)   Wazuh agent present: $(Test-Path (Join-Path $Agent 'ossec.conf'))"
    $svc = Get-SysmonService
    Write-Host ("Sysmon installed already: " + $(if ($svc) { "yes ($($svc.Name), $($svc.Status))" } else { 'no' }))
    $exe = Get-SysmonFile $tmp
    Write-Host "Sysmon download: ok, signed by Microsoft, version $((Get-Item $exe).VersionInfo.FileVersion)"
    $problems = @(Test-SysmonConfig $exe $SysmonConfig)
    if ($problems.Count) { Write-Host 'Configuration: PROBLEMS' -ForegroundColor Yellow; $problems | ForEach-Object { Write-Host "   $_" } }
    else { Write-Host 'Configuration: every event type, field and condition in it is known to this Sysmon version' }
    $sample = "<ossec_config>`r`n  <localfile>`r`n    <location>Security</location>`r`n    <log_format>eventchannel</log_format>`r`n    <query>Event/System[EventID != 5145 and EventID != 5156 and`r`n      EventID != 5152 and EventID != 5157]</query>`r`n  </localfile>`r`n</ossec_config>`r`n"
    $one = Set-SecurityQuery (Set-AgentBlock $sample (Get-AgentBlock $sample)) $true
    $two = Set-SecurityQuery (Set-AgentBlock $one (Get-AgentBlock $one)) $true
    $gone = Set-SecurityQuery (Set-AgentBlock $two '') $false
    $quietOk = @($QuietSecurity | Where-Object { $two -notmatch ('and EventID != ' + $_ + '(?!\d)') }).Count -eq 0
    try { [void][xml]("<r>" + ($two -replace '<!--[\s\S]*?-->', '') + "</r>"); $xmlOk = $true } catch { $xmlOk = $false }
    Write-Host "Agent configuration change: well-formed=$xmlOk  same when run twice=$($one -eq $two)  removable=$($gone.Trim() -eq $sample.Trim())  logs added=$(([regex]::Matches($two, '<localfile>')).Count - 1)  Security log events left out=$quietOk"
    foreach ($c in $Channels) {
      $l = $null; $why = 'not on this computer (yet)'
      try { $l = Get-WinEvent -ListLog $c.name -ErrorAction Stop }
      catch { if ("$_" -match 'unauthorized|denied') { $why = 'there, but it can only be looked at as Administrator' } }
      Write-Host ("   log {0}: {1}" -f $c.name, $(if ($l) { "exists, enabled=$($l.IsEnabled)" } else { $why }))
    }
    if ($problems.Count -or -not $xmlOk -or $one -ne $two -or -not $quietOk -or $gone.Trim() -ne $sample.Trim()) { Write-Host 'CHECK FAILED: do not install yet; send these lines to whoever set this up.' -ForegroundColor Yellow }
    else { Write-Host 'CHECK OK: nothing was changed.' -ForegroundColor Green }
  } finally { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }
  return
}

if (-not (Test-Admin)) { throw 'Run this in PowerShell as Administrator.' }
$conf = Join-Path $Agent 'ossec.conf'
if (-not (Test-Path $conf)) { throw 'No Wazuh agent found on this computer.' }
$utf8 = New-Object Text.UTF8Encoding $false
$psKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'

function Restart-Agent([string]$backup) {
  Restart-Service WazuhSvc
  Start-Sleep 8
  if ((Get-Service WazuhSvc).Status -eq 'Running') { return $true }
  Copy-Item $backup $conf -Force
  Start-Service WazuhSvc -ErrorAction SilentlyContinue
  return $false
}

# ---------------------------------------------------------------- -Remove
if ($Remove) {
  $svc = Get-SysmonService
  if ($svc) {
    $exe = Join-Path $env:SystemRoot ($svc.Name + '.exe')
    if (Test-Path $exe) { $r = Run-Tool $exe @('-u') 120; Write-Host "Sysmon removed (exit code $($r.code))." }
    else { Write-Host "Sysmon is installed but $exe is missing; remove it by hand." -ForegroundColor Yellow }
  } else { Write-Host 'Sysmon was not installed.' }
  Remove-ItemProperty -Path $psKey -Name 'EnableScriptBlockLogging' -ErrorAction SilentlyContinue
  $text = [IO.File]::ReadAllText($conf)
  $new = Set-SecurityQuery (Set-AgentBlock $text '') $false
  if ($new.Trim() -ne $text.Trim()) {
    Copy-Item $conf "$conf.before-visibility-remove" -Force
    [IO.File]::WriteAllText($conf, $new, $utf8)
    if (Restart-Agent "$conf.before-visibility-remove") { Write-Host 'The agent no longer sends the extra logs.' }
    else { Write-Host 'The agent did not start with the changed configuration; the earlier one was put back.' -ForegroundColor Yellow }
  }
  Remove-Item $Data -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host 'Removed. The Windows audit settings were left switched on; they do no harm.'
  return
}

# ---------------------------------------------------------------- install
# 1. Sysmon
New-Item -ItemType Directory -Path $Data -Force | Out-Null
$cfgFile = Join-Path $Data 'sysmon-config.xml'
[IO.File]::WriteAllText($cfgFile, ($SysmonConfig -replace "`r?`n", "`r`n") + "`r`n", $utf8)
$svc = Get-SysmonService
if ($svc -and (Test-Path (Join-Path $env:SystemRoot ($svc.Name + '.exe')))) {
  $exe = Join-Path $env:SystemRoot ($svc.Name + '.exe')
  $problems = @(Test-SysmonConfig $exe $SysmonConfig)
  if ($problems.Count) { $problems | ForEach-Object { Write-Host "   $_" }; throw 'The installed Sysmon does not accept this configuration. Nothing was changed.' }
  $r = Run-Tool $exe @('-c', "`"$cfgFile`"") 120
  if ($r.code -ne 0) { throw "Sysmon refused the configuration (exit code $($r.code)): $(($r.text -replace '\s+', ' ').Trim())" }
  Write-Host "1. Sysmon was installed already ($((Get-Item $exe).VersionInfo.FileVersion)); it now uses this configuration."
} else {
  $exe = Get-SysmonFile $Data
  $problems = @(Test-SysmonConfig $exe $SysmonConfig)
  if ($problems.Count) { $problems | ForEach-Object { Write-Host "   $_" }; throw 'This Sysmon version does not accept the configuration. Nothing was installed.' }
  $r = Run-Tool $exe @('-accepteula', '-i', "`"$cfgFile`"") 180
  if ($r.code -ne 0) { throw "Sysmon could not be installed (exit code $($r.code)): $(($r.text -replace '\s+', ' ').Trim())" }
  Write-Host "1. Sysmon $((Get-Item $exe).VersionInfo.FileVersion) installed."
}

# 2. PowerShell script logging
New-Item -Path $psKey -Force | Out-Null
Set-ItemProperty -Path $psKey -Name 'EnableScriptBlockLogging' -Value 1 -Type DWord
Write-Host '2. PowerShell script logging is on.'

# 3. audit settings
$auditOk = 0
foreach ($a in $Audit) {
  $arguments = @('/set', "/subcategory:$($a.id)", '/success:enable')
  if ($a.failure) { $arguments += '/failure:enable' }
  $r = Run-Tool (Join-Path $env:SystemRoot 'System32\auditpol.exe') $arguments 30
  if ($r.code -eq 0) { $auditOk++ } else { Write-Host "   note: could not switch on '$($a.name)' (exit code $($r.code))" -ForegroundColor Yellow }
}
Write-Host "3. Windows audit settings switched on: $auditOk of $($Audit.Count)."

# 4. the agent
$text = [IO.File]::ReadAllText($conf)
$new = Set-SecurityQuery (Set-AgentBlock $text (Get-AgentBlock $text)) $true
if ($new.Trim() -eq $text.Trim()) { Write-Host '4. The agent already sends these logs.' }
else {
  Copy-Item $conf "$conf.before-visibility" -Force
  [IO.File]::WriteAllText($conf, $new, $utf8)
  if (Restart-Agent "$conf.before-visibility") { Write-Host '4. The agent now also sends: Sysmon, PowerShell, Defender, firewall changes, Remote Desktop sessions (and leaves out four noisy kinds of Security log events).' }
  else { throw 'The agent did not start with the changed configuration; the earlier one was put back. Sysmon itself is installed and running.' }
}

# 5. show that it works
Start-Sleep 5
$svc = Get-SysmonService
$n = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; StartTime = (Get-Date).AddMinutes(-2) } -ErrorAction SilentlyContinue).Count
Write-Host "Sysmon service: $($svc.Status)   events it recorded in the last 2 minutes: $n   agent service: $((Get-Service WazuhSvc).Status)"
if ($svc.Status -eq 'Running' -and $n -gt 0 -and (Get-Service WazuhSvc).Status -eq 'Running') { Write-Host 'OK: this computer now reports in detail.' -ForegroundColor Green }
else { Write-Host 'Something is not as expected. Send the lines above to whoever set this up.' -ForegroundColor Yellow }
