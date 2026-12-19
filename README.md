# wazuh-agent-install

Small installers that put one exact, verified version of the Wazuh agent (4.14.11)
on a computer and enrol it with a Wazuh server.

Copy the line for your system, run it, and answer three questions: the address of
your Wazuh server, the name this computer should have in Wazuh, and the enrolment
password.

## Windows (PowerShell as Administrator)

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/BlueTeamByDay/wazuh-agent-install/v4/install.ps1)))
```

## Linux (Debian/Ubuntu, Fedora/RHEL family; x86_64 and arm64)

```bash
curl -fsSL https://raw.githubusercontent.com/BlueTeamByDay/wazuh-agent-install/v4/install.sh | sudo bash
```

If an attempt on Debian or Ubuntu ends without enrolling, run the same line again: it clears
the unfinished install first. An agent that is already enrolled is left alone.

## What the scripts do

- The package is downloaded from Wazuh's official site and checked against a SHA-256
  hash written in the script (Windows: also the vendor's code signature).
- The scripts contain no server address and no password. Both are asked for when the
  script runs. Without the enrolment password a computer cannot enrol.
- After a successful enrolment the stored copy of the enrolment password is deleted
  from the computer.
- The scripts refuse to run if an agent is already installed.
- The agent is set to keep up to 100,000 events while the server cannot be reached and
  to send them once it is back. With Wazuh's defaults an agent keeps only about 1,000
  and drops the rest. (Two settings: `logcollector.queue_size` and the `client_buffer`
  queue size.)

## Computers that already have the agent (Windows)

Raises the same two settings on an agent that is already installed, then restarts it.
PowerShell as Administrator:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/BlueTeamByDay/wazuh-agent-install/v4/tune.ps1)))
```

## More detail from Windows computers (`visibility.ps1`)

Out of the box the agent sends three Windows logs (Security, Application, System). This
adds Sysmon (Microsoft Sysinternals, downloaded from Microsoft and checked for Microsoft's
signature) with a configuration that records program starts with command line and hash,
network connections of everything except web browsers, DNS lookups, new drivers, code
injection, access to the password store, new program and script files, autostart changes
in the registry and downloaded files. It also switches on PowerShell script logging and a
few audit settings, and tells the agent to send the Sysmon, PowerShell, Defender, firewall
and Remote Desktop logs, and to stop sending four kinds of Security log events that are
noise or that Sysmon records better (5154, 5158, 4688, 4689). It does not record
keystrokes, the clipboard or file contents.
PowerShell as Administrator:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/BlueTeamByDay/wazuh-agent-install/v9/visibility.ps1)))
```

Add `-Check` after the last bracket to see whether it would work without changing
anything (no Administrator needed), or `-Remove` to take it off again.

## A server at home, agents on the internet (`vps-tunnel.sh`)

For a Wazuh server behind a home router and agents on rented servers: the home server
dials out to each rented server over WireGuard, so no port is opened at home. On the
rented server (Debian/Ubuntu or Fedora family, as root), with a number from 1 to 50
that is different for each one and the home server's WireGuard public key:

```bash
curl -fsSL https://raw.githubusercontent.com/BlueTeamByDay/wazuh-agent-install/v4/vps-tunnel.sh | sudo bash -s -- NUMBER SERVER-PUBLIC-KEY
```

It installs WireGuard, creates the interface `wg-siem` (address `10.99.0.(10+NUMBER)`,
UDP port 51820, only the home server as peer) and prints its own public key. The home
side (peer entries, and firewall rules that let the tunnel reach only the agent ports)
is yours to set up and is not part of this repository. If the rented server already
sends all its traffic through a VPN of its own (wg-quick style), the script notices and
keeps this tunnel's packets off that VPN. If it also has an outbound kill switch, that
firewall must allow traffic leaving through `wg-siem`; the script tells you when it
sees one. Afterwards install the agent
with the Linux line above, giving the home server's tunnel address as the server.

## Laptops away from home (`relay.sh`, `roam.ps1`)

With the tunnel above, a rented server can also pass agent traffic on to the home server,
so a laptop keeps reporting when it is not at home. Nothing is opened at home.

On the rented server (as root). Without a word after `bash` it listens only on that server's
Tailscale address, so only your own devices can reach the port:

```bash
curl -fsSL https://raw.githubusercontent.com/BlueTeamByDay/wazuh-agent-install/v7/relay.sh | sudo bash
```

Add `-s -- public` after `bash` to listen on every address instead (this puts the Wazuh
agent port on the internet through that server), an IPv4 address of the server to listen
only there, or `-s -- remove` to take it off. It prints the address to give to the laptop.
The passing-on is done by systemd's own proxy running without rights; no routing or NAT is
switched on, and nothing is decrypted on the way. On a system with SELinux enforcing the
proxy is not allowed to listen on port 1514; the script says so and leaves nothing behind.

On the laptop (Windows, PowerShell as Administrator), with that address:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/BlueTeamByDay/wazuh-agent-install/v7/roam.ps1))) -Relay ADDRESS
```

On a Linux computer (as root), for example a rented server whose own tunnel is down:

```bash
curl -fsSL https://raw.githubusercontent.com/BlueTeamByDay/wazuh-agent-install/v8/roam.sh | sudo bash -s -- ADDRESS
```

Both add the address as a second server in the agent's configuration and restart the
agent. The agent still tries its first server first, so at home nothing changes. Use
`-Check` (Windows) or `check` (Linux) instead of the address to see how the agent is
connected, `-Remove` or `remove` to take the second server out.

## Updates on request (`patch.sh`, `patch.ps1`)

Lets the Wazuh server ask a computer to update itself. Nothing runs on a schedule, and the
scripts never restart the computer or a service themselves. On Windows a program's own
installer can still restart the computer; see `apps` below. The agent on that computer
must accept commands from its server (active response enabled, which is the default).

Linux (Debian/Ubuntu or Fedora family, as root):

```bash
curl -fsSL https://raw.githubusercontent.com/BlueTeamByDay/wazuh-agent-install/v5/patch.sh | sudo bash
```

Windows (PowerShell as Administrator; programs are updated with winget):

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/BlueTeamByDay/wazuh-agent-install/v10/patch.ps1)))
```

Each installs one script that the agent starts when the server sends the command
`!siem-patch` (Linux) or `!siem-patch.cmd` (Windows) with exactly one word, for example
through the server's API (`PUT /active-response`). Any other word is refused:

| Word | What it does |
| --- | --- |
| `check` | Lists what is out of date. Changes nothing. |
| `app.<name>` | Updates one program (Linux: package name; Windows: winget Id). |
| `apps` | Updates every program (Linux: every package). Windows: one at a time, with a result line after each; see below for what it leaves alone. |
| `security` | Linux only: updates the packages that have a security update. |
| `windows` | Windows only: installs the pending Windows updates (no drivers, no previews). |

The result is written as lines beginning `siem-patch:` to the agent's
`active-responses.log`, which the agent already sends to the server. Both installers end
with a trial `check`. To take it off again, add `-s -- remove` after `bash` (Linux) or
`-Remove` after the last bracket (Windows).

On Windows, `apps` leaves some programs alone and reports them as skipped, because their
installers restart the computer, cut its screens or network, or wait for someone at the
screen, whatever they are told: drivers and firmware, the EA app, Adobe Creative Cloud and
the Wazuh agent itself. Add your own, one winget Id per line, to
`C:\ProgramData\siem-patch\hold.txt`. `check` marks them as held, and `app.<Id>` still
updates one of them when you ask for it by name. Programs installed for one user only are
not seen: the work runs as SYSTEM.

## Stricter use

The lines above follow a tag (`v4` to `v10`). To run exactly the file you reviewed, replace
the tag in the link with the full commit hash. The server address can also be given up
front: add `-Manager SERVER` (Windows) or `-s -- SERVER` after `bash` (Linux).

## Notes

- The agent version must not be newer than the Wazuh server.
- Tested: the Linux script on Fedora (rpm), its clean-up of an unfinished install on
  Debian 13, and the tunnel script on Fedora. The rest of the Debian path and the Windows
  scripts follow the same steps but have had less testing.
- Tested for the update scripts: `patch.sh` end to end on Fedora, and its worker with real
  apt on Debian 13 and Ubuntu 24.04. `patch.ps1`: installed on Windows 11, with its `check`
  run as SYSTEM and one real `apps` run, during which a program's installer restarted the
  computer; that is why `apps` now goes one program at a time and holds some back.
- Tested for the rest: `visibility.ps1` on Windows 11 (Sysmon 15.22). `relay.sh` on Fedora
  with a stand-in server (one address, data passed through, removal); its Tailscale mode has had
  less testing. `roam.ps1` and `roam.sh`: their changes to the configuration on samples, not
  yet against a running agent.
