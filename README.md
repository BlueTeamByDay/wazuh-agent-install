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

## Stricter use

The lines above follow the `v4` tag. To run exactly the file you reviewed, replace
`v4` in the link with the full commit hash. The server address can also be given up
front: add `-Manager SERVER` (Windows) or `-s -- SERVER` after `bash` (Linux).

## Notes

- The agent version must not be newer than the Wazuh server.
- Tested: the Linux script on Fedora (rpm), its clean-up of an unfinished install on
  Debian 13, and the tunnel script on Fedora. The rest of the Debian path and the Windows
  scripts follow the same steps but have had less testing.
