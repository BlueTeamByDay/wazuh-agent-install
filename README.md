# wazuh-agent-install

Small installers that put one exact, verified version of the Wazuh agent (4.14.11)
on a computer and enrol it with a Wazuh server.

Copy the line for your system, run it, and answer three questions: the address of
your Wazuh server, the name this computer should have in Wazuh, and the enrolment
password.

## Windows (PowerShell as Administrator)

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/BlueTeamByDay/wazuh-agent-install/v1/install.ps1)))
```

## Linux (Debian/Ubuntu, Fedora/RHEL family; x86_64 and arm64)

```bash
curl -fsSL https://raw.githubusercontent.com/BlueTeamByDay/wazuh-agent-install/v1/install.sh | sudo bash
```

## What the scripts do

- The package is downloaded from Wazuh's official site and checked against a SHA-256
  hash written in the script (Windows: also the vendor's code signature).
- The scripts contain no server address and no password. Both are asked for when the
  script runs. Without the enrolment password a computer cannot enrol.
- After a successful enrolment the stored copy of the enrolment password is deleted
  from the computer.
- The scripts refuse to run if an agent is already installed.

## Stricter use

The lines above follow the `v1` tag. To run exactly the file you reviewed, replace
`v1` in the link with the full commit hash. The server address can also be given up
front: add `-Manager SERVER` (Windows) or `-s -- SERVER` after `bash` (Linux).

## Notes

- The agent version must not be newer than the Wazuh server.
- Tested: the Linux script on Fedora (rpm). The Debian path and the Windows script
  follow the same steps but have had less testing.
