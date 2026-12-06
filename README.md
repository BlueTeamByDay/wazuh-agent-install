# wazuh-agent-install

Small installers that put one exact, verified version of the Wazuh agent (4.14.11)
on a computer and enrol it with a Wazuh server.

- The package is downloaded from Wazuh's official site and checked against a SHA-256
  hash written in the script (Windows: also the vendor's code signature).
- The scripts contain no server address and no password. The server address is an
  argument; the enrolment password is asked for when the script runs.
- After a successful enrolment the stored copy of the enrolment password is deleted
  from the computer.
- The scripts ask what the computer should be called in Wazuh.

Use a link that is pinned to a commit (replace `COMMIT` and `SERVER`), so the script
you run is exactly the one you reviewed.

## Windows (PowerShell as Administrator)

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/BlueTeamByDay/wazuh-agent-install/COMMIT/install.ps1))) -Manager SERVER
```

## Linux (Debian/Ubuntu, Fedora/RHEL family; x86_64 and arm64)

```bash
curl -fsSL https://raw.githubusercontent.com/BlueTeamByDay/wazuh-agent-install/COMMIT/install.sh | sudo bash -s -- SERVER
```

## Notes

- The agent version must not be newer than the Wazuh server.
- The scripts refuse to run if an agent is already installed.
- Tested: the Linux script on Fedora (rpm). The Debian path and the Windows script
  follow the same steps but have had less testing.
