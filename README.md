# netaudit

netaudit audits Cisco switches and routers for configuration and security problems, and suggests how to fix them.
It connects to each device over SSH, collects its output, checks it against best practices and reports what is
wrong. Each finding comes with a severity and the commands to fix it.

It is a work in progress, built step by step as a learning project: to put CCNA and network security knowledge
into practice, and to write Python properly, with tests for every module.

## What it does today

- **Encrypted projects.** Each network is a project in a folder of its own, protected by a password. Every file
  is encrypted except the salt: the configuration, the hosts with their login details, the scans and the log.
  The key is derived from the password with Argon2id, and files are encrypted with Fernet. The password itself
  is never stored.
- **SSH with host key checking.** A device seen for the first time shows its key fingerprint and asks whether to
  trust it, or trusts it automatically if the project allows that. A key that changed later is always refused,
  since it could mean a man-in-the-middle. Keys are stored in the encrypted project, never in a plain
  `known_hosts` file.
- **Read-only.** netaudit can only send commands from a fixed list of `show` commands in its code, never from a
  file or from device output.
- **Connectivity check.** A full SSH login to every device when a project opens, with the reason shown for each
  device that fails.
- **Static scan.** Collects `show version` from every reachable device and saves the raw output, encrypted, so
  it can be checked again later without connecting.
- **Rules** on `show version`:
  - Configuration register `0x2142`: the device skips its startup config at boot (password recovery mode). HIGH.
  - Password recovery enabled: anyone with console access can take the device over. MEDIUM.
  - Long uptime: no software update in that time. LOW to HIGH.
  - Old software: the image was compiled more than 1, 2 or 3 years ago. LOW to HIGH.
  - **Known vulnerabilities:** the device's exact IOS or IOS XE version is compared with Cisco's public security
    advisories. See below.
- **Project log.** Every action is logged, encrypted one line at a time, and can be filtered in the menu.

### Known vulnerabilities, offline

netaudit downloads Cisco's public security advisories in [CSAF](https://www.cisco.com/.well-known/csaf/) format
and compares them locally. Nothing about the network is ever sent out: the only requests are for the same
public files everyone gets.

- At start, netaudit checks Cisco's list of changes and asks before downloading anything. Only new or changed
  advisories are downloaded. The first download is about 2900 files.
- An interrupted download, whether from an error, Ctrl+C or a power cut, continues where it stopped next time.
- A finding names the advisory, its CVEs and CVSS score, and shows Cisco's own conditions: the affected models
  or the features that must be enabled. A version match alone doesn't prove that a device is affected, so the
  finding says so and lets the reader rule it out.

## Example finding

```
=== MEDIUM: password-recovery on 192.0.2.11 ===
rule:           password-recovery
host_ip:        192.0.2.11
severity:       MEDIUM
where:          (the whole device)
origin_command: show version
problem:        Password recovery is enabled: anyone with console access who can power-cycle the device can break into ROMMON, skip the startup configuration and take the device over.
fix:
    First make sure a current backup of the configuration exists: with password recovery disabled, a recovery erases the startup configuration.
    configure terminal
     no service password-recovery
    end
    copy running-config startup-config
```

## Running it

Tested with Python 3.14. On Windows:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python main.py
```

On Linux or macOS, activate with `source .venv/bin/activate` instead.

netaudit is menu driven. Create a project (a name, a folder and a password of at least 12 characters), add
hosts (IP, SSH username and password), then choose **Scan > Static scan**.

## Tests

```powershell
python -m pytest
```

The tests use saved output from real devices and real Cisco advisories (`tests/samples/`), so they need neither
a lab nor the internet. Every code file has its own test file.

## Design

| Module | What it holds |
|---|---|
| `menu.py` | The text menu: the only place that reads input or prints. |
| `project.py` | A project: its settings, hosts, scans and log, and creating and loading it. |
| `enc_handler.py` | The project's encryption: the key from the password, and encrypt and decrypt. |
| `host.py` | One device and its login details, checked when it is created. |
| `connection.py` | One SSH session, the read-only command list and the host key policy. |
| `scans/scans.py` | Scans: collecting the raw output, and running the rules on it. |
| `parsers.py` | Raw `show` output turned into facts. |
| `rules/` | Plain functions from facts to findings, one file per command they read, and `run_rules`. |
| `findings.py` | A finding and its severity. |
| `advisories.py` | Cisco's CSAF advisories: download, read, index and load. |
| `log.py` | The encrypted project log. |

Data flows one way: **collect, parse, check**. Only the raw output is saved, never the parsed facts or the
findings, so a scan can be checked again with newer rules or advisories.

## Roadmap

0. Project skeleton. Done.
1. Encrypted, password-protected projects. Done.
2. SSH to devices and the first static scan. Mostly done.
3. Collect and save the running configuration of every device.
4. Parsers for more `show` commands.
5. Findings and the first rules. Started with `show version`.
6. A report saved in the project.
7. More rules: BPDU guard, port security, DTP, native VLAN, CDP on edge ports, SSH and SNMP hardening, and more.
8. CDP neighbours and link checks, so both ends of a link must match.
9. Suggested fixes, and later applying them safely, always confirmed and with a revert timer.
10. SNMP and traffic analysis while the network is in use.
11. Known vulnerabilities from Cisco's advisories. Done for IOS and IOS XE.
