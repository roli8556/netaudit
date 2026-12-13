# netaudit

netaudit audits Cisco switches and routers for configuration and security problems, and suggests how to fix them.
It connects to each device over SSH, collects its output, checks it against best practices and reports what is
wrong. Each finding comes with a severity and the commands to fix it.

**v1.0:** a finished, read-only configuration auditor. It collects, checks and exports a report. It never
changes a device.

It is a learning project: to put CCNA and network security knowledge into practice, and to write Python
properly, with tests for every module.

## What it does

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
  device that fails. It also reads each device's hostname and privilege level.
- **Static scan.** Collects from every reachable device and saves the raw output, encrypted, so it can be
  checked again later, with newer rules or advisories, without connecting:
  `show version`, `show privilege`, `show interfaces switchport`, `show interfaces`, `show cdp neighbors detail`,
  `show vlan`, `show spanning-tree`, `show vtp status` and `show running-config`.
- **Checks.** Every rule turns the parsed output into findings: what is wrong, where (a port or line), how
  severe (INFO, LOW, MEDIUM, HIGH) and the commands to fix it.
- **Reports** in text or CSV, to email or open in a spreadsheet. See below.
- **Project log.** Every action is logged, encrypted one line at a time, and can be filtered in the menu.

### Rules

| Reads | Rule | Severity |
|---|---|---|
| `show version` | Configuration register `0x2142`: the device skips its startup config at boot | HIGH |
| | Password recovery enabled: console access is enough to take the device over | MEDIUM |
| | Long uptime: no software update in that time | LOW to HIGH |
| | Old software: compiled more than 1, 2 or 3 years ago | LOW to HIGH |
| | Last reload not on purpose: a crash, a hardware fault, a console break | LOW to HIGH |
| | Known vulnerabilities: the exact IOS or IOS XE version in Cisco's advisories (see below) | Cisco's |
| `show running-config` | Access ports without BPDU guard | MEDIUM |
| | Passwords stored as plain text, type 7, 4 or 5 (enable, users, lines) | HIGH, LOW for type 5 |
| | vty lines that accept Telnet | HIGH |
| | vty lines without an access-class, or with one naming an ACL that doesn't exist | MEDIUM |
| | The HTTP web server on (HIGH) or the HTTPS one (MEDIUM); INFO when the config doesn't say | INFO to HIGH |
| | SNMP v1/v2c communities: write access or a guessable string HIGH, no ACL MEDIUM, else LOW | LOW to HIGH |
| | Console, aux and vty lines whose idle sessions stay open more than 5 minutes | LOW |
| `show running-config` and CDP | Access ports that send CDP, unless CDP sees a router, switch or phone there | MEDIUM |
| `show interfaces switchport` | Ports that negotiate trunking with DTP (switch spoofing); a trunk that still negotiates LOW | LOW, MEDIUM |
| | Trunks whose native VLAN is VLAN 1, untagged (VLAN hopping by double tagging) | MEDIUM |
| | Access ports in VLAN 1 | MEDIUM |
| `show interfaces` | Ports with nothing connected that aren't shut down | MEDIUM |

The running-config can be incomplete: below privilege level 15 IOS leaves out what the user may not configure,
and a refused or cut-off output has no `end` line. A rule that reports a *missing* line would then report lines
that are really there, so in that case no running-config rule runs, and one INFO finding says why.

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

## Reports

From the scan menu, **Export report** writes a checked scan as a text file (a summary, then every host with its
findings, worst first, and their fixes) or as CSV (one row per finding, plus a row for every host that couldn't
be reached).

A report lists the network's weaknesses, and it is the one file netaudit writes **without encryption**, so it
is only written on request: the menu warns and asks before writing. You choose the folder, netaudit names the
file after the project, the scan and the export time, and never overwrites one. Every export is logged.

In the CSV, a cell that a spreadsheet would read as a formula (starting with `=`, `+`, `-` or `@`) gets a `'`
in front, so text sent by a device can't run as a formula when the report is opened.

If Excel puts everything in one column (it uses your regional list separator when you double-click a file), open
it with **Data → From Text/CSV** and choose comma.

## Example

The project menu after opening a project: every device logged in.

![Project menu](images/projectmenu.png)

A static scan, then exporting its report:

![Static scan](images/staticscan.png)
![Export report](images/exportreport.png)

The text report: a summary, then each host with its findings, worst first, and how to fix them.

![Text report](images/reporttext.png)

The CSV report in a spreadsheet, one row per finding:

![CSV report](images/reportcsv.png)

## Running it

Tested with Python 3.14. On Windows:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python main.py
```

On Linux or macOS, activate with `source .venv/bin/activate` instead.

Each device needs SSH and a user for netaudit. Give that user privilege level 15 for complete results: below 15
the running-config can be incomplete and its rules don't run.

netaudit is menu driven. Create a project (a name, a folder and a password of at least 12 characters), add
hosts (IP, SSH username and password), then in **Scan**: **Static scan**, **Check scan** to see the findings,
and **Export report**.

## Security

netaudit holds the keys to the network, so:

- Every project file is encrypted with a key derived from the project password, which is never stored.
- It only sends `show` commands from a fixed list in its code, never one from a file or from device output.
- A device's SSH key is checked on every connection, and a changed key is always refused.
- Findings never show a password, a password hash or an SNMP community.
- Text from devices is made printable before it is shown or written, so it can't fake lines or send terminal
  control codes.
- Nothing about the network is sent anywhere. The only internet access is downloading Cisco's public advisories,
  after asking.
- The report is the only file written without encryption, and only when you ask for it.

## Tests

```powershell
python -m pytest
```

The tests use saved, sanitized output from real devices, made-up output in Cisco's format and real Cisco
advisories (`tests/samples/`), so they need neither a lab nor the internet. Every code file has its own test
file.

## Design

| Module | What it holds |
|---|---|
| `menu.py` | The text menu: the only place that reads input or prints. |
| `project.py` | A project: its settings, hosts, scans and log, creating and loading it, and exporting a report. |
| `enc_handler.py` | The project's encryption: the key from the password, and encrypt and decrypt. |
| `host.py` | One device and its login details, checked when it is created. |
| `connection.py` | One SSH session, the read-only command list and the host key policy. |
| `scans/scans.py` | Scans: collecting the raw output, and running the rules on it. |
| `parsers.py` | Raw `show` output turned into facts, one class per command. |
| `rules/` | Plain functions from facts to findings, one file per command they read (`rules_show_version.py`, `rules_running_config.py`, `rules_interfaces_switchport.py`, `rules_show_interfaces.py`), and `run_rules.py`, which runs every rule that has its facts. |
| `findings.py` | A finding and its severity. |
| `report.py` | A checked scan as a text or CSV report. |
| `advisories.py` | Cisco's CSAF advisories: download, read, index and load. |
| `log.py` | The encrypted project log. |

Data flows one way: **collect, parse, check**. Only the raw output is saved, never the parsed facts or the
findings, so a scan can be checked again with newer rules or advisories.

## Limitations

- Tested against Cisco IOL (IOS XE) switches in a lab, not yet on physical hardware.
- Some device behaviour comes from Cisco's documentation and is not yet verified on a device. The code says so
  where it matters (for example whether IOS prints `no ip http server` when the server is off).
- A known-vulnerability finding is a version match only: Cisco's other conditions (model, enabled features) are
  shown in the finding, but not checked.
- IPv4 only.

## Future work

- Live monitoring of the network while it is in use, SNMP and traffic analysis.
- Checking links between devices: both ends of a CDP link must agree (native VLAN, duplex, trunking).
- Applying fixes, safely: never without confirmation, and with a revert timer.
- More rules: err-disabled ports, port security, VTP, SSH version, LLDP, and the HTTP server's state from
  `show ip http server status`.
- Naming the web-UI advisories that affect the device's version in the HTTP server finding.
- Remembering recently opened projects.
