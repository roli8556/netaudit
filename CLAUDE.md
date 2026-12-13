# CLAUDE.md

## About this project
netaudit: a Python tool that audits a Cisco network and its devices for configuration issues and security problems and suggests
fixes. It connects to switches and routers over SSH, collects their configuration and state,
checks them against best practices regarding security and performance (BPDU guard, port security, duplex, speed/bandwidth, native VLAN, DTP,
CDP on edge ports, SSH/SNMP hardening, ...) and reports what is wrong and how to fix it.
First goal is to create a strong structure of the program, with coherent classes and general design/architecture. Then comes features, like static scanning and finally live scanning of a network while its in use.

It is a learning project with two goals:
1. Reinforce what I learned for the CCNA + extra security.
2. Relearn Python, properly.

## Project model
- netaudit must be deployable to any Cisco network, so nothing in it is specific to one network.
- The user creates and loads projects. Each network is one project, stored on disk.
- Projects are password protected and encrypted on disk.
- netaudit is menu driven: on start, the user creates or loads a project.
- Creating requires a name, a location and a new password. Loading requires a path and the password.
- Recently used project paths are remembered in plain text (paths only, never passwords).
- My own lab is just another project. Nothing specific to it is committed to this public repo.

## How we work (follow this strictly)
This project is built the way a real developer works: small steps, each one understood,
tested and committed before the next.

1. **Plan before code.** For every task, first explain in plain language what you will do,
   which files you will create or change and why (one line each). Then STOP and wait for my OK.
2. **One small piece at a time.** Ideally one function or one class per step. Never more than
   one feature per change. Never bundle unrelated changes.
3. **Explain every change.** After writing code, explain what it does: what goes in, what
   comes out, what it affects (files, network, devices) and what happens on errors.
   Explain any Python construct I might not know in 2-3 sentences.
4. **Let me check my understanding.** After a step, ask me one short question about the code
   (e.g. "what happens if hosts.txt is empty?"). If I get it wrong, explain, don't just move on. (This is just an extra python learning thing)
5. **Run it.** Every step should be something I can run or test immediately. Show me how.
6. **No surprises.** Don't refactor, rename, restructure or "tidy up" anything I didn't ask
   for. If you think something should change, suggest it and wait.
7. **"My turn".** If I write "my turn", don't write the code: guide me with hints and let me
   write it, then review what I wrote.
8. **If I ask "why", explain the reasoning.** Don't just rewrite the code.

## Git workflow
- `main` must always work.
- Each feature gets its own branch (e.g. `feature/ssh-connect`). We will merge to main when it works.
- Small commits with clear messages describing what and why. Commit after each working step.
- Run the tests before every commit.

## Design principles
- **Start simple.** Only add files, classes and layers when they are actually needed. We need to avoid bloat as much as possible.
  Prefer a few clear modules over many small ones. No abstractions "for later".
- **Clear, readable code over clever code.** Descriptive names, short functions, type hints,
  a docstring on every function and class.
- **Add dependencies one at a time,** and explain why each one is needed.
- **Every code file has a test file:** `x.py` is tested by `tests/test_x.py` (empty `__init__.py` files don't need one).
- **Tests:** use pytest. Test parsers and rules with saved sample output from real devices,
  so tests don't need the lab running.

## Security requirements (this tool holds the keys to the network)
- Never store passwords in plain text on disk. Ask with getpass to start with.
- Read-only by default. Changing device config must always be explicit and confirmed.
- Validate all input that ends up in commands sent to devices (no command injection).
- Never commit device configs, inventories, logs or secrets to Git (.gitignore).

## Roadmap (one milestone at a time, each split into small steps)
0. Project skeleton: virtual environment, folder structure, .gitignore, pytest, a main.py that runs.
1. Projects: create/load a password-protected, encrypted project (config + list of devices). No plain-text passwords on disk.
2. Connect over SSH to ONE device and print `show version`.
3. Collect from all devices in a project and save the running configs in the project folder.
4. Parse ONE show command into Python objects.
5. The first audit rule (BPDU guard on access ports) and a Finding class.
6. A simple report: print findings and save them in the project folder.
7. More rules, one at a time.
8. CDP neighbours and link checks (both ends of a link must match).
9. Suggested fixes; later, applying them safely (revert timer, confirmation).
10. SNMP / traffic analysis.
11. Known vulnerabilities: Cisco's public CSAF advisories, downloaded and compared locally (see V below).

### Milestone v1.0 (started 2026-12-10, target 20-22 December). DONE: released 2026-12-13, tag v1.0 on main
A small, finished config auditor: collect the configuration, check it against common Cisco hardening (management
access, passwords, switchport and spanning-tree protections), and export a readable report with suggested fixes.
Same scan -> parse -> rules -> findings design, read-only, same security standards. Samples made up or sanitized.
Done when: config audit works end to end, the report exports, tests pass, README describes v1 and future work,
and v1.0 is tagged on main. Branch: `feature/v1`.
Order (decided by me): 1. the show privilege parser, 2. more rules, 3. the report. Which rules, and how the
report is made (format, where it is saved), are decided when we get there.
Out of scope, "Future work" in the README: live monitoring, SNMP/traffic analysis, applying config changes, and
anything that turns into a big new feature.

## Current status
Update this section in the commit of every step.

### Start here next session
- v1.0 is released (2026-12-13): feature/v1 merged into main (--no-ff), tagged v1.0, both pushed. 1118 tests pass.
  The remote feature/v1 branch is behind (still at c8b67c8): delete it (git push origin --delete feature/v1) or
  push it, not decided yet.
- Next: not decided yet. Each new piece of work gets its own branch from main. Candidates: lab checks of the
  "not verified on a device" items (no ip http server, no exec-timeout, transport input none on the console),
  the postponed parser review (00 below), or an item from the README's Future work.
- The v1 notes below are history, kept as the record of what was decided and why.
- Branch (until 2026-12-13): `feature/v1` (Milestone v1.0, see Roadmap). `feature/ssh-connect` was merged to `main` 2026-12-10 when
  v1 started; what was left of Milestone 2 continues in v1. README.md is for GitHub visitors: update it when a
  feature lands.
- [x] v1 step 1 (2026-12-10): ParseShowPrivilege.level (int 0-15, None = line not printed or out of range;
  a refused command is None, not 0: the parser doesn't guess). Collected in DEVICE_INFO_COMMANDS after show
  version, facts created in run_rules (no rule yet: the "running-config incomplete" guard comes later).
  Sample made up from Cisco's documented format (decided by me: no lab capture needed for one line).
  Not verified on a device: the "% Invalid input" refusal at level 0.
- [x] v1 step 2 (2026-12-10): check_connectivity reads each host's hostname (show version) and privilege
  level (show privilege) after the login, so Show hosts has them without a scan (decided by me). A new or
  changed value is logged (HOST INFO, with the old value: logged before it is set) and set on the Host in the
  loop, and hosts.enc is saved once after all hosts (decided by me). A failed save is NOT undone (decided by
  me): the values were just read from the device, so the old ones would be stale. The first save in Project
  without an undo, on purpose: device facts, not user changes. No valid value (none printed, refused,
  invalid) keeps the stored one. Logged in but a command failed (CommandFailed): the host
  is not OK, with a WARNING. Cost: two read-only commands per device on every load and add host.
- [x] v1 step 3a (2026-12-10): ParseShowRunningConfig.complete, True when the exact "end" line was seen (decided
  by me to add it now). A timeout never cuts the output (Netmiko raises, CommandFailed), so it catches output
  that isn't a whole config: a refusal by AAA command authorization, Netmiko stopping at a prompt-like line,
  anything unforeseen. Line 104's startswith("end") replaced by the exact match (it also dropped top-level
  lines beginning with "end").
- [x] v1 step 3b: the running-config guard (decided by me): check_running_config_complete(host_ip, facts,
  privilege_level) gives one INFO finding when the level isn't 15 (or unknown) or complete is False, and
  run_running_config_rules runs it first and every running-config rule only if it found nothing. run_rules
  reads the scan's own show privilege (not Host.privilege_level) and calls the runner. Old scans without show
  privilege get the INFO finding (accepted). [x] Both functions written and tested (2026-12-10).
  [x] Wired into run_rules (2026-12-10): the show privilege block moved above the running-config block.
  A new running-config rule goes in run_running_config_rules, below the guard, never in run_rules.
  Exception (decided by me 2026-12-13): a rule that reads the running-config AND another command is called
  in run_rules, right below the runner, behind `if check_running_config_complete(...) == []` (the guard
  runs twice, its finding is added once), so the runner never takes other commands' facts.
- v1 rules (decided by me 2026-12-10), one step each, in this order. Running-config rules in
  rules_running_config.py, below the guard in run_running_config_rules:
  [x] A1 bpdu-guard fix (R4b, 2026-12-10): protected = own "spanning-tree bpduguard enable", or the global
      "portfast [edge] bpduguard default" on a port with PortFast (own "portfast [edge]" or global "portfast
      [edge] default"). The port's "bpduguard disable" / "portfast disable" turn the global off (not verified).
  [x] A2 weak-password-storage (2026-12-10): one function, two passes (decided by me: no helper): find every
      stored password (enable password/secret, username, password under line ...) with its fix, then judge
      its type with WEAK_PASSWORD_TYPES: 0, 7, 4 and nopassword HIGH, 5 LOW, 8/9 fine. Usernames shown in
      findings (decided by me), the password or hash never (tested). Not verified: whether IOS refuses a
      secret for a user that has a password (the fix warns).
  [x] A3 vty-telnet (2026-12-10): each "line vty ..." section on its own: transport input with telnet or all
      HIGH, ssh or none nothing, no transport input line INFO (decided by me: the default differs by version).
  [x] A4 vty-access-class (2026-12-10): each "line vty ..." without "access-class <acl> in" MEDIUM, or with one
      naming an ACL not defined (numbered "access-list N ..." or "ip access-list standard|extended NAME"),
      also MEDIUM (decided by me; that IOS then permits everyone is not verified). transport input none: left
      out. out and ipv6 access-class don't count. The defined ACLs are collected first, in a set, then each vty
      section is checked against it (decided by me).
  [x] A5 http-server (2026-12-13): "ip http server" HIGH, "ip http secure-server" MEDIUM, each checked on its
      own (HTTP_SERVERS). A printed "no ..." line: nothing. Neither line: INFO (decided by me after a search:
      the default differs, Cisco's docs say on for Catalyst 9000/9200, off in others). Not verified on a
      device: that IOS prints "no ip http server" when it's off on a platform where it's on by default.
      The authoritative source is show ip http server status (not collected: future work). Naming the
      web server advisories that list the device's version in the finding: dropped for now (decided by me).
      Tests whose config tests another rule add both "no" lines (HTTP_OFF), so they find only their rule.
  [x] get_defined_acls(facts) -> set (2026-12-13, decided by me): A4's ACL collection moved into a helper,
      so A6 checks a community's ACL the same way. Not a rule: returns a set, never called by the runner.
  [x] A6 snmp-community (2026-12-13, decided by me): one finding per "snmp-server community" line,
      the worst of: RW HIGH, guessable string (GUESSABLE_COMMUNITIES) HIGH, RO without a defined IPv4 ACL
      MEDIUM, RO with one LOW (still clear text: SNMPv3). No access word = RO. "view X" and "ipv6 X" skipped.
      Named by number ("snmp-server community #2"), never the string. Trap lines (snmp-server host): left
      out. Not verified: whether newer IOS XE prints the community encrypted or hidden.
      GUESSABLE_COMMUNITIES extended by me (defaults, common passwords, number runs). A string not in it gets
      "netaudit only compares the string with a list of common ones" in the problem: not judged strong.
      Known limit: an ACL named "view" or "ipv6" would be misread (IOS probably refuses those names).
  [x] A7 cdp-on-access-ports (2026-12-13): check_cdp_on_access_ports(host_ip, facts, cdp_facts), the first rule
      on two commands (called from run_rules, see the exception above). An access port ("switchport mode
      access") without "no cdp enable" is one MEDIUM finding per port (decided by me), none if "no cdp run".
      A port where the same scan's CDP sees a Router, Switch or Phone (CDP_NEEDED_CAPABILITIES) is left out
      (decided by me: an access switch or router on an access port uses CDP, a phone needs it). No CDP output
      (None): reported, "unknown" in the text. CDP can be faked to hide a port (accepted). LLDP: left out of v1.
      In the lab both access ports have a network neighbor, so no finding. The CDP block in run_rules moved
      above the running-config block.
  [x] A8 exec-timeout (2026-12-13): each "line con/aux/vty" section, one LOW finding each (all LOW, decided by
      me): no exec-timeout line (IOS's default 10 minutes is too long, decided by me), more than
      MAX_EXEC_TIMEOUT_SECONDS (300, decided by me), or never ("exec-timeout 0 0", "no exec-timeout"). Skipped:
      "no exec", and a vty with "transport input none" (on the console it only controls reverse telnet, so the
      console is still checked: not verified on a device). Console included (decided by me). session-timeout
      and absolute-timeout: left out. Not verified: whether IOS prints "no exec-timeout" or "exec-timeout 0 0".
  [x] check_lines (idea by me, 2026-12-13): loops over the "line ..." sections once and, with an if per kind of
      line, calls the checks that apply: vty -> check_vty_telnet, check_vty_access_class, check_exec_timeout;
      con/aux -> check_exec_timeout. Each check takes (host_ip, section, lines) and returns list[Finding];
      check_vty_access_class also gets get_defined_acls's set (made once). The runner calls check_lines.
      Findings now come section by section. Weak passwords stay their own rule (enable and username too).
      A new check on line sections goes in check_lines, not in the runner.
  show interfaces switchport (new rules_interfaces_switchport.py):
  [x] B1 dtp (2026-12-13, decided by me): Administrative Mode dynamic auto/desirable MEDIUM, trunk with
      Negotiation of Trunking On LOW, else nothing; Switchport Disabled skipped. Fix by Operational Mode (trunk:
      mode trunk + nonegotiate, else mode access). Short port names as printed. B1a sample [x], B1b rule [x]:
      check_dtp in rules_interfaces_switchport.py, called in run_rules' switchport block (not behind the
      running-config guard: a show command isn't cut down by privilege). SW1: Et0/1 and Et0/3 MEDIUM.
  [x] B2 native-vlan-1 (2026-12-13, MEDIUM, decided by me): check_native_vlan, only ports with Administrative
      Mode "trunk" (decided by me: configured, even if down; a dynamic port that negotiated a trunk only gets
      B1's finding). Native VLAN 1 untagged = one finding per port; "Administrative Native VLAN tagging:
      enabled" = none (decided by me). SW1 has no configured trunk now, so no finding.
  [x] B3 access-vlan-1 (2026-12-13, MEDIUM, decided by me): check_access_vlan, every port in VLAN 1 (decided by
      me): Administrative Mode "static access" (also down or shut down: not visible in this command), or
      dynamic and not trunking now. Trunks, private VLAN and routed ports are left out (their Access Mode VLAN
      isn't used). SW1: Et0/1 and Et0/3 (dynamic auto, working as access in VLAN 1).
  show interfaces (new rules_show_interfaces.py):
  [x] C1 unused-port-not-shutdown (2026-12-13, MEDIUM; renamed from unused-port-up by me: the port is down, not
      up): check_unused_port_not_shutdown, one finding per interface with port_state "notconnect". err-disabled:
      no finding (decided by me: a different problem). One command only (decided by me): a trunk or uplink that
      is down looks the same, so the fix says to check that first. SW1: all connected, no finding.
      Future work ideas: a rule on err-disabled ports; skipping configured trunks with the switchport facts.
  Left out of v1: vtp-server-client, port-security, ssh-version.
  Findings never quote a password, hash or SNMP community.
  Every new rule is wired so run_rules runs it, in the same step (decided by me 2026-12-10): a running-config
  rule in run_running_config_rules, any other in its command's block in run_rules. Tested through
  run_rules too: a running-config rule adds its problem to test_run_rules_runs_every_running_config_rule.
- v1 after the rules: the report (decided by me 2026-12-13): text or CSV, picked in the menu; never encrypted, so
  exporting is always asked for explicitly; the user types a folder, netaudit picks the file name; a SECURITY log
  entry for each export. Text: header (project, scan, export time), summary (hosts checked with names, not
  reached with reason, findings count, "known vulnerabilities not checked" when so), then each host (by address)
  with its findings worst first. print_findings stays as it is (decided by me).
  [x] R1 (2026-12-13): netaudit/report.py, report_text(scan, project_name, hostnames, exported_at,
      advisories_checked) -> str, host_name, and its own copy of make_printable (decided by me: report.py doesn't
      import the menu). Only builds text, never checks, writes or prints.
  [x] R2 (2026-12-13): report_csv(scan, hostnames) -> str (CSV_COLUMNS, \r\n line ends: write with newline=""),
      one row per finding in report order, then a "not-reached" row per unreached host (decided by me).
      safe_cell: a cell starting with = + - @ tab or \r gets a ' in front (FORMULA_START, OWASP). Unknown
      hostname = empty cell (inline, no helper: decided by me). reached_hosts and host_findings shared by both
      formats; report_text says "1 finding".
  [x] R3 (2026-12-13): Project.export_report(scan, folder, kind, advisories_checked) -> Path: checks the scan (all
      hosts), hostnames from self.hosts, writes <project folder>_<scan time>_report_exported-<export time>.<kind>
      (export time in the name: decided by me) with "x" and newline="", txt utf-8, csv utf-8-sig (BOM for
      Excel). Logs "Exported an unencrypted ... report to <path>", PROJECT, SECURITY (decided by me). The project
      folder's name, not config.name (any text, may hold / or :). advisories_checked from the menu (decided by
      me). Tests fix datetime.now() with FixedDatetime (a datetime subclass) through monkeypatch.
  [x] R4a (2026-12-13): Menu.choose_scan() -> Scan | None, the scan list and number question moved out of
      run_check_scan_menu (which now calls it). Prompt "Number of the scan (q to go back): " (no verb, decided by
      me). None = no scans (says so) or q; ValueError for a number not in the list.
  [x] R4b (2026-12-13): "R. Export report" in the scan menu, Menu.run_export_report_menu: choose_scan, "Text or
      CSV? [T/c]", the folder (ask + expanduser, must exist: checked before the warning), "The report is NOT
      encrypted ..." and "Write it to <folder>? [y/N]": only y exports. advisories_checked from index.json.
  README updated for v1 (2026-12-13): rules table, Reports, Security, Limitations, Future work (replaces the
  Roadmap). Example section with 5 screenshots in images/ (lab run 2026-12-13: 3 hosts, 55 findings, as the
  samples predicted). Screenshots may show the virtual lab's private IPs and a local path (decided by me
  2026-12-13): it's a lab on my laptop. Samples in tests/samples/ stay sanitized. The run showed two fixes, done:
  bpdu-guard findings set where, known-vulnerability fixes don't start with an empty line.
  [x] All done 2026-12-13 (lab run, README, merge, tag). Was left for v1 then: end-to-end run in the lab (SW1 and SW2: scan,
  check, export both kinds; compare with the samples), optional lab checks of the "not verified" items, README
  (what v1 does, install and run, security model, Future work), then merge feature/v1 into main and tag v1.0.
- Activate the venv (`.\.venv\Scripts\Activate.ps1`), then run `python -m pytest`.
  Expected: 1118 passed.
  On a new machine, `pip install -r requirements.txt` first.
- Done 2026-11-30 (all committed, details under "In progress" below): run with READ_COMMANDS; CommandFailed and
  ConnectFailed; StaticScan (outputs, errors, collect by topic, summary, check, findings); connectivity check on
  load and after add host (project.connectivity, confirm_host_key, Connected column); Scan menu with Static scan;
  Finding and Severity; ParseShowVersion; rules config register (0x2142 now or at next reload) and uptime;
  milestone V started: V1 samples, V2 read_advisory, V3 build_index.
- Next session, in this order:
  00. Postponed (decided by me 2026-12-10, not needed right now): I review the parser classes we wrote on
     2026-12-07: ParseShowInterfaces (Interface, SHOW_INTERFACES_COUNTERS),
     ParseShowVlan (Vlan: MTU, is_remote_span, private VLANs), ParseShowSpanningTree (StpVlan, StpPort),
     ParseShowVtpStatus, and their tests in tests/test_parsers.py, line by line.
  0. Parsers first, rules after (planned and decided by me 2026-12-05).
     Many parser classes now, then many rules that use them. The rule steps below (R4b, R5d) wait until then.
     a) I paste the output of all these from SW1 at once (after `terminal length 0`): show interfaces
        switchport, show cdp neighbors detail, show vlan,
        show spanning-tree, show vtp status, show port-security, show interfaces, show etherchannel summary,
        show ip interface brief, show ip ssh, show inventory, show privilege, show lldp neighbors detail.
        A command IOL doesn't support (% Invalid input): parser from Cisco's documented format, marked in
        CLAUDE.md as "not verified on a device".
     b) Three changes first, each its own step (all decided by me):
        [x] A. Topics: one tuple per topic, all in STATIC_SCAN_TOPICS, which collect loops over (decided by me
           2026-12-05: no collect_<topic> method per topic, they were near-identical).
           Device info (show version, show inventory, show privilege), interfaces (switchport,
           show interfaces, show ip interface brief), neighbors (CDP, LLDP), switching (show vlan,
           spanning-tree, vtp status, etherchannel summary), security (port-security, ip ssh, later dhcp
           snooping and arp inspection). The other topics get their tuple with their first command, and the
           tuple goes in STATIC_SCAN_TOPICS.
        [x] B. run_rules: one `if "<command>" in outputs:` block per command, its parser and its rules inside.
           Never outputs.get(command, ""): a command not collected (or failed) would give empty facts, and
           the rules would find nothing, so the host would look clean. Move the running-config (BPDU) and
           switchport parsing out from under `if "show version"`.
        [x] C. test_project.py test_run_scan_collects_from_every_host_and_saves_it builds its expected outputs
           from the command tuples, so a new command doesn't mean editing it (a new topic tuple does).
     c) Then one parser per step, in this order: CDP neighbors detail, show interfaces, show vlan,
        spanning-tree, vtp status, port-security, etherchannel summary,
        ip interface brief, ip ssh, inventory, privilege, LLDP neighbors detail.
        v1 (2026-12-10): only privilege is built next. Port-security, etherchannel summary, ip interface
        brief, ip ssh, inventory and LLDP wait (future work), unless a chosen v1 rule needs one. Each step: sanitized sample in
        tests/samples/ (no serials, MACs, real names or lab IPs), ParseShow<Command> parsing in __init__ (Claude
        writes the regex), tests, the command in READ_COMMANDS and its topic tuple, and an `if` block in
        run_rules that creates the facts object. One commit each.
        [x] CDP neighbors detail (2026-12-05): ParseShowCdpNeighborsDetail.links = list of CdpLink (one per
        entry = one link, decided by me: the same device on two ports is two links, not one "neighbor").
        local_interface is ours, every other field is remote_ (decided by me: verbose, can't be misread):
        remote_device_id, remote_ip_address (the Entry address, not the Management one), remote_platform,
        remote_capabilities (list), remote_interface, remote_native_vlan (int), remote_duplex,
        remote_vtp_domain ('' = empty but printed, None = no line), remote_version (number only).
        Not parsed: holdtime, support/copyright, compiled, advertisement version, peer MAC, management
        address, PoE/phone lines. cdp_enabled: False on "% CDP is not enabled" (not verified on a device).
        No local_device_id in CdpLink (decided by me): our own name isn't in the output; the link analysis
        (Milestone 8) knows which host the output came from. Collected in NEIGHBORS_COMMANDS.
        Samples: raw lab output in ../sw1_raw_output.txt (outside the repo), sanitized
        by Claude into tests/samples/. Recapture switchport, show interfaces, show vlan and STP in one state.
        show interfaces status dropped (decided by me 2026-12-07): show interfaces has the state, duplex,
        speed and type, and switchport the VLAN, so it would be a second source of the same facts.
        show interfaces trunk dropped (decided by me 2026-12-07): mode, encapsulation, status, native VLAN
        and allowed VLANs are in switchport, "allowed and active" = allowed + show vlan. Only "forwarding
        and not pruned" is new (troubleshooting, not audit). Before checking a command, ask what it adds.
        Known limit that then matters: switchport keeps only the first line of a wrapped VLAN list.
        [x] show interfaces (2026-12-07): ParseShowInterfaces.interfaces = name (long, as printed:
        "Ethernet0/1", "Vlan99") -> Interface (dataclass): status, protocol, port_state (the word in
        brackets: connected/notconnect/err-disabled/disabled, None on an SVI), description, ip_address, mtu,
        bandwidth_kbit, reliability (out of 255), duplex ("Full"/"Half"/"Auto"), speed, media_type, and
        counters: dict from SHOW_INTERFACES_COUNTERS (one regex per counter; a counter not printed is left out,
        never 0). Not parsed: MAC, hardware, DLY, load, encapsulation, keepalive, flow control, ARP, last
        input/output, rates, packet/byte counts, broadcasts, babbles, deferred, carrier, buffers.
        Short names (switchport: Et0/1) vs long names (show interfaces, CDP: Ethernet0/1): converting
        waits until a rule joins facts from both. Collected in INTERFACES_COMMANDS.
        show vlan instead of show vlan brief (decided by me 2026-12-07): the same first table, plus the
        Remote SPAN VLANs (a mirrored-traffic risk) in the same command.
        [x] show vlan (2026-12-07): ParseShowVlan.vlans = VLAN number -> Vlan (dataclass): vlan_id, name,
        status, ports (access ports, short names; trunks are never listed, so [] doesn't mean unused).
        Sections are known by their header line (VLAN Name, VLAN Type, Remote SPAN VLANs, Primary
        Secondary), rows are only read inside a known section (the private VLAN table also has 4 columns).
        First table: column positions from its dash line, a line with an empty VLAN column continues the
        port list above. Collected in SWITCHING_COMMANDS (new topic). The lab capture has Et0/1 (the trunk
        to SW2) as an access port in VLAN 1: DTP had not made it a trunk then.
        [x] show vlan MTU (2026-12-07): mtu from the type table (None = no row). Sample recaptured with
        RSPAN VLANs 50, 51, 60 configured.
        [x] show vlan, Remote SPAN VLANs (2026-12-07): Vlan.is_remote_span (decided by me: a bool on the
        VLAN, not a separate list). None = section not in the output (unknown), False = not listed,
        True = listed. Verified on SW1: "50-51,60" on the line after the dash line, no spaces, ranges
        used and expanded. A listed VLAN missing from the first table is skipped.
        [x] show vlan, private VLANs (2026-12-07, decided by me to parse them): on Vlan, is_private_vlan
        (None/False/True as for RSPAN), private_vlan_type ("primary", "isolated", "community",
        "non-operational"), primary_vlan (a secondary's primary, None if none), private_vlan_ports (the
        row's ports, on the secondary). Rows cut by the private table's own dash line.
        Verified on SW1: a missing side is the word "none" ("none 103 community", "110 none primary": a
        primary without secondaries gets a row), and a host port (Et0/3) is ONLY in this table, not in the
        first table's ports. Samples: show_vlan_iol_l2.txt (RSPAN, no private VLANs) and
        show_vlan_private_vlans_iol_l2.txt (private VLANs, empty RSPAN section).
        Not verified on a device: promiscuous ports (probably on every row of their primary, so under each
        secondary), ports on a row without a secondary (skipped), a port list continued on the next line.
        SW1 is now in VTP transparent mode with private VLANs 100-103 and 110, Et0/3 a private VLAN host
        port: matters for the "one state" recapture and the show vtp status sample.
        [x] show spanning-tree (2026-12-07): ParseShowSpanningTree.vlans = VLAN number -> StpVlan: protocol,
        is_root, root_ (the root bridge: priority, address, our cost and port towards it, its timers = the
        ones in use) and bridge_ (this switch: priority, address, timers, aging time), ports = short name
        -> StpPort (role, state, cost, port priority and number, link_type as printed: "P2p Edge",
        "P2p *ROOT_Inc"). Both priorities as printed, so the same unit (decided by me: 32769 = 32768 +
        VLAN 1). Timers parsed (decided by me). Each VLAN block is split at "Bridge ID" so the root's and
        our Address/Hello Time lines can't be mixed up. root_port is the long name ("Ethernet0/1").
        Verified: root (SW1 sample) and non-root (SW2 sample: Cost and Port lines), rstp, P2p.
        Not verified on a device: ieee (pvst), Edge, BLK, "BKN*" touching the cost, *ROOT_Inc. MST not
        parsed ("MST0" blocks are skipped). A VLAN without active ports has no block, so a missing VLAN
        is not "STP off". A private VLAN host port (Et0/3) shows under its primary VLAN (100).
        [x] show vtp status (2026-12-07): ParseShowVtpStatus, facts on the parser (one set per device):
        version_capable ("1 to 3"), version, domain ("" = printed empty, None = no line), pruning_enabled,
        traps_enabled, last_modified_by (an IP, 0.0.0.0 = never), last_modified_at (text as printed:
        "12-7-26 12:42:51" = month-day-year, verified by me), mode and revision (read only after
        "Feature VLAN:"). In server/client mode VTP isn't in the running-config, so this is the only
        source. Samples: SW1 transparent, SW2 server with an empty domain (the risky case).
        Not verified: version 3 (more Feature blocks, primary server; a v3 capture later, decided by me),
        a domain name, pruning or traps on. Never add "show vtp password" to READ_COMMANDS: it prints the
        VTP password in clear text, and a scan must never hold a secret.
  1. Went through advisories.py together (2026-12-03), understood. V5 is done (rule + wiring).
  2. V6a and V6b done: netaudit checks Cisco's advisory data at start and asks before downloading.
     V6c done: progress every 100 files. First real download done 2026-12-03, scan of the lab found 8 advisories
     per switch (17.18.2): real version matches, but several don't apply (IOL has no secure boot, IOx is off).
     Still to decide: what Ctrl+C during the download should do (now it closes netaudit, resumes next start).
     Ideas not built (declined for now by me): rebuild offer when only index.json is missing, catching a failed
     download in advisory_menu, counting bad lines and skipped files. Faster downloads: not needed (one-time).
  3. V7 done (V7c/V7d dropped). F6 software age, F7 password recovery and F8 reload reason rules done.
     Next: show running-config (R below). R1, R2, R3 and R4a done. Then R5 (DTP, from show interfaces
     switchport): R5a done, needs a real sample from SW1. Still open:
     R4b the global portfast bpduguard default: done as v1 A1.
  4. F5b changed (decided by me 2026-12-04): scanning and checking stay separate. [x] F5b1: base Scan has
     findings, check() (finds nothing) and findings_summary(). [x] F5b2: Project.check_scan(scan) for any Scan
     (check + CHECK log line). [x] F5b3/4: errors and collect() on base Scan, Project.run_scan(scan) for any
     Scan. [x] F5b5: Menu.run_scan_menu(scan) runs it and asks whether to check now.
     [x] F5c (written by me): "c. Check scan" in the scan menu, Menu.run_check_scan_menu: pick one of
     project.scans by number, check_scan, print findings. [x] F5d: check one host or all (steps below).
- Tried in the lab (worked): connectivity check, wrong password shown, static scan, config register finding.
- Went through tests together: test_main.py, test_host.py, fake_input and the first tests in test_menu.py.
  Not yet: test_scans.py, test_log.py, test_project.py, the rest of test_menu.py.
- Log menu, later: 3 category, 4 search text, 5 order (newest first), 6 clear filters. Menu choices for since and number range: later.
  The filters are a local `LogFilter` in `show_log_menu`, so they reset each time it opens (decided by me).
  When a filter is set, `find` runs at the top of the loop for the match count, and Show uses that list.
  With no filter, Show uses the whole log. `if filters:` uses `LogFilter.__bool__` (True if any field isn't None).
  `newest_first` is a separate local variable: order isn't a filter, so clear filters keeps it.

### Git and project files
- Ignored by Git: `*.enc` and `*.enc.tmp` (config, hosts, scans), `project.salt` and its `.tmp`, `configs/`, `*.log`.
  The old plain names (`config.json`, `hosts.json`, `*.scan.json`) stay ignored: files from before part B may hold real passwords.

### Done
- Milestone 0: project skeleton (venv, .gitignore, main.py, pytest, tests folder).
- Milestone 1: encrypted projects (details below; E skipped).

### In progress: Milestone 2, SSH to one device and print `show version`
- [x] S1. Netmiko (pinned, with its dependencies) in the venv and requirements.txt
- [x] S2. `Host.ssh_host_public_key` (key type + base64), checked in `__post_init__`, saved in hosts.enc
- [x] S3. Structure of `Connection` (`netaudit/connection.py`): a context manager, host, port, timeout, confirm function
- [x] S4. Connect and close (`__enter__`, `__exit__`), the small version. Not yet, each its own step: our own error
  classes, close a session that fails halfway through connecting. (Loading the stored key into Paramiko is not needed:
  the Host carries it into Connection, and HostKeyPolicy compares it.)
- [x] Moved the trust-unknown-keys bool to `ProjectConfig.accept_unknown_host_keys` (before S5, which uses it)
- [x] S5. Host key policy: unknown key = accept (project setting) or ask through the confirm function, changed key = always refused.
  [x] S5a: `HostKeyPolicy`, a Paramiko `MissingHostKeyPolicy` subclass, + tests. [x] S5b1: the policy checks stored keys too.
  [x] S5b2: `NetauditSSH` uses the policy in `_build_ssh_client`, `__enter__` creates it, `system_host_keys`/`alt_host_keys` False.
- [x] S6. `connection.run(command)`: only commands from `READ_COMMANDS` (a frozenset, exact match)
- [x] S6b. `CommandFailed`, our own error class: a command failed and the session is closed
- [ ] S7. The first static scan: show version of a host, log a summary, save a new host key
  [x] S7a: `StaticScan` with `outputs` and `errors`, in SCAN_TYPES.
  [x] S7b: `collect_device_info(connection)` with `DEVICE_INFO_COMMANDS` (a tuple, "show version" for now), through `_collect`.
  [x] S7b2: a failed command is stored in outputs as `COMMAND_FAILED + error`, then the host stops.
  [x] S7c1: `Project.add_scan(scan)` (write, add, log a summary) and `Scan.summary()`. `StaticScan.collect` runs all topics.
  [x] S7c2: `Project.set_host_key(ip, key)`: only when no key is stored yet, SECURITY log. All in Project (decided by me).
- [ ] V. Known vulnerabilities from Cisco's CSAF advisories (decided by me: download and compare locally)
  Nothing about the network is ever sent out: the only request is the same public download for everyone.
  Works offline: the files can be copied to an isolated network and imported.
  Data: https://www.cisco.com/.well-known/csaf/ (static files, no search, no account). index.txt lists every
  advisory, changes.csv adds each file's last change time (for updates). ~2000 advisories, all Cisco products.
  Affected versions are listed one by one (product_tree: product_version -> service_pack "16.9.1" with a
  product_id), so the check is an exact match of the device's version, never a version comparison.
  Limits: versions only for Software Checker products (IOS, IOS XE are), no fixed releases listed.
  Stored in a shared folder, not in a project (public data, same for every project, not encrypted):
  `Path.home() / ".netaudit" / "advisories"`: raw csaf/ files (to rebuild the index), changes.csv, index.json
  (the list of advisories). Code in `netaudit/advisories.py`, not in Project.
  [x] V1: verified with real files, samples in tests/samples/csaf/ (IOS XE in full, classic IOS trimmed, README).
      Verified: document.tracking.id, document.title; product_tree vendor -> product_family -> product_version ->
      service_pack whose product has name ("16.9.1") and product_id; vulnerabilities[].cve, scores[].cvss_v3
      (baseScore, baseSeverity), product_status.known_affected = product IDs (only that status appears).
      Every affected ID maps to a version name in the tree. Family names differ: "Cisco IOS XE Software" and
      plain "IOS" for classic IOS: don't hard-code one name. 2898 advisories in index.txt. Each file has a .asc
      (PGP signature) and a .sha512 next to it (no .sha256). The two samples are also in the global folder.
  [x] V2: `read_advisory(path) -> Advisory` (dataclass: id, title, url, cves, cvss = highest base score,
      severity, affected = family -> versions). The tree is walked inside read_advisory with a to-visit list (no helper function, decided by me). A file it
      can't read is a ValueError naming it, so V3 can skip just that file. Reads ONE file: V3 loops over all.
  [x] V3: `build_index(folder) -> list[Path]`: read_advisory on every csaf/**/*.json, skip (and return) files it
      can't read, leave out advisories without affected versions, write index.json = {"built": time,
      "advisories": [asdict(Advisory), ...]} via a .tmp file. The index is the list of advisories, not
      version -> advisories (decided by me: simpler; the rule checks each advisory's affected lists).
  [x] V4: update_advisories: changes.csv, download what changed (netaudit's first internet access).
      urllib (standard library, no new dependency), fixed https base URL, paths from changes.csv checked before
      use (path traversal), each file through a .tmp, an interrupted run continues next time (V4e2). No hash check (decided by me). Steps: V4b read_changes, V4c changed_csaf_files,
      V4d download_csaf, V4e update_advisories.
      [x] V4a: changes.csv verified (2026-12-02), sample in tests/samples/csaf/changes.csv. `year/name.json,time`,
      no header or quotes, ASCII, \n, no line break at the end, UTC times. 2898 lines, no duplicate paths.
      Names can hold `.` and `_`, and 2 don't start with `cisco-sa-`. Not strictly sorted: compare every line.
      A User-Agent of "netaudit" gets 403 Access Denied, urllib's default works: keep the default.
      [x] V4d (done before V4b, decided by me): `download_csaf(path) -> bytes`, CSAF_URL + path, DOWNLOAD_TIMEOUT 30,
      MAX_DOWNLOAD_SIZE 20 MB (reads MAX + 1 to notice more). A redirect away from CSAF_URL is refused.
      Every failure is OSError. Verified: read(n) returns a cut-off file without an error (then
      response.length > 0), and Cisco sends chunked, where a cut-off raises IncompleteRead (not an OSError,
      converted). Tests replace urlopen with monkeypatch and a FakeResponse, never the internet.
      [x] V4b: read_changes(text) -> (changes, bad_lines), CHANGES_LINE (one regex, fullmatch). A bad line or a
      repeated path is skipped and returned (decided by me, instead of refusing the whole file), more than
      MAX_BAD_LINES (10) is a ValueError. The minimum line count (MIN_CHANGES_LINES, 2000) is checked in V4e
      (decided by me), not in read_changes. Times stay text: one fixed UTC shape, so text order = time order.
      [x] V4c: changed_csaf_files(new, old, folder) -> sorted paths in new that are not in old, have another
      time (!=, not >: an earlier time counts too), or whose file is missing from folder/"csaf" (decided by me:
      always download missing files, judged from the new changes.csv). A path only in old is left alone.
      [x] V4e1: update_advisories(folder) -> UpdateResult(downloaded, bad_lines, skipped) (split in V6a). changes.csv must be
      ASCII and list at least MIN_CHANGES_LINES (2000), checked before anything is written. A damaged saved
      copy counts as none (download everything once). Each file through a .tmp, our copy saved as Cisco's
      exact bytes, then build_index. Stops at the first failed download.
      Not run against Cisco yet (the first run downloads ~2900 files).
      [x] V4e2 (decided by me, instead of a progress dict saved in finally): before downloading, delete our
      outdated version of every file to download and save our copy. Then a file on disk is current and a
      missing one is still to do, so V4c's missing-file check resumes a stopped run (error, Ctrl+C, power cut).
      index.json is only rebuilt after every download worked: until then the previous one stays in use.
  [x] V5: rule check_known_vulnerabilities (severity from CVSS; later KEV), the index passed through check().
      Decided by me: compare the device's version only against families whose name contains "IOS" (netaudit
      talks to IOS and IOS XE; their version formats differ). Cisco's CRITICAL maps to our HIGH (Severity
      unchanged), no CVSS = MEDIUM. No index.json: the rule doesn't run and the menu says to update.
      [x] V5a: load_index(folder) -> list[Advisory] | None (None = no index.json, [] = empty index). Damage
      (not JSON, no "advisories", a missing or extra field) is a ValueError naming the file. Types unchecked.
      [x] V5b: check_known_vulnerabilities(host_ip, facts, advisories) in rules.py, SEVERITY_FROM_CISCO.
      IOS XR is left out (its name contains IOS). Exact match, one finding per advisory.
      [x] V5c: run_rules(host_ip, outputs, advisories), None = no data, the rule is skipped. StaticScan.check
      loads the index once for all hosts. After a scan the menu says when there is no advisory data.
      Tests point ADVISORIES_FOLDER at tmp_path with monkeypatch, never the real ~/.netaudit.
  [ ] V6: menu: Update advisory data, Import advisory data.
      [x] V6a: update_advisories split in two (decided by me). check_advisories(folder) -> AdvisoryChanges
      (changes_data, paths, bad_lines, skipped=None): downloads changes.csv only, writes nothing.
      update_advisories(folder, changes) -> None: downloads changes.paths, saves changes.changes_data as our copy
      (never downloads changes.csv again: the list the user said yes to is used), sets changes.skipped.
      One class for both halves (decided by me, UpdateResult removed): downloaded = len(changes.paths).
      [x] V6b: Menu.advisory_menu (written by me), called once by run() before the start menu (decided by me:
      the data is shared, not per project). Shows how many are out of date, asks [y/N], y updates. A failed
      check or download goes to run(), which prints one line and carries on. DOWNLOAD_TIMEOUT 30 -> 15 s.
      test_menu.py: autouse fixture fake_cisco replaces check_advisories/update_advisories, never the internet.
      [x] V6c: update_advisories(folder, changes, progress=None) calls progress(done, total) after each saved
      file (DownloadProgress, like ConfirmHostKey). Menu.show_download_progress prints every PROGRESS_EVERY (100)
      files and the last (decided by me): the menu decides what to show, advisories.py never prints.
  [ ] V7: make known-vulnerability findings honest. A version match is not proof: Cisco's conditions (model,
      enabled features) are only prose in the "Vulnerable Products" note. Checking features per advisory = too
      many hard-coded checks (declined by me). A finding is never dropped on a guess (a miss is worse than a
      false positive). Severity mapping unchanged (decided by me).
      [x] V7a: problem says "listed as affected" and that the conditions were not checked.
      [x] V7b: Advisory.conditions from read_conditions: the "Vulnerable Products" note cut at "For information
      about" (392 of 438 IOS notes have it; else the whole note; a first-paragraph fallback lost model lists).
      If a line has "following Cisco products/devices" (any case), everything up to it is kept plus
      MAX_LIST_LINES (20) of the list (decided by me); without a list, 20 lines in all. "(more in the
      advisory)" marks a cut. Shown in the fix: "First check whether this applies. Cisco says:".
      When Advisory changes, rebuild the index by hand (decided by me: no automatic rebuild while developing):
      python -c "from netaudit.advisories import build_index, ADVISORIES_FOLDER; build_index(ADVISORIES_FOLDER)"
      V7c (show the device model) and V7d (match it against the note) dropped (decided by me): the conditions
      already name the series, and Cisco names series in prose, never PIDs. The model is in show version
      ("cisco <PID> (...) processor", "Model number :" on Catalyst) or show inventory if ever needed.
- [ ] F. Findings, starting with show version (decided by me: one command at a time, each with its parser and rules)
  [x] F1: Severity and Finding, data only.
  [x] F2: a sanitized show version sample in tests/samples/ (no serials, MACs or real hostnames: public repo).
  [x] F3: ParseShowVersion(output) -> facts (hostname, version, image, uptime, config register,
      last reload reason, compile date). Rule idea (decided by me): config register 0x2142 = password recovery
      mode, dangerous on a production device. The compile date shows how old the software is.
  [x] F4: `rules.py`, `check_config_register(host_ip, facts)`: 0x2142 -> one HIGH finding, anything else or
      unknown (None) -> []. Rules are plain functions (decided by me).
  [x] F5a: StaticScan.findings and check(), run_rules, findings never written to the scan file.
  [ ] F5b: checking a scan is its own step, never inside run_static_scan (decided by me): the caller decides when.
      [x] F5b1: findings, check() and findings_summary() moved to / added on base Scan, so any scan can be checked.
      [x] F5b2: Project.check_scan(scan): scan.check(), then a CHECK INFO log line with findings_summary()
      ("Checked <file>: 1 finding: 1 HIGH", "a <Type>" if never written). The menu calls it after a static scan.
      [x] F5b3: errors and collect() on base Scan (decided by me: any scan that connects can fail to connect;
      base collect does nothing), so Project can run any kind of scan.
      [x] F5b4: Project.run_static_scan() -> run_scan(scan: Scan) -> Scan, the caller makes the scan and gets
      the same object back. The menu calls run_scan(StaticScan()) for now.
      [x] F5b5: static_scan_menu -> run_scan_menu(scan) (scan menu: run_scan_menu(StaticScan())), then asks
      "Check it for problems now? [y/N]"; yes = check_scan + print_findings (scan: Scan), else unchecked.
      Menu tests pass their own scan in, and fake run_scan returns the scan it gets.
  [x] F5c (written by me): Menu.run_check_scan_menu, "c" in the scan menu. Lists project.scans (number, time,
      summary), a number outside 1..len is a ValueError (0 would be index -1), then check_scan + print_findings.
  [x] F5d: check one host of a scan or all (decided by me). show_hosts and choose_host take IPs, never Hosts
      (decided by me: one input and return type, and a scan's hosts can be picked even if removed from the
      project since). An IP of a project host shows its full row (Connected too), any other "-" and
      "not in the project".
      [x] F5d1+2: show_hosts(ips), choose_host(ips) -> str | None (q). Show hosts and remove host pass the
      project's IPs. [x] F5d3: Scan.get_host_ips() -> set (base: errors, StaticScan: outputs | errors), summary() uses it.
      [x] F5d4: check(host_ip=None), check_scan(scan, host_ip=None), log "... for <ip>". check_scan refuses
      (ValueError) an IP not in scan.get_host_ips(): "no findings" for it would look like a clean host.
      [x] F5d5: run_check_scan_menu asks "Check all hosts or one? [A/o]" (other answers: ValueError),
      o -> choose_host(sorted(scan.get_host_ips())). A host in scan.errors isn't checked: the menu says it
      couldn't be connected to (decided by me: "No findings." would look like a clean host).
  [x] F6: check_software_age(host_ip, facts, now): days since "Compiled ..."; > 1 year LOW, > 2 MEDIUM,
      > 3 HIGH (decided by me). Unknown or future date: no finding. now is a parameter of run_rules too
      (StaticScan.check passes datetime.now() once for all hosts), so tests use a fixed NOW and don't
      start failing as the samples age.
  [x] F7: password recovery enabled (show version, Catalyst only) is a different check from the config
      register: "possible with console access" versus "in recovery mode now". MEDIUM (decided by me).
      [x] F7a: ParseShowVersion.password_recovery: True/False from "The password-recovery mechanism is
      enabled/disabled." (any case), None if the line isn't printed (IOL, routers, older images).
      [x] F7b: check_password_recovery: True = one MEDIUM finding, False or None = none (is not True).
      Fix: back up the config first (recovery then erases it), then no service password-recovery.
  [x] F8: check_reload_reason: "Last reload reason" not on purpose. RELOAD_REASON_WORDS (decided by me: split
      by severity) maps LOW/MEDIUM/HIGH to tuples of lower-case parts, checked LOW to HIGH, the last match wins
      (dict order is the priority). LOW: power, stack heartbeat/incompatibility. MEDIUM: software crashes,
      "error". HIGH: hardware faults, thermal/fan, "break" (console break, first step of password recovery).
      No finding: power-on, Reload Command, Unknown reason (IOL always), Stack Merge/election, resets, LocalSoft.
- [ ] R. show running-config, then many rules against it (decided by me 2026-12-04)
  [x] R1: "show running-config" in READ_COMMANDS, StaticScan.collect_running_config (no command tuple constant,
      decided by me), run by collect after device info. Netmiko doesn't run enable: below privilege 15 the
      config can be partial, so rules must not report "passed" from it until the privilege level is checked.
  [x] R2: tests/samples/show_running_config_iol_l2.txt, sanitized (hostname Switch, example.com, 192.0.2.x,
      username auditor, hash and certificate hex removed, trustpoint 1234567). Trailing spaces kept as the
      device prints them. netaudit's user is privilege 15 in the lab, so it is the full config.
  [x] R3 (written by me): ParseShowRunningConfig(output) gives the structure, not named facts (decided by
      me: dozens of rules will read it). sections = top-level line -> its indented lines (stripped, in order,
      [] if none). "!" lines (also indented), empty lines, the two header lines and "end" are skipped.
      Known limit: banner text isn't indented, so it would look like top-level lines.
  [ ] R4: the first config rules.
      [x] R4a1: rules.py moved into the package netaudit/rules/ (rules_show_version.py, run_rules.py), tests
      split the same way (test_rules_show_version.py, test_run_rules.py).
      [x] R4a2 (written by me): check_bpdu_guard_enabled in rules_running_config.py: an interface with
      "switchport mode access" and without "spanning-tree bpduguard enable" (exact lines, `in` on the list)
      is one MEDIUM finding per port. Trunks and ports without a mode line (DTP) are left out. Wired into
      run_rules by me, now in its own `if "show running-config" in outputs:` block (step B).
      Unused ports rule dropped for now (decided by me): the config can't say whether a port is in use (Et0/1,
      the live DTP trunk, looks like the unused Et0/3), and VLANs are only in the running-config in VTP
      transparent/off mode. Needs show interfaces (connected/notconnect) and show vlan, each
      with a sample and a parser (ParseShowInterfaces, ParseShowVlan: both done 2026-12-07). A parking VLAN could be a project setting, not guessed names.
- [ ] R5: DTP rule from show interfaces switchport (decided by me: the running-config doesn't print the default
  mode, and on routers or SVIs "no mode line" doesn't mean dynamic). dynamic auto/desirable = MEDIUM
  (switch spoofing). Trunk with negotiation on: LOW or nothing, not decided yet.
  [x] R5a: "show interfaces switchport" in READ_COMMANDS (not collected yet), ParseShowInterfacesSwitchport:
      ports = port name -> field -> value as printed (str.partition(": "), no regex). Lines without ": "
      are skipped (a wrapped VLAN list keeps its first line). Tests use hand-written IOS-form output.
  [x] R5b (2026-12-13, as B1a): tests/samples/show_interfaces_switchport_iol_l2.txt, SW1's capture as is (no
      MACs, IPs or serials in it). Et0/1 (to SW2) and Et0/3 are dynamic auto, operating as static access:
      auto on both ends never forms a trunk, so the SW1-SW2 link is not a trunk now. [x] R5c (by me): collected in StaticScan, in
      INTERFACES_COMMANDS; run_rules creates the facts
      (not used yet). [x] R5d: check_dtp, done as v1 B1.
- [ ] S8. Connectivity check (decided by me to build now: it changes how the scan is started)
  [x] S8a1: `ConnectFailed` from `__enter__`, one type for every connect failure.
  [x] S8a2: `Project.check_connectivity(confirm_host_key)`: a full SSH login to every host, one by one, then close.
      A trusted new key -> set_host_key. A failure -> WARNING in the log. Result in `project.connectivity`,
      {ip: None if OK, else why}, in memory only (moved from the menu to Project, decided by me: the project
      knows which hosts are connected, so run_static_scan picks them itself).
      Keyed by IP: a Host (normal dataclass) is unhashable, so it can't be a dict key.
  [x] S8b1: `Menu.confirm_host_key`, the confirm function (fingerprint, yes/no).
  [x] S8b2: run the check at the start of project_menu and after add host, "Show hosts (2 connected, 1 not)".
  [ ] First real test against SW1.
  [x] S8b3: show hosts gets a Connected column: OK, the reason, or not checked.
  [x] S8c1: `Project.run_static_scan(hosts)`, one try with two excepts (ConnectFailed, CommandFailed).
  [x] S8c2: Menu "Static scan" over the hosts that were OK, prints the summary.
- [x] Hostname and privilege level read by check_connectivity (v1 step 2), from show version and show privilege,
  not from the prompt.

### Milestone 1, encrypted projects (done)
Goal: start netaudit, create or load an encrypted project from a menu, add and show hosts.
Order: A, C, D (structure), then B (encryption), then E.
- [x] A. Project model
  - [x] Project, ProjectConfig, Host, Scan base class
  - [x] Validation
  - [x] Log
- [x] C. Project files
  - [x] Create without overwriting, save and load config and hosts, write and load scans
  - [x] Check paths, clear errors for damaged files
- [x] D. Menu (`netaudit/menu.py`): create, load, show, add and remove hosts, show log
  - [x] Start menu, create project, load project (with the missing-folders question)
  - [x] Show hosts
  - [x] Add host
  - [x] Remove host
  - [x] Show log (with filters: level, category, message, number range, since)
- [x] B. Encryption (`netaudit/enc_handler.py`): key from the password, encrypt and decrypt
  - [x] B1. `cryptography` in the venv and requirements.txt
  - [x] B2. EncHandler: `__init__` (checks, key from the password), `create` (new salt), `derive_key`
  - [x] B3. `encrypt(data)` and `decrypt(token)`
  - [x] B4. `project.salt`: `create(path, password)` writes it, `load(path, password)` reads it (JSON, salt as base64)
  - [x] B5. `Project.create(path, config, password)` and `load(path, password)`, config.enc encrypted
  - [x] B6. hosts.enc encrypted
  - [x] B7. Scans encrypted
  - [x] B8. The log: one encrypted token per line
  - [x] B9. Menu: password twice on create (at least 12 characters), once on load, no more "not encrypted" warning.
    The xfail marker is removed: the plain-text password test passes.
  - [x] B10. Encrypted files are named `.enc`, .gitignore covers them and `project.salt`
- [ ] E. Recent projects: remember paths, pick one when loading. Skipped for now (decided by me), maybe later.

### The code today
- `main.py`: starts the menu, and ends cleanly on Ctrl+C or end of input.
- `netaudit/menu.py`: Menu, the text menu (start menu, create and load project, project menu with show, add and remove hosts, show log, and close),
  `is_safe_folder_name` and `make_printable`.
- `netaudit/project.py`: ProjectConfig (settings) and Project (path, config, enc_handler, hosts, scans, log, issues;
  create, load, add and remove hosts). SALT_FILE is the salt file's name.
- `netaudit/host.py`: Host, one device with its SSH login, host key, privilege level and available commands.
  `is_valid_hostname` and `is_valid_host_public_key` (also for checking device data later).
- `netaudit/scans/scans.py`: Scan, the base class of all scans, StaticScan, and SCAN_TYPES.
- `netaudit/log.py`: LogLevel, LogCategory, LogEntry (one event), LogFilter (what the log menu looks for) and ProjectLog (all entries, in memory and file,
  `find` to filter them, `sort_entries` to sort any list of them).
- `netaudit/connection.py`: Connection, one SSH session to one host (a context manager). Connects, closes, and `run` sends commands from `READ_COMMANDS`.
  CommandFailed (a command failed, the session is closed), ConnectFailed (connecting or logging in failed).
  HostKeyPolicy (every trust decision about a device key) and NetauditSSH (Netmiko's CiscoIosSSH using that policy).
- `netaudit/enc_handler.py`: EncHandler, one project's encryption. Makes the key from the password with Argon2id
  and keeps a Fernet object, the salt and the settings, never the password. `create` and `load` read and write
  `project.salt`, `encrypt` and `decrypt` turn bytes into a token and back.
- `netaudit/advisories.py`: SHARED_FOLDER and ADVISORIES_FOLDER (in the user's home folder), Advisory and
  read_advisory (one Cisco CSAF file -> what netaudit needs from it), build_index, load_index, download_csaf
  (one file from Cisco's CSAF folder, CSAF_URL), read_changes, changed_csaf_files, AdvisoryChanges,
  check_advisories (what to download) and update_advisories (download it, rebuild the index).
- `netaudit/rules/` (decided by me 2026-12-05: one file per command the rules read, so no file grows huge):
  `rules_show_version.py` (the rules on show version), `rules_interfaces_switchport.py` (the rules on
  show interfaces switchport), `rules_show_interfaces.py` (the rules on show interfaces),
  `rules_running_config.py` (the rules on the
  running-config, plus the guard check_running_config_complete and run_running_config_rules, which runs
  them only on a complete config), `run_rules.py` (run_rules: parses the outputs and runs
  every rule that has its facts). Rules are plain functions from (host_ip, parsed facts) to list[Finding].
- `netaudit/parsers.py`: ParseShowVersion, the facts from show version, read in its `__init__` from the raw output.
  ParseShowRunningConfig, the running-config as sections (top-level line -> indented lines).
  ParseShowInterfacesSwitchport, every switch port's "Key: Value" fields.
  ParseShowCdpNeighborsDetail, one CdpLink (a dataclass) per neighbor link, and cdp_enabled.
  ParseShowInterfaces, one Interface (a dataclass) per interface, with its error counters.
  ParseShowVlan, one Vlan (a dataclass) per VLAN (name, status, ports, MTU, Remote SPAN, private VLAN).
  ParseShowSpanningTree, one StpVlan (root, this bridge, timers) per VLAN with an StpPort per port.
  ParseShowVtpStatus, the VTP mode, version, domain and revision.
  ParseShowPrivilege, the SSH user's privilege level in the session.
- `netaudit/findings.py`: Severity and Finding (one problem found on one host by one rule).
- `netaudit/report.py`: report_text and report_csv, a checked scan's findings as a plain-text or CSV report
  (never encrypted), safe_cell (the formula guard).
- `tests/conftest.py`: fixtures shared by test files: `enc_handler` (fast, fixed salt) and `fast_argon2`
  (makes new projects use tiny Argon2 settings), and PROJECT_PASSWORD.

### A project on disk (can be anywhere)
- `project.salt`: the salt and Argon2 settings, plain JSON (needed to make the key, not secret). Lost = project lost.
- `config.enc`: the project's own settings, encrypted.
- `hosts.enc`: the hosts, encrypted.
- `configs/`: running configs of the devices. Not the project's settings.
- `scans/`: one file per scan, named `<date>_<time>-<microseconds>_<class>.scan.enc`, encrypted, never overwritten.
- `logs/project.log`: the log, one token per line, each an encrypted JSON object (ignored by Git through `*.log`).
- Later more, for example topology.

### Decided
- Commands are two plain sets in the code (decided by me): `READ_COMMANDS` (read-only, always allowed) and
  `CHANGE_COMMANDS` (change the device), plus a bool that allows changes, off by default, changed in the menu.
  Never commands from a project file or device output: `available_commands` is information only.
  Milestone 2 builds only `READ_COMMANDS`. The bool and `CHANGE_COMMANDS` come with Milestone 9.
  Proposed, not decided yet: the bool is for the session only (never saved, every load starts read-only),
  and every change is still confirmed (the bool is the first gate, not the only one).
- All project files are encrypted, except `project.salt`. JSON inside the encryption.
- Only Project holds the EncHandler (decided by me). ProjectConfig, ProjectLog and Scan get it as an argument
  of the method that reads or writes, and never keep it.
- A wrong password is found on config.enc, the first file decrypted: "Wrong password, or the file is damaged",
  outside the try, so it isn't called damage. Hosts and scans decrypt inside the try: the password is already
  proven right then, so a failure there is "<file> is damaged". A log line that can't be decrypted is a damaged line.
- A wrong password writes nothing to the log: with the wrong key the entry couldn't be read back.
- The log is one token per line, not one token for the whole file (decided by me): writing stays append-only, a crash
  or a damaged byte costs one entry, not the history. About 22 microseconds per line, but twice the size on disk.
- Key from the password: Argon2id. Encryption: Fernet. One salt per project.
- Argon2id settings: RFC 9106's low-memory choice (3 passes, 64 MiB, 4 lanes). Tests use tiny settings to stay fast.
  `project.salt` stores the settings next to the salt (decided by me), so raising them later doesn't lock out old projects.
- Plain-JSON projects from before part B are not converted (decided by me): create a new project instead.
- Passwords: at least 12 characters, no recovery. Keep the key in memory, never the project password.
- Only the menu uses input() and print(). Project never asks the user anything.
- Menu is a class (decided by me): `self.project` is the open project, one method per menu and action.
  Each menu prints its own options, reads the choice with `ask`, and calls a method per choice
  (e.g. `create_project_menu`). `q` (or `Q`) exits or goes back. `ask` handles all typed input. `run` shows ValueError and OSError as `Error: ...` on stderr.
  `project_menu` catches them too, so an error there keeps the project open (put the except where the program
  should carry on). Passwords with getpass. Port and timeout are asked with the default shown.
  Create asks the project password twice (MIN_PASSWORD_LENGTH 12) before anything is created. Device text is made printable before it is shown.
- A new project's folder is location/name, so the menu only accepts names that are safe folder names
  (`is_safe_folder_name`: letters, digits, spaces, - and _, no reserved Windows names). The location must exist.
  A bad answer while creating goes back to the start menu with an error; nothing is created.
- `hostname` and `privilege_level` are read from the device after login, not typed in. None = not read yet.
  `privilege_level` is the SSH user's level at login (0-15, checked when set). It is not a write protection.
- Device output is parsed in `parsers.py`, not by Host (decided by me): one plain class of facts per command,
  created from the raw output (`ParseShowVersion(output)`, parsing in `__init__`): facts always come from a device,
  so rule tests build them from a short piece of text too. Rules are never methods of it: they are functions in rules.py.
  Every parser class is named Parse + the command in CapWords (decided by me): ParseShowVersion,
  later e.g. ParseShowInterfacesTrunk. Host only checks the values it gets.
- `__post_init__` only runs when a Host is created, not when a field is assigned later. The parser must check
  values before assigning them, with the same functions (like `is_valid_hostname`) so each rule exists once.
- `add_host` and `remove_host` save hosts.enc right away. If saving fails, the change is undone in memory.
  No two hosts share an IP, also checked when loading hosts.enc.
- ProjectConfig: name 1-64 printable characters (any language), port 1-65535, timeout 1-300 seconds.
- Usernames and passwords can't contain control characters: a line break in a password typed into the CLI
  could send a second command. Error messages never show a password.
- `available_commands` is a list, None = not checked (test with `is None`). It is information only: the commands
  netaudit sends come from a fixed list in the code, never from a project file.
- SSH uses host keys, not certificates. `ProjectConfig.accept_unknown_host_keys` (default False, asked when creating
  the project, decided by me; it was on Host before): when SSH meets a device whose key isn't stored yet, True trusts
  it by itself, False asks the user at that first connection (add host stays offline). A key that changed since it
  was stored is always refused, whatever the setting (could be a MITM). Old hosts.enc files with the per-host field
  load as damaged (accepted by me). No settings menu yet, so it can't be changed after creating.
- The first-connection question is a function passed to Connection (`confirm_host_key`), not "refuse, ask,
  connect again" (considered and declined by me). `HostKeyPolicy` calls it; only `is True` trusts. None = nobody to ask.
- Connectivity (decided by me): checked with a full SSH login when a project loads and after adding a host,
  one host at a time in the foreground (so first-time key questions can be asked), result in memory only.
  Cost accepted: every load is one login attempt per device, so a wrong password adds a failed login each time.
  `with Connection(...) as connection:` (the short form, decided by me): a new key is only stored if the whole login
  worked, so a trusted key with a failed login is asked again next time. Never read `connection` after the `with`
  in a loop: if __enter__ failed it still holds the previous host's connection.
- The running-config is stored in the scan like any other output, not in configs/ (decided by me 2026-12-04):
  the scan stays the one full record, check() needs one source, two copies can't disagree, and an old scan is
  re-checked with the config it had then. configs/ comes when a feature needs a separate file (view/diff/backup,
  at the latest the backup before applying fixes in Milestone 9), derived from a scan, never read by rules.
- Two kinds of scan (decided by me): StaticScan (collects configs and show output, then checks them) and LiveScan
  (monitors the network while it runs, Milestone 10, not written yet). One scan covers many hosts.
- A host that fails doesn't fail the scan (decided by me). `scan.errors` is only for hosts we couldn't connect to.
  A command that fails is stored in `outputs[ip][command]` as `COMMAND_FAILED + error` (no extra dict, decided by me),
  and that host stops. Both also get a WARNING in the log. Rules must skip outputs starting with `COMMAND_FAILED`.
- `run` raises our own `CommandFailed` for sending/reading failures (decided by me), so callers catch one precise type
  and never import Netmiko. A device's own error text (`% Invalid input`) is normal output, for the parser to spot.
- StaticScan stores raw output, so it can be parsed again later (Milestone 4) without connecting.
  Parse on read, never store parsed data (decided by me).
- collect -> parse -> rules (decided by me): a parser returns facts, never findings. A rule takes parsed facts and
  returns list[Finding] (empty = all well). One Finding per problem, not one per command (a command can show many
  problems, a problem can need several commands). Findings are NOT saved (decided by me): only the raw output is,
  and `StaticScan.check()` works the findings out again from it (`run_rules` in rules.py parses and runs the rules).
- StaticScan collects by topic (decided by me): one tuple of commands per topic (DEVICE_INFO_COMMANDS,
  INTERFACES_COMMANDS, NEIGHBORS_COMMANDS, RUNNING_CONFIG_COMMANDS, ...), all listed in STATIC_SCAN_TOPICS.
  `collect` loops over it and runs each through `_collect` (one method, not one per topic: decided by me
  2026-12-05). It only collects, never checks: checks are rules (Milestone 5). The connection comes in open. Errors are not caught there: the loop over the hosts records them in `errors`.
- SCAN_TYPES is a plain dict on purpose (easy to read). Each new scan class gets a line, key = class name.
- A scan stores host IPs, never Host objects (they contain passwords).
- `Project.create(path, config, password)` and `Project.load(path, password)` are classmethods that return a complete Project.
  The constructor stays plain (no disk access). `load_hosts` and `load_scans` refresh parts of an existing project.
- The log is our own class, not the `logging` module (each line encrypted, reading it back in the menu).
  An entry has a category (PROJECT, HOST, SCAN, CHECK, MISC) and a level (INFO, WARNING, ERROR, SECURITY).
  SCAN = collecting data from devices, CHECK = checking it for problems.
- Findings are not log entries: they belong to the scan (in memory, from check()). The log only gets a summary line per scan.
  Finding severity will be its own enum on the Finding class (Milestone 5).
- ProjectLog keeps all entries in memory. `write(entry, enc_handler)` writes to the file first, then to the list.
  Create a LogEntry right before writing it, so its time is when it happened.
  `write` gives each entry its number: `_last_number` + 1 (not len + 1). `load` sets `_last_number` to the
  highest number in the file (max, so moved lines can't cause a repeat), `write` updates it after writing. None = not in the file, as for
  the in-memory warnings about damaged lines. A failed write leaves the entry without a number.
  A damaged line is skipped on load, with a warning in memory only (loading never changes the file).
  `write` adds a line break first if the file ends with a half-written line.
- `log.entries` always stays in file order. `find` and `sort_entries` return new lists and never write.
- Only one netaudit per open project: two would each have their own entries and hosts in memory.
- PROJECT_FOLDERS lists the project folders. Load creates a missing `logs/` itself and logs a warning for
  every missing folder. The others are only created when the user chooses to (asked by the menu).
- `project.issues`: dict from ProjectIssue (a fixed Enum) to details, for problems found by load that the menu
  must handle. The log is the history, `issues` the current state. Each fix removes its issue.
  Added early on purpose (decided by me), with one kind so far. Damaged scans may become the next kind.
- Every kind of damage in config.enc, hosts.enc or a scan file is a ValueError "<file> is damaged: ...",
  so the menu only has to catch ValueError and OSError. A missing config.enc stays FileNotFoundError.
- Never log secrets. JSON lines escape line breaks, so device text can't fake log entries.
- Host checks its data in `__post_init__`, so a bad Host can't exist, from the menu or from hosts.enc.
  IPv4 only for now (decided by me). Type checks come before value checks.
- `repr=False` only protects printing. `asdict()` includes passwords, so never print or log its result.

### Not decided yet
- A network-wide view of every host's CdpLinks, to see how the devices are linked to each other and to
  check both ends of a link (Milestone 8). To be built in the future, when the first link check needs it.
- Whether one damaged scan should stop the whole project from loading, as it does now.
- Whether device names may show in file names under `configs/` once files are encrypted (Milestone 3).
- Deleting projects: in the project.py docstring, not planned yet.

### Known gaps (all reproduced)
- An interrupted `Scan.write` leaves a broken file, and then the project won't load.
- A failed `Project.create` leaves the folder behind, so trying again raises FileExistsError.
- `Project.create` doesn't save hosts, only the config. Call `save_hosts` after.
- `Scan.write` can't save datetime or Path fields of subclasses, and tuples load back as lists.

### Notes on encryption
- Gaps in log numbers mean deleted lines. A later check could report them as a SECURITY warning.
- Files are not bound to their path (decided by me): a token copied over another file of the project decrypts fine.
  Swapping config.enc and hosts.enc just fails as damaged, but two swapped scan files would not be noticed.
- An older copy of a file put back in its place isn't noticed either.

### Notes for Milestone 2
- Netmiko, not plain Paramiko (decided by me): it handles prompts, paging and enable, and ntc-templates
  can parse show commands later. Milestone 4's first parser is still written by hand, to learn how.
- Host keys are stored on Host, so in the encrypted hosts.enc (decided by me). No plain-text known_hosts file.
- Netmiko's default for an unknown host key is AutoAddPolicy (accept anything). `connection.py` overrides
  Netmiko's internal `_build_ssh_client` to swap in our policy, so Netmiko stays pinned. No keys are loaded into
  Paramiko, so it asks HostKeyPolicy on every connection, and the policy compares the stored key itself (decided by me:
  all trust rules in one readable place). Cost: Paramiko can't prefer the stored key type, fine for a single-key Cisco device.
- Privilege level: `show privilege` prints "Current privilege level is N". It is refused at level 0, so treat a
  refusal as level 0 or restricted. The prompt hints too: `>` = 0-1, `#` = 2-15.
- Hostname: device output is untrusted. Check it against Cisco's rules (starts with a letter, letters, digits and
  `-`, at most 63 characters) before storing it, and again before using it in file names (Milestone 3).
- Fill `available_commands` by reading `show ?`. Never test a command by running it if it could change something.
- With AAA command authorization a listed command can still be refused, so handle refusals when running it.
- Below privilege 15 `show running-config` can be incomplete. Never report "passed" from incomplete data.
- How `?` behaves inside CLI views is unverified: test it in a lab.
