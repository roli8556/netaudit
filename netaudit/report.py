"""Reports: a checked scan's findings as text or CSV, to export and send to someone. A report is never
encrypted, so the menu asks before one is written.

The functions here only build text: no files, no printing, no checking. The caller checks the scan first."""

import csv
import io
import ipaddress
from datetime import datetime

from netaudit.findings import Finding, Severity
from netaudit.scans.scans import Scan

# The columns of the CSV report, in order
CSV_COLUMNS = ("host_ip", "hostname", "severity", "rule", "where", "problem", "fix", "origin_command")
# What makes a spreadsheet read a cell as a formula (OWASP's list): such a cell gets a ' in front
FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def report_text(
    scan: Scan,
    project_name: str,
    hostnames: dict[str, str | None],
    exported_at: datetime,
    advisories_checked: bool,
) -> str:
    """The scan's findings as a plain-text report: a header, a summary, then every host with its findings.

    scan must be checked already (its findings filled). hostnames maps an IP to the project's name for it
    (None = not read yet); an IP not in it (a host removed since the scan) shows "-". exported_at is printed
    in the header (a parameter, so tests get the same text every time). advisories_checked False adds a line
    saying known vulnerabilities were not checked. Hosts are sorted by address, findings within a host by
    severity, worst first. Device text is made printable, so it can't fake lines."""
    reached = reached_hosts(scan)

    lines = [
        "netaudit report",
        f"Project:  {make_printable(project_name)}",
        f"Scan:     {scan.performed_at:%Y-%m-%d %H:%M:%S} ({type(scan).__name__})",
        f"Exported: {exported_at:%Y-%m-%d %H:%M:%S}",
        "",
        "Summary",
        f"  Hosts checked: {len(reached)}",
    ]
    for ip in reached:
        lines.append(f"    {ip} {host_name(ip, hostnames)}")
    lines.append(f"  Not reached: {len(scan.errors)}")
    for ip in sorted(scan.errors, key=ipaddress.ip_address):
        lines.append(f"    {ip}: {make_printable(scan.errors[ip])}")
    lines.append(f"  Findings: {scan.findings_summary()}")
    if not advisories_checked:
        lines.append("  Known vulnerabilities: not checked (no advisory data)")

    for ip in reached:
        found = host_findings(scan, ip)
        if len(found) == 1:
            count = "1 finding"
        else:
            count = f"{len(found)} findings"
        lines.append("")
        lines.append(f"{ip} {host_name(ip, hostnames)}  ({count})")
        if not found:
            lines.append("  No findings.")
        for finding in found:
            heading = f"  [{finding.severity.value}] {finding.rule}"
            if finding.where:
                heading += f"  {make_printable(finding.where)}"
            lines.append(heading)
            lines.append(f"    {make_printable(finding.problem)}")
            lines.append("    Fix:")
            for fix_line in finding.fix.splitlines():
                lines.append(f"      {make_printable(fix_line)}")
    return "\n".join(lines) + "\n"


def report_csv(scan: Scan, hostnames: dict[str, str | None]) -> str:
    """The scan's findings as CSV: a header row, then one row per finding, in the same order as report_text
    (hosts by address, worst first). Then one "not-reached" row per host the scan couldn't connect to, with the
    reason as its problem, so a spreadsheet doesn't make those hosts look clean.

    scan must be checked already. Every cell goes through safe_cell, so device text can't become a formula.
    A fix keeps its line breaks inside its cell (the csv module quotes it); every other text is made
    printable. Line endings are \r\n, as the csv module writes them: write the text with newline="", or Windows
    doubles them."""
    output = io.StringIO()  # a string that csv.writer can write to, as if it were a file
    writer = csv.writer(output)
    writer.writerow(CSV_COLUMNS)
    for ip in reached_hosts(scan):
        name = ""  # unknown (not read yet, or removed): "" rather than host_name's "-", which safe_cell makes "'-"
        if ip in hostnames and hostnames[ip] is not None:
            name = make_printable(hostnames[ip])
        for finding in host_findings(scan, ip):
            fix_lines = []
            for line in finding.fix.splitlines():
                fix_lines.append(make_printable(line))
            writer.writerow([
                safe_cell(ip),
                safe_cell(name),
                safe_cell(finding.severity.value),
                safe_cell(make_printable(finding.rule)),
                safe_cell(make_printable(finding.where)),
                safe_cell(make_printable(finding.problem)),
                safe_cell("\n".join(fix_lines)),
                safe_cell(make_printable(finding.origin_command)),
            ])
    for ip in sorted(scan.errors, key=ipaddress.ip_address):
        name = ""
        if ip in hostnames and hostnames[ip] is not None:
            name = make_printable(hostnames[ip])
        writer.writerow([
            safe_cell(ip),
            safe_cell(name),
            "",
            "not-reached",
            "",
            safe_cell(make_printable(scan.errors[ip])),
            "",
            "",
        ])
    return output.getvalue()


def safe_cell(text: str) -> str:
    """text with a ' in front if a spreadsheet would read it as a formula (it starts with = + - @, a tab or \r),
    so "=HYPERLINK(...)" in device text shows as text instead of running. The ' is shown in the cell."""
    if text.startswith(FORMULA_START):  # startswith takes a tuple: True if text starts with any of them
        return "'" + text
    return text


def reached_hosts(scan: Scan) -> list[str]:
    """The IPs the scan has data for (every host it tried, minus those it couldn't connect to), by address."""
    reached = []
    for ip in scan.get_host_ips():
        if ip not in scan.errors:
            reached.append(ip)
    reached.sort(key=ipaddress.ip_address)  # by address: "192.0.2.9" before "192.0.2.11"
    return reached


def host_findings(scan: Scan, ip: str) -> list[Finding]:
    """ip's findings in the scan, worst first (HIGH, MEDIUM, LOW, INFO), in scan order within a severity."""
    found = []
    for severity in reversed(Severity):  # the enum lists INFO first, so reversed gives HIGH first
        for finding in scan.findings:
            if finding.host_ip == ip and finding.severity is severity:
                found.append(finding)
    return found


def host_name(ip: str, hostnames: dict[str, str | None]) -> str:
    """The project's name for ip, or "-" when it is unknown (not read yet, or the host was removed)."""
    if ip in hostnames and hostnames[ip] is not None:
        return make_printable(hostnames[ip])
    return "-"


def make_printable(text: str) -> str:
    """Return text with every character that isn't printable shown as its escape code, like \n or \x1b.

    A copy of menu.py's make_printable on purpose (decided by me), so the report doesn't import the menu.
    A line break in device text could fake an extra line in the report, an escape character (\x1b) could
    send control codes to the terminal of whoever reads it with cat or type."""
    result = []
    for character in text:
        if character.isprintable():
            result.append(character)
        else:
            # repr("\n") is the 4 characters '\n' with the quotes, [1:-1] cuts the quotes off.
            result.append(repr(character)[1:-1])
    return "".join(result)
