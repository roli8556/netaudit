"""Known vulnerabilities: Cisco's public security advisories (CSAF files), read and compared locally.

Nothing about the network is ever sent anywhere: the files are the same public download for everyone.
They are kept in a shared folder, not in a project: the data is public and the same for every project."""

import http.client
import json
import re
import urllib.request
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path

SHARED_FOLDER = Path.home() / ".netaudit"
ADVISORIES_FOLDER = SHARED_FOLDER / "advisories"

# Cisco's public CSAF folder: the only place netaudit downloads from. Fixed here, never from a project or the user.
CSAF_URL = "https://www.cisco.com/.well-known/csaf/"
DOWNLOAD_TIMEOUT = 15  # seconds without an answer before giving up (also the wait at start when offline)
MAX_DOWNLOAD_SIZE = 20 * 1024 * 1024  # 20 MB: the largest advisory today is well under 1 MB

# One line of changes.csv: "2026/cisco-sa-iosxe-tls-dos-tvgldezl.json,2026-11-14T05:47:04Z".
# Group 1, the path: a year folder and one file name (lowercase letters, digits, . _ -, not starting with a dot),
# so it can never point outside our folder (no "..", no second "/", no "\").
# Group 2, the time: always this exact shape in UTC, so comparing two of them as text compares the times.
CHANGES_LINE = re.compile(r"(\d{4}/[a-z0-9][a-z0-9._-]*\.json),(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)")
MAX_BAD_LINES = 10  # more bad lines than this: the file isn't changes.csv (e.g. an error page), use none of it
MIN_CHANGES_LINES = 2000  # fewer advisories listed than this (2899 in 2026-12): cut off or not Cisco's, use none

# The advisory note that says when a device is affected: models, enabled features
VULNERABLE_PRODUCTS = "Vulnerable Products"
# In IOS and IOS XE notes the conditions end where this sentence starts (392 of 438 notes have it)
CONDITIONS_END = "For information about"
# A line with one of these (lowercase) introduces a list of affected models (133 IOS and IOS XE notes)
MODEL_LIST_STARTS = ("following cisco products", "following cisco devices")
MAX_LIST_LINES = 20  # lines of a model list kept: a few lists name hundreds of models, the advisory has them all

# Called after each downloaded file with (files done, files in total), e.g. (37, 2900)
DownloadProgress = Callable[[int, int], None]


@dataclass
class Advisory:
    """One Cisco security advisory: what netaudit needs from its CSAF file.

    A dataclass so it can be saved in the index and loaded back: asdict(advisory) and Advisory(**data)."""

    id: str  # e.g. "cisco-sa-iosxe-tls-dos-TVgLDEZL"
    title: str
    url: str  # the advisory's own page
    cves: list[str]  # one advisory can cover several vulnerabilities
    cvss: float | None  # the highest CVSS 3 base score in the advisory, None if it has none
    severity: str | None  # Cisco's word for that score, e.g. "HIGH"
    affected: dict[str, list[str]]  # product family -> affected versions, e.g. {"IOS": ["15.2(7)E3", ...]}
    conditions: str | None  # when Cisco says a device is affected (models, features), see read_conditions


def read_advisory(path: Path) -> Advisory:
    """Read one CSAF advisory file.

    Raises OSError if the file can't be read, and ValueError naming the file if it isn't
    an advisory netaudit can read (not JSON, or a field missing or of the wrong type)."""
    text = path.read_text(encoding="utf-8")
    try:
        data = json.loads(text)
        document = data["document"]
        advisory_id = document["tracking"]["id"]
        title = document["title"]
        url = None
        for reference in document["references"]:
            if reference["category"] == "self":  # the link to the advisory's own page
                url = reference["url"]
        if not isinstance(advisory_id, str) or not isinstance(title, str) or not isinstance(url, str):
            raise ValueError("its id, title or own link is missing or not text")

        # Every product in the tree: product ID -> (product family, version), e.g.
        # "CSAFPID-225856" -> ("Cisco IOS XE Software", "16.9.1")
        # The tree is nested (vendor -> family -> version -> service pack), so keep a list of
        # (branch, the family it is in) still to look at, and work through it until it is empty.
        products: dict[str, tuple[str, str]] = {}
        to_visit = [(branch, "") for branch in data["product_tree"]["branches"]]
        while to_visit:
            branch, family = to_visit.pop()  # take one off the end of the list
            if branch["category"] == "product_family":
                family = branch["name"]  # e.g. "Cisco IOS XE Software", or "IOS"
            if "product" in branch:
                version = branch["product"]["name"]
                if not isinstance(version, str):
                    raise ValueError(f"a product's version is not text: {version!r}")
                products[branch["product"]["product_id"]] = (family, version)
            for child in branch.get("branches", []):
                to_visit.append((child, family))  # look at it later, inside this family

        cves = []
        cvss = None
        severity = None
        affected: dict[str, list[str]] = {}
        for vulnerability in data["vulnerabilities"]:
            if "cve" in vulnerability:
                cves.append(vulnerability["cve"])
            for score in vulnerability.get("scores", []):
                cvss_v3 = score.get("cvss_v3")
                if cvss_v3 is not None and (cvss is None or cvss_v3["baseScore"] > cvss):
                    cvss = float(cvss_v3["baseScore"])  # keep the highest: an advisory is as bad as its worst part
                    severity = cvss_v3["baseSeverity"]
            for product_id in vulnerability["product_status"].get("known_affected", []):
                family, version = products[product_id]  # KeyError if the tree doesn't have it: damaged file
                versions = affected.setdefault(family, [])
                if version not in versions:  # several vulnerabilities can list the same version
                    versions.append(version)

        conditions = read_conditions(document)
    except (KeyError, TypeError, ValueError) as error:  # json.loads raises a ValueError for text that isn't JSON
        raise ValueError(f"{path} is not a CSAF advisory netaudit can read: {error}") from error
    return Advisory(
        id=advisory_id,
        title=title,
        url=url,
        cves=cves,
        cvss=cvss,
        severity=severity,
        affected=affected,
        conditions=conditions,
    )


def read_conditions(document: dict) -> str | None:
    """The conditions part of the advisory's "Vulnerable Products" note, as lines of text.

    The note is cut where CONDITIONS_END starts (what follows is about software releases), or kept whole if it
    doesn't have that sentence. Empty lines are left out. If a line introduces a model list (MODEL_LIST_STARTS),
    everything up to it is kept and at most MAX_LIST_LINES of the list; without a list, at most MAX_LIST_LINES
    in all. A cut is marked "(more in the advisory)". None if the advisory has no such note, or it is empty.
    Raises KeyError or TypeError if the note has no text, or its text isn't a string (read_advisory reports it)."""
    text = None
    for note in document.get("notes", []):
        if note.get("title") == VULNERABLE_PRODUCTS:
            text = note["text"]
    if text is None:
        return None
    if not isinstance(text, str):
        raise TypeError(f"the {VULNERABLE_PRODUCTS} note is not text: {text!r}")

    end = text.find(CONDITIONS_END)  # -1 if it isn't there
    if end >= 0:
        text = text[:end]  # everything before the sentence

    lines = []
    for line in text.splitlines():  # splits on \r\n and \n alike
        line = line.strip()
        if line != "":
            lines.append(line)
    if len(lines) == 0:
        return None

    list_start = None  # the number of the line that introduces the model list
    for number, line in enumerate(lines):
        for phrase in MODEL_LIST_STARTS:
            if list_start is None and phrase in line.lower():
                list_start = number
    if list_start is None:
        keep = MAX_LIST_LINES  # no model list: the same maximum, so a long note can't flood the finding
    else:
        keep = list_start + 1 + MAX_LIST_LINES  # everything up to and including that line, then the list
    if len(lines) > keep:
        lines = lines[:keep]
        lines.append("(more in the advisory)")
    return "\n".join(lines)


def build_index(folder: Path) -> list[Path]:
    """Read every advisory file under folder/"csaf" and save them all in folder/"index.json".

    A file that isn't an advisory netaudit can read is skipped. Returns the skipped files,
    so the menu can say how many there were. Raises OSError if index.json can't be written."""
    advisories = []
    skipped = []
    # rglob finds every .json file in csaf/ and in every folder inside it (2025/, 2026/, ...)
    for path in sorted((folder / "csaf").rglob("*.json")):
        try:
            advisory = read_advisory(path)
        except ValueError:  # damaged, or not an advisory: skip just this file
            skipped.append(path)
            continue
        if len(advisory.affected) > 0:  # without affected versions there is nothing to match a device against
            advisories.append(asdict(advisory))
    index = {"built": datetime.now().isoformat(), "advisories": advisories}
    # Write to a temporary file first, then replace: a crash never leaves half an index.json (as in save_hosts)
    temp_path = folder / "index.json.tmp"
    temp_path.write_text(json.dumps(index, indent=2), encoding="utf-8")
    temp_path.replace(folder / "index.json")
    return skipped


def load_index(folder: Path) -> list[Advisory] | None:
    """Read folder/"index.json" (written by build_index) back into Advisory objects.

    Returns None if there is no index yet (advisory data never updated), and [] for an index without
    advisories. Raises OSError if it can't be read, and ValueError naming it if it is damaged: not JSON,
    no "advisories", or an advisory with a missing or extra field. Wrong types are not checked."""
    path = folder / "index.json"
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8")
    try:
        data = json.loads(text)  # ValueError if it isn't JSON
        advisories = []
        for item in data["advisories"]:  # KeyError if "advisories" is missing
            # ** turns the dict into keyword arguments: the reverse of asdict() in build_index.
            # TypeError if a field is missing or one too many.
            advisories.append(Advisory(**item))
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError(f"{path} is damaged: {error}") from error
    return advisories


def download_csaf(path: str) -> bytes:
    """Download one file from Cisco's CSAF folder, e.g. "changes.csv" or "2026/cisco-sa-....json".

    path must already be checked (read_changes does that): it is added to CSAF_URL as it is.
    Raises OSError for every failure: no network, an HTTP error (403, 404), a timeout, a redirect away
    from CSAF_URL, a file larger than MAX_DOWNLOAD_SIZE, or a download cut off halfway."""
    url = CSAF_URL + path
    try:
        with urllib.request.urlopen(url, timeout=DOWNLOAD_TIMEOUT) as response:
            # urlopen follows redirects by itself: only accept a file that really came from CSAF_URL
            if not response.url.startswith(CSAF_URL):
                raise OSError(f"{url} was redirected to {response.url}")
            data = response.read(MAX_DOWNLOAD_SIZE + 1)  # one byte more than allowed, to notice a larger file
            if len(data) > MAX_DOWNLOAD_SIZE:
                raise OSError(f"{url} is larger than {MAX_DOWNLOAD_SIZE} bytes")
            # With a Content-Length, a cut-off read returns the bytes it got without an error,
            # but response.length still counts the bytes that never came
            if response.length:
                raise OSError(f"{url} was cut off: {response.length} bytes missing")
    except http.client.IncompleteRead as error:  # a cut-off chunked download (what Cisco sends): not an OSError
        raise OSError(f"{url} was cut off") from error
    return data


def read_changes(text: str) -> tuple[dict[str, str], list[str]]:
    """Read the text of changes.csv: which advisory file last changed when.

    Returns (changes, bad_lines): changes maps each path to its time, e.g.
    {"2026/cisco-sa-iosxe-tls-dos-tvgldezl.json": "2026-11-14T05:47:04Z"}, and bad_lines lists the lines
    that don't match CHANGES_LINE or repeat a path. A bad line is left out, so its path is never used.
    Raises ValueError if there are more than MAX_BAD_LINES bad lines: then it isn't changes.csv."""
    changes = {}
    bad_lines = []
    for line in text.splitlines():  # handles both \n and \r\n, and a last line without a line break
        if line == "":
            continue
        match = CHANGES_LINE.fullmatch(line)  # the whole line must match, not just a part of it
        if match is None or match.group(1) in changes:
            bad_lines.append(line)
            continue
        changes[match.group(1)] = match.group(2)
    if len(bad_lines) > MAX_BAD_LINES:
        raise ValueError(
            f"changes.csv has {len(bad_lines)} lines that aren't 'year/name.json,time', first: {bad_lines[0]!r}"
        )
    return changes, bad_lines


def changed_csaf_files(new: dict[str, str], old: dict[str, str], folder: Path) -> list[str]:
    """The advisory files to download: every path in new (the changes.csv just downloaded) that is
    new since old (our saved copy), has another time than in old, or is missing from folder/"csaf".

    A path only in old is left alone: its local file stays. Returns the paths sorted, so the result
    and the download order are always the same. Reads nothing but the file list of folder/"csaf"."""
    changed = []
    for path in new:  # a for loop over a dict goes through its keys
        if path not in old:  # a new advisory
            changed.append(path)
        elif new[path] != old[path]:  # revised (or, rarely, set back) since our copy
            changed.append(path)
        elif not (folder / "csaf" / path).is_file():  # our copy is gone
            changed.append(path)
    return sorted(changed)


@dataclass
class AdvisoryChanges:
    """One advisory update: what check_advisories found, then what update_advisories did with it.

    update_advisories saves changes_data as our copy, so the list the user said yes to is the one used."""

    changes_data: bytes = field(repr=False)  # Cisco's changes.csv, exact bytes (~300 kB: kept out of repr)
    paths: list[str]  # advisory files to download: new, revised or missing locally (from changed_csaf_files)
    bad_lines: list[str]  # lines of Cisco's changes.csv that were left out (see read_changes)
    skipped: list[Path] | None = None  # files build_index couldn't read; None = update_advisories hasn't run


def check_advisories(folder: Path) -> AdvisoryChanges:
    """Download Cisco's changes.csv and compare it with our saved copy and the files in folder. Writes nothing.

    One request to Cisco (changes.csv), the same for everyone. A damaged saved copy counts as none, so then
    every advisory is to be downloaded once more, rather than be stuck for good.
    Raises OSError if the download fails, and ValueError if Cisco's changes.csv isn't usable: not ASCII,
    more than MAX_BAD_LINES bad lines, or fewer than MIN_CHANGES_LINES."""
    changes_data = download_csaf("changes.csv")
    text = changes_data.decode("ascii")  # UnicodeDecodeError, a ValueError, if it isn't plain ASCII
    new, bad_lines = read_changes(text)
    if len(new) < MIN_CHANGES_LINES:
        raise ValueError(f"changes.csv lists only {len(new)} advisories, at least {MIN_CHANGES_LINES} expected")

    saved_path = folder / "changes.csv"
    old = {}  # first run: no saved copy yet, so everything is new
    if saved_path.is_file():
        try:
            old, _ = read_changes(saved_path.read_text(encoding="ascii"))  # _ : its bad lines aren't needed
        except ValueError:  # our copy is damaged: download everything once, rather than be stuck for good
            old = {}

    paths = changed_csaf_files(new, old, folder)
    return AdvisoryChanges(changes_data=changes_data, paths=paths, bad_lines=bad_lines)


def update_advisories(folder: Path, changes: AdvisoryChanges, progress: DownloadProgress | None = None) -> None:
    """Download changes.paths, save changes.changes_data as our copy, rebuild index.json and set changes.skipped.

    changes comes from check_advisories(folder), on the same folder. changes.csv isn't downloaded again.
    folder gets csaf/<year>/<file>.json (the advisories), changes.csv (our copy of Cisco's, to see what
    changed next time) and index.json. Outdated files are deleted and our copy is saved BEFORE downloading:
    from then on, a file on disk is up to date and a missing one still has to be downloaded. So a run that
    stops halfway (an error, Ctrl+C, even a power cut) continues next time, through the missing-file check
    in changed_csaf_files. index.json is only rebuilt after every download worked, so until then the
    previous complete index stays in use. With no paths, it only saves our copy and rebuilds the index.
    progress, if given, is called after each downloaded file with (done, total): the caller decides
    what to show. advisories.py never prints.
    Raises OSError if a download or a write fails (the run stops there)."""
    folder.mkdir(parents=True, exist_ok=True)
    # path was checked by read_changes: folder / "csaf" / path always stays inside folder/"csaf"
    for path in changes.paths:  # a revised advisory: delete our outdated version, so missing = still to download
        (folder / "csaf" / path).unlink(missing_ok=True)

    # Save Cisco's changes.csv as our copy now, before downloading (through a .tmp, as below)
    saved_path = folder / "changes.csv"
    temp_saved = folder / "changes.csv.tmp"
    temp_saved.write_bytes(changes.changes_data)
    temp_saved.replace(saved_path)

    done = 0  # files downloaded so far
    for path in changes.paths:
        data = download_csaf(path)
        file = folder / "csaf" / path
        file.parent.mkdir(parents=True, exist_ok=True)  # the year folder, e.g. csaf/2026
        temp_file = file.with_name(file.name + ".tmp")
        temp_file.write_bytes(data)
        temp_file.replace(file)
        done += 1
        if progress is not None:  # None = nobody to tell
            progress(done, len(changes.paths))

    changes.skipped = build_index(folder)  # only reached when every download worked
