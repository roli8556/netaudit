"""Tests for netaudit/advisories.py, with real Cisco advisories saved in tests/samples/csaf/ (see its README)."""

import http.client
import json
import shutil
import urllib.error
import urllib.request
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

import pytest

import netaudit.advisories
from netaudit.advisories import (
    CSAF_URL,
    DOWNLOAD_TIMEOUT,
    MAX_BAD_LINES,
    MAX_DOWNLOAD_SIZE,
    MAX_LIST_LINES,
    Advisory,
    AdvisoryChanges,
    build_index,
    changed_csaf_files,
    check_advisories,
    download_csaf,
    load_index,
    read_advisory,
    read_changes,
    read_conditions,
    update_advisories,
)

CSAF_SAMPLES = Path(__file__).parent / "samples" / "csaf"


def test_read_an_ios_xe_advisory() -> None:
    """Everything netaudit needs is read from the IOS XE sample, as published."""
    advisory = read_advisory(CSAF_SAMPLES / "cisco-sa-iosxe-tls-dos-tvgldezl.json")
    assert advisory.id == "cisco-sa-iosxe-tls-dos-TVgLDEZL"
    assert advisory.title == "Cisco IOS XE Software TLS Memory Exhaustion Denial of Service Vulnerability"
    assert advisory.url.endswith("/CiscoSecurityAdvisory/cisco-sa-iosxe-tls-dos-TVgLDEZL")
    assert advisory.cves == ["CVE-2026-20004"]
    assert advisory.cvss == 7.4
    assert advisory.severity == "HIGH"
    assert list(advisory.affected) == ["Cisco IOS XE Software"]
    versions = advisory.affected["Cisco IOS XE Software"]
    assert len(versions) == 180
    assert "16.9.1" in versions and "17.3.8a" in versions
    assert "17.18.2" not in versions  # the lab switch isn't affected
    # Its note has no "For information about" sentence: the whole note, without its empty lines
    assert advisory.conditions is not None
    assert advisory.conditions.startswith("This vulnerability affects Cisco devices that are running")
    assert "\nLocal EAP\nRadSec\n" in advisory.conditions
    assert advisory.conditions.endswith("The features in the preceding list are not enabled by default.")


def test_read_a_classic_ios_advisory_with_two_families() -> None:
    """Classic IOS is the family "IOS": its versions are kept apart from IOS XE's."""
    advisory = read_advisory(CSAF_SAMPLES / "cisco-sa-ios-http-dos-sbv8xrpl-trimmed.json")
    assert advisory.affected == {
        "IOS": ["12.2(33)CY", "12.2(33)CY1", "12.2(33)CY2"],
        "Cisco IOS XE Software": ["3.5.0E", "3.5.1E", "3.5.2E"],
    }
    assert advisory.cvss == 7.7
    # Its note is cut where "For information about which Cisco software releases..." starts
    assert advisory.conditions == (
        "This vulnerability affects Cisco devices if they are running a vulnerable release of Cisco IOS Software "
        "or IOS XE Software Release 3E and they have the HTTP Server feature enabled with an active WEB_EXEC module."
    )


def note(text: object, title: str = "Vulnerable Products") -> dict:
    """A CSAF document part with one note, as read_conditions gets it."""
    return {"notes": [{"title": "Summary", "text": "Not this one."}, {"title": title, "text": text}]}


def numbered(start: int, count: int) -> list[str]:
    """count made-up model lines, e.g. "Model 1", "Model 2"."""
    lines = []
    for number in range(start, start + count):
        lines.append(f"Model {number}")
    return lines


@pytest.mark.parametrize("document", [{}, {"notes": []}, note("Cisco IOS", title="Workarounds"), note(" \r\n\r\n ")])
def test_read_conditions_without_a_note_is_none(document: dict) -> None:
    """No notes, no "Vulnerable Products" note, or one with only empty lines: None."""
    assert read_conditions(document) is None


def test_read_conditions_cuts_at_for_information_about() -> None:
    """What follows "For information about" is about software releases, not conditions."""
    text = "Affected if SNMP is enabled.\r\n\r\nFor information about which releases...\r\nshow running-config"
    assert read_conditions(note(text)) == "Affected if SNMP is enabled."


def test_read_conditions_leaves_out_empty_lines_and_spaces() -> None:
    """Windows line breaks, empty lines and spaces at the ends of lines are gone."""
    text = "Affected models:\r\n\r\n\r\n  Catalyst 9200 Series Switches  \r\nIE3500 Rugged Series Switches\r\n"
    assert read_conditions(note(text)).splitlines() == [
        "Affected models:",
        "Catalyst 9200 Series Switches",
        "IE3500 Rugged Series Switches",
    ]


@pytest.mark.parametrize("phrase", ["the following Cisco products:", "THE FOLLOWING CISCO DEVICES when running:"])
def test_read_conditions_keeps_the_text_before_a_model_list_and_cuts_the_list(phrase: str) -> None:
    """Everything up to the line that introduces the list is kept, then MAX_LIST_LINES of the list."""
    before = ["Affected if IOx and the HTTP Server are enabled.", "Also affected: " + phrase]
    text = "\r\n".join(before + numbered(1, MAX_LIST_LINES + 5))
    assert read_conditions(note(text)).splitlines() == (
        before + numbered(1, MAX_LIST_LINES) + ["(more in the advisory)"]
    )


def test_read_conditions_keeps_a_model_list_of_exactly_the_maximum() -> None:
    """A list of exactly MAX_LIST_LINES models is kept whole, without "(more in the advisory)"."""
    text = "\n".join(["Affects the following Cisco products:"] + numbered(1, MAX_LIST_LINES))
    assert read_conditions(note(text)).splitlines() == ["Affects the following Cisco products:"] + numbered(
        1, MAX_LIST_LINES
    )


def test_read_conditions_without_a_model_list_keeps_at_most_the_maximum() -> None:
    """A long note without a model list is cut at MAX_LIST_LINES lines as well."""
    text = "\n".join(numbered(1, MAX_LIST_LINES + 1))
    assert read_conditions(note(text)).splitlines() == numbered(1, MAX_LIST_LINES) + ["(more in the advisory)"]


def test_read_conditions_of_a_note_whose_text_isnt_text_raises_type_error() -> None:
    """read_advisory turns this into its ValueError naming the file."""
    with pytest.raises(TypeError):
        read_conditions(note(5))


def test_an_advisory_can_be_saved_and_loaded_back() -> None:
    """The reason Advisory is a dataclass: asdict and Advisory(**data) give the same advisory back."""
    advisory = read_advisory(CSAF_SAMPLES / "cisco-sa-ios-http-dos-sbv8xrpl-trimmed.json")
    assert Advisory(**asdict(advisory)) == advisory


@pytest.mark.parametrize(
    "text",
    [
        "{}",  # JSON, but no document
        '{"document": {"tracking": {"id": "x"}, "title": "t", "references": []}}',  # no own link, no product tree
        "[1, 2, 3]",  # JSON, but not an object
        "not json at all",
    ],
)
def test_a_file_that_isnt_an_advisory_raises_value_error_naming_it(tmp_path: Path, text: str) -> None:
    """Anything netaudit can't read is a ValueError with the file's name, so the caller can skip that file."""
    path = tmp_path / "broken.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match="broken.json is not a CSAF advisory netaudit can read"):
        read_advisory(path)


def test_an_affected_product_missing_from_the_tree_raises_value_error(tmp_path: Path) -> None:
    """A known_affected ID the tree doesn't have means the file is damaged."""
    text = (CSAF_SAMPLES / "cisco-sa-ios-http-dos-sbv8xrpl-trimmed.json").read_text(encoding="utf-8")
    path = tmp_path / "damaged.json"
    path.write_text(text.replace('"product_id": "CSAFPID-204827"', '"product_id": "CSAFPID-0"'), encoding="utf-8")
    with pytest.raises(ValueError, match="damaged.json"):
        read_advisory(path)


def test_a_missing_file_raises_os_error(tmp_path: Path) -> None:
    """A file that can't be read at all isn't a damaged advisory: it is an OSError."""
    with pytest.raises(OSError):
        read_advisory(tmp_path / "missing.json")


def advisory_folder(tmp_path: Path) -> Path:
    """A shared advisories folder like the real one, with the two samples in csaf/2026/."""
    year_folder = tmp_path / "csaf" / "2026"
    year_folder.mkdir(parents=True)
    for sample in CSAF_SAMPLES.glob("*.json"):
        shutil.copy(sample, year_folder / sample.name)
    return tmp_path


def test_build_index_saves_every_advisory(tmp_path: Path) -> None:
    """index.json holds both samples, as saved Advisory objects, and when it was built."""
    folder = advisory_folder(tmp_path)
    assert build_index(folder) == []
    index = json.loads((folder / "index.json").read_text(encoding="utf-8"))
    ids = []
    for data in index["advisories"]:
        ids.append(Advisory(**data).id)  # each one loads back as an Advisory
    assert sorted(ids) == ["cisco-sa-ios-http-dos-sbv8XRpL", "cisco-sa-iosxe-tls-dos-TVgLDEZL"]
    datetime.fromisoformat(index["built"])  # raises if "built" isn't a date and time


def test_build_index_skips_a_damaged_file_and_keeps_the_rest(tmp_path: Path) -> None:
    """One broken file is returned as skipped, and the good ones are still in the index."""
    folder = advisory_folder(tmp_path)
    broken = folder / "csaf" / "2025" / "broken.json"
    broken.parent.mkdir()
    broken.write_text("not json", encoding="utf-8")
    assert build_index(folder) == [broken]
    index = json.loads((folder / "index.json").read_text(encoding="utf-8"))
    assert len(index["advisories"]) == 2


def test_build_index_leaves_out_advisories_without_affected_versions(tmp_path: Path) -> None:
    """An advisory that names no affected versions can't match a device, so it isn't in the index."""
    folder = advisory_folder(tmp_path)
    sample = folder / "csaf" / "2026" / "cisco-sa-iosxe-tls-dos-tvgldezl.json"
    data = json.loads(sample.read_text(encoding="utf-8"))
    data["vulnerabilities"][0]["product_status"]["known_affected"] = []
    sample.write_text(json.dumps(data), encoding="utf-8")
    build_index(folder)
    index = json.loads((folder / "index.json").read_text(encoding="utf-8"))
    assert len(index["advisories"]) == 1


def test_build_index_with_no_advisories(tmp_path: Path) -> None:
    """No csaf folder yet: an index with no advisories, not an error."""
    assert build_index(tmp_path) == []
    index = json.loads((tmp_path / "index.json").read_text(encoding="utf-8"))
    assert index["advisories"] == []


def test_load_index_without_an_index_is_none(tmp_path: Path) -> None:
    """Advisory data never updated: None, not an empty list."""
    assert load_index(tmp_path) is None


def test_load_index_gives_back_what_build_index_saved(tmp_path: Path) -> None:
    """build_index then load_index: the same Advisory objects as read_advisory gives for the samples."""
    folder = advisory_folder(tmp_path)
    build_index(folder)
    expected = []
    for path in sorted((folder / "csaf").rglob("*.json")):  # the order build_index uses
        expected.append(read_advisory(path))
    assert load_index(folder) == expected


def test_load_index_of_an_index_without_advisories(tmp_path: Path) -> None:
    """An index with nothing in it: [], not None."""
    build_index(tmp_path)
    assert load_index(tmp_path) == []


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        '{"built": "2026-12-02T15:30:00"}',  # no "advisories"
        '{"advisories": [{"id": "cisco-sa-x"}]}',  # fields missing
        '{"advisories": [{"id": "x", "title": "t", "url": "u", "cves": [], "cvss": null, "severity": null, '
        '"affected": {}, "conditions": null, "extra": 1}]}',  # one field too many
    ],
)
def test_load_index_of_a_damaged_index_raises_value_error_naming_it(tmp_path: Path, text: str) -> None:
    """Every kind of damage is one ValueError that names the file."""
    (tmp_path / "index.json").write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match="index.json is damaged"):
        load_index(tmp_path)


class FakeResponse:
    """Stands in for what urlopen returns: a context manager with url, length and read(amount)."""

    def __init__(self, data: bytes, url: str = CSAF_URL + "changes.csv", length: int | None = None) -> None:
        self.data = data
        self.url = url  # where the file really came from, after any redirects
        self.length = length  # bytes the server promised but didn't send (None = it didn't say)

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def read(self, amount: int) -> bytes:
        return self.data[:amount]


def use_fake_urlopen(monkeypatch: pytest.MonkeyPatch, answer: FakeResponse | Exception) -> list[tuple[str, int]]:
    """Replace urlopen for one test: it returns answer, or raises it if it is an error.

    Returns a list that gets (url, timeout) for every call, so a test can check what was asked for."""
    calls = []

    def fake_urlopen(url: str, timeout: int) -> FakeResponse:
        calls.append((url, timeout))
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    return calls


def test_download_csaf_returns_the_bytes_from_the_csaf_folder(monkeypatch: pytest.MonkeyPatch) -> None:
    """The path is added to CSAF_URL, with the timeout, and the file's bytes come back."""
    calls = use_fake_urlopen(monkeypatch, FakeResponse(b"2026/a.json,2026-11-14T05:47:04Z"))
    assert download_csaf("changes.csv") == b"2026/a.json,2026-11-14T05:47:04Z"
    assert calls == [(CSAF_URL + "changes.csv", DOWNLOAD_TIMEOUT)]


def test_download_csaf_refuses_a_redirect_away_from_the_csaf_folder(monkeypatch: pytest.MonkeyPatch) -> None:
    """A redirect to plain http (or anywhere else) is an OSError naming where it went."""
    use_fake_urlopen(monkeypatch, FakeResponse(b"data", url="http://www.cisco.com/.well-known/csaf/changes.csv"))
    with pytest.raises(OSError, match="redirected to http://"):
        download_csaf("changes.csv")


def test_download_csaf_accepts_exactly_the_maximum_size(monkeypatch: pytest.MonkeyPatch) -> None:
    """MAX_DOWNLOAD_SIZE bytes is still allowed."""
    use_fake_urlopen(monkeypatch, FakeResponse(b"x" * MAX_DOWNLOAD_SIZE))
    assert len(download_csaf("changes.csv")) == MAX_DOWNLOAD_SIZE


def test_download_csaf_refuses_one_byte_more_than_the_maximum(monkeypatch: pytest.MonkeyPatch) -> None:
    """A file larger than MAX_DOWNLOAD_SIZE is an OSError, even though only MAX + 1 bytes were read."""
    use_fake_urlopen(monkeypatch, FakeResponse(b"x" * (MAX_DOWNLOAD_SIZE + 1)))
    with pytest.raises(OSError, match="larger than"):
        download_csaf("changes.csv")


def test_download_csaf_notices_a_cut_off_file_with_a_content_length(monkeypatch: pytest.MonkeyPatch) -> None:
    """The server promised 100 bytes and sent 10: read() gives no error, so length (90 left) must be checked."""
    use_fake_urlopen(monkeypatch, FakeResponse(b"0123456789", length=90))
    with pytest.raises(OSError, match="cut off: 90 bytes missing"):
        download_csaf("changes.csv")


def test_download_csaf_turns_a_cut_off_chunked_file_into_os_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """IncompleteRead isn't an OSError, so download converts it: callers only catch OSError."""
    use_fake_urlopen(monkeypatch, http.client.IncompleteRead(b"0123"))
    with pytest.raises(OSError, match="was cut off"):
        download_csaf("changes.csv")


def test_download_csaf_lets_an_http_error_through_as_os_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """A 403 (as Cisco answers some User-Agents) is an HTTPError, which already is an OSError."""
    error = urllib.error.HTTPError(CSAF_URL + "changes.csv", 403, "Forbidden", None, None)  # type: ignore[arg-type]
    use_fake_urlopen(monkeypatch, error)
    with pytest.raises(OSError, match="403"):
        download_csaf("changes.csv")


GOOD_LINE = "2026/cisco-sa-iosxe-tls-dos-tvgldezl.json,2026-11-14T05:47:04Z"


def test_read_changes_reads_every_line_of_the_sample() -> None:
    """All 8 real lines are good, including names with . and _ and without the usual cisco-sa- start."""
    changes, bad_lines = read_changes((CSAF_SAMPLES / "changes.csv").read_text(encoding="utf-8"))
    assert len(changes) == 8
    assert bad_lines == []
    assert changes["2026/cisco-sa-iosxe-tls-dos-tvgldezl.json"] == "2026-11-14T05:47:04Z"
    assert "2026/cisco-sa-ftd-tls1.3-dos-dlxwfwgf.json" in changes
    assert "2018/cisco-20180718-nexus-9000-dos.json" in changes


def test_read_changes_accepts_windows_line_breaks() -> None:
    """Git on Windows can turn line breaks into Windows ones (CR LF) on checkout: the result must be the same."""
    text = (CSAF_SAMPLES / "changes.csv").read_text(encoding="utf-8")
    assert read_changes(text.replace("\n", "\r\n")) == read_changes(text)


def test_read_changes_of_empty_text() -> None:
    """No lines: nothing changed and nothing bad (the minimum line count is checked by the caller)."""
    assert read_changes("") == ({}, [])


@pytest.mark.parametrize(
    "line",
    [
        "../evil.json,2026-11-14T05:47:04Z",  # leaves the folder
        "2026/../../evil.json,2026-11-14T05:47:04Z",  # leaves the folder through a second /
        "2026/sub/x.json,2026-11-14T05:47:04Z",  # a second folder level
        "2026\\x.json,2026-11-14T05:47:04Z",  # a Windows folder separator (\\ is one backslash)
        "2026/.hidden.json,2026-11-14T05:47:04Z",  # a name starting with a dot
        "2026/Cisco-SA-X.json,2026-11-14T05:47:04Z",  # uppercase
        "2026/x.txt,2026-11-14T05:47:04Z",  # not .json
        "2026/x.json",  # no time
        "2026/x.json,2026-11-14T05:4",  # cut off
        "2026/x.json,2026-11-14T05:47:04",  # no Z (not UTC)
        "2026/x.json,14 Nov 2026",  # another time format
        "2026/x.json,2026-11-14T05:47:04Z,extra",  # an extra field
        '"2026/x.json","2026-11-14T05:47:04Z"',  # quoted
        "<HTML><HEAD>",  # an error page
    ],
)
def test_read_changes_leaves_out_a_bad_line(line: str) -> None:
    """A bad line is returned in bad_lines and its path is never in changes; the good line is kept."""
    changes, bad_lines = read_changes(GOOD_LINE + "\n" + line)
    assert list(changes) == ["2026/cisco-sa-iosxe-tls-dos-tvgldezl.json"]
    assert bad_lines == [line]


def test_read_changes_keeps_the_first_of_a_repeated_path() -> None:
    """A path listed twice: the first time is used, the second line is bad."""
    second = "2026/cisco-sa-iosxe-tls-dos-tvgldezl.json,2026-12-01T00:00:00Z"
    changes, bad_lines = read_changes(GOOD_LINE + "\n" + second)
    assert changes == {"2026/cisco-sa-iosxe-tls-dos-tvgldezl.json": "2026-11-14T05:47:04Z"}
    assert bad_lines == [second]


def test_read_changes_accepts_exactly_the_maximum_of_bad_lines() -> None:
    """MAX_BAD_LINES bad lines are still skipped and reported."""
    lines = [GOOD_LINE] + ["bad"] * MAX_BAD_LINES
    changes, bad_lines = read_changes("\n".join(lines))
    assert len(changes) == 1
    assert len(bad_lines) == MAX_BAD_LINES


def test_read_changes_refuses_one_bad_line_more_than_the_maximum() -> None:
    """One more and the whole file is refused, naming the first bad line."""
    lines = [GOOD_LINE] + ["bad"] * (MAX_BAD_LINES + 1)
    with pytest.raises(ValueError, match="11 lines .* first: 'bad'"):
        read_changes("\n".join(lines))


def test_read_changes_refuses_an_html_error_page() -> None:
    """What Cisco's CDN sent for a blocked User-Agent: far more than MAX_BAD_LINES bad lines."""
    page = "<HTML><HEAD>\n<TITLE>Access Denied</TITLE>\n</HEAD><BODY>\n" + "<P>line</P>\n" * 10 + "</BODY>\n</HTML>"
    with pytest.raises(ValueError, match="first: '<HTML><HEAD>'"):
        read_changes(page)


def csaf_folder_with(tmp_path: Path, paths: list[str]) -> Path:
    """An advisories folder whose csaf/ holds an (empty) file for each path, as if downloaded before."""
    for path in paths:
        file = tmp_path / "csaf" / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text("{}", encoding="utf-8")
    return tmp_path


def test_changed_csaf_files_on_the_first_run_is_everything(tmp_path: Path) -> None:
    """No saved changes.csv yet (old is empty): every file must be downloaded."""
    new = {"2026/b.json": "2026-11-14T05:00:00Z", "2025/a.json": "2026-11-14T05:00:00Z"}
    assert changed_csaf_files(new, {}, tmp_path) == ["2025/a.json", "2026/b.json"]  # sorted


def test_changed_csaf_files_with_nothing_changed_is_empty(tmp_path: Path) -> None:
    """Same paths, same times, all files there: nothing to download."""
    new = {"2026/a.json": "2026-11-14T05:00:00Z"}
    folder = csaf_folder_with(tmp_path, ["2026/a.json"])
    assert changed_csaf_files(new, dict(new), folder) == []


def test_changed_csaf_files_finds_a_new_advisory(tmp_path: Path) -> None:
    """A path that old doesn't have."""
    old = {"2026/a.json": "2026-11-14T05:00:00Z"}
    new = {"2026/a.json": "2026-11-14T05:00:00Z", "2026/b.json": "2026-12-02T12:00:00Z"}
    folder = csaf_folder_with(tmp_path, ["2026/a.json"])
    assert changed_csaf_files(new, old, folder) == ["2026/b.json"]


def test_changed_csaf_files_finds_a_revised_advisory(tmp_path: Path) -> None:
    """A later time than in old: Cisco revised it."""
    old = {"2026/a.json": "2026-11-14T05:00:00Z"}
    new = {"2026/a.json": "2026-12-02T12:00:00Z"}
    folder = csaf_folder_with(tmp_path, ["2026/a.json"])
    assert changed_csaf_files(new, old, folder) == ["2026/a.json"]


def test_changed_csaf_files_also_finds_an_earlier_time(tmp_path: Path) -> None:
    """Any other time counts, not only a later one: our copy isn't Cisco's current one."""
    old = {"2026/a.json": "2026-12-02T12:00:00Z"}
    new = {"2026/a.json": "2026-11-14T05:00:00Z"}
    folder = csaf_folder_with(tmp_path, ["2026/a.json"])
    assert changed_csaf_files(new, old, folder) == ["2026/a.json"]


def test_changed_csaf_files_finds_a_missing_local_file(tmp_path: Path) -> None:
    """Same time as in old, but the file was deleted from csaf/: download it again."""
    new = {"2026/a.json": "2026-11-14T05:00:00Z", "2026/b.json": "2026-11-14T05:00:00Z"}
    folder = csaf_folder_with(tmp_path, ["2026/a.json"])  # b.json is gone
    assert changed_csaf_files(new, dict(new), folder) == ["2026/b.json"]


def test_changed_csaf_files_leaves_a_path_only_in_old_alone(tmp_path: Path) -> None:
    """Gone from Cisco's list: not downloaded, no error, and its local file isn't touched."""
    old = {"2026/a.json": "2026-11-14T05:00:00Z", "2026/gone.json": "2026-11-14T05:00:00Z"}
    new = {"2026/a.json": "2026-11-14T05:00:00Z"}
    folder = csaf_folder_with(tmp_path, ["2026/a.json", "2026/gone.json"])
    assert changed_csaf_files(new, old, folder) == []
    assert (folder / "csaf" / "2026" / "gone.json").is_file()


IOS_XE_PATH = "2026/cisco-sa-iosxe-tls-dos-tvgldezl.json"
IOS_PATH = "2026/cisco-sa-ios-http-dos-sbv8xrpl.json"
TWO_CHANGES = IOS_XE_PATH + ",2026-11-14T05:47:04Z\n" + IOS_PATH + ",2026-11-14T05:09:53Z"


def fake_cisco(
    monkeypatch: pytest.MonkeyPatch,
    changes: str | bytes,
    fail_path: str | None = None,
    error: BaseException | None = None,
) -> list[str]:
    """Replace download_csaf for one test: it serves changes as changes.csv, plus the two sample advisories.

    A path it doesn't have raises OSError, as a 404 would, and fail_path raises error (e.g. KeyboardInterrupt
    for Ctrl+C). MIN_CHANGES_LINES is lowered to 2, so a short changes.csv is enough.
    Returns a list that gets every path asked for."""
    if isinstance(changes, str):
        changes = changes.encode("ascii")
    files = {
        "changes.csv": changes,
        IOS_XE_PATH: (CSAF_SAMPLES / "cisco-sa-iosxe-tls-dos-tvgldezl.json").read_bytes(),
        IOS_PATH: (CSAF_SAMPLES / "cisco-sa-ios-http-dos-sbv8xrpl-trimmed.json").read_bytes(),
    }
    asked = []

    def fake_download_csaf(path: str) -> bytes:
        asked.append(path)
        if path == fail_path and error is not None:
            raise error
        if path not in files:
            raise OSError(f"HTTP Error 404: Not Found ({path})")
        return files[path]

    monkeypatch.setattr(netaudit.advisories, "download_csaf", fake_download_csaf)
    monkeypatch.setattr(netaudit.advisories, "MIN_CHANGES_LINES", 2)
    return asked


def check_and_update(folder: Path) -> AdvisoryChanges:
    """Check, then download everything the check found: what the menu does when the user says yes."""
    changes = check_advisories(folder)
    update_advisories(folder, changes)
    return changes


def test_check_advisories_on_the_first_run_finds_everything_and_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only changes.csv is downloaded. Every advisory is to download, and the folder stays empty."""
    asked = fake_cisco(monkeypatch, TWO_CHANGES)
    changes = check_advisories(tmp_path)
    assert asked == ["changes.csv"]
    assert changes.paths == [IOS_PATH, IOS_XE_PATH]
    assert changes.changes_data == TWO_CHANGES.encode("ascii")
    assert changes.bad_lines == []
    assert changes.skipped is None  # not updated yet
    assert list(tmp_path.iterdir()) == []


def test_check_advisories_after_an_update_finds_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Nothing changed since the last update: nothing to download."""
    fake_cisco(monkeypatch, TWO_CHANGES)
    check_and_update(tmp_path)
    assert check_advisories(tmp_path).paths == []


def test_check_advisories_of_a_folder_that_doesnt_exist(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A new machine: ~/.netaudit/advisories doesn't exist yet. Everything is to download, nothing created."""
    fake_cisco(monkeypatch, TWO_CHANGES)
    folder = tmp_path / ".netaudit" / "advisories"
    assert check_advisories(folder).paths == [IOS_PATH, IOS_XE_PATH]
    assert not folder.exists()


def test_check_advisories_reports_bad_lines(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A bad line in Cisco's changes.csv is left out and returned, the rest is still to download."""
    fake_cisco(monkeypatch, TWO_CHANGES + "\n../evil.json,2026-11-14T05:47:04Z")
    changes = check_advisories(tmp_path)
    assert changes.paths == [IOS_PATH, IOS_XE_PATH]
    assert changes.bad_lines == ["../evil.json,2026-11-14T05:47:04Z"]


def test_check_advisories_refuses_too_few_advisories(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Fewer than MIN_CHANGES_LINES (2 here): ValueError, nothing written."""
    asked = fake_cisco(monkeypatch, IOS_XE_PATH + ",2026-11-14T05:47:04Z")
    with pytest.raises(ValueError, match="only 1 advisories, at least 2"):
        check_advisories(tmp_path)
    assert asked == ["changes.csv"]
    assert list(tmp_path.iterdir()) == []


def test_check_advisories_refuses_a_changes_csv_that_isnt_ascii(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Bytes that aren't ASCII: UnicodeDecodeError, which is a ValueError, and nothing written."""
    fake_cisco(monkeypatch, TWO_CHANGES.encode("ascii") + "\nå".encode("utf-8"))
    with pytest.raises(ValueError):
        check_advisories(tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_check_advisories_lets_a_failed_download_through(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No answer from Cisco (e.g. an isolated network): OSError, for the menu to show."""
    fake_cisco(monkeypatch, TWO_CHANGES, fail_path="changes.csv", error=OSError("timed out"))
    with pytest.raises(OSError, match="timed out"):
        check_advisories(tmp_path)


def test_update_advisories_first_run_downloads_everything(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """changes.csv first, then every advisory (sorted); files, our copy and index.json written, no .tmp left."""
    asked = fake_cisco(monkeypatch, TWO_CHANGES)
    changes = check_and_update(tmp_path)
    assert asked == ["changes.csv", IOS_PATH, IOS_XE_PATH]
    assert changes.skipped == []
    sample = (CSAF_SAMPLES / "cisco-sa-iosxe-tls-dos-tvgldezl.json").read_bytes()
    assert (tmp_path / "csaf" / IOS_XE_PATH).read_bytes() == sample
    assert (tmp_path / "changes.csv").read_text(encoding="ascii") == TWO_CHANGES
    index = json.loads((tmp_path / "index.json").read_text(encoding="utf-8"))
    assert len(index["advisories"]) == 2
    assert list(tmp_path.rglob("*.tmp")) == []


def test_update_advisories_reports_progress_after_each_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """progress gets (done, total) after every downloaded file."""
    fake_cisco(monkeypatch, TWO_CHANGES)
    calls = []

    def record(done: int, total: int) -> None:
        calls.append((done, total))

    update_advisories(tmp_path, check_advisories(tmp_path), progress=record)
    assert calls == [(1, 2), (2, 2)]


def test_update_advisories_with_nothing_to_download_reports_no_progress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No files to download: progress is never called."""
    fake_cisco(monkeypatch, TWO_CHANGES)
    check_and_update(tmp_path)
    calls = []

    def record(done: int, total: int) -> None:
        calls.append((done, total))

    update_advisories(tmp_path, check_advisories(tmp_path), progress=record)
    assert calls == []


def test_update_advisories_uses_the_changes_csv_of_the_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Cisco's changes.csv changes between the check and the update: the update doesn't download it again,
    it downloads what the check found and saves the check's copy."""
    fake_cisco(monkeypatch, TWO_CHANGES)
    changes = check_advisories(tmp_path)
    revised = TWO_CHANGES.replace("2026-11-14T05:09:53Z", "2026-12-02T12:00:00Z")
    asked = fake_cisco(monkeypatch, revised)  # what Cisco would serve now
    update_advisories(tmp_path, changes)
    assert asked == [IOS_PATH, IOS_XE_PATH]
    assert (tmp_path / "changes.csv").read_text(encoding="ascii") == TWO_CHANGES


def test_update_advisories_with_nothing_changed_downloads_only_changes_csv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A second run with the same changes.csv: no advisory is downloaded again."""
    fake_cisco(monkeypatch, TWO_CHANGES)
    check_and_update(tmp_path)
    asked = fake_cisco(monkeypatch, TWO_CHANGES)  # a fresh list for the second run
    changes = check_and_update(tmp_path)
    assert asked == ["changes.csv"]
    assert changes.paths == []


def test_update_advisories_with_nothing_to_download_rebuilds_a_missing_index(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every file is there but index.json isn't (a run stopped right before build_index): an update with
    nothing to download builds it."""
    fake_cisco(monkeypatch, TWO_CHANGES)
    check_and_update(tmp_path)
    (tmp_path / "index.json").unlink()
    assert check_and_update(tmp_path).paths == []
    assert (tmp_path / "index.json").is_file()


def test_update_advisories_downloads_only_a_revised_advisory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Cisco changed one file's time: only that file is downloaded, and our copy gets the new time."""
    fake_cisco(monkeypatch, TWO_CHANGES)
    check_and_update(tmp_path)
    revised = TWO_CHANGES.replace("2026-11-14T05:09:53Z", "2026-12-02T12:00:00Z")
    asked = fake_cisco(monkeypatch, revised)
    check_and_update(tmp_path)
    assert asked == ["changes.csv", IOS_PATH]
    assert (tmp_path / "changes.csv").read_text(encoding="ascii") == revised


def test_update_advisories_creates_a_missing_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The first run on a new machine: ~/.netaudit/advisories doesn't exist yet."""
    fake_cisco(monkeypatch, TWO_CHANGES)
    folder = tmp_path / ".netaudit" / "advisories"
    assert len(check_and_update(folder).paths) == 2
    assert (folder / "index.json").is_file()


def test_update_advisories_with_a_damaged_copy_downloads_everything_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Our saved copy can't be read: it counts as no copy, so every advisory is downloaded once more."""
    fake_cisco(monkeypatch, TWO_CHANGES)
    check_and_update(tmp_path)
    (tmp_path / "changes.csv").write_text("damaged\n" * (MAX_BAD_LINES + 1), encoding="ascii")
    asked = fake_cisco(monkeypatch, TWO_CHANGES)
    assert len(check_and_update(tmp_path).paths) == 2
    assert asked == ["changes.csv", IOS_PATH, IOS_XE_PATH]
    assert (tmp_path / "changes.csv").read_text(encoding="ascii") == TWO_CHANGES


def test_update_advisories_stops_at_a_failed_download_and_continues_next_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The second download fails: OSError, the first file stays, our copy is already saved, no index.json.
    The next run downloads only the missing file, then builds the index."""
    fake_cisco(monkeypatch, TWO_CHANGES, fail_path=IOS_XE_PATH, error=OSError("HTTP Error 404: Not Found"))
    with pytest.raises(OSError, match="404"):
        check_and_update(tmp_path)
    assert (tmp_path / "csaf" / IOS_PATH).is_file()
    assert not (tmp_path / "csaf" / IOS_XE_PATH).exists()
    assert (tmp_path / "changes.csv").read_text(encoding="ascii") == TWO_CHANGES
    assert not (tmp_path / "index.json").exists()

    asked = fake_cisco(monkeypatch, TWO_CHANGES)
    assert check_and_update(tmp_path).paths == [IOS_XE_PATH]
    assert asked == ["changes.csv", IOS_XE_PATH]
    index = json.loads((tmp_path / "index.json").read_text(encoding="utf-8"))
    assert len(index["advisories"]) == 2


def test_update_advisories_stopped_with_ctrl_c_continues_next_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ctrl+C is a KeyboardInterrupt, not an OSError: it isn't caught, and the next run still continues."""
    fake_cisco(monkeypatch, TWO_CHANGES, fail_path=IOS_XE_PATH, error=KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        check_and_update(tmp_path)
    asked = fake_cisco(monkeypatch, TWO_CHANGES)
    check_and_update(tmp_path)
    assert asked == ["changes.csv", IOS_XE_PATH]


def test_update_advisories_deletes_an_outdated_file_before_downloading_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A revised advisory whose download fails: our outdated version is gone (missing = still to do),
    the previous index.json stays in use, and the next run downloads it."""
    fake_cisco(monkeypatch, TWO_CHANGES)
    check_and_update(tmp_path)
    index_before = (tmp_path / "index.json").read_text(encoding="utf-8")

    revised = TWO_CHANGES.replace("2026-11-14T05:09:53Z", "2026-12-02T12:00:00Z")
    fake_cisco(monkeypatch, revised, fail_path=IOS_PATH, error=OSError("timed out"))
    with pytest.raises(OSError, match="timed out"):
        check_and_update(tmp_path)
    assert not (tmp_path / "csaf" / IOS_PATH).exists()
    assert (tmp_path / "index.json").read_text(encoding="utf-8") == index_before

    asked = fake_cisco(monkeypatch, revised)
    check_and_update(tmp_path)
    assert asked == ["changes.csv", IOS_PATH]
    assert (tmp_path / "csaf" / IOS_PATH).is_file()
