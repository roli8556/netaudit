"""Known vulnerabilities: Cisco's public security advisories (CSAF files), read and compared locally.

Nothing about the network is ever sent anywhere: the files are the same public download for everyone.
They are kept in a shared folder, not in a project: the data is public and the same for every project."""

import json
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

SHARED_FOLDER = Path.home() / ".netaudit"
ADVISORIES_FOLDER = SHARED_FOLDER / "advisories"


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
        #
        # What data["product_tree"] looks like (shortened from tests/samples/csaf/, the real files are the same
        # shape with many more versions):
        #
        # "product_tree": {
        #   "branches": [                                         <- the list the loop starts from
        #     {"category": "vendor", "name": "Cisco",
        #      "branches": [
        #        {"category": "product_family", "name": "IOS",                     <- a family
        #         "branches": [
        #           {"category": "product_version", "name": "12.2CY",
        #            "branches": [
        #              {"category": "service_pack", "name": "12.2(33)CY",
        #               "product": {"name": "12.2(33)CY", "product_id": "CSAFPID-204827"}},   <- a product
        #              {"category": "service_pack", "name": "12.2(33)CY1",
        #               "product": {"name": "12.2(33)CY1", "product_id": "CSAFPID-209004"}}
        #            ]}
        #         ]},
        #        {"category": "product_family", "name": "Cisco IOS XE Software",   <- another family
        #         "branches": [
        #           {"category": "product_version", "name": "3.5E",
        #            "branches": [
        #              {"category": "service_pack", "name": "3.5.0E",
        #               "product": {"name": "3.5.0E", "product_id": "CSAFPID-197145"}}
        #            ]}
        #         ]}
        #      ]}
        #   ]
        # }
        #
        # The products wanted above come out as:
        #   "CSAFPID-204827" -> ("IOS", "12.2(33)CY")
        #   "CSAFPID-209004" -> ("IOS", "12.2(33)CY1")
        #   "CSAFPID-197145" -> ("Cisco IOS XE Software", "3.5.0E")
        #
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
    except (KeyError, TypeError, ValueError) as error:  # json.loads raises a ValueError for text that isn't JSON
        raise ValueError(f"{path} is not a CSAF advisory netaudit can read: {error}") from error
    return Advisory(
        id=advisory_id, title=title, url=url, cves=cves, cvss=cvss, severity=severity, affected=affected
    )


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
