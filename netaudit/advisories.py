"""Known vulnerabilities: Cisco's public security advisories (CSAF files), read and compared locally.

Nothing about the network is ever sent anywhere: the files are the same public download for everyone.
They are kept in a shared folder, not in a project: the data is public and the same for every project."""

import json
from dataclasses import dataclass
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
        products: dict[str, tuple[str, str]] = {}
        collect_products(data["product_tree"]["branches"], "", products)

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


def collect_products(branches: list, family: str, products: dict[str, tuple[str, str]]) -> None:
    """Walk a CSAF product tree and put every product in products: product ID -> (family, version name).

    The tree is nested (vendor -> family -> version -> service pack), so this calls itself for each
    branch's own branches, carrying the family it is inside of down with it."""
    for branch in branches:
        # A family branch starts a new family for everything under it, e.g. "Cisco IOS XE Software" or "IOS".
        # Its own variable: the next branch in this list must not get this one's family.
        branch_family = branch["name"] if branch["category"] == "product_family" else family
        if "product" in branch:
            version = branch["product"]["name"]
            if not isinstance(version, str):
                raise ValueError(f"a product's version is not text: {version!r}")
            products[branch["product"]["product_id"]] = (branch_family, version)
        if "branches" in branch:
            collect_products(branch["branches"], branch_family, products)
