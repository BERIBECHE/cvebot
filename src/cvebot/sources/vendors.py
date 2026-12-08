"""Avis de sécurité éditeurs : Microsoft (MSRC CVRF), Fortinet PSIRT, Cisco PSIRT.

Plus rapides que la NVD et porteurs d'informations qu'elle n'a pas :
- Microsoft indique si une faille est déjà exploitée (zero-day) ou divulguée publiquement ;
- Fortinet donne son CVSS dès la publication ;
- Cisco donne son niveau d'impact (Critical / High / Medium).
"""
from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import feedparser
import requests

MSRC_UPDATES = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
MSRC_VULN_URL = "https://msrc.microsoft.com/update-guide/vulnerability/{}"
FORTINET_RSS = "https://filestore.fortinet.com/fortiguard/rss/ir.xml"
CISCO_RSS = "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml"

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
SEVERITY_ORDER = {"low": 1, "moderate": 2, "medium": 2, "important": 3, "high": 3, "critical": 4}


def strip_html(text: str) -> str:
    text = re.sub(r"<[^>]+>", " ", text or "")
    return " ".join(html.unescape(html.unescape(text)).split())


@dataclass
class MsVuln:
    cve: str
    title: str
    component: str = ""
    severity: str = ""
    cvss: Optional[float] = None
    vector: Optional[str] = None
    exploited: bool = False
    disclosed: bool = False
    released: str = ""
    cwe: List[str] = field(default_factory=list)
    customer_action: bool = True  # False : service cloud corrigé par Microsoft, rien à faire

    @property
    def url(self) -> str:
        return MSRC_VULN_URL.format(self.cve)


@dataclass
class Advisory:
    vendor: str            # "Fortinet" / "Cisco"
    id: str                # clé stable (URL sans paramètres)
    title: str
    link: str
    summary: str = ""
    cvss: Optional[float] = None
    rating: str = ""       # Critical / High / Medium / Informational (Cisco)
    cves: List[str] = field(default_factory=list)
    published: str = ""


# ---------------------------------------------------------------- Microsoft
def _ms_threats(v: Dict) -> Tuple[str, bool, bool]:
    severity, exploited, disclosed = "", False, False
    for t in v.get("Threats", []) or []:
        val = (t.get("Description") or {}).get("Value") or ""
        if t.get("Type") == 3 and SEVERITY_ORDER.get(val.lower(), 0) > SEVERITY_ORDER.get(severity.lower(), 0):
            severity = val
        elif t.get("Type") == 1:
            exploited = exploited or "exploited:yes" in val.replace(" ", "").lower()
            disclosed = disclosed or "publiclydisclosed:yes" in val.replace(" ", "").lower()
    return severity, exploited, disclosed


def parse_ms_vuln(v: Dict) -> Optional[MsVuln]:
    notes = v.get("Notes", []) or []
    # Seulement les CVE dont Microsoft est le CNA (exclut Chrome, Azure Linux/Mariner, etc.)
    if not any(n.get("Type") == 8 and n.get("Value") == "Microsoft" for n in notes):
        return None
    severity, exploited, disclosed = _ms_threats(v)
    scores = [s for s in v.get("CVSSScoreSets", []) or [] if s.get("BaseScore") is not None]
    best = max(scores, key=lambda s: s["BaseScore"]) if scores else None
    revs = v.get("RevisionHistory", []) or []
    return MsVuln(
        cve=v.get("CVE", ""),
        title=(v.get("Title") or {}).get("Value", ""),
        component=next((n.get("Value", "") for n in notes if n.get("Type") == 7), ""),
        severity=severity,
        cvss=float(best["BaseScore"]) if best else None,
        vector=(best or {}).get("Vector"),
        exploited=exploited,
        disclosed=disclosed,
        released=(revs[0].get("Date", "") if revs else "")[:10],
        cwe=[c.get("ID", "") for c in v.get("CWE", []) or [] if c.get("ID")],
        customer_action=next(
            (str(n.get("Value", "")).lower() != "no" for n in notes if n.get("Title") == "Customer Action Required"), True
        ),
    )


def msrc_latest_docs(session: requests.Session, count: int = 3) -> List[Dict]:
    """Les derniers bulletins (le mois en cours existe parfois en deux : « 2026-Dec » et « Dec-2026 » précoce)."""
    r = session.get(MSRC_UPDATES, headers={"Accept": "application/json"}, timeout=60)
    r.raise_for_status()
    docs = r.json().get("value", [])
    docs.sort(key=lambda d: d.get("InitialReleaseDate", ""), reverse=True)
    return docs[:count]


def fetch_msrc_doc(session: requests.Session, url: str) -> Tuple[str, List[MsVuln]]:
    r = session.get(url, headers={"Accept": "application/json"}, timeout=180)
    r.raise_for_status()
    d = r.json()
    title = (d.get("DocumentTitle") or {}).get("Value", "")
    vulns = [mv for mv in (parse_ms_vuln(v) for v in d.get("Vulnerability", [])) if mv and mv.cve]
    return title, vulns


# ---------------------------------------------------------------- Fortinet
CVSS_RE = re.compile(r"CVSSv?\d?\s*Score:\s*([\d.]+)", re.IGNORECASE)


def parse_fortinet(entry: Dict) -> Advisory:
    raw = entry.get("summary", "")
    text = strip_html(raw)
    m = CVSS_RE.search(text)
    summary = CVSS_RE.sub("", text)
    summary = re.sub(r"Revised on [\d\- :]+", "", summary).strip()
    # Avis multi-CVE : « CVE-X (high)This vulnerability… » -> « CVE-X (high) : This vulnerability… ; »
    summary = re.sub(r"\s*(CVE-\d{4}-\d{4,})\s*(\(\w+\))?\s*(?=[A-Z])", lambda m: f" ; {m.group(1)} {m.group(2) or ''} : ", summary)
    summary = re.sub(r"\s+", " ", summary).strip(" ;")
    link = entry.get("link", "").strip()
    return Advisory(
        vendor="Fortinet",
        id=link,
        title=entry.get("title", "").strip(),
        link=link,
        summary=summary,
        cvss=float(m.group(1)) if m else None,
        cves=sorted({c.upper() for c in CVE_RE.findall(f"{entry.get('title', '')} {text}")}),
        published=entry.get("published", ""),
    )


def fetch_fortinet(session: requests.Session) -> List[Advisory]:
    r = session.get(FORTINET_RSS, timeout=30)
    r.raise_for_status()
    return [parse_fortinet(e) for e in feedparser.parse(r.content).entries]


# ---------------------------------------------------------------- Cisco
RATING_RE = re.compile(r"Security Impact Rating:\s*(\w+)", re.IGNORECASE)


def parse_cisco(entry: Dict) -> Advisory:
    text = strip_html(entry.get("summary", ""))
    m = RATING_RE.search(text)
    summary = RATING_RE.sub("", text)
    summary = re.split(r"This advisory is available at the following link", summary)[0]
    summary = summary.replace("For more information about these vulnerabilities, see the Details section of this advisory.", "")
    summary = summary.replace("For more information about this vulnerability, see the Details section of this advisory.", "")
    link = entry.get("link", "").strip()
    return Advisory(
        vendor="Cisco",
        id=(entry.get("id") or link).split("?")[0],
        title=entry.get("title", "").strip(),
        link=link.split("?")[0],
        summary=" ".join(summary.split()),
        rating=m.group(1).capitalize() if m else "",
        cves=sorted({c.upper() for c in CVE_RE.findall(f"{entry.get('title', '')} {text}")}),
        published=entry.get("published", ""),
    )


def fetch_cisco(session: requests.Session) -> List[Advisory]:
    r = session.get(CISCO_RSS, timeout=30)
    r.raise_for_status()
    return [parse_cisco(e) for e in feedparser.parse(r.content).entries]
