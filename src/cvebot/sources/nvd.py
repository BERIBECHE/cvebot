"""Client NVD API 2.0 — https://nvd.nist.gov/developers/vulnerabilities"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

import requests

from ..models import CVE

log = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_RANGE = timedelta(days=119)  # NVD refuse les plages > 120 jours
PAGE_SIZE = 2000

# Ordre de préférence des métriques CVSS
METRIC_KEYS = [
    ("cvssMetricV31", "3.1"),
    ("cvssMetricV40", "4.0"),
    ("cvssMetricV30", "3.0"),
    ("cvssMetricV2", "2.0"),
]


def fmt_date(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def parse_cve(item: Dict) -> CVE:
    c = item.get("cve", item)
    desc = next(
        (d.get("value", "") for d in c.get("descriptions", []) if d.get("lang") == "en"),
        "",
    )
    cve = CVE(
        id=c["id"],
        description=desc.strip(),
        published=c.get("published", ""),
        last_modified=c.get("lastModified", ""),
        status=c.get("vulnStatus", ""),
        source=c.get("sourceIdentifier", "") or "",
    )

    metrics = c.get("metrics", {}) or {}
    for key, version in METRIC_KEYS:
        entries = metrics.get(key) or []
        if not entries:
            continue
        primary = [e for e in entries if e.get("type") == "Primary"]
        chosen = (primary or entries)[0]
        data = chosen.get("cvssData", {})
        if data.get("baseScore") is None:
            continue
        cve.cvss = float(data["baseScore"])
        cve.cvss_version = version
        cve.cvss_vector = data.get("vectorString")
        cve.cvss_source = "NVD" if chosen.get("type") == "Primary" else "CNA"
        break

    cwes = []
    for w in c.get("weaknesses", []) or []:
        for d in w.get("description", []):
            v = d.get("value", "")
            if v.startswith("CWE-") and v not in cwes:
                cwes.append(v)
    cve.cwes = cwes

    cpes = []
    for conf in c.get("configurations", []) or []:
        for node in conf.get("nodes", []) or []:
            for m in node.get("cpeMatch", []) or []:
                if not m.get("vulnerable", True):
                    continue
                parts = m.get("criteria", "").split(":")
                if len(parts) > 4:
                    pair = (parts[3].lower(), parts[4].lower())
                    if pair not in cpes:
                        cpes.append(pair)
    cve.cpes = cpes

    cve.references = [
        {"url": r.get("url", ""), "tags": r.get("tags", []) or []}
        for r in c.get("references", []) or []
        if r.get("url")
    ]
    return cve


class NVDClient:
    def __init__(self, api_key: Optional[str] = None, session: Optional[requests.Session] = None):
        self.session = session or requests.Session()
        self.session.headers.setdefault("User-Agent", "cvebot/1.0")
        if api_key:
            self.session.headers["apiKey"] = api_key
        # Sans clé : 5 requêtes / 30 s ; avec clé : 50 / 30 s
        self.pause = 0.7 if api_key else 6.5

    def _get(self, params: Dict) -> Dict:
        last_exc: Optional[Exception] = None
        for attempt in range(5):
            try:
                r = self.session.get(NVD_URL, params=params, timeout=60)
                if r.status_code in (403, 429, 500, 502, 503, 504):
                    raise requests.HTTPError(f"NVD HTTP {r.status_code}", response=r)
                r.raise_for_status()
                time.sleep(self.pause)
                return r.json()
            except (requests.RequestException, ValueError) as exc:
                last_exc = exc
                wait = 6 * (attempt + 1)
                log.warning("NVD: %s — nouvel essai dans %ss", exc, wait)
                time.sleep(wait)
        raise RuntimeError(f"NVD indisponible : {last_exc}")

    def _paginate(self, params: Dict) -> List[CVE]:
        out: List[CVE] = []
        start = 0
        while True:
            data = self._get({**params, "startIndex": start, "resultsPerPage": PAGE_SIZE})
            out.extend(parse_cve(v) for v in data.get("vulnerabilities", []))
            total = data.get("totalResults", 0)
            start += data.get("resultsPerPage", PAGE_SIZE) or PAGE_SIZE
            if start >= total:
                return out

    def fetch_modified(self, start: datetime, end: datetime) -> List[CVE]:
        """CVE publiées OU modifiées dans l'intervalle (capte aussi l'ajout tardif du CVSS)."""
        out: Dict[str, CVE] = {}
        cur = start
        while cur < end:
            nxt = min(cur + MAX_RANGE, end)
            for cve in self._paginate(
                {"lastModStartDate": fmt_date(cur), "lastModEndDate": fmt_date(nxt)}
            ):
                out[cve.id] = cve
            cur = nxt
        return list(out.values())

    def get_cve(self, cve_id: str) -> Optional[CVE]:
        data = self._get({"cveId": cve_id})
        vulns = data.get("vulnerabilities", [])
        return parse_cve(vulns[0]) if vulns else None

    def search(self, keyword: str, days: int = 7) -> List[CVE]:
        end = datetime.now(timezone.utc)
        return self._paginate(
            {
                "keywordSearch": keyword,
                "pubStartDate": fmt_date(end - timedelta(days=days)),
                "pubEndDate": fmt_date(end),
            }
        )
