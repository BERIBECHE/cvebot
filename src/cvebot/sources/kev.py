"""Catalogue CISA Known Exploited Vulnerabilities."""
from __future__ import annotations

from typing import Dict

import requests

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def fetch_kev(session: requests.Session) -> Dict[str, Dict]:
    r = session.get(KEV_URL, timeout=60)
    r.raise_for_status()
    data = r.json()
    return {v["cveID"]: v for v in data.get("vulnerabilities", []) if v.get("cveID")}
