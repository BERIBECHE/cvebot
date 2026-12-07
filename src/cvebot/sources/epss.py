"""FIRST EPSS — probabilité d'exploitation dans les 30 jours."""
from __future__ import annotations

from typing import Dict, Iterable, Tuple

import requests

EPSS_URL = "https://api.first.org/data/v1/epss"
CHUNK = 80  # limite la longueur d'URL


def fetch_epss(cve_ids: Iterable[str], session: requests.Session) -> Dict[str, Tuple[float, float]]:
    ids = sorted(set(cve_ids))
    out: Dict[str, Tuple[float, float]] = {}
    for i in range(0, len(ids), CHUNK):
        chunk = ids[i : i + CHUNK]
        r = session.get(EPSS_URL, params={"cve": ",".join(chunk), "limit": len(chunk)}, timeout=30)
        r.raise_for_status()
        for row in r.json().get("data", []):
            try:
                out[row["cve"]] = (float(row["epss"]), float(row["percentile"]))
            except (KeyError, ValueError):
                continue
    return out
