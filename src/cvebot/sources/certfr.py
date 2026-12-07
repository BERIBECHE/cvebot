"""Flux RSS du CERT-FR (ANSSI) : alertes et avis de sécurité."""
from __future__ import annotations

import re
from typing import Dict, List

import feedparser
import requests

FEEDS = {
    "alerte": "https://www.cert.ssi.gouv.fr/alerte/feed/",
    "avis": "https://www.cert.ssi.gouv.fr/avis/feed/",
}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def fetch_certfr(session: requests.Session) -> List[Dict]:
    items: List[Dict] = []
    for kind, url in FEEDS.items():
        r = session.get(url, timeout=30)
        r.raise_for_status()
        feed = feedparser.parse(r.content)
        for e in feed.entries:
            text = f"{e.get('title', '')} {e.get('summary', '')}"
            items.append(
                {
                    "kind": kind,
                    "title": e.get("title", "").strip(),
                    "link": e.get("link", "").strip(),
                    "published": e.get("published", ""),
                    "summary": re.sub(r"<[^>]+>", "", e.get("summary", "")).strip(),
                    "cves": sorted({m.upper() for m in CVE_RE.findall(text)}),
                }
            )
    return items
