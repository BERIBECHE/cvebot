"""CVE.org (dépôt CVEProject/cvelistV5) : les CVE dès leur publication par l'éditeur (CNA).

La NVD reprend chaque CVE avec un délai (souvent une à plusieurs heures) : lire cve.org permet
d'alerter aussitôt que l'éditeur publie (ex. SolarWinds Web Help Desk, 10/12/2026). La NVD
complète ensuite la fiche (CPE, EPSS) et le dédoublonnage évite une seconde alerte.

deltaLog.json liste les CVE nouvelles ou modifiées, du plus récent au plus ancien ; il pèse ~30 Mo,
on n'en lit donc que le début (requête HTTP Range).
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Dict, List, Optional, Tuple

import requests

from ..models import CVE

DELTA_LOG = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
HEAD_BYTES = 600_000  # ~ les 80 derniers lots (≈ 12 h), largement de quoi couvrir un trou de passages
MAX_RECORDS = 150     # garde-fou par passage

FETCH_RE = re.compile(r'"fetchTime"\s*:\s*"([^"]+)"')
ENTRY_RE = re.compile(r'"cveId"\s*:\s*"(CVE-\d{4}-\d{4,})".*?"githubLink"\s*:\s*"([^"]+)"', re.DOTALL)


def _ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def parse_delta_head(text: str, since: datetime) -> List[Tuple[str, str]]:
    """(id, lien) des CVE *nouvelles* apparues dans les lots postérieurs à since (texte éventuellement tronqué)."""
    out: Dict[str, str] = {}
    marks = list(FETCH_RE.finditer(text))
    for i, m in enumerate(marks):
        if _ts(m.group(1)) <= since:
            break  # lots triés du plus récent au plus ancien
        end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
        seg = text[m.end():end]
        new_part = seg.split('"updated"', 1)[0]  # seule la liste « new » nous intéresse
        if '"new"' not in new_part:
            continue
        for cid, link in ENTRY_RE.findall(new_part.split('"new"', 1)[1]):
            out.setdefault(cid, link)
    return list(out.items())


def _metric(cna: Dict) -> Tuple[Optional[float], Optional[str], Optional[str]]:
    for key, ver in (("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV4_0", "4.0")):
        for m in cna.get("metrics", []) or []:
            if key in m and m[key].get("baseScore") is not None:
                return float(m[key]["baseScore"]), ver, m[key].get("vectorString")
    return None, None, None


def parse_record(rec: Dict) -> Optional[CVE]:
    meta = rec.get("cveMetadata") or {}
    if meta.get("state") != "PUBLISHED":
        return None
    cna = (rec.get("containers") or {}).get("cna") or {}
    desc = next((d.get("value", "") for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")), "")
    cvss, ver, vector = _metric(cna)
    short = (meta.get("assignerShortName") or "").strip().lower()
    cwes = sorted({d["cweId"] for p in cna.get("problemTypes", []) for d in p.get("descriptions", []) if d.get("cweId")})
    affected = [f"{a.get('vendor', '')} {a.get('product', '')}".strip() for a in cna.get("affected", []) or []]
    return CVE(
        id=meta["cveId"],
        description=desc.strip(),
        published=meta.get("datePublished", ""),
        last_modified=meta.get("dateUpdated", ""),
        status="Publiée (cve.org)",
        cvss=cvss,
        cvss_version=ver,
        cvss_vector=vector,
        cvss_source="CNA" if cvss is not None else None,
        # Domaine approximatif de l'éditeur (SolarWinds → solarwinds.com), pour les règles par CNA
        source=f"cna@{short}.com" if short else "",
        cwes=cwes,
        references=[{"url": r["url"], "tags": r.get("tags", [])} for r in cna.get("references", []) if r.get("url")],
        affected=affected,
    )


def fetch_new(session: requests.Session, since: datetime) -> List[CVE]:
    r = session.get(DELTA_LOG, headers={"Range": f"bytes=0-{HEAD_BYTES}"}, timeout=30)
    r.raise_for_status()
    entries = parse_delta_head(r.content.decode("utf-8", "replace"), since)[:MAX_RECORDS]
    out: List[CVE] = []
    for cid, link in entries:
        try:
            rr = session.get(link, timeout=20)
            rr.raise_for_status()
            cve = parse_record(json.loads(rr.content))
        except (requests.RequestException, ValueError, KeyError):
            continue  # une fiche illisible ne bloque pas les autres
        if cve:
            out.append(cve)
    return out
