"""CVE.org (dépôt CVEProject/cvelistV5) : source principale, les CVE dès leur publication par l'éditeur (CNA).

Délai mesuré entre la publication et deltaLog.json : ~4 min en médiane, ~10 min pour 90 % des CVE.
Les fiches *modifiées* sont relues aussi : la CISA (conteneur « ADP », Vulnrichment) y ajoute souvent
le score CVSS des CVE publiées sans score, bien avant la NVD ; la CVE est alors réévaluée.

La NVD reprend chaque CVE avec un délai (souvent une à plusieurs heures) : lire cve.org permet
d'alerter aussitôt que l'éditeur publie (ex. SolarWinds Web Help Desk, 10/12/2026). La NVD
complète ensuite la fiche (CPE, EPSS) et le dédoublonnage évite une seconde alerte.

deltaLog.json liste les CVE nouvelles ou modifiées, du plus récent au plus ancien ; il pèse ~30 Mo,
on n'en lit donc que le début (requête HTTP Range).

Deux pièges évités :
- raw.githubusercontent.com sert « main » depuis un cache de ~5 min : on lit le fichier au commit exact
  (SHA demandé à l'API GitHub), toujours à jour ;
- on reprend après le dernier lot *lu* (sa fetchTime), pas après l'heure du passage : un lot publié en
  retard n'est jamais sauté.
"""
from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Dict, List, Optional, Tuple

import os

import requests

from ..models import CVE

RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/{ref}/cves/deltaLog.json"
HEAD_API = "https://api.github.com/repos/CVEProject/cvelistV5/commits/main"
HEAD_BYTES = 600_000  # ~ les 80 derniers lots (≈ 12 h), largement de quoi couvrir un trou de passages
MAX_NEW = 200         # garde-fous par passage (les nouvelles d'abord)
MAX_UPDATED = 80
WORKERS = 8

FETCH_RE = re.compile(r'"fetchTime"\s*:\s*"([^"]+)"')
ENTRY_RE = re.compile(r'"cveId"\s*:\s*"(CVE-\d{4}-\d{4,})".*?"githubLink"\s*:\s*"([^"]+)"', re.DOTALL)


# cve.org et la NVD n'écrivent pas les étiquettes de liens pareil : on garde celles de la NVD
NVD_TAGS = {"vendor-advisory": "Vendor Advisory", "patch": "Patch", "exploit": "Exploit", "mitigation": "Mitigation"}


def _ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def parse_delta_head(text: str, since: datetime, updated: bool = False) -> List[Tuple[str, str]]:
    """(id, lien) des CVE nouvelles (ou, avec updated=True, modifiées) dans les lots postérieurs à since.

    Le texte est le début du fichier, donc tronqué : on le lit par expressions régulières, pas en JSON.
    """
    out: Dict[str, str] = {}
    marks = list(FETCH_RE.finditer(text))
    for i, m in enumerate(marks):
        if _ts(m.group(1)) <= since:
            break  # lots triés du plus récent au plus ancien
        end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
        new_part, _, upd_part = text[m.end():end].partition('"updated"')
        part = upd_part if updated else new_part.partition('"new"')[2]
        for cid, link in ENTRY_RE.findall(part):
            out.setdefault(cid, link)
    return list(out.items())


def _metric(container: Dict) -> Tuple[Optional[float], Optional[str], Optional[str]]:
    for key, ver in (("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV4_0", "4.0")):
        for m in container.get("metrics", []) or []:
            if key in m and m[key].get("baseScore") is not None:
                return float(m[key]["baseScore"]), ver, m[key].get("vectorString")
    return None, None, None


PLAIN_VERSION = re.compile(r"^v?\d+(?:\.\d+)+$")
NUMERIC = re.compile(r"^v?\d+(?:\.\d+)*$")
NO_FLOOR = {"", "0", "0.0", "0.0.0", "*", "-", "n/a", "unspecified", "unknown"}


def affected_versions(cna: Dict, limit: int = 4) -> Tuple[List[str], List[str]]:
    """Plages touchées en clair, et premières versions saines (seulement si un seul produit est concerné).

    Ignorés : les commits git (noyau Linux), les produits déclarés « tout est touché sauf » et les
    versions sans borne exploitable. Mieux vaut ne rien afficher qu'une plage fausse.
    """
    by_product: Dict[str, List[str]] = {}
    fixed: List[str] = []
    for a in cna.get("affected", []) or []:
        if a.get("defaultStatus") == "affected":
            continue
        name = str(a.get("product") or "").strip()
        for v in a.get("versions", []) or []:
            if v.get("status") != "affected" or v.get("versionType") in ("git", "rpm"):
                continue
            low = str(v.get("version") or "").strip()
            below = re.sub(r"\s+or later$", "", str(v.get("lessThan") or "").strip(), flags=re.I)
            upto = str(v.get("lessThanOrEqual") or "").strip()
            since = "" if low.lower() in NO_FLOOR else f" (depuis {low})"
            if below and "*" not in below:
                text = f"avant {below}{since}"
                if PLAIN_VERSION.match(below):
                    fixed.append(below)
            elif upto and "*" not in upto:
                text = f"jusqu'à {upto}{since}"
            elif low.lower() not in NO_FLOOR and not below and not upto:
                text = low
                if re.search(r"[0-9a-f]{40}", low):  # commit git
                    continue
            else:
                continue
            if len(text) <= 70:
                by_product.setdefault(name, []).append(text)
    groups: Dict[Tuple[str, ...], List[str]] = {}
    for name, texts in by_product.items():
        groups.setdefault(tuple(dict.fromkeys(texts)), []).append(name)
    out: List[str] = []
    for texts, names in groups.items():
        shown = ", ".join(texts[:limit]) + (f" et {len(texts) - limit} autre{'s' if len(texts) - limit > 1 else ''}" if len(texts) > limit else "")
        out.append(f"{', '.join(names[:2])} : {shown}" if len(groups) > 1 else shown)
    if len(out) > 3:
        out = out[:3] + ["et d'autres produits"]
    return out, list(dict.fromkeys(fixed)) if len(by_product) == 1 else []


def version_ranges(cna: Dict) -> Tuple[List[Tuple[str, str, str, bool]], bool]:
    """Plages comparables (produit, dès, jusqu'à, borne incluse), et si elles couvrent toute la déclaration.

    Incomplet = une partie n'est pas lisible : on pourra dire « touchée », jamais « pas touchée ».
    """
    out: List[Tuple[str, str, str, bool]] = []
    complete = bool(cna.get("affected"))
    for a in cna.get("affected", []) or []:
        name = str(a.get("product") or "").strip()
        if a.get("defaultStatus") in ("affected", "unknown") or not a.get("versions"):
            complete = False
        for v in a.get("versions", []) or []:
            if v.get("status") != "affected":
                continue
            low = str(v.get("version") or "").strip()
            low = "" if low.lower() in NO_FLOOR else low
            below = re.sub(r"\s+or later$", "", str(v.get("lessThan") or "").strip(), flags=re.I)
            upto = str(v.get("lessThanOrEqual") or "").strip()
            high = below or upto or low
            if v.get("versionType") in ("git", "rpm") or not NUMERIC.match(high) or (low and not NUMERIC.match(low)):
                complete = False
                continue
            out.append((name, low, high, not below))
    return out, complete


def record_link(cve_id: str) -> str:
    _, year, num = cve_id.split("-")
    return f"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{num[:-3]}xxx/{cve_id}.json"


def fetch_one(session: requests.Session, cve_id: str) -> Optional[CVE]:
    """Fiche cve.org d'une CVE précise, ou None (inconnue, illisible, réseau)."""
    return fetch_record(session, record_link(cve_id))


def parse_record(rec: Dict) -> Optional[CVE]:
    meta = rec.get("cveMetadata") or {}
    if meta.get("state") != "PUBLISHED":
        return None
    cna = (rec.get("containers") or {}).get("cna") or {}
    desc = next((d.get("value", "") for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")), "")
    cvss, ver, vector = _metric(cna)
    scorer = "CNA" if cvss is not None else None
    if cvss is None:  # score ajouté par la CISA (ADP « Vulnrichment ») avant que la NVD analyse la CVE
        for adp in (rec.get("containers") or {}).get("adp", []) or []:
            cvss, ver, vector = _metric(adp)
            if cvss is not None:
                scorer = "CISA"
                break
    short = (meta.get("assignerShortName") or "").strip().lower()
    cwes = sorted({d["cweId"] for p in cna.get("problemTypes", []) for d in p.get("descriptions", []) if d.get("cweId")})
    affected = [f"{a.get('vendor', '')} {a.get('product', '')}".strip() for a in cna.get("affected", []) or []]
    versions, fixed = affected_versions(cna)
    ranges, complete = version_ranges(cna)
    return CVE(
        id=meta["cveId"],
        description=desc.strip(),
        published=meta.get("datePublished", ""),
        last_modified=meta.get("dateUpdated", ""),
        status="Publiée (cve.org)",
        cvss=cvss,
        cvss_version=ver,
        cvss_vector=vector,
        cvss_source=scorer,
        # Domaine approximatif de l'éditeur (SolarWinds → solarwinds.com), pour les règles par CNA
        source=f"cna@{short}.com" if short else "",
        cwes=cwes,
        references=[{"url": r["url"], "tags": [NVD_TAGS.get(t, t) for t in r.get("tags", [])]} for r in cna.get("references", []) if r.get("url")],
        affected=affected,
        declared=[a for a in cna.get("affected", []) or [] if isinstance(a, dict)],
        versions=versions,
        fixed_versions=fixed,
        ranges=ranges,
        ranges_complete=complete,
    )


def latest_sha(session: requests.Session) -> Optional[str]:
    """SHA du dernier commit de cvelistV5 (le jeton GitHub du workflow relève la limite d'appels)."""
    headers = {"Accept": "application/vnd.github.sha"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        r = session.get(HEAD_API, headers=headers, timeout=15)
        r.raise_for_status()
        sha = r.text.strip()
        return sha if re.fullmatch(r"[0-9a-f]{40}", sha) else None
    except requests.RequestException:
        return None  # repli sur « main » (cache de quelques minutes)


def newest_fetch_time(text: str) -> Optional[str]:
    m = FETCH_RE.search(text)
    return m.group(1) if m else None


def fetch_record(session: requests.Session, link: str) -> Optional[CVE]:
    try:
        r = session.get(link, timeout=20)
        r.raise_for_status()
        return parse_record(json.loads(r.content))
    except (requests.RequestException, ValueError, KeyError):
        return None  # une fiche illisible ne bloque pas les autres


def fetch_new(session: requests.Session, since: datetime) -> Tuple[List[CVE], Optional[str]]:
    """CVE nouvelles et modifiées dans les lots postérieurs à since, et fetchTime du lot le plus récent lu."""
    sha = latest_sha(session)
    ref = sha or "main"
    r = session.get(RAW.format(ref=ref), headers={"Range": f"bytes=0-{HEAD_BYTES}"}, timeout=30)
    r.raise_for_status()
    text = r.content.decode("utf-8", "replace")
    new = parse_delta_head(text, since)[:MAX_NEW]
    known = {cid for cid, _ in new}
    upd = [e for e in parse_delta_head(text, since, updated=True) if e[0] not in known][:MAX_UPDATED]
    if sha:  # fiches au même commit : pas de version périmée servie par le cache
        new = [(cid, link.replace("/cvelistV5/main/", f"/cvelistV5/{sha}/")) for cid, link in new]
        upd = [(cid, link.replace("/cvelistV5/main/", f"/cvelistV5/{sha}/")) for cid, link in upd]
    with ThreadPoolExecutor(WORKERS) as pool:
        cves = [c for c in pool.map(lambda e: fetch_record(session, e[1]), new + upd) if c]
    return cves, newest_fetch_time(text)
