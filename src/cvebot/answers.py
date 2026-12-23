"""Réponses aux messages libres (sans commande) : CVE, produit, version installée, priorités.

Tout est calculé à partir de l'état du bot et des plages publiées sur cve.org. Les versions écrites par
l'utilisateur décrivent son parc : elles ne sont ni enregistrées (état public) ni journalisées.
"""
from __future__ import annotations

import re
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import TYPE_CHECKING, Dict, List, Optional, Tuple

from .formatter import escape
from .insights import build as build_insight
from .models import CVE, cve_url
from .state import now_utc, parse_iso

if TYPE_CHECKING:  # pragma: no cover
    from .main import Bot

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
VERSION_RE = re.compile(r"(?<![\w.-])v?(\d+(?:\.\d+)+)(?![\w-])", re.I)
WHAT_FIRST = re.compile(r"priorit|urgent|en premier|traiter|quoi faire|important|a faire")
DAYS = 30
MAX_CHECKED = 120

EXAMPLES = (
    "💬 <b>Sans commande</b>, écris simplement :\n"
    "• <code>Web Help Desk 2026.2</code> : cette version est-elle touchée ?\n"
    "• <code>2026.2</code> en réponse à une alerte : et pour cette faille ?\n"
    "• <code>Zabbix</code> : ses alertes récentes\n"
    "• <code>quoi traiter ?</code> : par où commencer"
)


def plain(text: str) -> str:
    return unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().lower()


def vkey(version: str) -> Tuple[int, ...]:
    if not version:
        return ()  # pas de borne basse
    nums = [int(x) for x in version.lstrip("vV").split(".")]
    while nums and nums[-1] == 0:
        nums.pop()
    return tuple(nums)


Range = Tuple[str, str, str, bool]


def in_ranges(ranges: List[Range], version: str) -> Optional[List[Range]]:
    """Plages qui contiennent la version (liste vide = aucune), ou None si impossible à dire."""
    v = vkey(version)
    open_low = [r for r in ranges if not r[1]]
    if len({vkey(r[2]) for r in open_low}) > 1:
        # « avant 15.8.4, avant 26.7.4, avant 27.3 » : une limite par branche, on compare dans la même branche
        same = [r for r in open_low if vkey(r[2])[:1] == v[:1]]
        if not same and any(v < vkey(r[2]) for r in open_low) and not all(v < vkey(r[2]) for r in open_low):
            return None
        ranges = [r for r in ranges if r[1]] + (same or open_low)
    return [r for r in ranges if vkey(r[1]) <= v and (v < vkey(r[2]) or (r[3] and v == vkey(r[2])))]


def version_status(cve: CVE, version: str) -> Optional[bool]:
    """True = touchée, False = hors des plages déclarées, None = l'éditeur n'en dit pas assez."""
    if not cve.ranges:
        return None
    by_product: Dict[str, List] = {}
    for r in cve.ranges:
        by_product.setdefault(r[0], []).append(r)
    results = [None if r is None else bool(r) for r in (in_ranges(rs, version) for rs in by_product.values())]
    if len(by_product) > 1 and True in results and False in results:
        return None  # plusieurs logiciels avec leur propre numérotation : on ne sait pas duquel il s'agit
    if True in results:
        return True
    return False if cve.ranges_complete and None not in results else None


def answer(bot: "Bot", text: str, replied: str = "") -> str:
    ids = list(dict.fromkeys(m.upper() for m in CVE_RE.findall(text)))
    rest = CVE_RE.sub(" ", text)
    found = VERSION_RE.search(rest)
    version = found.group(1) if found else ""
    names = named_products(bot, rest)
    if not ids and not names:
        ids = list(dict.fromkeys(m.upper() for m in CVE_RE.findall(replied)))
    if ids and version:
        return "\n\n".join(about_cve(bot, i, version) for i in ids[:3])
    if ids and CVE_RE.search(text):
        from .commands import cmd_cve
        for i in ids[:3]:
            cmd_cve(bot, i)
        return "👆 Pour savoir si tu es touché, réponds à la fiche avec ta version."
    if WHAT_FIRST.search(plain(rest)) and not names:
        return first_things(bot)
    recent = matching(bot, rest, names)
    if recent and version:
        return about_version(bot, recent, rest, version)
    if recent:
        return recent_list(recent)
    if names:
        return f"✅ Aucune alerte sur {escape(names[0])} ces {DAYS} derniers jours."
    if ids:
        return "Réponds avec ta version (par exemple <code>2026.2</code>) et je te dis si elle est touchée."
    return "Je n'ai pas reconnu de produit suivi, de version ni de CVE.\n\n" + EXAMPLES


COMMON = {"apache", "microsoft", "server", "http", "kernel", "point", "check", "bases", "donnees", "gestion", "secrets",
          "acces", "distant", "networks", "secure", "gold", "linux"}


def named_products(bot: "Bot", text: str) -> List[str]:
    """Produits suivis cités dans le message, y compris par un nom court (« Tomcat », « Kibana »)."""
    names = [p.name for p in bot.watchlist.match_text(text)]
    words = set(re.findall(r"[a-z0-9]+", plain(text)))
    for p in bot.watchlist.products:
        short = {w for w in re.findall(r"[a-z0-9]+", plain(p.name)) if len(w) >= 4} - COMMON
        if short & words and p.name not in names:
            names.append(p.name)
    return names


def matching(bot: "Bot", text: str, names: List[str]) -> List[Dict]:
    """CVE récentes du produit cité (nom suivi, ou nom exact affiché dans une alerte), les plus graves d'abord."""
    low, since = f" {plain(text)} ", now_utc() - timedelta(days=DAYS)
    items = []
    for cid, v in bot.state["seen"].items():
        label = plain(v.get("label") or "")
        named = len(label) > 3 and f" {label} " in low
        if cid.startswith("CVE-") and parse_iso(v["ts"]) > since and (named or set(names) & set(v.get("products") or [])):
            items.append({"id": cid, "exact": named, **v})
    if any(i["exact"] for i in items) and not names:
        items = [i for i in items if i["exact"]]
    for name in names:  # « PostgreSQL » dans la famille « Bases de données » : pas les failles de MySQL
        p = bot.watchlist.find(name)
        kw = plain((p.matched_keyword(text) if p else "") or "")
        if kw and kw not in plain(name):
            items = [i for i in items if name not in (i.get("products") or [])
                     or kw in plain(f"{i.get('label', '')} {i.get('desc', '')}")]
    return sorted(items, key=lambda v: (bool(v.get("kev")), v.get("level", 0), v.get("cvss") or 0), reverse=True)


def line(cid: str, title: str, cvss: Optional[float], kev: bool = False) -> str:
    score = f"{cvss:.1f} " if cvss is not None else ""
    return f"• {score}<a href=\"{cve_url(cid)}\">{escape(title)}</a>" + (" · 🚨 exploitée" if kev else "")


def item_title(v: Dict) -> str:
    return " — ".join(x for x in (v.get("label") or (v.get("products") or [v["id"]])[0], v.get("impact")) if x)


def recent_list(items: List[Dict]) -> str:
    n = len(items)
    out = [f"🔎 <b>{n} faille{'s' if n > 1 else ''} en {DAYS} jours</b>" + (", les plus graves d'abord :" if n > 1 else " :")]
    out += [line(v["id"], item_title(v), v.get("cvss"), bool(v.get("kev"))) for v in items[:10]]
    if n > 10:
        out.append(f"… et {n - 10} autres")
    return "\n".join(out + ["", "Ajoute ta version à la question pour savoir lesquelles te concernent."])


def first_things(bot: "Bot") -> str:
    items = bot.top_items(now_utc() - timedelta(days=7), 5)
    if not items:
        return "✅ Rien d'important à traiter sur les 7 derniers jours."
    out = ["🎯 <b>Par où commencer</b> (7 derniers jours, hors ✅ Traité) :"]
    for v in items:
        out.append(line(v["id"], item_title(v), v.get("cvss"), bool(v.get("kev"))))
        if v.get("fix"):
            out.append(f"   {escape(v['fix'])}")
    return "\n".join(out)


def about_cve(bot: "Bot", cve_id: str, version: str) -> str:
    cve = bot.lookup(cve_id)
    if not cve:
        return f"{cve_id} introuvable (NVD et cve.org)."
    ins = build_insight(cve, bot.products_of(cve))
    status = version_status(cve, version)
    head = {True: f"🔴 <b>{version} est touchée</b>", False: f"✅ <b>{version} n'est pas dans les versions touchées</b>",
            None: f"🤷 <b>Impossible de trancher pour {version}</b>"}[status]
    out = [f"{head} par {escape(ins.title)}"]
    if cve.versions:
        out.append(f"<b>Versions touchées :</b> {escape(' ; '.join(cve.versions))}")
    if status is not False:
        out.append(f"<b>À faire :</b> {escape(ins.action.replace(' (bouton ci-dessous)', ''))}")
        out.append(("À vérifier dans" if status is None else "Détails :") + f" <a href=\"{cve_url(cve.id)}\">la fiche {cve.id}</a>")
    return "\n".join(out)


def about_version(bot: "Bot", items: List[Dict], text: str, version: str) -> str:
    from .sources.cveorg import fetch_one

    checked = items[:MAX_CHECKED]
    with ThreadPoolExecutor(16) as pool:
        cves = list(pool.map(lambda v: fetch_one(bot.session, v["id"]), checked))
    low = f" {plain(VERSION_RE.sub(' ', text))} "
    cited = {r[0] for c in cves if c for r in c.ranges if len(r[0]) > 3 and re.search(rf"\W{re.escape(plain(r[0]))}\W", low)}
    hit: List[Tuple[Dict, CVE, List[Range]]] = []
    unsure, safe = [], 0
    for v, c in zip(checked, cves):
        if c and cited:  # « Web Help Desk 2026.2 » : seulement ce logiciel-là, pas Serv-U ni un autre
            mine = [r for r in c.ranges if r[0] in cited]
            if not mine and c.ranges:
                continue
            if mine:
                c.ranges = mine
        status = version_status(c, version) if c else None
        if status:
            hit.append((v, c, in_ranges(c.ranges, version) or []))
        elif status is None:
            unsure.append(v)
        else:
            safe += 1
    names = list(dict.fromkeys(r[0] for _, _, rs in hit for r in rs))
    out = []
    if hit:
        out.append(f"🔴 <b>{version} : touchée par {len(hit)} faille{'s' if len(hit) > 1 else ''}</b> des {DAYS} derniers jours")
        for v, c, rs in hit[:8]:
            name = rs[0][0] if rs else v.get("label") or v["id"]
            out.append(line(v["id"], f"{name} — {v.get('impact') or 'vulnérabilité'}", v.get("cvss"), bool(v.get("kev"))))
        if len(hit) > 8:
            out.append(f"… et {len(hit) - 8} autres")
        ends = [r for _, _, rs in hit for r in rs]
        if len(names) > 1:
            out.append(f"⚠️ Plusieurs logiciels ({escape(', '.join(names[:4]))}) : ne regarde que le tien.")
        elif ends:
            last = max(ends, key=lambda r: (vkey(r[2]), r[3]))
            out.append(f"<b>À faire :</b> passer à {'une version plus récente que ' if last[3] else ''}{escape(last[2])}"
                       + ("" if last[3] else " ou plus récent"))
        if safe:
            out.append(f"✅ {safe} autre{'s' if safe > 1 else ''} ne la touche{'nt' if safe > 1 else ''} pas")
    elif safe:
        out.append(f"✅ <b>{version} : hors des versions touchées</b> par {safe} faille{'s' if safe > 1 else ''} des {DAYS} derniers jours")
    else:
        out.append(f"🤷 <b>{version} : je ne peux pas trancher</b>")
    if unsure:
        out += ["", f"❔ {len(unsure)} à vérifier à la main (versions pas assez précises) :"]
        out += [line(v["id"], item_title(v), v.get("cvss"), bool(v.get("kev"))) for v in unsure[:4]]
        if len(unsure) > 4:
            out.append(f"… et {len(unsure) - 4} autres")
    if len(items) > MAX_CHECKED:
        out.append(f"⚠️ Vérifié : les {MAX_CHECKED} plus graves sur {len(items)}.")
    return "\n".join(out + ["", "<i>D'après les versions déclarées par les éditeurs sur cve.org.</i>"])
