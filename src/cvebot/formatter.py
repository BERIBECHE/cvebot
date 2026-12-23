"""Mise en forme des messages Telegram (parse_mode=HTML).

Principe : l'essentiel d'abord, en mots simples (quoi, gravité, exploitée ?, que faire),
le technique dans un bloc dépliable, des hashtags pour retrouver l'historique d'un produit.
"""
from __future__ import annotations

from datetime import datetime
import html
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .insights import Insight, access_words, classify, clean_desc, product_tag, risk_bar, slug


def escape(text: str) -> str:
    """Texte : apostrophes et guillemets laissés lisibles."""
    return html.escape(text or "", quote=False)


def attr(text: str) -> str:
    """Valeur d'attribut HTML (href)."""
    return html.escape(text or "", quote=True)
from .ai import PRIORITIES, plain_to_html
from .models import CVE, Level, cve_url

TG_LIMIT = 4096
BUDGET = 3900  # marge sous la limite Telegram (les balises comptent)
Keyboard = Optional[List[List[Dict[str, str]]]]

VECTOR_LABELS = {
    "AV": {"N": "🌐 Réseau", "A": "Réseau adjacent", "L": "Local", "P": "Physique"},
    "PR": {"N": "sans authentification", "L": "privilèges faibles", "H": "privilèges élevés"},
    "UI": {"N": "sans interaction", "R": "interaction utilisateur", "P": "interaction passive", "A": "interaction active"},
}
MONTHS_FR = {
    "Jan": "janvier", "Feb": "février", "Mar": "mars", "Apr": "avril", "May": "mai", "Jun": "juin",
    "Jul": "juillet", "Aug": "août", "Sep": "septembre", "Oct": "octobre", "Nov": "novembre", "Dec": "décembre",
}
MONTHS_NUM = ["janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre",
              "novembre", "décembre"]
DAYS = ["lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche"]
SEVERITY_FR = {
    "critical": "critique", "high": "haute", "important": "importante", "medium": "moyenne",
    "moderate": "modérée", "low": "faible", "informational": "informative",
}
LEVEL_WORD = {Level.CRITICAL: "critique", Level.HIGH: "haute", Level.MEDIUM: "moyenne"}


# ---------------------------------------------------------------- utilitaires
def describe_vector(vector: Optional[str]) -> str:
    if not vector:
        return ""
    parts = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
    out = [VECTOR_LABELS[k][parts[k]] for k in ("AV", "PR", "UI") if parts.get(k) in VECTOR_LABELS[k]]
    if "Au" in parts and "PR" not in parts:
        out.append("sans authentification" if parts["Au"] == "N" else "authentification requise")
    return ", ".join(out)


def is_remote_unauth(vector: Optional[str]) -> bool:
    return bool(vector) and "AV:N" in vector and ("PR:N" in vector or "Au:N" in vector)


def truncate(text: str, n: int) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= n else text[: n - 1].rstrip() + "…"


def format_cvss(cvss: Optional[float], version: Optional[str] = None, source: Optional[str] = None) -> str:
    if cvss is None:
        return "non scorée"
    extra = ", ".join(x for x in (f"v{version}" if version else "", source or "") if x)
    return f"{cvss:.1f}" + (f" ({extra})" if extra else "")


def severity_fr(s: str) -> str:
    return SEVERITY_FR.get((s or "").lower(), s or "")


def ms_doc_label(doc_id: str) -> str:
    year, _, mon = doc_id.partition("-")
    return f"{MONTHS_FR.get(mon, mon)} {year}"


def date_fr(iso_date: str) -> str:
    try:
        d = datetime.fromisoformat(iso_date[:10])
        return f"{d.day} {MONTHS_NUM[d.month - 1]} {d.year}"
    except (ValueError, IndexError):
        return iso_date[:10]


def day_title(d: datetime) -> str:
    return f"{DAYS[d.weekday()]} {d.day} {MONTHS_NUM[d.month - 1]}"


def hashtags(tags: Sequence[str]) -> str:
    seen: List[str] = []
    for t in tags:
        if t and t not in seen:
            seen.append(t)
    return " ".join(f"#{t}" for t in seen)


def fold(lines: Sequence[str]) -> str:
    """Bloc dépliable Telegram : replié par défaut, un appui l'ouvre."""
    body = "\n".join(lines).strip()
    return f"<blockquote expandable>{body}</blockquote>" if body else ""


def fit(head: List[str], folded: List[str], tail: List[str], limit: int = BUDGET, more: str = "… et {n} autres") -> str:
    """Assemble un message sous la limite Telegram : on remplit le bloc replié tant qu'il reste de la place."""
    fixed = len("\n".join(head + tail)) + 60
    kept: List[str] = []
    for i, line in enumerate(folded):
        if fixed + len("\n".join(kept + [line])) > limit:
            kept.append(more.format(n=len(folded) - i))
            break
        kept.append(line)
    parts = list(head)
    if kept:
        parts.append(fold(kept))
    return "\n".join(parts + tail)


def split_message(text: str, limit: int = TG_LIMIT) -> List[str]:
    """Découpe sur les sauts de ligne (secours : les messages sont normalement construits sous la limite)."""
    if len(text) <= limit:
        return [text]
    chunks, cur = [], ""
    for line in text.split("\n"):
        while len(line) > limit:
            if cur:
                chunks.append(cur)
                cur = ""
            chunks.append(line[:limit])
            line = line[limit:]
        candidate = f"{cur}\n{line}" if cur else line
        if len(candidate) > limit:
            chunks.append(cur)
            cur = line
        else:
            cur = candidate
    if cur:
        chunks.append(cur)
    return chunks


# ---------------------------------------------------------------- alerte CVE
def pick_refs(cve: CVE) -> List[Tuple[str, str]]:
    refs: List[Tuple[str, str]] = []
    patch = next((r["url"] for r in cve.references if "Patch" in r["tags"]), None)
    advisory = next((r["url"] for r in cve.references if "Vendor Advisory" in r["tags"] and r["url"] != patch), None)
    exploit = next((r["url"] for r in cve.references if "Exploit" in r["tags"]), None)
    if patch:
        refs.append(("🩹 Correctif", patch))
    if advisory:
        refs.append(("📄 Avis éditeur", advisory))
    if exploit:
        refs.append(("💥 Exploit", exploit))
    return refs


MUTE_DAYS = 7


def action_row(cve_id: str) -> List[Dict]:
    """Boutons de suivi : traités au prochain passage du bot (≤ 5 min)."""
    return [
        {"text": "✅ Traité", "callback_data": f"done:{cve_id}"},
        {"text": f"🔕 Sourdine {MUTE_DAYS} j", "callback_data": f"mute:{cve_id}"},
    ]


def status_row(kind: str, cve_id: str, until: Optional[datetime] = None) -> List[Dict]:
    """Ligne qui remplace les boutons de suivi une fois le choix fait (un tap pour annuler)."""
    if kind == "done":
        return [{"text": "✅ Traité · annuler", "callback_data": f"undo:{cve_id}"}]
    if kind == "mute":
        end = f" jusqu'au {until:%d/%m}" if until else ""
        return [{"text": f"🔕 En sourdine{end} · annuler", "callback_data": f"unmute:{cve_id}"}]
    return action_row(cve_id)


WATCH_PREFIXES = ("unw:", "rew:")


def unwatch_row(product: str) -> Optional[List[Dict]]:
    """Bouton « Ne plus suivre » : retire le produit de la watchlist (un tap pour annuler)."""
    data = f"unw:{product}"
    if len(data.encode()) > 64:  # limite Telegram de callback_data
        return None
    return [{"text": f"🗑 Ne plus suivre {product}", "callback_data": data}]


def unwatch_rows(products: List[str], limit: int = 3) -> Keyboard:
    rows = [unwatch_row(p) for p in dict.fromkeys(products)]
    return [r for r in rows if r][:limit]


def unwatched_row(product: str) -> List[Dict]:
    return [{"text": f"🗑 {product} n'est plus suivi · annuler", "callback_data": f"rew:{product}"}]


def is_watch_row(row: List[Dict]) -> bool:
    return any(str(b.get("callback_data", "")).startswith(WATCH_PREFIXES) for b in row)


def replace_action_row(keyboard: Keyboard, row: List[Dict]) -> Keyboard:
    """Remplace la ligne ✅ Traité / 🔕 Sourdine d'un clavier existant (les boutons « Ne plus suivre » restent)."""
    rows = list(keyboard or [])
    for i, r in enumerate(rows):
        if any("callback_data" in b for b in r) and not is_watch_row(r):
            rows[i] = row
            return rows
    return rows + [row]


def replace_watch_row(keyboard: Keyboard, product: str, row: List[Dict]) -> Keyboard:
    """Remplace le bouton « Ne plus suivre <produit> » (ou son annulation) d'un clavier existant."""
    datas = {f"unw:{product}", f"rew:{product}"}
    return [row if any(b.get("callback_data") in datas for b in r) else r for r in (keyboard or [])]


AI_PREFIX = "ai:"


def ai_row(cve_id: str) -> List[Dict]:
    return [{"text": "🧠 Analyse détaillée", "callback_data": f"{AI_PREFIX}{cve_id}"}]


def without_ai_row(keyboard: Keyboard) -> List[List[Dict]]:
    return [r for r in (keyboard or []) if not any(str(b.get("callback_data", "")).startswith(AI_PREFIX) for b in r)]


def ai_lines(ai: Dict[str, str]) -> List[str]:
    """Analyse d'Opus : priorité motivée, protection en attendant, comment vérifier."""
    lines = [f"<b>Priorité :</b> {PRIORITIES[ai['priorite']]}" + (f" — {escape(truncate(ai['raison'], 160))}" if ai["raison"] else "")]
    for title, key, size in (("En attendant", "attente", 260), ("Qui est touché", "concerne", 220),
                             ("Vérifier", "verifier", 220)):
        if ai.get(key):
            lines.append(f"<b>{title} :</b> {escape(truncate(ai[key], size))}")
    return lines


def format_analysis(cve: CVE, ins: Insight, ai: Dict[str, str]) -> str:
    """Analyse demandée par le bouton 🧠, envoyée en réponse à l'alerte."""
    head = [f"🧠 <b>{escape(ins.label)} — {escape(ins.impact)}</b>", escape(truncate(ai["resume"], 400)), ""]
    return "\n".join(head + ai_lines(ai) + [f"<b>À faire :</b> {escape(truncate(ins.action, 220))}", "",
                                            f"<i>{escape(cve.id)} · analyse par Claude Opus 5.6, à recouper avec l'avis de l'éditeur</i>"])


def format_answer(answer: str, sources: Sequence[Tuple[str, str]]) -> str:
    text = plain_to_html(truncate_lines(answer, 3000))
    if sources:
        text += "\n\n<b>Sources :</b>\n" + "\n".join(f"• <a href=\"{attr(u)}\">{escape(truncate(t, 70))}</a>" for t, u in sources)
    return "🧠 " + text


def truncate_lines(text: str, n: int) -> str:
    return text if len(text) <= n else text[:n].rsplit("\n", 1)[0].rstrip() + "\n…"


def cve_keyboard(cve: CVE) -> Keyboard:
    row = [{"text": t, "url": u} for t, u in pick_refs(cve)][:2]
    row.append({"text": "🔍 Détails", "url": cve.nvd_url})
    rows = [row]
    if cve.kev:
        rows.append([{"text": "🚨 Catalogue CISA", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"}])
    rows.append(action_row(cve.id))
    return rows


def technical_lines(cve: CVE, vendor_note: str = "") -> List[str]:
    lines = []
    desc = clean_desc(cve.description_fr or cve.description or (cve.kev or {}).get("shortDescription", ""))
    if desc:
        lines += [escape(truncate(desc, 600)), ""]
    meta = [f"<code>{escape(cve.id)}</code>"]
    if cve.published:
        meta.append(f"publiée le {date_fr(cve.published)}")
    if cve.cwes:
        meta.append(escape(", ".join(cve.cwes[:2])))
    lines.append(" · ".join(meta))
    if cve.cvss is not None:
        tech = f"CVSS {format_cvss(cve.cvss, cve.cvss_version, cve.cvss_source)}"
        if cve.cvss_vector:
            tech += f" <code>{escape(cve.cvss_vector)}</code>"
        lines.append(tech)
    if cve.epss is not None:
        pct = f", percentile {cve.epss_percentile * 100:.0f}" if cve.epss_percentile is not None else ""
        lines.append(f"EPSS {cve.epss * 100:.2f} %{pct}")
    if vendor_note:
        lines.append(vendor_note)
    return lines


def format_cve(
    cve: CVE,
    level: Level,
    ins: Insight,
    escalated: bool = False,
    reason: str = "",
    prefix: str = "",
    ai: Optional[Dict[str, str]] = None,
) -> Tuple[str, Keyboard]:
    lines = []
    if prefix:
        lines.append(prefix)
    if escalated:
        why = reason or ("entrée dans la liste des failles exploitées" if cve.kev else "risque d'exploitation en hausse")
        lines.append(f"⬆️ <b>Escalade</b> — {escape(why)}")
    lines.append(f"{level.emoji} <b>{escape(ins.label)} — {escape(ins.impact)}</b>")
    sub = ins.risk + (f" · {ins.access}" if ins.access else "")
    lines.append(escape(sub))
    if ai:
        lines += [f"🧠 {escape(truncate(ai['resume'], 400))}", ""]
    lines.append(f"<b>Exploitée ?</b> {ins.exploitation}")
    if cve.versions:
        lines.append(f"<b>Versions touchées :</b> {escape(truncate(' ; '.join(cve.versions), 240))}")
    lines.append(f"<b>À faire :</b> {escape(truncate(ins.action, 220))}")
    if ai:
        lines += ai_lines(ai)
    lines.append(fold(technical_lines(cve, getattr(cve, "vendor_note", ""))))
    lines.append(hashtags(ins.tags + [slug(LEVEL_WORD[level])]))
    return "\n".join(l for l in lines if l is not None), cve_keyboard(cve)


def group_line(cve: CVE, ins: Insight) -> str:
    score = f"{cve.cvss:.1f}" if cve.cvss is not None else "—"
    flag = " 🌐" if ins.remote_unauth else ""
    desc = truncate(clean_desc(cve.description_fr or cve.description), 80)
    return f"{ins.impact_emoji} <b>{score}</b>{flag} <a href=\"{cve.nvd_url}\">{escape(ins.impact)}</a> — {escape(desc)}"


def impact_summary(insights: Sequence[Insight], top: int = 4) -> str:
    counts: Dict[Tuple[str, str], int] = {}
    for i in insights:
        counts[(i.impact_emoji, i.impact)] = counts.get((i.impact_emoji, i.impact), 0) + 1
    parts = [f"{e} {escape(lbl)}" + (f" ×{n}" if n > 1 else "") for (e, lbl), n in sorted(counts.items(), key=lambda x: -x[1])[:top]]
    return " · ".join(parts)


def format_group(product: str, items: List[Tuple[CVE, Insight]]) -> str:
    items = sorted(items, key=lambda x: (x[1].remote_unauth, x[0].cvss or 0), reverse=True)
    head = [
        f"🟠 <b>{escape(product)} — {len(items)} failles importantes</b>",
        impact_summary([i for _, i in items]),
        "",
    ]
    head += [group_line(c, i) for c, i in items[:5]]
    rest = [group_line(c, i) for c, i in items[5:]]
    tail = ["🌐 = exploitable à distance sans compte", hashtags([slug(product), "haute"])]
    return fit(head, rest, tail)


def format_batch(groups: List[Tuple[str, List[Tuple[CVE, Insight]]]]) -> str:
    """Toutes les HAUTES d'un même passage en un seul message, par produit."""
    groups = sorted(groups, key=lambda g: (-len(g[1]), g[0]))
    if len(groups) == 1:
        return format_group(*groups[0])
    total = sum(len(items) for _, items in groups)
    head = [
        f"🟠 <b>{total} failles importantes</b> · {escape(', '.join(p for p, _ in groups[:4]))}"
        + (" …" if len(groups) > 4 else ""),
        impact_summary([i for _, items in groups for _, i in items]),
    ]
    folded: List[str] = []
    for product, items in groups:
        items = sorted(items, key=lambda x: (x[1].remote_unauth, x[0].cvss or 0), reverse=True)
        block = ["", f"<b>{escape(product)}</b>"] + [group_line(c, i) for c, i in items]
        if len(head) + len(block) <= 14:
            head += block
        else:
            folded += [l for l in block if l]
    tail = ["🌐 = exploitable à distance sans compte", hashtags([slug(p) for p, _ in groups[:5]] + ["haute"])]
    return fit(head, folded, tail)


# ---------------------------------------------------------------- avis éditeurs
def format_advisory_batch(vendor: str, items: List[Tuple[Any, Level, str]]) -> str:
    """Plusieurs avis d'un même éditeur dans un passage (ex. Fortinet le 2e mardi du mois) : un seul message."""
    top = max(level for _, level, _ in items)
    head = [f"{top.emoji} <b>{escape(vendor)} : {len(items)} nouveaux avis de sécurité</b>"]
    items = sorted(items, key=lambda x: (x[1], x[0].cvss or 0), reverse=True)
    lines = []
    for adv, level, title in items:
        sev = f"CVSS {adv.cvss:.1f}" if adv.cvss is not None else severity_fr(adv.rating) if adv.rating else ""
        lines.append(f"{level.emoji} <a href=\"{escape(adv.link)}\">{escape(truncate(title, 90))}</a>"
                     + (f" · {escape(sev)}" if sev else ""))
    tail = [f"<b>À faire :</b> appliquer les correctifs {escape(vendor)} concernés",
            hashtags([slug(vendor), "avis_editeur"])]
    return fit(head + lines[:10], lines[10:], tail)


def format_advisory(adv, level: Level, title: str, summary: str) -> Tuple[str, Keyboard]:
    key, emoji, impact = classify(f"{adv.title} {adv.summary}")
    lines = [f"{level.emoji} <b>{escape(adv.vendor)} — {escape(impact)}</b>", escape(title)]
    if adv.cvss is not None:
        lines.append(escape(risk_bar(adv.cvss)))
    if adv.rating:
        lines.append(f"Sévérité {escape(adv.vendor)} : <b>{escape(severity_fr(adv.rating))}</b>")
    lines.append(f"<b>À faire :</b> appliquer le correctif {escape(adv.vendor)} (voir l'avis)")
    tech = [escape(truncate(summary, 600))] if summary else []
    if adv.cves:
        tech += ["", " · ".join(f"<code>{escape(c)}</code>" for c in adv.cves[:8])]
    lines.append(fold(tech))
    lines.append(hashtags([slug(adv.vendor), slug(LEVEL_WORD[level]), "avis_editeur"]))
    return "\n".join(l for l in lines if l), [[{"text": f"📄 Avis {adv.vendor}", "url": adv.link}]]


def format_ms_zero_day(v, title: str, escalated: bool = False, month: str = "") -> Tuple[str, Keyboard]:
    key, emoji, impact = classify(v.title, v.cwe, "AV:N" in (v.vector or ""))
    lines = []
    if escalated:
        lines.append("⬆️ <b>Escalade</b> — Microsoft signale désormais une exploitation active")
    lines.append(f"🔴 <b>{escape(v.component or 'Microsoft')} — {escape(impact)}</b>")
    sub = risk_bar(v.cvss) + (f" · {access_words(v.vector)}" if v.vector else "")
    lines.append(escape(sub))
    lines.append("<b>Exploitée ?</b> 🚨 <b>Oui, zero-day</b> (selon Microsoft)")
    lines.append(f"<b>À faire :</b> installer en priorité les mises à jour Microsoft{(' de ' + escape(month)) if month else ''}")
    tech = [escape(title), "", f"<code>{escape(v.cve)}</code> · sévérité Microsoft : {escape(severity_fr(v.severity))}"]
    if v.disclosed:
        tech.append("Divulguée publiquement avant le correctif")
    lines.append(fold(tech))
    lines.append(hashtags(["microsoft", "zeroday", "critique"]))
    return "\n".join(lines), [[
        {"text": "📄 Guide Microsoft", "url": v.url},
        {"text": "🔍 Détails", "url": cve_url(v.cve)},
    ], action_row(v.cve)]


def format_patch_tuesday(doc_id: str, vulns: List, titles: Dict[str, str], oob: bool = False) -> str:
    crit = [v for v in vulns if (v.severity or "").lower() == "critical"]
    expl = [v for v in vulns if v.exploited]
    disc = [v for v in vulns if v.disclosed and not v.exploited]
    remote = [v for v in vulns if is_remote_unauth(v.vector)]
    title = "Microsoft — mise à jour hors cycle" if oob else f"Patch Tuesday Microsoft — {ms_doc_label(doc_id)}"
    head = [
        f"🪟 <b>{escape(title)}</b>",
        f"<b>{len(vulns)}</b> failles · 🚨 <b>{len(expl)}</b> exploitée(s) · 🔴 <b>{len(crit)}</b> critique(s)"
        f" · 🌐 {len(remote)} à distance sans compte",
        "",
    ]

    def line(v) -> str:
        flag = " 🌐" if is_remote_unauth(v.vector) else ""
        score = f"{v.cvss:.1f}" if v.cvss is not None else "—"
        return (f"<b>{score}</b>{flag} <a href=\"{v.url}\">{escape(v.component or v.cve)}</a> — "
                f"{escape(truncate(titles.get(v.cve, v.title), 70))}")

    if expl:
        head += ["🚨 <b>Zero-day à corriger d'abord</b>"] + [line(v) for v in expl] + [""]
    by_comp: Dict[str, List] = {}
    for v in crit:
        by_comp.setdefault(v.component or "Autre", []).append(v)
    comps = sorted(by_comp, key=lambda c: (-max((x.cvss or 0) for x in by_comp[c]), -len(by_comp[c])))
    if comps:
        head.append("🔴 <b>Critiques, par composant</b>")
        for comp in comps[:6]:
            items = by_comp[comp]
            best = max((x.cvss or 0) for x in items)
            head.append(f"• {escape(comp)} ({len(items)}) — jusqu'à <b>{best:.1f}</b>")
    folded = [f"• {escape(c)} ({len(by_comp[c])})" for c in comps[6:]]
    if disc:
        folded += ["", "📣 Divulguées publiquement"] + [line(v) for v in disc[:10]]
    top = sorted([v for v in vulns if v not in crit and v not in expl and (v.cvss or 0) >= 8.8],
                 key=lambda x: x.cvss or 0, reverse=True)
    if top:
        folded += ["", f"🟠 Importantes notées 8.8 ou plus ({len(top)})"] + [line(v) for v in top]
    tail = ["<b>À faire :</b> déployer les mises à jour du mois, zero-day et serveurs exposés d'abord",
            hashtags(["microsoft", "patch_tuesday"])]
    return fit(head, folded, tail)


# ---------------------------------------------------------------- divers
def format_certfr_alert(item: Dict) -> Tuple[str, Keyboard]:
    lines = ["🇫🇷 🔴 <b>Alerte CERT-FR</b>", f"<b>{escape(item['title'])}</b>"]
    tech = [escape(truncate(item.get("summary", ""), 600))] if item.get("summary") else []
    if item.get("cves"):
        tech += ["", " · ".join(f"<code>{escape(c)}</code>" for c in item["cves"][:10])]
    lines.append(fold(tech))
    lines.append(hashtags(["certfr", "critique"]))
    return "\n".join(l for l in lines if l), [[{"text": "📄 Lire l'alerte", "url": item["link"]}]]


def format_source_error(source: str, error: str, recovered: bool = False) -> str:
    if recovered:
        return f"✅ La source <b>{escape(source)}</b> répond de nouveau."
    return (f"⚠️ La source <b>{escape(source)}</b> ne répond plus depuis 30 min. Je réessaie à chaque passage.\n"
            f"<code>{escape(truncate(error, 250))}</code>")


# ---------------------------------------------------------------- digest
def top_line(i: int, item: Dict) -> str:
    emoji = {3: "🔴", 2: "🟠"}.get(item.get("level", 2), "🟡")
    url = item.get("link") or cve_url(item['id'])
    label = item.get("label") or " / ".join(item.get("products") or []) or item["id"]
    impact = item.get("impact") or classify(item.get("desc", ""))[2]
    title = f"{label} — {impact}"
    extra = []
    if item.get("kev"):
        extra.append("🚨 exploitée")
    elif item.get("remote"):
        extra.append("🌐 à distance")
    if item.get("fix"):
        extra.append(truncate(item["fix"], 60))
    return f"{i}. {emoji} <a href=\"{attr(url)}\">{escape(title)}</a>" + (f" · {escape(' · '.join(extra))}" if extra else "")


def night_line(p: Dict) -> str:
    if p.get("type") == "vendor":
        return f"🟠 {escape(p['vendor'])} : <a href=\"{attr(p['link'])}\">{escape(truncate(p['title'], 90))}</a>"
    url = cve_url(p['id'])
    label = p.get("label") or " / ".join(p.get("products") or []) or p["id"]
    impact = p.get("impact") or classify(p.get("desc", ""))[2]
    score = f" {p['cvss']:.1f}" if p.get("cvss") is not None else ""
    flag = " · 🌐" if p.get("remote") else ""
    return f"🟠{score} <a href=\"{attr(url)}\">{escape(label)} — {escape(impact)}</a>{flag}"


def night_lines(items: List[Dict]) -> Tuple[List[str], List[str]]:
    """Failles de la nuit : un produit qui en a 3 ou plus tient sur une ligne, son détail est replié."""
    def rank(p: Dict) -> Tuple[bool, float]:
        return bool(p.get("remote")), p.get("cvss") or 0

    groups: Dict[str, List[Dict]] = {}
    for p in items:
        key = p.get("link") if p.get("type") == "vendor" else (p.get("products") or [p.get("label") or p["id"]])[0]
        groups.setdefault(str(key), []).append(p)
    shown, folded = [], []
    for name, group in sorted(groups.items(), key=lambda g: max(map(rank, g[1])), reverse=True):
        group.sort(key=rank, reverse=True)
        if len(group) < 3:
            shown += [night_line(p) for p in group]
            continue
        remote = sum(bool(p.get("remote")) for p in group)
        top = max(p.get("cvss") or 0 for p in group)
        shown.append(f"🟠 <b>{escape(name)}</b> : {len(group)} failles" + (f", jusqu'à {top:.1f}" if top else "")
                     + (f" · 🌐 {remote} à distance" if remote else ""))
        folded += [f"<b>{escape(name)}</b> ({len(group)})"] + [night_line(p) for p in group]
    return shown, folded


def format_digest(
    pending: List[Dict],
    counts: Dict[int, int],
    escalations: int = 0,
    top: Sequence[Dict] = (),
    handled: int = 0,
    health: str = "",
    today: Optional[datetime] = None,
    brief: str = "",
) -> str:
    today = today or datetime.now()
    night = [p for p in pending if p.get("level", 1) >= 2]  # 🟠 gardées pendant les heures calmes
    pending = [p for p in pending if p.get("level", 1) < 2]
    cves = [p for p in pending if p.get("type") == "cve"]
    avis = [p for p in pending if p.get("type") == "certfr"]
    vendors = [p for p in pending if p.get("type") == "vendor"]
    head = [f"📰 <b>Ta veille du {day_title(today)}</b>"]
    stats = [f"🔴 <b>{counts.get(3, 0)}</b> critique(s)", f"🟠 <b>{counts.get(2, 0)}</b> haute(s)",
             f"🟡 <b>{len(cves) + len(vendors)}</b> moyenne(s)"]
    if escalations:
        stats.append(f"⬆️ {escalations} escalade(s)")
    if handled:
        stats.append(f"✅ {handled} traitée(s)")
    head.append(" · ".join(stats) + " <i>(24 h)</i>")
    if health:
        head.append(health)
    if brief:
        head += ["", f"🧠 {escape(truncate(brief, 700))}"]
    if top:
        head += ["", "🎯 <b>À traiter en priorité</b>"] + [top_line(i + 1, t) for i, t in enumerate(top)]
    night_folded: List[str] = []
    if night:
        lines, details = night_lines(night)
        head += ["", f"🌙 <b>Arrivées la nuit / le week-end ({len(night)})</b>"] + lines[:8]
        night_folded = lines[8:] + details
    elif not counts.get(3) and not counts.get(2):
        head += ["", "✅ Aucune alerte importante ces dernières 24 h."]

    folded: List[str] = list(night_folded)
    if cves:
        by_prod: Dict[str, List[Dict]] = {}
        for c in cves:
            by_prod.setdefault(c.get("label") or (c.get("products") or ["Divers"])[0], []).append(c)
        folded.append(f"🟡 <b>Moyennes, par produit ({len(cves)})</b>")
        for prod in sorted(by_prod, key=lambda p: -len(by_prod[p])):
            items = sorted(by_prod[prod], key=lambda x: x.get("cvss") or 0, reverse=True)
            folded.append(f"<b>{escape(prod)}</b> ({len(items)})")
            shown = 6 if len(items) <= 20 else 3
            for c in items[:shown]:
                score = f"{c['cvss']:.1f}" if c.get("cvss") is not None else "—"
                desc = clean_desc(c.get("desc", ""))
                what = c.get("impact") or classify(desc)[2]
                folded.append(
                    f"  {score} <a href=\"{attr(cve_url(c['id']))}\">{escape(what)}</a>"
                    f" — {escape(truncate(desc, 70))}"
                )
            if len(items) > shown:
                folded.append(f"  … et {len(items) - shown} autres")
    if vendors:
        folded += ["", f"📢 <b>Avis éditeurs moyens ({len(vendors)})</b>"]
        for a in vendors:
            sev = f" — {escape(a['severity'])}" if a.get("severity") else ""
            folded.append(f"• {escape(a['vendor'])} : <a href=\"{attr(a['link'])}\">{escape(truncate(a['title'], 90))}</a>{sev}")
    if avis:
        folded += ["", f"🇫🇷 <b>CERT-FR concernant ta watchlist ({len(avis)})</b>"]
        folded += [f"• <a href=\"{attr(a['link'])}\">{escape(truncate(a['title'], 100))}</a>" for a in avis]
    tail = []
    if folded:
        head += ["", "Le reste, replié ci-dessous 👇"]
    tail.append(hashtags(["digest"]))
    return fit(head, folded, tail, more="… et {n} lignes de plus (/search pour chercher)")
