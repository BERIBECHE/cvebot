"""Mise en forme des messages Telegram (parse_mode=HTML)."""
from __future__ import annotations

from html import escape
from typing import Dict, List, Optional, Sequence, Tuple

from .models import CVE, Level

TG_LIMIT = 4096
Keyboard = Optional[List[List[Dict[str, str]]]]

VECTOR_LABELS = {
    "AV": {"N": "🌐 Réseau", "A": "Réseau adjacent", "L": "Local", "P": "Physique"},
    "PR": {"N": "sans authentification", "L": "privilèges faibles", "H": "privilèges élevés"},
    "UI": {"N": "sans interaction", "R": "interaction utilisateur", "P": "interaction passive", "A": "interaction active"},
}


def describe_vector(vector: Optional[str]) -> str:
    if not vector:
        return ""
    parts = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
    out = [VECTOR_LABELS[k][parts[k]] for k in ("AV", "PR", "UI") if parts.get(k) in VECTOR_LABELS[k]]
    # Ancien format v2 : Au au lieu de PR
    if "Au" in parts and "PR" not in parts:
        out.append("sans authentification" if parts["Au"] == "N" else "authentification requise")
    return ", ".join(out)


def is_remote_unauth(vector: Optional[str]) -> bool:
    return bool(vector) and "AV:N" in vector and ("PR:N" in vector or "Au:N" in vector)


def truncate(text: str, n: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= n else text[: n - 1].rstrip() + "…"


def pick_refs(cve: CVE) -> List[Tuple[str, str]]:
    refs: List[Tuple[str, str]] = []
    advisory = next((r["url"] for r in cve.references if "Vendor Advisory" in r["tags"]), None)
    patch = next((r["url"] for r in cve.references if "Patch" in r["tags"] and r["url"] != advisory), None)
    exploit = next((r["url"] for r in cve.references if "Exploit" in r["tags"]), None)
    if advisory:
        refs.append(("📄 Avis éditeur", advisory))
    if patch:
        refs.append(("🩹 Correctif", patch))
    if exploit:
        refs.append(("💥 Exploit/PoC", exploit))
    return refs


def cve_keyboard(cve: CVE) -> Keyboard:
    row1 = [{"text": "NVD", "url": cve.nvd_url}, {"text": "CVE.org", "url": f"https://www.cve.org/CVERecord?id={cve.id}"}]
    if cve.kev:
        row1.append({"text": "CISA KEV", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"})
    rows = [row1]
    extra = [{"text": t, "url": u} for t, u in pick_refs(cve)]
    if extra:
        rows.append(extra)
    return rows


def format_cvss(cvss: Optional[float], version: Optional[str] = None, source: Optional[str] = None) -> str:
    if cvss is None:
        return "non scorée (analyse NVD en attente)"
    extra = ", ".join(x for x in (f"v{version}" if version else "", source or "") if x)
    return f"{cvss:.1f}" + (f" ({extra})" if extra else "")


def format_cve(cve: CVE, level: Level, product_names: Sequence[str], escalated: bool = False) -> Tuple[str, Keyboard]:
    head = f"{level.emoji} <b>{level.label}</b>"
    if escalated:
        head = f"⬆️ <b>ESCALADE</b> → {head}"
    lines = [f"{head} — <a href=\"{cve.nvd_url}\">{escape(cve.id)}</a>"]

    if product_names:
        lines.append(f"<b>Produits :</b> {escape(', '.join(product_names))}")
    elif cve.kev:
        lines.append(f"<b>Produit :</b> {escape(cve.kev.get('vendorProject', ''))} {escape(cve.kev.get('product', ''))}")

    cvss_line = f"<b>CVSS :</b> {format_cvss(cve.cvss, cve.cvss_version, cve.cvss_source)}"
    vec = describe_vector(cve.cvss_vector)
    if vec:
        cvss_line += f" · {escape(vec)}"
    if is_remote_unauth(cve.cvss_vector):
        cvss_line += " ⚠️"
    lines.append(cvss_line)

    if cve.epss is not None:
        pct = f" (percentile {cve.epss_percentile * 100:.0f})" if cve.epss_percentile is not None else ""
        lines.append(f"<b>EPSS :</b> {cve.epss * 100:.2f} %{pct}")

    if cve.kev:
        due = cve.kev.get("dueDate")
        ransom = cve.kev.get("knownRansomwareCampaignUse", "").lower() == "known"
        kev_line = "🚨 <b>Exploitée activement (CISA KEV)</b>"
        if due:
            kev_line += f" — échéance {escape(due)}"
        if ransom:
            kev_line += "\n💀 <b>Utilisée par des ransomwares</b>"
        lines.append(kev_line)
        if cve.kev.get("requiredAction"):
            lines.append(f"<b>Action :</b> {escape(truncate(cve.kev['requiredAction'], 200))}")

    if cve.cwes:
        lines.append(f"<b>CWE :</b> {escape(', '.join(cve.cwes[:3]))}")
    if cve.published:
        lines.append(f"<b>Publiée :</b> {escape(cve.published[:10])}")

    desc = cve.description or (cve.kev or {}).get("shortDescription", "")
    if desc:
        lines.append("")
        lines.append(f"<i>{escape(truncate(desc, 500))}</i>")
    return "\n".join(lines), cve_keyboard(cve)


def format_group(product: str, items: List[Tuple[CVE, Level]]) -> str:
    items = sorted(items, key=lambda x: (x[0].cvss or 0), reverse=True)
    lines = [f"🟠 <b>{len(items)} CVE HAUTES — {escape(product)}</b>", ""]
    for cve, _ in items[:40]:
        flag = " ⚠️" if is_remote_unauth(cve.cvss_vector) else ""
        lines.append(
            f"• <a href=\"{cve.nvd_url}\">{escape(cve.id)}</a> — {format_cvss(cve.cvss)}{flag}"
            f" — {escape(truncate(cve.description, 90))}"
        )
    if len(items) > 40:
        lines.append(f"… et {len(items) - 40} autres")
    lines.append("")
    lines.append("⚠️ = exploitable à distance sans authentification")
    return "\n".join(lines)


def format_certfr_alert(item: Dict) -> Tuple[str, Keyboard]:
    lines = [f"🇫🇷 🔴 <b>Alerte CERT-FR</b>", f"<b>{escape(item['title'])}</b>"]
    if item.get("cves"):
        lines.append(f"<b>CVE :</b> {escape(', '.join(item['cves'][:10]))}")
    if item.get("summary"):
        lines.append("")
        lines.append(f"<i>{escape(truncate(item['summary'], 500))}</i>")
    return "\n".join(lines), [[{"text": "Lire l'alerte", "url": item["link"]}]]


def format_source_error(source: str, error: str, recovered: bool = False) -> str:
    if recovered:
        return f"✅ Source <b>{escape(source)}</b> de nouveau disponible."
    return f"⚠️ Source <b>{escape(source)}</b> en erreur :\n<code>{escape(truncate(error, 300))}</code>"


def format_digest(pending: List[Dict], counts: Dict[int, int], escalations: int = 0) -> str:
    cves = [p for p in pending if p.get("type") == "cve"]
    avis = [p for p in pending if p.get("type") == "certfr"]
    lines = ["📰 <b>Digest CVE — dernières 24 h</b>", ""]
    lines.append(
        f"Alertes envoyées : 🔴 {counts.get(3, 0)} · 🟠 {counts.get(2, 0)}"
        + (f" · ⬆️ {escalations} escalade(s)" if escalations else "")
    )
    if cves:
        lines += ["", f"🟡 <b>{len(cves)} CVE de criticité moyenne / non scorées</b>"]
        by_prod: Dict[str, List[Dict]] = {}
        for c in cves:
            by_prod.setdefault((c.get("products") or ["Divers"])[0], []).append(c)
        for prod in sorted(by_prod):
            lines.append(f"\n<b>{escape(prod)}</b>")
            for c in sorted(by_prod[prod], key=lambda x: x.get("cvss") or 0, reverse=True)[:15]:
                lines.append(
                    f"• <a href=\"https://nvd.nist.gov/vuln/detail/{escape(c['id'])}\">{escape(c['id'])}</a>"
                    f" — {format_cvss(c.get('cvss'))} — {escape(truncate(c.get('desc', ''), 80))}"
                )
            if len(by_prod[prod]) > 15:
                lines.append(f"  … et {len(by_prod[prod]) - 15} autres")
    if avis:
        lines += ["", f"🇫🇷 <b>Avis CERT-FR concernant ta watchlist ({len(avis)})</b>"]
        for a in avis[:25]:
            lines.append(f"• <a href=\"{escape(a['link'])}\">{escape(a['title'])}</a>")
    if not cves and not avis:
        lines += ["", "Rien d'autre à signaler. ✅"]
    return "\n".join(lines)


def split_message(text: str, limit: int = TG_LIMIT) -> List[str]:
    """Découpe sur les sauts de ligne pour ne jamais casser une balise HTML."""
    if len(text) <= limit:
        return [text]
    chunks, cur = [], ""
    for line in text.split("\n"):
        while len(line) > limit:  # ligne seule trop longue (rare)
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
