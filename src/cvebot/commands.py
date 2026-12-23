"""Commandes Telegram, traitées au début de chaque exécution (mode GitHub Actions)."""
from __future__ import annotations

import logging
import re
from datetime import timedelta
from html import escape
from typing import TYPE_CHECKING, Callable, Dict, List, Optional

from .formatter import (MUTE_DAYS, ai_row, without_ai_row, format_cve, format_cvss, replace_action_row, replace_watch_row, status_row, truncate,
                        is_watch_row, unwatch_row, unwatch_rows, unwatched_row)
from .insights import build as build_insight
from .matcher import norm, product_from_term
from .models import Level
from .state import iso, now_utc, parse_iso

if TYPE_CHECKING:  # pragma: no cover
    from .main import Bot

log = logging.getLogger(__name__)

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
VENDOR_KEYS = {"microsoft": "Microsoft", "fortinet": "Fortinet", "cisco": "Cisco"}
DURATION_RE = re.compile(r"^(\d+)\s*([hdjw])$", re.IGNORECASE)

COMMANDS = [
    {"command": "watch", "description": "Surveiller un produit : /watch zabbix"},
    {"command": "unwatch", "description": "Ne plus surveiller : /unwatch zabbix (ou en réponse à une alerte)"},
    {"command": "list", "description": "Afficher la watchlist"},
    {"command": "cve", "description": "Fiche d'une CVE : /cve CVE-2024-3400"},
    {"command": "search", "description": "CVE des 7 derniers jours : /search fortios"},
    {"command": "last", "description": "Renvoyer la dernière alerte (ou /last CVE-…)"},
    {"command": "digest", "description": "Envoyer le digest maintenant"},
    {"command": "mute", "description": "Sourdine produit, éditeur ou CVE : /mute microsoft 2d"},
    {"command": "unmute", "description": "Retirer une sourdine"},
    {"command": "threshold", "description": "Seuil CVSS d'alerte : /threshold 8"},
    {"command": "bilan", "description": "Bilan des 7 derniers jours, en image"},
    {"command": "ask", "description": "Poser une question à Claude : /ask, ou écrire directement"},
    {"command": "status", "description": "État du bot et des sources"},
    {"command": "help", "description": "Aide"},
]

HELP = "🤖 <b>Bot de veille CVE</b>\n\n" + "\n".join(
    f"/{c['command']} — {escape(c['description'])}" for c in COMMANDS
) + (
    "\n\nSous chaque alerte : <b>✅ Traité</b> (sort du Top 3 du digest) ou <b>🔕 Sourdine 7 j</b>, et <b>🗑 Ne plus suivre</b>"
    " le produit (comme /unwatch) ; un tap sur le bouton affiché ensuite annule."
    "\n<i>Hébergé sur GitHub Actions : commandes et boutons pris en compte sous 2 à 3 min.</i>"
    "\n\n🧠 <b>Questions libres</b> : écris au bot comme à un collègue, ou réponds à une alerte"
    " (« on est en 2026.2, on est touchés ? », « qu'est-ce que je traite en premier cette semaine ? »)."
)


def parse_duration(s: str) -> timedelta:
    m = DURATION_RE.match(s.strip())
    if not m:
        raise ValueError("durée invalide (ex. 12h, 7d, 2w)")
    n, unit = int(m.group(1)), m.group(2).lower()
    return {"h": timedelta(hours=n), "d": timedelta(days=n), "j": timedelta(days=n), "w": timedelta(weeks=n)}[unit]


def cmd_help(bot: "Bot", arg: str) -> str:
    return HELP


def cmd_watch(bot: "Bot", arg: str) -> str:
    if not arg:
        return "Usage : /watch &lt;produit ou éditeur&gt;"
    if bot.watchlist.find(arg):
        return f"« {escape(arg)} » est déjà surveillé."
    removed = bot.state["removed_watch"]
    if arg.lower() in [r.lower() for r in removed]:
        bot.state["removed_watch"] = [r for r in removed if r.lower() != arg.lower()]
    else:
        bot.state["extra_watch"].append(product_from_term(arg).to_dict())
    bot.reload_watchlist()
    return f"✅ « {escape(arg)} » ajouté à la watchlist (CPE <code>{escape(norm(arg))}</code> + mot-clé)."


def cmd_unwatch(bot: "Bot", arg: str) -> str:
    p = bot.watchlist.find(arg) if arg else None
    if not p:
        return f"« {escape(arg)} » n'est pas dans la watchlist. Voir /list."
    extra = bot.state["extra_watch"]
    if any(e["name"].lower() == p.name.lower() for e in extra):
        bot.state["extra_watch"] = [e for e in extra if e["name"].lower() != p.name.lower()]
    else:
        bot.state["removed_watch"].append(p.name)
    bot.reload_watchlist()
    return f"🗑 « {escape(p.name)} » retiré de la watchlist."


def cmd_list(bot: "Bot", arg: str) -> str:
    by_cat: Dict[str, List[str]] = {}
    for p in bot.watchlist.products:
        label = p.name + (" 🔇" if bot.state.is_muted(p.name) else "")
        by_cat.setdefault(p.category, []).append(label)
    lines = [f"📋 <b>Watchlist ({len(bot.watchlist.products)} produits)</b>"]
    for cat in sorted(by_cat):
        lines.append(f"\n<b>{escape(cat)}</b>\n" + escape(", ".join(sorted(by_cat[cat]))))
    th = bot.th
    lines.append(
        f"\n<b>Seuils :</b> alerte CVSS ≥ {th['min_cvss_alert']} · digest ≥ {th['min_cvss_digest']}"
        f" · critique CVSS ≥ {th['critical_cvss']} + EPSS ≥ {th['critical_epss']:.0%}"
        f" · EPSS seul ≥ {th['high_epss']:.0%}"
    )
    return "\n".join(lines)


def cmd_cve(bot: "Bot", arg: str) -> None:
    arg = arg.strip().upper()
    if not CVE_ID_RE.match(arg):
        bot.tg.send("Usage : /cve CVE-2024-3400")
        return
    cve = bot.lookup(arg)
    if not cve:
        bot.tg.send(f"{escape(arg)} introuvable (NVD et cve.org).")
        return
    products = bot.watchlist.match(cve)
    level = bot.level_for(cve, products) or Level.MEDIUM
    bot.translate_cves([cve], 500)
    known = bot.analyst.cached(cve.id)
    text, kb = format_cve(cve, level, build_insight(cve, products), ai=known)
    if bot.analyst.on and not known:
        kb = kb + [ai_row(cve.id)]
    if not products:
        text += "\n\n<i>Hors watchlist.</i>"
    bot.tg.send(text, kb)


def cmd_search(bot: "Bot", arg: str) -> str:
    if len(arg.strip()) < 2:
        return "Usage : /search &lt;mot-clé&gt;"
    cves = [c for c in bot.nvd.search(arg.strip(), days=7) if not c.rejected]
    if not cves:
        return f"Aucune CVE publiée ces 7 derniers jours pour « {escape(arg)} »."
    cves.sort(key=lambda c: c.cvss or 0, reverse=True)
    lines = [f"🔎 <b>{len(cves)} CVE (7 j) pour « {escape(arg)} »</b>", ""]
    bot.translate_cves(cves[:15], 110)
    for c in cves[:15]:
        lines.append(
            f"• <a href=\"{c.nvd_url}\">{escape(c.id)}</a> — {format_cvss(c.cvss)} — "
            f"{escape(truncate(c.description_fr or c.description, 100))}"
        )
    if len(cves) > 15:
        lines.append(f"… et {len(cves) - 15} autres")
    return "\n".join(lines)


def cmd_last(bot: "Bot", arg: str) -> str:
    return bot.resend(arg or None)


def cmd_digest(bot: "Bot", arg: str) -> None:
    bot.send_digest()


def cmd_bilan(bot: "Bot", arg: str) -> None:
    bot.send_bilan()


NO_AI = ("🧠 Les questions libres demandent une clé API Claude (secret GitHub <code>ANTHROPIC_API_KEY</code>)."
         " Les commandes, elles, fonctionnent sans : /help")


def queue_question(bot: "Bot", text: str, replied: str = "", message_id: Optional[int] = None) -> str:
    """La réponse part en fin de passage : une question ne retarde jamais une alerte."""
    if not text.strip():
        return "Usage : /ask &lt;question&gt;, ou écris directement ta question."
    if not bot.analyst.on:
        return NO_AI
    bot.ai_requests.append({"kind": "ask", "text": text.strip(), "replied": replied, "message_id": message_id})
    return ""


def cmd_mute(bot: "Bot", arg: str) -> str:
    parts = arg.split()
    if not parts:
        return "Usage : /mute &lt;produit|CVE&gt; [durée, ex. 12h, 7d, 2w — défaut 7d]"
    if len(parts) > 1 and DURATION_RE.match(parts[-1]):
        dur_s, target = parts[-1], " ".join(parts[:-1])
    else:
        dur_s, target = "7d", " ".join(parts)
    try:
        until = now_utc() + parse_duration(dur_s)
    except ValueError as exc:
        return str(exc)
    p = bot.watchlist.find(target)
    if CVE_ID_RE.match(target):
        key = target.upper()
    elif target.lower() in VENDOR_KEYS:
        key = VENDOR_KEYS[target.lower()]  # coupe aussi les avis éditeur
    else:
        key = p.name if p else None
    if not key:
        return f"« {escape(target)} » n'est ni un produit de la watchlist, ni un éditeur (microsoft, fortinet, cisco), ni un ID CVE."
    bot.state.mute(key, until)
    return f"🔇 « {escape(key)} » en sourdine jusqu'au {until:%d/%m/%Y %H:%M} UTC."


def cmd_unmute(bot: "Bot", arg: str) -> str:
    t = arg.strip()
    p = bot.watchlist.find(t)
    for key in (VENDOR_KEYS.get(t.lower()), p.name if p else None, t.upper(), t):
        if key and bot.state.unmute(key):
            return f"🔔 « {escape(key)} » réactivé."
    return f"« {escape(t)} » n'était pas en sourdine."


def cmd_threshold(bot: "Bot", arg: str) -> str:
    if arg.strip().lower() in ("reset", "defaut", "défaut"):
        bot.state["threshold_override"] = None
    else:
        try:
            v = float(arg.replace(",", "."))
            if not 0 <= v <= 10:
                raise ValueError
        except ValueError:
            return "Usage : /threshold &lt;0-10&gt; ou /threshold reset"
        bot.state["threshold_override"] = v
    bot.reload_thresholds()
    return f"🎚 Seuil d'alerte immédiate : CVSS ≥ {bot.th['min_cvss_alert']}"


def cmd_status(bot: "Bot", arg: str) -> str:
    st = bot.state
    lines = ["📊 <b>Statut</b>"]
    if st["last_run"]:
        lines.append(f"Dernière exécution : {parse_iso(st['last_run']):%d/%m %H:%M} UTC")
    if st["last_nvd_check"]:
        lines.append(f"Dernière collecte NVD : {parse_iso(st['last_nvd_check']):%d/%m %H:%M} UTC")
    stats = st["last_run_stats"]
    if stats:
        lines.append(
            f"Dernier run : {stats.get('nvd', 0)} CVE analysées, {stats.get('matched', 0)} dans la watchlist, "
            f"{stats.get('alerts', 0)} alertes"
        )
    week = [h for h in st["history"] if parse_iso(h["ts"]) > now_utc() - timedelta(days=7)]
    lines.append(
        f"7 derniers jours : 🔴 {sum(h['level'] == 3 for h in week)} · 🟠 {sum(h['level'] == 2 for h in week)}"
    )
    lines.append(f"En attente du digest : {len(st['pending_digest'])}")
    lines.append(f"Watchlist : {len(bot.watchlist.products)} produits · sourdines : {len(st['mutes'])}")
    done_week = sum(parse_iso(v) > now_utc() - timedelta(days=7) for v in st["handled"].values())
    lines.append(f"✅ Traitées (7 j) : {done_week}")
    lines.append(f"KEV connues : {len(st['kev_known'])}")
    vs = st["vendor_state"]
    lines.append(
        f"Avis éditeurs suivis : Microsoft ({', '.join(sorted(vs['msrc_docs'])) or 'en attente'}), "
        f"Fortinet ({len(vs['fortinet_seen'])}), Cisco ({len(vs['cisco_seen'])})"
    )
    if bot.translator.enabled:
        lines.append(f"🇫🇷 Traduction DeepL active ({len(st['translations'])} textes en cache)")
    else:
        lines.append("Traduction : désactivée (secret DEEPL_API_KEY absent ou quota atteint)")
    if bot.analyst.on:
        ai = st["ai"]
        lines.append(f"🧠 Claude Opus 5.6 actif : {ai['month_calls']} appels ce mois-ci, environ {ai['cost']:.2f} $"
                     f" sur {bot.analyst.monthly_budget:g} $")
    else:
        lines.append("🧠 Claude : désactivé (secret ANTHROPIC_API_KEY absent)")
    if st["source_errors"]:
        lines.append("⚠️ Sources en erreur : " + ", ".join(st["source_errors"]))
    else:
        lines.append("✅ Toutes les sources répondent")
    return "\n".join(lines)


HANDLERS: Dict[str, Callable] = {
    "start": cmd_help,
    "help": cmd_help,
    "aide": cmd_help,
    "watch": cmd_watch,
    "unwatch": cmd_unwatch,
    "list": cmd_list,
    "cve": cmd_cve,
    "search": cmd_search,
    "last": cmd_last,
    "digest": cmd_digest,
    "mute": cmd_mute,
    "unmute": cmd_unmute,
    "threshold": cmd_threshold,
    "status": cmd_status,
    "bilan": cmd_bilan,
}


CVE_ANY = re.compile(r"CVE-\d{4}-\d{4,}")


def products_in_message(bot: "Bot", text: str) -> List[str]:
    """Produits suivis dont parle un message du bot (via les CVE citées, sinon le texte)."""
    names: List[str] = []
    for cid in CVE_ANY.findall(text or ""):
        names += (bot.state["seen"].get(cid) or {}).get("products") or []
    if not names:
        names = [p.name for p in bot.watchlist.match_text(text or "")]
    return [n for n in dict.fromkeys(names) if bot.watchlist.find(n)]


def unwatch_from_reply(bot: "Bot", replied: str) -> str:
    """/unwatch en réponse à une alerte (même ancienne) : retire le ou les produits de cette alerte."""
    names = products_in_message(bot, replied)
    if not names:
        return "Je ne retrouve pas de produit suivi dans ce message. Utilise /unwatch &lt;produit&gt; (voir /list)."
    return "\n".join(cmd_unwatch(bot, n) for n in names) + "\n<i>Pour annuler : /watch &lt;produit&gt;</i>"


def handle_text(bot: "Bot", text: str, replied: str = "", message_id: Optional[int] = None) -> None:
    text = text.strip()
    if not text.startswith("/"):
        reply = queue_question(bot, text, replied, message_id)
        if reply:
            bot.tg.send(reply, silent=True)
        return
    head, _, arg = text.partition(" ")
    name = head[1:].split("@")[0].lower()
    if name == "ask":
        reply = queue_question(bot, arg, replied, message_id)
        if reply:
            bot.tg.send(reply, silent=True)
        return
    if name == "unwatch" and not arg.strip() and replied:
        bot.tg.send(unwatch_from_reply(bot, replied))
        return
    handler = HANDLERS.get(name)
    if not handler:
        bot.tg.send(f"Commande inconnue : {escape(head)}. /help")
        return
    try:
        reply = handler(bot, arg.strip())
    except Exception as exc:  # une commande ne doit jamais faire tomber le run
        log.exception("commande %s", name)
        reply = f"❌ Erreur : {escape(str(exc)[:200])}"
    if reply:
        bot.tg.send(reply)


CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")


def handle_callback(bot: "Bot", cq: Dict) -> int:
    """Tap sur ✅ Traité / 🔕 Sourdine (ou leur annulation) sous une alerte."""
    msg = cq.get("message") or {}
    chat = str((msg.get("chat") or {}).get("id", ""))
    if chat != bot.tg.chat_id:
        log.warning("Bouton ignoré d'un chat non autorisé")
        return 0
    action, _, cve_id = (cq.get("data") or "").partition(":")
    if action in ("unw", "rew"):
        return handle_watch_button(bot, cq, msg, chat, action, cve_id)
    if not CVE_ID.match(cve_id):
        bot.tg.answer_callback(cq["id"])
        return 0
    if action == "ai":
        if not bot.analyst.on:
            bot.tg.answer_callback(cq["id"], "Clé API Claude absente")
            return 0
        bot.tg.answer_callback(cq["id"], "Analyse en cours…")
        bot.ai_requests.append({"kind": "analyze", "cve": cve_id, "message_id": msg["message_id"]})
        bot.tg.edit_keyboard(chat, msg["message_id"], without_ai_row((msg.get("reply_markup") or {}).get("inline_keyboard")))
        return 1
    st = bot.state
    until = None
    if action == "done":
        st["handled"][cve_id] = iso(now_utc())
        kind, toast = "done", f"{cve_id} marquée comme traitée"
    elif action == "undo":
        st["handled"].pop(cve_id, None)
        kind, toast = "todo", f"{cve_id} de nouveau à traiter"
    elif action == "mute":
        until = now_utc() + timedelta(days=MUTE_DAYS)
        st.mute(cve_id, until)
        kind, toast = "mute", f"{cve_id} en sourdine {MUTE_DAYS} jours"
    elif action == "unmute":
        st.unmute(cve_id)
        kind, toast = "todo", f"Sourdine levée pour {cve_id}"
    else:
        bot.tg.answer_callback(cq["id"])
        return 0
    bot.tg.answer_callback(cq["id"], toast)
    keyboard = replace_action_row((msg.get("reply_markup") or {}).get("inline_keyboard"), status_row(kind, cve_id, until))
    if not any(is_watch_row(r) for r in keyboard):
        # Message envoyé avant l'arrivée du bouton « Ne plus suivre » : on l'ajoute au passage
        keyboard += unwatch_rows(products_in_message(bot, f"{cve_id} {msg.get('text', '')}"), limit=1)
    bot.tg.edit_keyboard(chat, msg["message_id"], keyboard)
    return 1


def handle_watch_button(bot: "Bot", cq: Dict, msg: Dict, chat: str, action: str, product: str) -> int:
    """🗑 Ne plus suivre <produit> (et son annulation) : même effet que /unwatch et /watch."""
    if action == "unw":
        p = bot.watchlist.find(product)
        if p:
            cmd_unwatch(bot, p.name)
            product = p.name
        toast, row = f"{product} retiré de la watchlist", unwatched_row(product)
    else:
        if not bot.watchlist.find(product):
            cmd_watch(bot, product)
        toast, row = f"{product} de nouveau suivi", unwatch_row(product)
    bot.tg.answer_callback(cq["id"], toast)
    keyboard = replace_watch_row((msg.get("reply_markup") or {}).get("inline_keyboard"), product, row)
    bot.tg.edit_keyboard(chat, msg["message_id"], keyboard)
    return 1


def process_updates(bot: "Bot") -> int:
    updates = bot.tg.get_updates(bot.state["tg_offset"])
    handled = 0
    for u in updates:
        bot.state["tg_offset"] = u["update_id"] + 1
        if u.get("callback_query"):
            handled += handle_callback(bot, u["callback_query"])
            continue
        msg = u.get("message") or {}
        chat = str((msg.get("chat") or {}).get("id", ""))
        if chat != bot.tg.chat_id:
            log.warning("Message ignoré d'un chat non autorisé")
            continue
        if msg.get("text"):
            replied = msg.get("reply_to_message") or {}
            handle_text(bot, msg["text"], replied.get("text") or replied.get("caption") or "",
                        msg.get("message_id"))
            handled += 1
    return handled
