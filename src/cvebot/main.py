"""Point d'entrée du bot de veille CVE.

  python -m cvebot.main run [--dry-run] [--since 48h] [--loop 600]
  python -m cvebot.main digest [--dry-run]
  python -m cvebot.main set-commands
"""
from __future__ import annotations

import argparse
import logging
import os
import re
import sys
import time
from datetime import datetime, time as dtime, timedelta
from typing import Callable, Dict, List, Optional, Tuple

import requests
import yaml
from zoneinfo import ZoneInfo

from . import bilan
from .ai import AIError, Analyst, cve_facts
from .commands import COMMANDS, parse_duration, process_updates
from .formatter import (
    ai_row,
    format_analysis,
    format_answer,
    escape,
    format_advisory,
    format_advisory_batch,
    format_certfr_alert,
    format_cve,
    format_digest,
    format_batch,
    format_ms_zero_day,
    format_patch_tuesday,
    format_source_error,
    ms_doc_label,
    severity_fr,
    truncate,
    unwatch_rows,
    without_ai_row,
)
from .insights import build as build_insight
from .insights import Insight, classify
from .matcher import Product, Watchlist, is_cloud_only
from .models import CVE, Level
from .scorer import effective, is_urgent, score, thresholds
from .sources.certfr import fetch_certfr
from .sources.cveorg import fetch_new as fetch_cveorg
from .sources.cveorg import fetch_one as fetch_cveorg_one
from .sources.epss import fetch_epss
from .sources.kev import fetch_kev
from .sources.nvd import NVDClient
from .state import State, iso, now_utc, parse_iso
from .sources.vendors import Advisory, MsVuln, fetch_cisco, fetch_fortinet, fetch_msrc_doc, msrc_latest_docs
from .telegram import TelegramClient
from .translate import Translator

log = logging.getLogger("cvebot")

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_CONFIG = os.path.join(ROOT, "config", "watchlist.yml")
DEFAULT_STATE = os.path.join(ROOT, "state", "state.json")
OVERLAP = timedelta(minutes=15)        # recouvrement des fenêtres NVD (retards du cron GitHub)
FIRST_RUN_WINDOW = timedelta(hours=2)
CVEORG_FIRST = timedelta(hours=2)
LATE_NEWS = timedelta(hours=48)        # CVE « ancienne » repérée tard : digest plutôt qu'alerte  # premier lancement : on ne remonte pas tout l'historique
ESCALATION_WINDOW = timedelta(days=30)
PATCH_TUESDAY_MIN = 10
AI_ALERTS_PER_RUN = 4                  # analyses automatiques par passage ; le bouton 🧠 couvre le reste
CVE_IN_TEXT = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
VENDOR_CNA = {"fortinet.com": "Fortinet", "cisco.com": "Cisco", "microsoft.com": "Microsoft"}
# L'éditeur signale une exploitation active (« Cisco is not aware of… » ne doit pas compter)
EXPLOITED_RE = re.compile(
    r"exploited in the wild|(?<!not )aware of (?:\w+ ){0,6}(?:exploitation|malicious use|being exploited)"
    r"|observed (?:\w+ ){0,4}exploit|actively exploited|has been exploited",
    re.IGNORECASE,
)
# Une source qui échoue n'est signalée qu'au-delà de ce délai : les microcoupures se résorbent seules
SOURCE_ALERT_AFTER = timedelta(minutes=30)
GAP_ALERT = timedelta(minutes=60)      # au-delà, on signale que GitHub a sauté des passages                 # au-delà : un message de synthèse plutôt que des alertes une à une


def load_dotenv(path: str) -> None:
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                if v.strip():
                    os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


class Bot:
    def __init__(self, config_path: str, state_path: str, dry_run: bool = False):
        with open(config_path, encoding="utf-8") as f:
            self.config = yaml.safe_load(f) or {}
        self.state = State(state_path)
        self.dry_run = dry_run
        self.quiet = False  # heures calmes : les 🟠 attendent le digest (voir quiet: dans la watchlist)
        self.session = requests.Session()
        self.session.headers["User-Agent"] = "cvebot/1.0"
        self.nvd = NVDClient(os.getenv("NVD_API_KEY") or None)

        token, chat = os.getenv("TELEGRAM_BOT_TOKEN"), os.getenv("TELEGRAM_CHAT_ID")
        if not dry_run and not (token and chat):
            sys.exit("TELEGRAM_BOT_TOKEN et TELEGRAM_CHAT_ID sont requis (ou utiliser --dry-run).")
        self.tg = TelegramClient(token or "dry", chat or "0", dry_run=dry_run)
        self._kev: Optional[Dict[str, Dict]] = None
        self.translator = Translator(os.getenv("DEEPL_API_KEY"), self.state["translations"], self.session)
        self.analyst = Analyst(os.getenv("ANTHROPIC_API_KEY"), self.state["ai"], self.config.get("ai"))
        self.ai_alerts: List[Dict] = []   # alertes 🔴 envoyées, à compléter par une analyse en fin de passage
        self.ai_requests: List[Dict] = []  # demandes faites dans Telegram (question libre ou bouton 🧠)
        self.reload_watchlist()
        self.reload_thresholds()

    # ---------- configuration ----------
    def reload_watchlist(self) -> None:
        self.watchlist = Watchlist.build(self.config, self.state["extra_watch"], self.state["removed_watch"])

    def reload_thresholds(self) -> None:
        self.th = thresholds(self.config, self.state["threshold_override"])

    @property
    def max_age(self) -> timedelta:
        return timedelta(days=int(self.config.get("max_age_days", 30)))

    # ---------- utilitaires ----------
    def guard(self, source: str, fn: Callable, *args):
        """Exécute une collecte ; ne prévient que d'une vraie panne (SOURCE_ALERT_AFTER), et de son rétablissement."""
        errors = self.state["source_errors"]
        now = now_utc()
        try:
            result = fn(*args)
        except Exception as exc:
            log.error("%s : %s", source, exc)
            err = errors.get(source)
            if not isinstance(err, dict):  # ancien format : simple date
                err = errors[source] = {"since": err or iso(now), "notified": bool(err)}
            if not err["notified"] and now - parse_iso(err["since"]) >= SOURCE_ALERT_AFTER:
                err["notified"] = True
                self.tg.send(format_source_error(source, str(exc)), silent=True)
            return None
        err = errors.pop(source, None)
        if err and (not isinstance(err, dict) or err.get("notified")):
            self.tg.send(format_source_error(source, "", recovered=True), silent=True)
        return result

    def kev(self) -> Dict[str, Dict]:
        if self._kev is None:
            self._kev = fetch_kev(self.session)
        return self._kev

    def enrich(self, cves: List[CVE], kev: Optional[Dict[str, Dict]] = None) -> None:
        if kev is None:
            kev = self.guard("CISA KEV", self.kev) or {}
        for c in cves:
            c.kev = kev.get(c.id)
        epss = self.guard("EPSS", fetch_epss, [c.id for c in cves], self.session) if cves else {}
        for c in cves:
            if epss and c.id in epss:
                c.epss, c.epss_percentile = epss[c.id]

    def level_for(self, cve: CVE, products: List[Product], kev_counts: bool = True) -> Optional[Level]:
        th, skip_unscored = effective(self.th, products)
        if not (cve.kev and kev_counts) and is_cloud_only(cve.description):
            return None  # service en ligne corrigé par l'éditeur : aucune action de ta part
        level = score(cve.cvss, bool(products), bool(cve.kev) and kev_counts, cve.epss, th, skip_unscored)
        if level == Level.CRITICAL and cve.kev and not products and "microsoft.com" not in cve.source:
            # Exploitée, mais sur un produit que tu ne suis pas (WhatsApp Android, F5 AI…) : digest
            return Level.MEDIUM
        cna = next((v for d, v in VENDOR_CNA.items() if d in cve.source), None)
        if level == Level.HIGH and cna in ("Fortinet", "Cisco") and self.watchlist.find(cna):
            # Déjà annoncée par l'avis Fortinet / Cisco (flux PSIRT) : pas une seconde alerte via la NVD
            return Level.MEDIUM
        if level == Level.HIGH and not is_urgent(cve.cvss, cve.cvss_vector, cve.epss, th):
            return Level.MEDIUM
        if level == Level.HIGH and "microsoft.com" in cve.source and not self.state.is_muted("Microsoft"):
            # Microsoft passe par son bulletin (synthèse Patch Tuesday + zero-days) : pas une alerte par CVE
            return Level.MEDIUM  # grave mais pas urgente (accès local, compte requis…) : digest du matin
        return level

    def is_muted(self, cve: CVE, products: List[Product]) -> bool:
        if self.state.is_muted(cve.id):
            return True
        return bool(products) and all(self.state.is_muted(p.name) for p in products)

    @staticmethod
    def published_before(cve: CVE, limit) -> bool:
        try:
            return bool(cve.published) and parse_iso(cve.published) < limit
        except ValueError:
            return False

    def is_recent(self, cve: CVE, now) -> bool:
        if not cve.published:
            return True
        try:
            return parse_iso(cve.published) > now - self.max_age
        except ValueError:
            return True

    def remember(self, cve: CVE, level: Level, products: List[Product], now) -> None:
        self.state["seen"][cve.id] = {
            "level": int(level),
            "cvss": cve.cvss,
            "epss": cve.epss,
            "kev": bool(cve.kev),
            "products": [p.name for p in products],
            "desc": truncate(cve.description or (cve.kev or {}).get("shortDescription", ""), 160),
            "ts": iso(now),
        }

    def queue_digest(self, item: Dict) -> None:
        key = item.get("id") or item.get("link")
        if not any((p.get("id") or p.get("link")) == key for p in self.state["pending_digest"]):
            self.state["pending_digest"].append(item)

    # ---------- traduction ----------
    def fr_many(self, texts: List[str]) -> List[str]:
        if not self.translator.enabled or not texts:
            return texts
        out = self.guard("DeepL", self.translator.translate_many, texts)
        return out if out is not None else texts

    def fr(self, text: str) -> str:
        return self.fr_many([text])[0] if text else text

    def translate_cves(self, cves: List[CVE], length: int) -> None:
        srcs = [truncate(c.description or (c.kev or {}).get("shortDescription", ""), length) for c in cves]
        for c, t in zip(cves, self.fr_many(srcs)):
            c.description_fr = t
        actions = [c.kev for c in cves if c.kev and c.kev.get("requiredAction") and not c.kev.get("requiredAction_fr")]
        for k, t in zip(actions, self.fr_many([truncate(k["requiredAction"], 200) for k in actions])):
            k["requiredAction_fr"] = t

    def check_translation(self) -> None:
        """Quota DeepL : prévient une fois quand on repasse en anglais, et quand ça revient."""
        if not self.translator.enabled:
            return
        key, errors = "DeepL (quota)", self.state["source_errors"]
        msg = self.guard("DeepL", self.translator.check_quota)
        if msg and key not in errors:
            errors[key] = iso(now_utc())
            self.tg.send(f"⚠️ {msg}", silent=True)
        elif msg is None and self.translator.enabled and key in errors:
            del errors[key]
            self.tg.send("✅ Quota DeepL renouvelé : retour des traductions en français.", silent=True)

    def note_insight(self, cve_id: str, ins) -> None:
        """Mémorise le résumé lisible (pour le « Top à traiter » du digest)."""
        entry = self.state["seen"].get(cve_id)
        if entry is not None:
            entry.update({"label": ins.label, "impact": ins.impact, "fix": ins.action if (ins.fixed_versions or ins.exploited) else "",
                          "remote": ins.remote_unauth, "kev": entry.get("kev") or ins.exploited})

    def alert(self, cve: CVE, level: Level, products: List[Product], escalated: bool, now, label: Optional[str] = None) -> None:
        if self.quiet and level < Level.CRITICAL:
            self.defer(cve, level, products, now, label)
            return
        if cve.description_fr is None:
            self.translate_cves([cve], 500)
        self.add_versions(cve)
        ins = build_insight(cve, products, label=label)
        self.note_insight(cve.id, ins)
        known = self.analyst.cached(cve.id)
        text, kb = format_cve(cve, level, ins, escalated, ai=known)
        offer = [ai_row(cve.id)] if self.analyst.on and not known else []
        kb = kb + offer + unwatch_rows([p.name for p in products], limit=1)
        # L'alerte part tout de suite ; l'analyse d'une 🔴 complète le message en fin de passage
        message_id = self.tg.send(text, kb, silent=level < Level.CRITICAL)
        if offer and message_id and level == Level.CRITICAL and self.analyst.auto:
            self.ai_alerts.append({"cve": cve, "level": level, "ins": ins, "escalated": escalated, "keyboard": kb,
                                   "message_id": message_id, "products": [p.name for p in products]})
        self.state.record_alert(cve.id, level, now)

    def add_versions(self, cve: CVE) -> None:
        """Versions touchées déclarées sur cve.org, quand la CVE est arrivée par une autre source."""
        if cve.versions or not CVE_IN_TEXT.fullmatch(cve.id):
            return
        rec = fetch_cveorg_one(self.session, cve.id)
        if rec:
            cve.versions, cve.fixed_versions = rec.versions, rec.fixed_versions
            cve.affected = cve.affected or rec.affected

    def lookup(self, cve_id: str) -> Optional[CVE]:
        """Fiche complète d'une CVE : NVD, sinon cve.org (la NVD a souvent des heures de retard)."""
        cve = None
        try:
            cve = self.nvd.get_cve(cve_id)
        except Exception as exc:
            log.warning("NVD %s : %s", cve_id, exc)
        if cve is None:
            cve = fetch_cveorg_one(self.session, cve_id)
        if cve is not None:
            self.add_versions(cve)
            self.enrich([cve])
        return cve

    # ---------- analyses par Claude (facultatif) ----------
    def run_ai(self) -> None:
        """Après les alertes et la sauvegarde : l'IA ne retarde ni ne bloque jamais la veille."""
        alerts, requests_ = self.ai_alerts[:AI_ALERTS_PER_RUN], self.ai_requests
        self.ai_alerts, self.ai_requests = [], []
        if not alerts and not requests_:
            return
        self.analyst.start_run()
        for job in alerts:
            cve = job["cve"]
            try:
                ai = self.analyst.analyze(now_utc(), cve, job["products"], job["ins"].label)
                text, _ = format_cve(cve, job["level"], job["ins"], job["escalated"], ai=ai)
                self.tg.edit_text(job["message_id"], text, without_ai_row(job["keyboard"]))
            except AIError as exc:
                log.warning("Analyse de %s : %s", cve.id, exc)
                self.warn_ai(str(exc))
            except Exception as exc:  # l'alerte est déjà partie : une analyse ratée ne casse rien
                log.warning("Analyse de %s : %s", cve.id, type(exc).__name__)
        for req in requests_:
            try:
                self.answer(req)
            except AIError as exc:
                self.tg.send(f"🧠 Pas de réponse : {escape(str(exc))}.", silent=True, reply_to=req["message_id"])
            except Exception as exc:  # jamais le contenu de la question dans les logs (dépôt public)
                log.error("Demande IA : %s", type(exc).__name__)
                self.tg.send("🧠 Pas de réponse : erreur inattendue, réessaie.", silent=True, reply_to=req["message_id"])
        if not self.dry_run:
            self.state.save()

    def warn_ai(self, reason: str) -> None:
        """Un problème qui demande une action (clé, crédits, budget) n'est signalé qu'une fois par mois."""
        if not any(w in reason for w in ("clé", "crédits", "budget")):
            return
        mark = f"{now_utc():%Y-%m} {reason}"
        if self.state["ai"]["warned"] != mark:
            self.state["ai"]["warned"] = mark
            self.tg.send(f"🧠 Analyses en pause : {escape(reason)}. Les alertes continuent normalement.", silent=True)

    def answer(self, req: Dict) -> None:
        now = now_utc()
        if req["kind"] == "analyze":
            cve = self.lookup(req["cve"])
            if cve is None:
                raise AIError(f"fiche {req['cve']} introuvable")
            products = self.watchlist.match(cve)
            ins = build_insight(cve, products, label=(self.state["seen"].get(cve.id) or {}).get("label"))
            ai = self.analyst.cached(cve.id) or self.analyst.analyze(now, cve, [p.name for p in products], ins.label)
            self.tg.send(format_analysis(cve, ins, ai), silent=True, reply_to=req["message_id"])
            return
        why = self.analyst.blocked(now)
        if why:
            raise AIError(why)
        text, sources = self.analyst.ask(now, req["text"], self.ai_context(req["text"], req["replied"]))
        self.tg.send(format_answer(text, sources), silent=True, reply_to=req["message_id"])

    def ai_context(self, question: str, replied: str) -> Dict:
        """Ce que l'IA sait pour répondre : produits suivis, alertes récentes, message cité, fiches des CVE nommées."""
        recent = []
        since = now_utc() - timedelta(days=14)
        for h in reversed(self.state["history"]):
            v = self.state["seen"].get(h["id"])
            if not v or parse_iso(h["ts"]) < since or any(r["id"] == h["id"] for r in recent):
                continue
            recent.append({"id": h["id"], "date": h["ts"][:10], "niveau": Level(h["level"]).label.lower(),
                           "produit": v.get("label") or ", ".join(v.get("products") or []), "effet": v.get("impact", ""),
                           "cvss": v.get("cvss"), "exploitee": bool(v.get("kev")), "traitee": h["id"] in self.state["handled"]})
            if len(recent) >= 80:
                break
        ids = list(dict.fromkeys(m.upper() for m in CVE_IN_TEXT.findall(f"{question} {replied}")))[:3]
        cves = [c for c in (self.lookup(i) for i in ids) if c]
        return {
            "date": f"{now_utc():%Y-%m-%d}", "produits_suivis": [p.name for p in self.watchlist.products],
            "alertes_recentes": recent, "message_auquel_la_question_repond": replied[:4000],
            "fiches_cve": [cve_facts(c, [p.name for p in self.watchlist.match(c)]) for c in cves],
        }

    def digest_brief(self, pending: List[Dict], top: List[Dict]) -> str:
        """Résumé du matin par Claude, ou rien (le digest part de toute façon)."""
        now = now_utc()
        since = now - timedelta(hours=24)
        ids = {h["id"] for h in self.state["history"] if parse_iso(h["ts"]) > since}
        items = [{"id": i, **self.state["seen"][i]} for i in ids if i in self.state["seen"]]
        items += [p for p in pending if p.get("id") not in ids]
        if len(items) < 2 or self.analyst.blocked(now):
            return ""
        rows = [{"produit": p.get("label") or p.get("vendor") or p.get("title"), "effet": p.get("impact") or p.get("title"),
                 "cvss": p.get("cvss"), "niveau": Level(p.get("level", 1)).label.lower(), "exploitee": bool(p.get("kev")),
                 "a_distance_sans_compte": bool(p.get("remote")), "correction": p.get("fix", ""),
                 "traitee": p.get("id") in self.state["handled"], "a_traiter_en_priorite": any(t["id"] == p.get("id") for t in top)}
                for p in sorted(items, key=lambda p: (p.get("level", 1), p.get("cvss") or 0), reverse=True)[:60]]
        try:
            return self.analyst.brief(now, rows)
        except AIError as exc:
            log.warning("Résumé du digest : %s", exc)
            self.warn_ai(str(exc))
        except Exception as exc:
            log.warning("Résumé du digest : %s", type(exc).__name__)
        return ""

    def send_bilan(self, weekly: bool = False) -> bool:
        tz, _, _ = self.digest_settings()
        stats = bilan.week_stats(self.state, bilan.last_full_day(now_utc(), tz, weekly), tz)
        self.tg.send_photo(bilan.render(stats), bilan.caption(stats))
        return True

    # ---------- avis éditeurs ----------
    def mark_seen(self, cve_id: str, level: Level, desc: str, product: str, now, cvss: Optional[float] = None,
                  label: Optional[str] = None) -> None:
        prev = self.state["seen"].get(cve_id)
        if prev and prev["level"] >= level:
            return
        self.state["seen"][cve_id] = {
            "level": int(level), "cvss": cvss, "epss": None, "kev": bool(prev and prev.get("kev")),
            "products": [product], "desc": truncate(desc, 160), "ts": iso(now),
            "label": label or product, "impact": classify(desc)[2], "remote": False, "fix": "",
        }

    def process_vendors(self, now, stats: Dict[str, int]) -> None:
        vs = self.state["vendor_state"]
        self.process_microsoft(vs, now, stats)
        for vendor, fetch in (("Fortinet", fetch_fortinet), ("Cisco", fetch_cisco)):
            if not self.watchlist.find(vendor):
                continue  # retiré de la watchlist (bouton « Ne plus suivre » ou /unwatch)
            advs = self.guard(f"{vendor} PSIRT", fetch, self.session)
            if advs is None:
                continue
            key = f"{vendor.lower()}_seen"
            seen = set(vs[key])
            new = [a for a in advs if a.id and a.id not in seen]
            vs[key] = (vs[key] + [a.id for a in new])[-500:]
            if not seen or self.state.is_muted(vendor):  # premier passage : on initialise sans alerter
                continue
            ready = [x for x in (self.alert_advisory(a, now, stats) for a in reversed(new)) if x]
            if len(ready) > int(self.th["group_after"]):
                # Salve d'avis (Fortinet publie le 2e mardi du mois) : un seul message
                titles = self.fr_many([a.title for a, _ in ready])
                items = [(a, lvl, t) for (a, lvl), t in zip(ready, titles)]
                top = max(lvl for _, lvl in ready)
                self.tg.send(format_advisory_batch(vendor, items), unwatch_rows([vendor]) or None, silent=top < Level.CRITICAL)
                for a, lvl in ready:
                    self.state.record_alert(a.cves[0] if a.cves else a.id, lvl, now)
                stats["alerts"] += len(ready)
            else:
                for a, lvl in ready:
                    self.send_advisory(a, lvl, now, stats)

    def advisory_level(self, a: Advisory) -> Level:
        """🔴 seulement si l'éditeur (ou la CISA) signale une exploitation ; sinon 🟠 au plus."""
        kev = self._kev or {}
        if EXPLOITED_RE.search(f"{a.title} {a.summary}") or any(c in kev for c in a.cves):
            return Level.CRITICAL
        if a.vendor == "Cisco":
            return Level.HIGH if a.rating.lower() in ("critical", "high") else Level.MEDIUM
        if a.cvss is not None and a.cvss >= self.th["min_cvss_alert"]:
            return Level.HIGH
        return Level.MEDIUM

    def alert_advisory(self, a: Advisory, now, stats: Dict[str, int]) -> Optional[Tuple[Advisory, Level]]:
        """Classe l'avis : digest, ou (avis, niveau) à envoyer maintenant."""
        if a.cves and all(self.state.is_muted(c) for c in a.cves):
            return None
        level = self.advisory_level(a)
        for c in a.cves:
            self.mark_seen(c, level, f"{a.title} {a.summary}", a.vendor, now, a.cvss)
        if level < Level.HIGH or (self.quiet and level < Level.CRITICAL):
            title = self.fr(a.title)
            sev = severity_fr(a.rating) if a.rating else (f"CVSS {a.cvss:.1f}" if a.cvss is not None else "")
            self.queue_digest({"type": "vendor", "id": a.id, "vendor": a.vendor, "title": title, "link": a.link,
                               "severity": sev, "level": int(level)})
            if level >= Level.HIGH:
                self.state.record_alert(a.cves[0] if a.cves else a.id, level, now)
            return None
        return a, level

    def send_advisory(self, a: Advisory, level: Level, now, stats: Dict[str, int]) -> None:
        title, summary = self.fr_many([a.title, truncate(a.summary, 600)])
        text, kb = format_advisory(a, level, title, summary)
        kb = kb + unwatch_rows([a.vendor])
        self.tg.send(text, kb, silent=level < Level.CRITICAL)
        self.state.record_alert(a.cves[0] if a.cves else a.id, level, now)
        stats["alerts"] += 1

    def process_microsoft(self, vs: Dict, now, stats: Dict[str, int]) -> None:
        docs = self.guard("Microsoft MSRC", msrc_latest_docs, self.session)
        if docs is None:
            return
        bootstrap = not vs["msrc_docs"]
        fetched_at = vs.setdefault("msrc_fetched", {})
        for d in sorted(docs, key=lambda x: x.get("InitialReleaseDate", "")):
            did, current = d["ID"], d.get("CurrentReleaseDate", "")
            if vs["msrc_docs"].get(did) == current and not self.msrc_refresh_due(current, fetched_at.get(did), now):
                continue  # document inchangé : on évite de retélécharger ~20 Mo
            res = self.guard("Microsoft MSRC", fetch_msrc_doc, self.session, d["CvrfUrl"])
            if res is None:
                return
            vulns = res[1]
            fetched_at[did] = iso(now)
            new_doc = did not in vs["msrc_docs"]
            seen = vs["msrc_seen"].setdefault(did, {})
            # Une même CVE peut figurer dans deux bulletins du mois : jamais deux alertes
            other: Dict[str, int] = {}
            for k, s in vs["msrc_seen"].items():
                if k != did:
                    for cid, x in s.items():
                        other[cid] = max(other.get(cid, 0), x)
            new = [v for v in vulns if v.cve not in seen and v.cve not in other]
            flipped = [v for v in vulns if v.cve in seen and v.exploited and not seen[v.cve] and not other.get(v.cve)]
            for v in vulns:
                seen[v.cve] = int(v.exploited)
            vs["msrc_docs"][did] = current
            if bootstrap or self.state.is_muted("Microsoft"):
                continue
            if new_doc and self.msrc_is_old(d.get("InitialReleaseDate", ""), now):
                continue  # bulletin ancien qu'on commence juste à suivre : on enregistre sans rien renvoyer
            self.alert_microsoft(did, new, flipped, new_doc, now, stats)
        keep = {d["ID"] for d in docs}
        vs["msrc_docs"] = {k: v for k, v in vs["msrc_docs"].items() if k in keep}
        vs["msrc_seen"] = {k: v for k, v in vs["msrc_seen"].items() if k in keep}
        vs["msrc_fetched"] = {k: v for k, v in fetched_at.items() if k in keep}

    @staticmethod
    def msrc_is_old(initial: str, now) -> bool:
        try:
            return parse_iso(initial) < now - timedelta(days=7)
        except ValueError:
            return False

    @staticmethod
    def msrc_refresh_due(current: str, last_fetch: Optional[str], now) -> bool:
        """Microsoft complète le bulletin le jour J sans changer sa date : on le relit toutes les 30 min pendant 48 h."""
        try:
            if parse_iso(current) < now - timedelta(hours=48):
                return False
        except ValueError:
            return False
        return not last_fetch or parse_iso(last_fetch) < now - timedelta(minutes=30)

    def ms_cve(self, v: MsVuln) -> CVE:
        c = CVE(id=v.cve, description=v.title, published=v.released, cvss=v.cvss, cvss_vector=v.vector,
                cvss_version="3.1" if v.vector else None, cvss_source="Microsoft", cwes=v.cwe,
                references=[{"url": v.url, "tags": ["Vendor Advisory"]}])
        c.vendor_note = f"<b>Sévérité Microsoft :</b> {severity_fr(v.severity)}"
        return c

    def alert_microsoft(self, did: str, new: List[MsVuln], flipped: List[MsVuln], new_doc: bool, now, stats) -> None:
        # Services cloud corrigés par Microsoft (« Customer Action Required: No ») : rien à faire de ton côté
        new = [v for v in new if not self.state.is_muted(v.cve) and (v.customer_action or v.exploited)]
        zero_days = [v for v in new if v.exploited] + [v for v in flipped if not self.state.is_muted(v.cve)]
        summary = len(new) >= PATCH_TUESDAY_MIN
        crit = [v for v in new if v.severity.lower() == "critical" and not v.exploited]
        shown = {v.cve: v for v in zero_days + [v for v in new if v.disclosed] + sorted(
            [v for v in new if (v.cvss or 0) >= 8.8 and v.severity.lower() != "critical"],
            key=lambda x: x.cvss or 0, reverse=True)[:10]}
        if not summary:
            shown.update({v.cve: v for v in crit})
        titles = dict(zip(shown, self.fr_many([v.title for v in shown.values()])))

        for v in zero_days:
            text, kb = format_ms_zero_day(v, titles.get(v.cve, v.title), escalated=v in flipped, month=ms_doc_label(did))
            self.tg.send(text, kb)
            self.state.record_alert(v.cve, Level.CRITICAL, now)
            self.mark_seen(v.cve, Level.CRITICAL, v.title, "Microsoft", now, v.cvss, label=v.component or "Microsoft")
            self.state["seen"][v.cve]["kev"] = True  # exploitée selon Microsoft
            stats["alerts"] += 1

        if summary and self.quiet:
            crit_n = sum(v.severity.lower() == "critical" for v in new)
            self.queue_digest({
                "type": "vendor", "id": f"msrc-{did}", "vendor": "Microsoft", "level": int(Level.HIGH),
                "title": f"Patch Tuesday {ms_doc_label(did)} : {len(new)} failles corrigées, dont {crit_n} critiques",
                "link": f"https://msrc.microsoft.com/update-guide/releaseNote/{did}", "severity": "",
            })
        elif summary:
            self.tg.send(format_patch_tuesday(did, new, titles, oob=not new_doc), silent=True)
            stats["alerts"] += 1
        if summary:
            for v in new:
                if v.exploited:
                    continue
                # Couvertes par la synthèse : la NVD ne doit pas les renvoyer une à une
                self.mark_seen(v.cve, Level.HIGH, v.title, "Microsoft", now, v.cvss, label=v.component or "Microsoft")
                if v.severity.lower() == "critical":
                    self.state.record_alert(v.cve, Level.HIGH, now)
        else:
            for v in crit:
                c = self.ms_cve(v)
                c.description_fr = titles.get(v.cve, v.title)
                self.mark_seen(v.cve, Level.HIGH, v.title, "Microsoft", now, v.cvss, label=v.component or "Microsoft")
                self.alert(c, Level.HIGH, [], False, now, label=v.component or "Microsoft")
                stats["alerts"] += 1

    # ---------- modes ----------
    def handle_commands(self) -> None:
        if self.dry_run:
            return
        self.guard("Telegram (commandes)", process_updates, self)
        menu = [c["command"] for c in COMMANDS]
        if self.state["menu"] != menu:  # nouvelles commandes : le menu Telegram se met à jour tout seul
            try:
                self.tg.set_commands(COMMANDS)
                self.state["menu"] = menu
            except RuntimeError as exc:
                log.warning("Menu des commandes : %s", exc)
        self.state.save()

    def check_gap(self, now, since: Optional[timedelta]) -> None:
        """Signale un trou de collecte (passages GitHub sautés). Rien n'est perdu : la NVD reprend au dernier passage."""
        last = self.state["last_run"]
        if not last or since:
            return
        gap = now - parse_iso(last)
        if gap > GAP_ALERT:
            h, m = divmod(int(gap.total_seconds() // 60), 60)
            duree = f"{h} h {m:02d}" if h else f"{m} min"
            self.tg.send(
                f"⏱ Le bot n'a pas tourné pendant <b>{duree}</b> (passages GitHub retardés).\n"
                "Rien n'est perdu : la collecte reprend depuis le dernier passage.",
                silent=True,
            )

    def run(self, since: Optional[timedelta] = None) -> Dict[str, int]:
        now = now_utc()
        self.handle_commands()
        self.check_translation()
        self.check_gap(now, since)
        self.quiet = self.is_quiet(now)
        stats = {"nvd": 0, "matched": 0, "alerts": 0}

        # 1. CISA KEV : détection des nouvelles entrées (exploitation active)
        self._kev = None
        kev = self.guard("CISA KEV", self.kev)
        new_kev: set = set()
        if kev is not None:
            known = set(self.state["kev_known"])
            if known:  # au premier lancement on initialise sans alerter
                new_kev = set(kev) - known
            self.state["kev_known"] = sorted(kev)

        # 2. Avis éditeurs (avant la NVD : ils sont plus rapides et évitent les doublons)
        self.process_vendors(now, stats)

        # 3. NVD : CVE publiées ou modifiées depuis le dernier passage
        last = self.state["last_nvd_check"]
        if since:
            start = now - since
        elif last:
            start = parse_iso(last) - OVERLAP
        else:
            start = now - FIRST_RUN_WINDOW
        fetched = self.guard("NVD", self.nvd.fetch_modified, start, now)
        nvd_ok = fetched is not None
        by_id: Dict[str, CVE] = {c.id: c for c in (fetched or []) if not c.rejected}
        stats["nvd"] = len(by_id)

        # 3 bis. cve.org, source de référence : les CVE dès leur publication par l'éditeur (~5 min),
        # souvent des heures avant la NVD. La NVD complète (CPE précis, score NVD, CVE anciennes retouchées).
        mark = self.state["cveorg_mark"]  # fetchTime du dernier lot cve.org lu
        org_since = now - since if since else (parse_iso(mark) if mark else now - CVEORG_FIRST)
        res = self.guard("cve.org", fetch_cveorg, self.session, org_since)
        org = None
        if res is not None:
            org, newest = res
            if newest and (not mark or parse_iso(newest) > parse_iso(mark)):
                self.state["cveorg_mark"] = newest
            self.state["last_cveorg_check"] = iso(now)
            for c in org:
                n = by_id.get(c.id)
                if n is None:
                    by_id[c.id] = c
                elif n.cvss is None and c.cvss is not None:
                    # Fiche NVD pas encore analysée : on prend le score de l'éditeur ou de la CISA
                    n.cvss, n.cvss_version, n.cvss_vector, n.cvss_source = c.cvss, c.cvss_version, c.cvss_vector, c.cvss_source
                if n is not None:
                    n.versions, n.fixed_versions = c.versions, c.fixed_versions
            stats["cveorg"] = len(org)

        for cid in sorted(new_kev)[:25]:
            if cid in by_id:
                continue
            cve = None
            try:
                cve = self.nvd.get_cve(cid)
            except Exception as exc:
                log.warning("NVD %s : %s", cid, exc)
            entry = (kev or {}).get(cid, {})
            by_id[cid] = cve or CVE(
                id=cid,
                description=entry.get("shortDescription", ""),
                published=entry.get("dateAdded", ""),
            )
        cves = list(by_id.values())
        self.enrich(cves, kev or {})

        # 4. Évaluation
        criticals: List[Tuple[CVE, Level, List[Product], bool]] = []
        highs: List[Tuple[CVE, Level, List[Product], bool]] = []
        for c in cves:
            fresh_kev = c.id in new_kev
            # Les vieilles CVE retouchées par NVD (mises à jour de CPE, etc.) ne doivent pas re-déclencher d'alerte
            if not fresh_kev and not self.is_recent(c, now) and c.id not in self.state["seen"]:
                continue
            products = self.watchlist.match(c)
            # KEV compte pour une CVE récente ou nouvellement ajoutée au catalogue
            level = self.level_for(c, products, kev_counts=fresh_kev or self.is_recent(c, now))
            if level is None:
                continue
            if products:
                stats["matched"] += 1
            if self.is_muted(c, products):
                continue
            prev = self.state["seen"].get(c.id)
            if level == Level.HIGH and prev is None and not c.kev and self.published_before(c, now - LATE_NEWS):
                # CVE publiée il y a plusieurs jours et repérée seulement maintenant (CPE ajouté après coup
                # par la NVD) : ce n'est plus une nouvelle, elle va au digest
                level = Level.MEDIUM
            # Une entrée dans KEV est toujours signalée, même si la CVE était déjà critique
            newly_exploited = fresh_kev and prev is not None and not prev.get("kev")
            if prev and prev["level"] >= level and not newly_exploited:
                continue
            escalated = prev is not None
            self.remember(c, level, products, now)
            if level == Level.MEDIUM:
                ins = build_insight(c, products)
                self.queue_digest(
                    {
                        "type": "cve",
                        "id": c.id,
                        "cvss": c.cvss,
                        "products": [p.name for p in products],
                        "label": ins.label,
                        "impact": ins.impact,
                        "desc": truncate(c.description, 160),
                    }
                )
            elif level == Level.CRITICAL:
                criticals.append((c, level, products, escalated))
            else:
                highs.append((c, level, products, escalated))

        # 5. Envoi : critiques une par une (sonore), hautes regroupées par produit si nombreuses
        criticals.sort(key=lambda x: (bool(x[0].kev), x[0].cvss or 0), reverse=True)
        for c, level, products, esc in criticals:
            self.alert(c, level, products, esc, now)
            stats["alerts"] += 1

        # Au-delà de group_after HAUTES dans un même passage : un seul message récapitulatif
        self.translate_cves([c for c, *_ in criticals], 500)
        singles = [i for i in highs if i[3]]  # les escalades restent individuelles
        rest = [i for i in highs if not i[3]]
        if self.quiet:
            singles += rest  # alert() les met de côté pour le digest, sans message
        elif len(rest) > int(self.th["group_after"]):
            self.translate_cves([i[0] for i in rest], 110)
            groups: Dict[str, List[Tuple[CVE, Insight]]] = {}
            for c, level, prods, _ in rest:
                ins = build_insight(c, prods)
                self.note_insight(c.id, ins)
                self.state.record_alert(c.id, level, now)
                key = prods[0].name if prods else "Hors watchlist (EPSS élevé)"
                groups.setdefault(key, []).append((c, ins))
            self.tg.send(format_batch(list(groups.items())), unwatch_rows(list(groups), limit=4) or None, silent=True)
            stats["alerts"] += len(rest)
        else:
            singles += rest
        for c, level, products, esc in singles:
            self.alert(c, level, products, esc, now)
            stats["alerts"] += 1

        # 6. CERT-FR
        items = self.guard("CERT-FR", fetch_certfr, self.session)
        if items is not None:
            seen_links = set(self.state["certfr_seen"])
            bootstrap = not seen_links
            for it in items:
                if not it["link"] or it["link"] in seen_links:
                    continue
                seen_links.add(it["link"])
                self.state["certfr_seen"].append(it["link"])
                if bootstrap:
                    continue
                if it["kind"] == "alerte":
                    text, kb = format_certfr_alert(it)
                    self.tg.send(text, kb)
                    stats["alerts"] += 1
                elif self.watchlist.match_text(f"{it['title']} {it['summary']}"):
                    self.queue_digest({"type": "certfr", "title": it["title"], "link": it["link"]})

        # 7. Digest du matin, envoyé par le premier passage après l'heure prévue
        day = self.digest_due(now)
        if day and self.guard("Digest", self.send_digest):
            self.state["last_digest"] = day
            if datetime.fromisoformat(day).weekday() == 0:  # lundi : bilan de la semaine écoulée, en image
                self.guard("Bilan", self.send_bilan, True)

        # 8. Sauvegarde
        if nvd_ok:
            self.state["last_nvd_check"] = iso(now)
        self.state["last_run"] = iso(now)
        self.state["last_run_stats"] = stats
        self.state.prune(now)
        if not self.dry_run:
            self.state.save()
        log.info("Run terminé : %s", stats)

        # 9. Analyses et réponses de Claude, une fois la veille terminée et sauvegardée
        self.run_ai()
        return stats

    def check_escalations(self) -> int:
        """Ré-évalue les CVE récentes : l'EPSS évolue chaque jour sans que NVD ne les modifie."""
        now = now_utc()
        seen = self.state["seen"]
        ids = [
            cid for cid, v in seen.items()
            if v["level"] < Level.CRITICAL and parse_iso(v["ts"]) > now - ESCALATION_WINDOW
        ]
        if not ids:
            return 0
        self._kev = None
        kev = self.guard("CISA KEV", self.kev) or {}
        epss = self.guard("EPSS", fetch_epss, ids, self.session) or {}
        count = 0
        for cid in ids:
            v = seen[cid]
            e = epss.get(cid, (v.get("epss"), None))[0]
            products = [p for p in self.watchlist.products if p.name in v.get("products", [])]
            th, skip_unscored = effective(self.th, products)
            new = score(v.get("cvss"), bool(v.get("products")), cid in kev, e, th, skip_unscored)
            # Seule une évolution compte (EPSS ou KEV) : une CVE rangée au digest à sa parution (accès local,
            # Microsoft, hors liste…) ne doit pas revenir le lendemain matin en « escalade » sans rien de neuf
            before = score(v.get("cvss"), bool(v.get("products")), bool(v.get("kev")), v.get("epss"), th, skip_unscored)
            epss_jump = (e or 0) >= th["critical_epss"] > (v.get("epss") or 0)
            changed = new is not None and (new > (before or 0) or (epss_jump and new >= Level.HIGH))
            if not changed or new <= v["level"] or self.state.is_muted(cid):
                continue
            cve = None
            try:
                cve = self.nvd.get_cve(cid)
            except Exception as exc:
                log.warning("NVD %s : %s", cid, exc)
            cve = cve or CVE(id=cid, description=v.get("desc", ""), cvss=v.get("cvss"))
            cve.kev = kev.get(cid)
            if cid in epss:
                cve.epss, cve.epss_percentile = epss[cid]
            self.alert(cve, new, products, True, now)
            v.update({"level": int(new), "epss": cve.epss, "kev": bool(cve.kev)})
            self.state["pending_digest"] = [p for p in self.state["pending_digest"] if p.get("id") != cid]
            count += 1
        return count

    def top_items(self, since, n: int = 3) -> List[Dict]:
        """Les alertes des dernières 24 h à traiter en premier : exploitées, critiques, exposées, CVSS."""
        ids = list(dict.fromkeys(h["id"] for h in self.state["history"] if parse_iso(h["ts"]) > since and h["level"] >= 2))
        items = []
        for cid in ids:
            v = self.state["seen"].get(cid)
            if not v or self.state.is_muted(cid) or cid in self.state["handled"]:
                continue
            items.append({"id": cid, **v})
        items.sort(key=lambda v: (bool(v.get("kev")), v.get("level", 0), bool(v.get("remote")), v.get("cvss") or 0), reverse=True)
        return items[:n]

    def health_line(self) -> str:
        errors = [k for k in self.state["source_errors"] if not k.startswith("DeepL (quota)")]
        last = self.state["last_run"]
        age = ""
        if last:
            mins = int((now_utc() - parse_iso(last)).total_seconds() // 60)
            age = ("bot actif" if mins < 2 else f"dernier passage il y a {mins} min") if mins < 120 \
                else f"⚠️ dernier passage il y a {mins // 60} h"
        if errors:
            return f"⚠️ Sources en panne : {', '.join(errors)}" + (f" · {age}" if age else "")
        return "✅ Toutes les sources répondent" + (f" · {age}" if age else "")

    def send_digest(self) -> bool:
        escalations = self.check_escalations()
        since = now_utc() - timedelta(hours=24)
        counts: Dict[int, int] = {}
        for h in self.state["history"]:
            if parse_iso(h["ts"]) > since:
                counts[h["level"]] = counts.get(h["level"], 0) + 1
        pending = [dict(p) for p in self.state["pending_digest"]]
        cve_items = [p for p in pending if p.get("type") == "cve"]
        for p, t in zip(cve_items, self.fr_many([p.get("desc", "") for p in cve_items])):
            p["desc"] = t
        top = self.top_items(since)
        self.tg.send(
            format_digest(pending, counts, escalations, top=top, brief=self.digest_brief(pending, top), health=self.health_line(),
                          handled=sum(parse_iso(v) > since for v in self.state["handled"].values())),
            silent=True,
        )
        self.state["pending_digest"] = []
        return True

    def resend(self, cve_id: Optional[str] = None) -> str:
        """Renvoie une alerte déjà envoyée (par défaut la dernière), avec les données et la traduction du moment."""
        hist = self.state["history"]
        if not cve_id:
            if not hist:
                return "Aucune alerte envoyée pour l'instant."
            cve_id = hist[-1]["id"]
        cve_id = cve_id.strip().upper()
        prev = self.state["seen"].get(cve_id, {})
        cve = self.lookup(cve_id) if CVE_IN_TEXT.fullmatch(cve_id) else None
        if cve is None:
            return f"{cve_id} introuvable (NVD et cve.org)."
        products = [p for p in self.watchlist.products if p.name in prev.get("products", [])] or self.watchlist.match(cve)
        level = Level(prev["level"]) if prev.get("level") else (self.level_for(cve, products) or Level.MEDIUM)
        self.translate_cves([cve], 500)
        text, kb = format_cve(cve, level, build_insight(cve, products), prefix="🔁 <i>Renvoi</i>",
                              ai=self.analyst.cached(cve.id))
        self.tg.send(text, kb, silent=True)
        return ""

    def is_quiet(self, now: datetime) -> bool:
        """Nuit (20 h – 7 h) ou week-end, heure de Paris par défaut : réglage quiet: de la watchlist."""
        cfg = self.config.get("quiet") or {}
        if not cfg.get("enabled", True):
            return False
        tz = ZoneInfo(cfg.get("timezone") or (self.config.get("digest") or {}).get("timezone", "Europe/Paris"))
        local = now.astimezone(tz)
        if cfg.get("weekends", True) and local.weekday() >= 5:
            return True
        start = dtime(*(int(x) for x in str(cfg.get("start", "20:00")).split(":")))
        end = dtime(*(int(x) for x in str(cfg.get("end", "07:00")).split(":")))
        t = local.time()
        return (t >= start or t < end) if start > end else (start <= t < end)

    def defer(self, cve: CVE, level: Level, products: List[Product], now, label: Optional[str] = None) -> None:
        """🟠 pendant les heures calmes : gardée pour la section « nuit / week-end » du digest."""
        ins = build_insight(cve, products, label=label)
        self.note_insight(cve.id, ins)
        self.queue_digest({
            "type": "cve", "id": cve.id, "cvss": cve.cvss, "level": int(level),
            "products": [p.name for p in products], "label": ins.label, "impact": ins.impact,
            "remote": ins.remote_unauth, "desc": truncate(cve.description, 160),
        })
        self.state.record_alert(cve.id, level, now)

    def digest_settings(self) -> Tuple[ZoneInfo, dtime, bool]:
        cfg = self.config.get("digest") or {}
        hh, mm = (int(x) for x in str(cfg.get("time", "07:00")).split(":"))
        return ZoneInfo(cfg.get("timezone", "Europe/Paris")), dtime(hh, mm), bool(cfg.get("weekdays_only", True))

    def digest_due(self, now: datetime) -> Optional[str]:
        """Date locale du digest à envoyer maintenant, ou None (déjà envoyé, trop tôt, week-end)."""
        tz, at, weekdays_only = self.digest_settings()
        local = now.astimezone(tz)
        if weekdays_only and local.weekday() >= 5:
            return None
        if local.time() < at:
            return None
        day = local.date().isoformat()
        if self.state["last_digest"] is None:
            # Première mise en service : on ne renvoie pas le digest d'aujourd'hui, on démarre demain
            self.state["last_digest"] = day
            return None
        return None if self.state["last_digest"] == day else day

    def digest(self) -> None:
        """Digest forcé (workflow manuel) : compte comme le digest du jour."""
        self.handle_commands()
        self.send_digest()
        tz, _, _ = self.digest_settings()
        self.state["last_digest"] = now_utc().astimezone(tz).date().isoformat()
        self.state.prune()
        if not self.dry_run:
            self.state.save()
        self.run_ai()


def main(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(prog="cvebot", description="Bot Telegram de veille CVE")
    parser.add_argument("mode", choices=["run", "digest", "resend", "set-commands"], nargs="?", default="run")
    parser.add_argument("cve", nargs="?", help="pour resend : ID CVE (défaut : dernière alerte)")
    parser.add_argument("--dry-run", action="store_true", help="affiche les messages sans les envoyer ni sauver l'état")
    parser.add_argument("--since", help="fenêtre NVD forcée, ex. 48h ou 7d")
    parser.add_argument("--loop", type=int, default=0, help="mode daemon (VPS) : relance toutes les N secondes")
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    parser.add_argument("--state", default=DEFAULT_STATE)
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    load_dotenv(os.path.join(ROOT, ".env"))

    bot = Bot(args.config, args.state, dry_run=args.dry_run)
    try:
        dispatch(bot, args)
    except Exception:
        ping_health(fail=True)
        raise
    ping_health()


def ping_health(fail: bool = False) -> None:
    """Surveillance externe (healthchecks.io) : sans ping pendant N minutes, le service te prévient."""
    url = os.getenv("HEALTHCHECK_URL", "").strip()
    if not url:
        return
    try:
        requests.get(url.rstrip("/") + ("/fail" if fail else ""), timeout=10)
    except requests.RequestException as exc:
        log.warning("ping de surveillance impossible : %s", exc)


def dispatch(bot: "Bot", args) -> None:
    if args.mode == "set-commands":
        bot.tg.set_commands(COMMANDS)
        print("Commandes enregistrées auprès de Telegram.")
    elif args.mode == "digest":
        bot.digest()
    elif args.mode == "resend":
        msg = bot.resend(args.cve)
        if msg:
            print(msg)
        if not bot.dry_run:
            bot.state.save()
    else:
        since = parse_duration(args.since) if args.since else None
        while True:
            bot.run(since)
            if args.loop:
                ping_health()
            if not args.loop:
                break
            since = None
            time.sleep(args.loop)


if __name__ == "__main__":
    main()
