"""Adaptation de l'état et des modèles existants vers le contrat JSON."""
from __future__ import annotations

import html
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

import requests
import yaml

from ..formatter import pick_refs, truncate
from ..insights import build as build_insight
from ..matcher import Watchlist
from ..models import CVE
from ..scorer import thresholds
from ..sources.cveorg import fetch_one as fetch_cveorg_one
from ..sources.kev import fetch_kev
from ..sources.nvd import NVD_URL, parse_cve
from ..state import label_key, now_utc, parse_iso
from ..translate import _key
from .validation import CVE_ID_RE


def plain_text(value: Any) -> str:
    """Texte brut sur une ligne. Les balises citées (« injecte <script> ») restent : l'interface n'interprète rien."""
    if not isinstance(value, str):
        return ""
    return " ".join(value.replace("(bouton ci-dessous)", "").split())


def html_text(value: str) -> str:
    """Texte d'un fragment écrit par nos propres règles (« <code>ssh -V</code> »)."""
    return plain_text(html.unescape(re.sub(r"</?(?:code|b|i)>", "", value or "")))


def safe_url(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    try:
        parsed = urlsplit(value.strip())
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            return None
        if parsed.username or parsed.password:
            return None
        return value.strip()
    except ValueError:
        return None


def _emoji_free(text: str) -> str:
    return re.sub(r"[\U0001F000-\U0001FAFF\u2600-\u27BF]", "", text).strip(" ·")


def _valid_date(value: Any) -> Optional[str]:
    if not isinstance(value, str) or not value:
        return None
    try:
        parse_iso(value)
        return value
    except (ValueError, TypeError):
        return None


# « Grafana OSS » et « Grafana Enterprise », « MySQL Server » : même logiciel, même numérotation
EDITIONS = {"oss", "enterprise", "community", "edition", "server", "library"}


def same_software(declared: str, label: str) -> bool:
    """Le nom déclaré par l'éditeur est-il celui de l'alerte, à l'éditeur ou l'édition près ?"""
    a, b = label_key(declared).split(), label_key(label).split()
    if not a or not b:
        return False
    if a == b or [w for w in a if w not in EDITIONS] == b:
        return True
    return len(a) >= 2 and b[-len(a):] == a  # « Service Provider Console » pour « Veeam Service Provider Console »


LOOKUP_TTL = 600   # une fiche rouverte, ou suivie d'un test de version, n'est pas relue
KEV_TTL = 3600


class WebData:
    def __init__(self, config_path: str, session: Optional[requests.Session] = None):
        with open(config_path, encoding="utf-8") as f:
            self.config = yaml.safe_load(f) or {}
        self.session = session or requests.Session()
        self.session.headers.setdefault("User-Agent", "cvebot-web/1.0")
        self._lookups: Dict[str, Tuple[float, CVE]] = {}
        self._kev: Tuple[float, Dict[str, Dict]] = (0.0, {})

    def watchlist(self, state: Dict[str, Any]) -> Watchlist:
        return Watchlist.build(self.config, state.get("extra_watch") or [], state.get("removed_watch") or [])

    @staticmethod
    def _translation(state: Dict[str, Any], text: str, lengths: Tuple[int, ...]) -> Tuple[str, str]:
        cache = state.get("translations") or {}
        if not isinstance(cache, dict):
            cache = {}
        for length in lengths:
            key = _key(truncate(text, length))
            translated = cache.get(key)
            if isinstance(translated, str):
                return plain_text(translated), "fr"
        return plain_text(text), "en"

    def state_view(self, state: Dict[str, Any], pending_actions: List[Dict[str, Any]], actions: bool) -> Dict[str, Any]:
        watchlist = self.watchlist(state)
        thresholds_view = thresholds(self.config, state.get("threshold_override"))
        seen = state.get("seen") if isinstance(state.get("seen"), dict) else {}
        handled = state.get("handled") if isinstance(state.get("handled"), dict) else {}
        mutes = state.get("mutes") if isinstance(state.get("mutes"), dict) else {}
        translations = state.get("translations") if isinstance(state.get("translations"), dict) else {}

        cves = []
        for cve_id, entry in seen.items():
            if not isinstance(cve_id, str) or not CVE_ID_RE.fullmatch(cve_id) or not isinstance(entry, dict):
                continue
            translation_key = entry.get("desc_translation_key")
            cached_translation = translations.get(translation_key) if isinstance(translation_key, str) else None
            if isinstance(cached_translation, str):
                desc, lang = plain_text(cached_translation), "fr"
            else:
                desc, lang = self._translation(state, str(entry.get("desc") or ""), (160, 110, 500))
            product_names = entry.get("products") if isinstance(entry.get("products"), list) else []
            products = [plain_text(x) for x in product_names if isinstance(x, str)]
            cves.append({
                "id": cve_id.upper(),
                "level": entry.get("level") if type(entry.get("level")) is int and entry.get("level") in (1, 2, 3) else 1,
                "cvss": self._number(entry.get("cvss")),
                "epss": self._number(entry.get("epss")),
                "kev": bool(entry.get("kev")),
                "remote": bool(entry.get("remote")),
                "products": products,
                "label": plain_text(entry.get("label") or (products[0] if products else "")),
                "impact": plain_text(entry.get("impact")),
                "fix": plain_text(entry.get("fix")),
                "desc": desc,
                "lang": lang,
                "ts": _valid_date(entry.get("ts")),
                "handled_at": _valid_date(handled.get(cve_id)),
                "muted_until": _valid_date(mutes.get(cve_id.lower())),
            })
        cves.sort(key=lambda x: (x["ts"] or "", x["id"]), reverse=True)

        # Seulement ce que le bot a signalé : le reste d'un Patch Tuesday est couvert par sa synthèse
        cutoff = now_utc() - timedelta(days=30)
        alerted = {
            h["id"] for h in state.get("history") or []
            if isinstance(h, dict) and isinstance(h.get("id"), str) and h.get("level") in (2, 3)
            and _valid_date(h.get("ts")) and parse_iso(h["ts"]) > cutoff
        }
        absent = state.get("absent") if isinstance(state.get("absent"), dict) else {}
        absent_keys = {label_key(plain_text(x)) for x in absent}
        followed = {plain_text(p.name) for p in watchlist.products} | {"Microsoft"}
        cves_by_id = {item["id"]: item for item in cves}
        todo = []
        for item in cves:
            products_muted = bool(item["products"]) and all(
                self._active_mute(mutes.get(name.lower())) for name in item["products"]
            )
            microsoft_muted = "microsoft" in item["label"].lower() and self._active_mute(mutes.get("microsoft"))
            if (
                item["level"] < 2 or item["handled_at"]
                or self._active_mute(mutes.get(item["id"].lower()))
                or products_muted or microsoft_muted
                or label_key(item["label"]) in absent_keys
                or (item["products"] and not followed.intersection(item["products"]))  # plus suivi
            ):
                continue
            if not item["products"] and "microsoft" not in item["label"].lower():
                continue
            if item["id"] in alerted:
                todo.append(item["id"])
        todo.sort(key=lambda cid: self._todo_rank(cves_by_id.get(cid, {})), reverse=True)

        history = []
        for row in state.get("history", []) if isinstance(state.get("history"), list) else []:
            if not isinstance(row, dict) or type(row.get("level")) is not int or row.get("level") not in (1, 2, 3):
                continue
            history.append({"ts": _valid_date(row.get("ts")), "id": plain_text(row.get("id")), "level": row["level"]})

        digest_queue = self._digest_queue(state, watchlist)
        product_counts: Dict[str, int] = {}
        for item in seen.values():
            if not isinstance(item, dict):
                continue
            try:
                recent = parse_iso(item.get("ts", "")) >= now_utc() - timedelta(days=30)
            except (ValueError, TypeError):
                recent = False
            if recent:
                for name in item.get("products") or []:
                    if isinstance(name, str):
                        product_counts[name] = product_counts.get(name, 0) + 1
        products_view = []
        configured_names = {
            p.get("name", "").lower() for p in (self.config.get("products") or []) if isinstance(p, dict)
        }
        for product in watchlist.products:
            mute = mutes.get(product.name.lower())
            products_view.append({
                "name": plain_text(product.name),
                "category": plain_text(product.category),
                "origin": "config" if product.name.lower() in configured_names else "added",
                "muted_until": _valid_date(mute) if self._active_mute(mute) else None,
                "count_30d": product_counts.get(product.name, 0),
            })
        products_view.sort(key=lambda x: (x["category"], x["name"].lower()))

        errors = []
        source_errors = state.get("source_errors") if isinstance(state.get("source_errors"), dict) else {}
        for source, value in source_errors.items():
            if str(source).startswith("DeepL (quota)"):
                continue
            since = value.get("since") if isinstance(value, dict) else value
            errors.append({"source": plain_text(source), "since": _valid_date(since)})
        active_mutes = []
        for key, until in mutes.items():
            if not self._active_mute(until):
                continue
            product = watchlist.find(key) if isinstance(key, str) else None
            shown_key = product.name if product else {
                "microsoft": "Microsoft", "fortinet": "Fortinet", "cisco": "Cisco"
            }.get(str(key).lower(), str(key).upper() if str(key).upper().startswith("CVE-") else str(key))
            active_mutes.append({"key": plain_text(shown_key), "until": _valid_date(until)})

        last_stats = state.get("last_run_stats") if isinstance(state.get("last_run_stats"), dict) else {}
        return {
            "generated_at": _valid_date(state.get("last_run")),
            "capabilities": {"actions": bool(actions)},
            "health": {
                "last_run": _valid_date(state.get("last_run")),
                "last_nvd_check": _valid_date(state.get("last_nvd_check")),
                "last_cveorg_check": _valid_date(state.get("last_cveorg_check")),
                "last_digest": plain_text(state.get("last_digest")) or None,
                "last_run_stats": {
                    "nvd": self._integer(last_stats.get("nvd")),
                    "cveorg": self._integer(last_stats.get("cveorg")),
                    "matched": self._integer(last_stats.get("matched")),
                    "alerts": self._integer(last_stats.get("alerts")),
                },
                "errors": errors,
                "kev_known": len(state.get("kev_known", [])) if isinstance(state.get("kev_known"), list) else 0,
                "translations": len(state.get("translations", {})) if isinstance(state.get("translations"), dict) else 0,
            },
            "cves": cves,
            "todo": todo,
            "history": history[-1000:],
            "digest_queue": digest_queue,
            "watchlist": {
                "products": products_view,
                "removed": [
                    plain_text(x) for x in (state.get("removed_watch") if isinstance(state.get("removed_watch"), list) else [])
                    if isinstance(x, str)
                ],
                "thresholds": {k: self._number(v) for k, v in thresholds_view.items()
                               if k in ("min_cvss_alert", "min_cvss_digest", "critical_cvss", "critical_epss", "high_epss")},
                "threshold_override": self._number(state.get("threshold_override")),
            },
            "mutes": active_mutes,
            "absent": [
                {"label": plain_text(k), "since": _valid_date(v)}
                for k, v in sorted(absent.items(), key=lambda kv: label_key(kv[0])) if isinstance(k, str)
            ],
            "pending_actions": pending_actions,
        }

    def _digest_queue(self, state: Dict[str, Any], watchlist: Watchlist) -> List[Dict[str, Any]]:
        out = []
        items = state.get("pending_digest") if isinstance(state.get("pending_digest"), list) else []
        for item in items:
            if not isinstance(item, dict):
                continue
            kind = item.get("type")
            if kind not in ("cve", "vendor", "certfr"):
                continue
            link = safe_url(item.get("link"))
            product_names = item.get("products") if isinstance(item.get("products"), list) else []
            products = [plain_text(x) for x in product_names if isinstance(x, str)]
            label = plain_text(item.get("label") or (products[0] if products else ""))
            title = item.get("title") or " — ".join(x for x in (label, plain_text(item.get("impact"))) if x)
            out.append({
                "type": kind, "id": plain_text(item.get("id")) or None,
                "title": plain_text(title), "link": link,
                "level": item.get("level") if type(item.get("level")) is int and item.get("level") in (1, 2, 3) else 1,
                "cvss": self._number(item.get("cvss")), "products": products,
            })
        return out

    def _nvd(self, cve_id: str) -> Optional[CVE]:
        """Un seul essai court : NVDClient patiente plusieurs minutes, trop pour une page web."""
        try:
            r = self.session.get(NVD_URL, params={"cveId": cve_id}, timeout=8)
            r.raise_for_status()
            vulns = r.json().get("vulnerabilities", [])
            return parse_cve(vulns[0]) if vulns else None
        except (requests.RequestException, ValueError, KeyError):
            return None

    def kev_catalog(self) -> Dict[str, Dict]:
        until, catalog = self._kev
        if time.monotonic() >= until:
            catalog = fetch_kev(self.session)
            self._kev = (time.monotonic() + KEV_TTL, catalog)
        return catalog

    def lookup_cve(self, cve_id: str) -> Optional[CVE]:
        until, cached = self._lookups.get(cve_id, (0.0, None))
        if cached is not None and time.monotonic() < until:
            return cached
        cve = self._lookup(cve_id)
        if cve is not None:
            if len(self._lookups) >= 200:
                self._lookups.clear()
            self._lookups[cve_id] = (time.monotonic() + LOOKUP_TTL, cve)
        return cve

    def check_versions(self, cve_ids: List[str], version: str, product: str) -> List[Dict[str, str]]:
        """Compare une version à plusieurs fiches cve.org. La version n'est ni conservée ni journalisée."""
        from ..answers import version_status

        def status(cve_id: str) -> str:
            until, cve = self._lookups.get(cve_id, (0.0, None))
            if cve is None or time.monotonic() >= until:
                cve = fetch_cveorg_one(self.session, cve_id)
            if cve is None:
                return "unknown"
            # Une alerte « Redis » peut viser symfony/redis-messenger, qui a sa propre numérotation :
            # seules les plages du logiciel lui-même comptent, sinon on ne conclut pas
            named = [r for r in cve.ranges if same_software(r[0], product)]
            result = version_status(replace(cve, ranges=named), version)
            return "affected" if result is True else "safe" if result is False else "unknown"

        with ThreadPoolExecutor(8) as pool:
            return [{"cve": i, "status": s} for i, s in zip(cve_ids, pool.map(status, cve_ids))]

    def _lookup(self, cve_id: str) -> Optional[CVE]:
        cve = fetch_cveorg_one(self.session, cve_id)
        if cve is None or cve.cvss is None:
            nvd = self._nvd(cve_id)
            if nvd:
                if cve:
                    nvd.versions = cve.versions
                    nvd.fixed_versions = cve.fixed_versions
                    nvd.affected = cve.affected
                    nvd.ranges = cve.ranges
                    nvd.ranges_complete = cve.ranges_complete
                cve = nvd
        if cve is None:
            return None
        from ..main import Bot

        class EnrichmentContext:
            session = self.session
            kev = staticmethod(self.kev_catalog)

            @staticmethod
            def guard(_source, fn, *args):
                try:
                    return fn(*args)
                except Exception:
                    return None

        # Réutilise Bot.enrich sans construire Bot, Telegram, ni Translator.
        Bot.enrich(EnrichmentContext(), [cve])
        return cve

    def cve(self, state: Dict[str, Any], cve_id: str) -> Optional[Dict[str, Any]]:
        cve = self.lookup_cve(cve_id)
        return self.cve_view(state, cve) if cve else None

    def cve_view(self, state: Dict[str, Any], cve: CVE) -> Dict[str, Any]:
        watchlist = self.watchlist(state)
        previous = (state.get("seen") or {}).get(cve.id) or {}
        # Comme Bot.products_of : les produits retenus lors de l'alerte, sinon une nouvelle comparaison
        products = [p for p in watchlist.products if p.name in (previous.get("products") or [])] or watchlist.match(cve)
        insight = build_insight(cve, products)
        description, lang = self._translation(state, cve.description, (500, 110, 160))
        kev = cve.kev or {}
        from ..main import Bot

        class LevelContext:
            def __init__(self):
                self.watchlist = watchlist
                self.th = thresholds(web_data.config, state.get("threshold_override"))
                self.state = self

            def is_muted(self, key):
                values = state.get("mutes") if isinstance(state.get("mutes"), dict) else {}
                return web_data._active_mute(values.get(key.lower()))

        web_data = self
        level = Bot.level_for(LevelContext(), cve, products)
        previous_level = previous.get("level")
        links = []
        for label, url in pick_refs(cve):
            checked = safe_url(url)
            if checked:
                links.append({"label": _emoji_free(plain_text(label)).strip("\ufe0f "), "url": checked})
        return {
            "id": cve.id,
            "title": plain_text(insight.title),
            "label": plain_text(insight.label),
            "impact": plain_text(insight.impact),
            "level": previous_level if type(previous_level) is int and previous_level in (1, 2, 3) else (int(level) if level else 1),
            "products": [plain_text(p.name) for p in products],
            "tracked": bool(products),
            "description": description,
            "lang": lang,
            "description_en": plain_text(cve.description),
            "published": plain_text(cve.published) or None,
            "modified": plain_text(cve.last_modified) or None,
            "cvss": self._number(cve.cvss),
            "cvss_version": plain_text(cve.cvss_version),
            "cvss_vector": plain_text(cve.cvss_vector),
            "cvss_source": plain_text(cve.cvss_source),
            "epss": self._number(cve.epss),
            "epss_percentile": self._number(cve.epss_percentile),
            "cwes": [plain_text(x) for x in cve.cwes],
            "access": _emoji_free(plain_text(insight.access)),
            "exploited": bool(insight.exploited),
            "exploit_public": bool(insight.exploit_public),
            "kev": ({
                "date_added": plain_text(kev.get("dateAdded")),
                "due_date": plain_text(kev.get("dueDate")),
                "ransomware": str(kev.get("knownRansomwareCampaignUse", "")).lower() == "known",
            } if kev else None),
            "priority": plain_text(insight.priority),
            "action": plain_text(insight.action),
            "shield": plain_text(insight.shield),
            "check": html_text(insight.check),
            "versions": [plain_text(x) for x in cve.versions],
            "fixed_versions": [plain_text(x) for x in cve.fixed_versions],
            "version_check": bool(cve.ranges),
            "links": links,
            "handled_at": _valid_date((state.get("handled") if isinstance(state.get("handled"), dict) else {}).get(cve.id)),
            "muted_until": _valid_date((state.get("mutes") if isinstance(state.get("mutes"), dict) else {}).get(cve.id.lower())),
        }

    @staticmethod
    def _number(value: Any) -> Optional[float]:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None
        try:
            number = float(value)
            return number if number == number and abs(number) != float("inf") else None
        except (ValueError, OverflowError):
            return None

    @staticmethod
    def _integer(value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            return 0
        return value if 0 <= value <= 100000000 else 0

    @staticmethod
    def _active_mute(value: Any) -> bool:
        try:
            return isinstance(value, str) and parse_iso(value) > now_utc()
        except (ValueError, TypeError):
            return False

    @staticmethod
    def _todo_rank(item: Dict[str, Any]) -> Tuple[bool, int, bool, float]:
        return bool(item.get("kev")), int(item.get("level") or 0), bool(item.get("remote")), float(item.get("cvss") or 0)
