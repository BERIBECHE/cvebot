"""État persistant (state/state.json), commité par le workflow GitHub Actions."""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, Optional

SEEN_RETENTION_DAYS = 120
HISTORY_RETENTION_DAYS = 21  # deux semaines pleines, pour comparer dans le bilan


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def parse_iso(s: str) -> datetime:
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


DEFAULTS: Dict[str, Any] = {
    "last_nvd_check": None,
    "last_cveorg_check": None,
    "cveorg_mark": None,    # fetchTime du dernier lot de deltaLog.json lu (reprise exacte)
    "tg_offset": 0,
    "seen": {},             # cve_id -> {level, cvss, epss, kev, products, desc, ts}
    "kev_known": [],
    "certfr_seen": [],
    "pending_digest": [],
    "last_digest": None,    # date locale (AAAA-MM-JJ) du dernier digest du matin
    "handled": {},          # CVE -> iso du tap « ✅ Traité »
    "applied_actions": [],  # derniers identifiants lus dans la file web
    "history": [],          # [{ts, id, level}] alertes envoyées
    "absent": {},           # logiciel que l'utilisateur n'a pas : libellé affiché -> iso (sans limite de durée)
    "mutes": {},            # clé (produit ou CVE, en minuscules) -> iso fin
    "extra_watch": [],
    "removed_watch": [],
    "threshold_override": None,
    "source_errors": {},
    "last_run": None,
    "menu": [],             # commandes enregistrées dans le menu Telegram
    "last_run_stats": {},
    "translations": {},     # cache DeepL : sha1(texte) -> traduction
    "vendor_state": {"msrc_docs": {}, "msrc_seen": {}, "fortinet_seen": [], "cisco_seen": []},
}


def label_key(label: Any) -> str:
    """Libellé d'alerte comparable : casse et espaces ignorés, rien d'autre n'est rapproché."""
    return " ".join(str(label or "").split()).lower()


class State:
    def __init__(self, path: str):
        self.path = path
        data: Dict[str, Any] = {}
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                txt = f.read().strip()
                data = json.loads(txt) if txt else {}
        self.data = {k: (json.loads(json.dumps(v)) if k not in data else data[k]) for k, v in DEFAULTS.items()}

    def __getitem__(self, k: str) -> Any:
        return self.data[k]

    def __setitem__(self, k: str, v: Any) -> None:
        self.data[k] = v

    # --- mutes ---
    def is_muted(self, key: str, at: Optional[datetime] = None) -> bool:
        until = self.data["mutes"].get(key.lower())
        return bool(until) and parse_iso(until) > (at or now_utc())

    def mute(self, key: str, until: datetime) -> None:
        self.data["mutes"][key.lower()] = iso(until)

    def unmute(self, key: str) -> bool:
        return self.data["mutes"].pop(key.lower(), None) is not None

    # --- logiciels absents du parc ---
    def is_absent(self, label: Optional[str]) -> bool:
        key = label_key(label)
        return bool(key) and any(label_key(x) == key for x in self.data["absent"])

    def set_absent(self, label: str, at: Optional[datetime] = None) -> None:
        if not self.is_absent(label):
            self.data["absent"][" ".join(label.split())] = iso(at or now_utc())

    def set_present(self, label: str) -> None:
        self.data["absent"] = {k: v for k, v in self.data["absent"].items() if label_key(k) != label_key(label)}

    # --- digest ---
    def drop_digest(self, cve_ids: Iterable[str]) -> None:
        """Retire du prochain digest des CVE qui viennent de partir en alerte."""
        ids = set(cve_ids)
        self.data["pending_digest"] = [
            p for p in self.data["pending_digest"] if p.get("type") != "cve" or p.get("id") not in ids
        ]

    # --- historique ---
    def record_alert(self, cve_id: str, level: int, at: Optional[datetime] = None) -> None:
        self.data["history"].append({"ts": iso(at or now_utc()), "id": cve_id, "level": int(level)})

    def prune(self, at: Optional[datetime] = None) -> None:
        at = at or now_utc()
        seen_cut = at - timedelta(days=SEEN_RETENTION_DAYS)
        self.data["seen"] = {k: v for k, v in self.data["seen"].items() if parse_iso(v["ts"]) > seen_cut}
        hist_cut = at - timedelta(days=HISTORY_RETENTION_DAYS)
        self.data["history"] = [h for h in self.data["history"] if parse_iso(h["ts"]) > hist_cut]
        self.data["mutes"] = {k: v for k, v in self.data["mutes"].items() if parse_iso(v) > at}
        self.data["handled"] = {k: v for k, v in self.data["handled"].items() if parse_iso(v) > seen_cut}
        self.data["certfr_seen"] = self.data["certfr_seen"][-600:]
        self.data["applied_actions"] = self.data["applied_actions"][-500:]

    def save(self) -> None:
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        os.replace(tmp, self.path)
