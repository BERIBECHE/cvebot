"""Validation commune aux actions web et à leur consommateur."""
from __future__ import annotations

import math
import re
from datetime import datetime, timedelta
from typing import Any, Dict, Optional, Tuple

from ..insights import UNIDENTIFIED
from ..matcher import Watchlist
from ..state import label_key

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
LABEL_RE = re.compile(r"^[^\x00-\x1f\x7f<>]{2,200}$")
# Trop larges pour être écartés d'un bloc : on ne perdrait pas un logiciel mais tout un éditeur
RESERVED_LABELS = {"microsoft", "fortinet", "cisco", label_key(UNIDENTIFIED)}
PRODUCT_RE = re.compile(r"^[^\x00-\x1f\x7f<>]{2,60}$")


def valid_created_at(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.tzinfo is not None and parsed.utcoffset() == timedelta(0)
    except (ValueError, TypeError):
        return False


def validate_action(data: Any, watchlist: Watchlist) -> Tuple[Optional[Dict[str, Any]], str]:
    if not isinstance(data, dict):
        return None, "Corps JSON invalide."
    kind, targets, value = data.get("type"), data.get("targets"), data.get("value")
    if kind not in ("done", "undo", "mute", "unmute", "watch", "unwatch", "threshold", "absent", "present"):
        return None, "Type d'action invalide."
    if not isinstance(targets, list):
        return None, "Liste de cibles invalide."
    out = []
    if kind in ("done", "undo"):
        if not 1 <= len(targets) <= 100 or any(not isinstance(t, str) or not CVE_ID_RE.fullmatch(t) for t in targets):
            return None, "Cibles CVE invalides."
        out = list(dict.fromkeys(t.upper() for t in targets))
        if value is not None:
            return None, "Valeur invalide."
    elif kind in ("mute", "unmute"):
        if not 1 <= len(targets) <= 100:
            return None, "Cibles invalides."
        for target in targets:
            if not isinstance(target, str):
                return None, "Cible invalide."
            if CVE_ID_RE.fullmatch(target):
                out.append(target.upper())
            elif target.lower() in ("microsoft", "fortinet", "cisco"):
                out.append({"microsoft": "Microsoft", "fortinet": "Fortinet", "cisco": "Cisco"}[target.lower()])
            else:
                product = watchlist.find(target)
                if not product:
                    return None, "Produit non suivi."
                out.append(product.name)
        out = list(dict.fromkeys(out))
        if kind == "mute":
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 365:
                return None, "Durée invalide."
        elif value is not None:
            return None, "Valeur invalide."
    elif kind in ("absent", "present"):
        if len(targets) != 1 or not isinstance(targets[0], str):
            return None, "Un seul logiciel est requis."
        label = " ".join(targets[0].split())
        if not LABEL_RE.fullmatch(label):
            return None, "Nom de logiciel invalide."
        if kind == "absent":
            key = label_key(label)
            if key in RESERVED_LABELS:
                return None, "Ce nom est trop large pour être écarté."
            if any(label_key(p.name) == key for p in watchlist.products):
                return None, "Ce produit est dans ta liste de suivi : retire-le plutôt du suivi."
        if value is not None:
            return None, "Valeur invalide."
        out = [label]
    elif kind in ("watch", "unwatch"):
        if len(targets) != 1 or not isinstance(targets[0], str):
            return None, "Une cible produit est requise."
        target = targets[0].strip()
        if not PRODUCT_RE.fullmatch(target):
            return None, "Nom de produit invalide."
        product = watchlist.find(target)
        if kind == "unwatch":
            if not product:
                return None, "Produit non suivi."
            target = product.name
        elif product:
            target = product.name
        if value is not None:
            return None, "Valeur invalide."
        out = [target]
    else:
        if targets:
            return None, "Le seuil ne prend pas de cible."
        if value is not None:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                return None, "Seuil invalide."
            if not math.isfinite(float(value)) or not 0 <= float(value) <= 10:
                return None, "Seuil invalide."
            value = float(value)
    return {"type": kind, "targets": out, "value": value}, ""
