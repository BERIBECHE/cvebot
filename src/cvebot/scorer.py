"""Calcul du niveau de priorité d'une CVE."""
from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from .models import Level


def effective(global_th: Dict, products: List) -> Tuple[Dict, bool]:
    """Seuils applicables : le plus permissif des produits concernés."""
    if not products:
        return global_th, False
    per = [p.thresholds(global_th) for p in products]
    th = dict(global_th)
    for key in ("min_cvss_alert", "min_cvss_digest"):
        th[key] = min(t[key] for t in per)
    return th, all(p.skip_unscored for p in products)


DEFAULT_THRESHOLDS = {
    "min_cvss_alert": 7.0,
    "min_cvss_digest": 4.0,
    "critical_cvss": 9.0,
    "critical_epss": 0.10,
    "high_epss": 0.50,
    "group_after": 2,
    "immediate_only_if_exposed": True,
}


def is_urgent(cvss: Optional[float], vector: Optional[str], epss: Optional[float], th: Dict) -> bool:
    """Une HAUTE mérite une notification immédiate : exposée sans compte, très grave ou exploitation probable."""
    if not th.get("immediate_only_if_exposed", True):
        return True
    if not vector:
        return True  # impossible de juger : on ne prend pas le risque de retarder
    if "AV:N" in vector and ("PR:N" in vector or "Au:N" in vector) and "UI:R" not in vector and "UI:A" not in vector and "UI:P" not in vector:
        return True  # à distance, sans compte, sans action de la victime (pas « ouvrir un fichier piégé »)
    if cvss is not None and cvss >= th["critical_cvss"]:
        return True
    return (epss or 0.0) >= th["critical_epss"]


def thresholds(config: Dict, override: Optional[float] = None) -> Dict:
    th = {**DEFAULT_THRESHOLDS, **(config.get("thresholds") or {})}
    if override is not None:
        th["min_cvss_alert"] = float(override)
    return th


def score(
    cvss: Optional[float],
    in_watchlist: bool,
    kev: bool,
    epss: Optional[float],
    th: Dict,
    skip_unscored: bool = False,
) -> Optional[Level]:
    """Renvoie le niveau, ou None si la CVE ne mérite pas d'être signalée."""
    epss = epss or 0.0
    if kev:
        return Level.CRITICAL
    if in_watchlist:
        if cvss is not None and cvss >= th["critical_cvss"] and epss >= th["critical_epss"]:
            return Level.CRITICAL
        if cvss is not None and cvss >= th["min_cvss_alert"]:
            return Level.HIGH
        if epss >= th["high_epss"]:
            return Level.HIGH
        if (cvss is None and not skip_unscored) or (cvss is not None and cvss >= th["min_cvss_digest"]):
            # Non scorée : on la garde pour le digest plutôt que de la perdre
            return Level.MEDIUM
        return None
    if epss >= th["high_epss"]:
        return Level.HIGH
    return None
