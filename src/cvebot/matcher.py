"""Correspondance entre une CVE et la watchlist."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from fnmatch import fnmatch
from typing import Dict, Iterable, List, Optional

from .models import CVE


def norm(term: str) -> str:
    return re.sub(r"[\s\-]+", "_", term.strip().lower())


@dataclass
class Product:
    name: str
    category: str = "Divers"
    cpe: List[str] = field(default_factory=list)
    keywords: List[str] = field(default_factory=list)
    # Seuils propres au produit (ex. noyau Linux, très bruyant) ; None = seuil global
    min_cvss_alert: Optional[float] = None
    min_cvss_digest: Optional[float] = None
    skip_unscored: bool = False
    _patterns: List[re.Pattern] = field(default_factory=list, init=False, repr=False)

    def __post_init__(self) -> None:
        self.cpe = [p.lower() for p in self.cpe]
        self._patterns = [
            re.compile(r"(?<![\w-])" + re.escape(k) + r"(?![\w-])", re.IGNORECASE)
            for k in self.keywords
            if k.strip()
        ]

    def match_cpes(self, cpes: Iterable) -> bool:
        for vendor, product in cpes:
            key = f"{vendor}:{product}"
            if any(fnmatch(key, p) for p in self.cpe):
                return True
        return False

    def match_text(self, text: str) -> bool:
        return any(p.search(text) for p in self._patterns)

    def matched_keyword(self, text: str) -> Optional[str]:
        """Le mot-clé tel qu'écrit dans le texte (ex. « TeamViewer »), pour un libellé précis."""
        for p in self._patterns:
            m = p.search(text or "")
            if m:
                return m.group(0)
        return None

    def to_dict(self) -> Dict:
        return {"name": self.name, "category": self.category, "cpe": self.cpe, "keywords": self.keywords}

    def thresholds(self, global_th: Dict) -> Dict:
        th = dict(global_th)
        for key in ("min_cvss_alert", "min_cvss_digest"):
            if getattr(self, key) is not None:
                th[key] = float(getattr(self, key))
        return th


def product_from_term(term: str) -> Product:
    """Produit ajouté via /watch : cherché comme vendeur OU produit CPE, et en mot-clé."""
    n = norm(term)
    return Product(
        name=term.strip(),
        category="Ajout Telegram",
        cpe=[f"{n}:*", f"*:{n}", f"*:{n}_*"],
        keywords=[term.strip()],
    )


class Watchlist:
    def __init__(self, products: List[Product]):
        self.products = products

    @classmethod
    def build(cls, config: Dict, extra: Optional[List[Dict]] = None, removed: Optional[List[str]] = None) -> "Watchlist":
        removed_set = {r.lower() for r in (removed or [])}
        products = [
            Product(
                name=p["name"],
                category=p.get("category", "Divers"),
                cpe=p.get("cpe", []) or [],
                keywords=p.get("keywords", []) or [],
                min_cvss_alert=p.get("min_cvss_alert"),
                min_cvss_digest=p.get("min_cvss_digest"),
                skip_unscored=bool(p.get("skip_unscored", False)),
            )
            for p in (config.get("products") or [])
        ]
        for e in extra or []:
            products.append(Product(**e))
        return cls([p for p in products if p.name.lower() not in removed_set])

    def find(self, name: str) -> Optional[Product]:
        n = name.strip().lower()
        return next((p for p in self.products if p.name.lower() == n), None)

    def match(self, cve: CVE) -> List[Product]:
        """CPE en priorité ; mots-clés en complément (CVE pas encore analysées par NVD)."""
        hits = [p for p in self.products if p.match_cpes(cve.cpes)]
        if hits:
            return hits
        return self.match_text(cve.description)

    def match_text(self, text: str) -> List[Product]:
        return [p for p in self.products if p.match_text(text)]
