"""Correspondance entre une CVE et la watchlist."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from fnmatch import fnmatch
from typing import Dict, Iterable, List, Optional

from .models import CVE


# Préambules qui précèdent le vrai sujet d'une description (« A flaw was found in X… »)
SUBJECT_PREFIX = re.compile(
    r"^\s*(?:issue summary:\s*|in affected versions of\s+|"
    r"(?:an?|the|multiple)\s+[\w\s'()/-]{0,60}?\b(?:flaws?|vulnerabilit(?:y|ies)|issues?|weakness|bugs?)\s+"
    r"(?:was|were|has been|have been)\s+(?:found|discovered|identified|reported)\s+in\s+)",
    re.IGNORECASE,
)
# Fin du sujet : verbe, version, ponctuation forte
SUBJECT_END = re.compile(
    r"[,;]|\.\s|\bv?\d+\.\d|\b(?:is|are|was|were|has|have|had|contains?|allows?|could|can|may|might|does|did|"
    r"uses?|used|treats?|before|prior|through|up to|versions?|when|if|that|which|via|leads?|results?)\b",
    re.IGNORECASE,
)
SUBJECT_MAX = 150


def subject_zone(text: str) -> str:
    """Le début de la description qui nomme le produit vulnérable (avant le premier verbe ou numéro de version)."""
    text = (text or "").replace("**", "")
    text = SUBJECT_PREFIX.sub("", text, count=1)[:SUBJECT_MAX]
    m = SUBJECT_END.search(text, 1)  # pas au tout début (« Use after free in X… »)
    return text[: m.start()] if m else text


# Services en ligne corrigés par l'éditeur lui-même : rien à faire côté admin (sauf exploitation active)
CLOUD_ONLY = re.compile(
    r"\b(?:Exchange Online|SharePoint Online|Microsoft 365 Copilot|Copilot Studio|Microsoft Copilot|"
    r"Azure (?:Kubernetes Service|API Management|AI|OpenAI|Portal|Front Door|App Service|Functions|Monitor|DevOps Services|"
    r"Machine Learning|Cosmos DB|SQL Database|Logic Apps|Bot Service|Container Apps|Databricks|Synapse)|"
    r"Microsoft Entra ID|Dynamics 365 (?:\(online\)|Online)|Power (?:Apps|Automate|Pages|BI) (?:service|online))\b",
    re.IGNORECASE,
)


def is_cloud_only(description: str) -> bool:
    return bool(CLOUD_ONLY.search(subject_zone(description)))


# « iDRAC Service Module for ESXi », « Spotfire on Kubernetes » : la suite n'est que la plateforme
PLATFORM = re.compile(r"\s(?:for|on)\s.*$", re.IGNORECASE)
# Distributions : elles déclarent leur propre nom pour une faille d'un logiciel qu'elles embarquent
DISTRO = re.compile(r"red hat|debian|ubuntu|canonical|suse|fedora", re.IGNORECASE)


def only_mentioned(cve: CVE, products: List["Product"]) -> bool:
    """Vrai si l'éditeur déclare un tout autre logiciel que les produits suivis reconnus dans le texte.

    Ex. Gitea (« The Debian package parser… »), curl (« using OpenSSL 3… »), Dell iDRAC « for ESXi ».
    Au moindre doute (rien de déclaré, CPE de la NVD, distribution), faux.
    """
    declared = [a for a in cve.affected if a.strip() and "n/a" not in a.lower()]
    if not products or cve.cpes or not declared or len(declared) < len(cve.affected):
        return False
    if any(p.match_cna(cve.source) for p in products) or any(DISTRO.search(a) for a in declared):
        return False
    text = " ".join(PLATFORM.sub("", a) for a in declared).lower()
    return not any(w in text for p in products for w in p.words)


def norm(term: str) -> str:
    return re.sub(r"[\s\-]+", "_", term.strip().lower())


@dataclass
class Product:
    name: str
    category: str = "Divers"
    cpe: List[str] = field(default_factory=list)
    keywords: List[str] = field(default_factory=list)
    # Domaines de l'éditeur comme CNA (ex. solarwinds.com) : toute CVE qu'il publie est pour ce produit
    cna: List[str] = field(default_factory=list)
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
        # « This issue is fixed in macOS Sequoia 15.2 » : le produit est cité à la fin (Apple, GitLab…)
        self._fixed_in = [
            re.compile(r"\b(?:fixed|addressed|resolved|patched) in\s+(?:the\s+)?" + re.escape(k) + r"(?![\w-])", re.IGNORECASE)
            for k in self.keywords
            if k.strip()
        ]

    @property
    def words(self) -> set:
        """Mots qui trahissent le produit dans un nom déclaré (nom, mots-clés, vendeur CPE)."""
        text = " ".join([self.name, *self.keywords, *self.cpe]).lower()
        return {w for w in re.split(r"[^a-z0-9]+", text) if len(w) >= 3}

    def match_cpes(self, cpes: Iterable) -> bool:
        for vendor, product in cpes:
            key = f"{vendor}:{product}"
            if any(fnmatch(key, p) for p in self.cpe):
                return True
        return False

    def match_text(self, text: str) -> bool:
        return any(p.search(text) for p in self._patterns)

    def match_cna(self, source: str) -> bool:
        source = (source or "").lower()
        return any(source.endswith("@" + d.lower()) or source.endswith("." + d.lower()) for d in self.cna)

    def match_subject(self, text: str) -> bool:
        """Mot-clé comme sujet de la description, pas simple mention (« … in its PostgreSQL backend »)."""
        zone = subject_zone(text)
        return any(p.search(zone) for p in self._patterns) or any(p.search(text or "") for p in self._fixed_in)

    def matched_keyword(self, text: str) -> Optional[str]:
        """Le mot-clé tel qu'écrit dans le texte (ex. « TeamViewer »), pour un libellé précis."""
        for p in self._patterns:
            m = p.search(text or "")
            if m:
                return m.group(0)
        return None

    def to_dict(self) -> Dict:
        d = {"name": self.name, "category": self.category, "cpe": self.cpe, "keywords": self.keywords}
        if self.cna:
            d["cna"] = self.cna
        return d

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
                cna=p.get("cna", []) or [],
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
        hits = [p for p in self.products if p.match_cpes(cve.cpes) or p.match_cna(cve.source)]
        if hits or cve.cpes:
            # CVE analysée par NVD : ses CPE font foi (sinon « … in its PostgreSQL backend » suffirait)
            return hits
        return [p for p in self.products
                if p.match_subject(cve.description) or any(p.match_subject(a) for a in cve.affected)]

    def match_text(self, text: str) -> List[Product]:
        return [p for p in self.products if p.match_text(text)]
