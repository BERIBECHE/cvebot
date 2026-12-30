from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Dict, List, Optional, Tuple


class Level(IntEnum):
    MEDIUM = 1
    HIGH = 2
    CRITICAL = 3

    @property
    def emoji(self) -> str:
        return {1: "🟡", 2: "🟠", 3: "🔴"}[int(self)]

    @property
    def label(self) -> str:
        return {1: "MOYENNE", 2: "HAUTE", 3: "CRITIQUE"}[int(self)]


def cve_url(cve_id: str) -> str:
    """Fiche cve.org : disponible dès la publication par l'éditeur, contrairement à la NVD."""
    return f"https://www.cve.org/CVERecord?id={cve_id}"


@dataclass
class CVE:
    id: str
    description: str = ""
    published: str = ""
    last_modified: str = ""
    status: str = ""
    cvss: Optional[float] = None
    cvss_version: Optional[str] = None
    cvss_vector: Optional[str] = None
    cvss_source: Optional[str] = None  # "NVD" (primary) ou "CNA" (secondary)
    source: str = ""  # CNA qui a publié la CVE (ex. secure@microsoft.com)
    cwes: List[str] = field(default_factory=list)
    cpes: List[Tuple[str, str]] = field(default_factory=list)  # (vendor, product)
    references: List[Dict] = field(default_factory=list)  # {"url":..., "tags":[...]}
    versions: List[str] = field(default_factory=list)  # plages touchées, lisibles (« avant 8.0.5 »)
    fixed_versions: List[str] = field(default_factory=list)  # premières versions saines (un seul produit)
    ranges: List[Tuple[str, str, str, bool]] = field(default_factory=list)  # (produit, dès, jusqu'à, borne incluse)
    ranges_complete: bool = False  # toutes les versions déclarées ont pu être lues
    affected: List[str] = field(default_factory=list)  # « éditeur produit » déclarés par le CNA (cve.org)
    declared: List[Dict] = field(default_factory=list)  # « affected » brut de cve.org : noms et versions exacts
    epss: Optional[float] = None
    epss_percentile: Optional[float] = None
    kev: Optional[Dict] = None  # entrée du catalogue CISA KEV
    description_fr: Optional[str] = None  # traduction DeepL (si activée)

    @property
    def rejected(self) -> bool:
        return self.status.lower() == "rejected"

    @property
    def nvd_url(self) -> str:
        return cve_url(self.id)  # nom historique : la fiche de référence est celle de cve.org
