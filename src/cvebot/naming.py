"""Nom du logiciel réellement touché, d'après ce que l'éditeur déclare sur cve.org."""
from __future__ import annotations

import re
from typing import Dict, List, Sequence

from .state import label_key

# « Grafana OSS » et « Grafana Enterprise », « MySQL Server » : même logiciel, même numérotation
EDITIONS = {"oss", "enterprise", "community", "edition", "server", "library"}
ALIASES = {"linux": "linux kernel", "noyau linux": "linux kernel"}
_COMPANY = re.compile(
    r"[,\s]+(?:inc\.?|llc|ltd\.?|gmbh|corp\.?|corporation|foundation|software foundation|server solutions|group|projects?|enterprises|labs)$",
    re.I,
)
_MORE = re.compile(r"\s*\(\+\d+\)$")
MAX = 60


def base(label: str) -> str:
    """« VMware Workstation (+2) » -> « VMware Workstation »."""
    return _MORE.sub("", label or "")


def clean_name(vendor: str, product: str) -> str:
    """« Apache Software Foundation », « Apache Tomcat » -> « Apache Tomcat » ; « PHP Group », « PHP » -> « PHP »."""
    vendor, product = " ".join((vendor or "").split()), " ".join((product or "").split())
    if not product or product.lower() == "n/a":
        return ""
    short = vendor
    while _COMPANY.search(short):
        short = _COMPANY.sub("", short)
    if not short or short.lower() == "n/a":
        return product
    first = re.sub(r"[^a-z0-9]", "", short.split()[0].lower())
    flat = re.sub(r"[^a-z0-9]", "", product.lower())
    if flat in re.sub(r"[^a-z0-9]", "", vendor.lower()) or (first and flat.startswith(first)):
        return product
    return f"{short} {product}"


def same_software(declared: str, label: str) -> bool:
    """Le nom déclaré par l'éditeur est-il celui de l'alerte, à l'éditeur ou l'édition près ?"""
    a, b = (ALIASES.get(label_key(base(x)), label_key(base(x))).split() for x in (declared, label))
    if not a or not b:
        return False
    if a == b or [w for w in a if w not in EDITIONS] == b:
        return True
    return len(a) >= 2 and b[-len(a):] == a  # « Service Provider Console » pour « Veeam Service Provider Console »


def entries_for(affected: Sequence[Dict], label: str) -> List[Dict]:
    """Déclarations qui portent sur le logiciel de l'alerte. Une alerte « Redis » peut viser un module Symfony."""
    def match(a: Dict) -> bool:
        product = str(a.get("product") or "")
        return same_software(product, label) or same_software(clean_name(str(a.get("vendor") or ""), product), label)

    found = [a for a in affected if match(a)]
    if found:
        return found
    # « NetScaler » pour « NetScaler ADC » et « NetScaler Gateway » : le nom commun à toutes les déclarations
    names = {label_key(str(a.get("product") or "")) for a in affected}
    key = label_key(base(label))
    return list(affected) if key and len(names) > 1 and all(f" {key} " in f" {n} " for n in names) else []


def refine(label: str, affected: Sequence[Dict], products: Sequence = ()) -> str:
    """Remplace un nom trompeur (« Redis » pour symfony/cache, « macOS » pour TeamViewer) par le nom déclaré."""
    if not affected:
        return label
    known = entries_for(affected, label)
    if known:
        for a in known:  # « Red Hat Red Hat Satellite », « Checkmk GmbH Checkmk »
            if label_key(label) == label_key(f"{a.get('vendor')} {a.get('product')}"):
                label = clean_name(str(a.get("vendor") or ""), str(a.get("product") or "")) or label
                break
        return next((p.name for p in products if label_key(p.name) == label_key(label)), label)
    names: List[str] = []
    distro = re.compile(r"red hat|debian|canonical|ubuntu|suse|fedora", re.I)
    own = [a for a in affected if not distro.search(str(a.get("vendor") or ""))]
    for a in own:
        name = clean_name(str(a.get("vendor") or ""), str(a.get("product") or ""))
        if name and name.lower() not in (n.lower() for n in names):
            names.append(name)
    names = [n for n in names if len(n) <= MAX]
    if not names:
        return label  # une distribution déclare son propre nom pour un logiciel qu'elle embarque
    watched = [n for n in names if any(p.match_subject(n) or p.match_text(n) for p in products)]
    pool = watched or names
    if len(names) > 1:
        if all("microsoft" in str(a.get("vendor") or "").lower() for a in own):
            return label  # une ligne par édition de Windows : le nom du bulletin est plus clair
        return f"{pool[0]} (+{len(names) - 1})"
    return pool[0]


def also_hits(label: str, affected: Sequence[Dict], products: Sequence) -> bool:
    """La faille touche-t-elle aussi un autre logiciel suivi ? (FortiAnalyzer, quand on a écarté FortiManager)"""
    known = {id(a) for a in entries_for(affected, label)}
    others = (clean_name(str(a.get("vendor") or ""), str(a.get("product") or "")) for a in affected if id(a) not in known)
    return any(p.match_text(n) for n in others if n for p in products)
