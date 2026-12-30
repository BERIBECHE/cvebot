"""Traduit les données techniques d'une CVE en informations lisibles d'un coup d'œil :
produit en clair, type d'impact, conditions d'attaque, exploitation, action à faire, hashtags."""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .knowledge import check_version, priority, shield
from .matcher import only_mentioned
from .naming import entries_for, refine
from .versions import first_fixed, status as version_status

# (clé, emoji, libellé, CWE, motif dans la description anglaise) — par ordre de gravité
IMPACTS: List[Tuple[str, str, str, set, str]] = [
    ("rce", "💥", "exécution de code", {"CWE-94", "CWE-95", "CWE-502", "CWE-1336"},
     r"remote code execution|arbitrary code|execute (arbitrary )?(code|commands)|code execution|\brce\b"),
    ("auth", "🔓", "contournement d'authentification", {"CWE-287", "CWE-288", "CWE-290", "CWE-306", "CWE-1390", "CWE-640", "CWE-940"},
     r"authentication bypass|bypass(es|ing)? (the |administrator |admin |user )?authentication|missing authentication|without authentication|improper authentication"),
    ("cmd", "💉", "injection de commandes", {"CWE-77", "CWE-78", "CWE-88"}, r"command injection|os command|argument injection"),
    ("sqli", "💉", "injection SQL", {"CWE-89"}, r"sql injection"),
    ("query", "💉", "injection de requête", {"CWE-943", "CWE-90", "CWE-74"}, r"query injection|nosql injection|ldap injection"),
    ("privesc", "⬆️", "élévation de privilèges", {"CWE-269", "CWE-250", "CWE-266", "CWE-274", "CWE-426", "CWE-427"},
     r"elevation of privilege|privilege escalation|escalate (privileges|to root)|elevate privileges|gain (root|elevated|administrat)"),
    ("ssrf", "🕳", "requêtes côté serveur (SSRF)", {"CWE-918"}, r"server-side request forgery|\bssrf\b"),
    ("path", "📂", "accès à des fichiers", {"CWE-22", "CWE-23", "CWE-36", "CWE-73"},
     r"path traversal|directory traversal|arbitrary file (read|write|deletion|upload)"),
    ("mem", "🧠", "corruption mémoire", {"CWE-787", "CWE-416", "CWE-122", "CWE-121", "CWE-119", "CWE-125", "CWE-415", "CWE-190"},
     r"buffer overflow|use[- ]after[- ]free|out[- ]of[- ]bounds|memory corruption|double free|heap overflow|past the (end|buffer)|dereferences? the freed"),
    ("info", "📤", "fuite d'informations", {"CWE-200", "CWE-209", "CWE-532", "CWE-312", "CWE-319", "CWE-359"},
     r"information disclosure|sensitive information|disclose|leak|exposure of"),
    ("dos", "🛑", "déni de service", {"CWE-400", "CWE-770", "CWE-835", "CWE-674", "CWE-476", "CWE-617", "CWE-401", "CWE-409", "CWE-405", "CWE-690", "CWE-772", "CWE-789", "CWE-833", "CWE-834", "CWE-1333"},
     r"denial[- ]of[- ]service|deny service|\boom[- ]killed|loop forever|\bdos\b|crash|resource exhaustion|infinite loop"),
    ("xss", "🧩", "script intersite (XSS)", {"CWE-79", "CWE-80"}, r"cross[- ]site scripting|\bxss\b"),
    ("csrf", "🎯", "requête forgée (CSRF)", {"CWE-352"}, r"cross[- ]site request forgery|\bcsrf\b"),
    ("tls", "🔐", "certificat accepté à tort", {"CWE-295", "CWE-296", "CWE-297", "CWE-599"},
     r"certificate (validation|verification)|hostname verification|accept a certificate|invalid certificate"),
    ("spoof", "🎭", "usurpation", set(), r"spoofing"),
    ("bypass", "🚧", "contournement de sécurité", {"CWE-284", "CWE-285", "CWE-862", "CWE-863", "CWE-639", "CWE-732", "CWE-648", "CWE-178"},
     r"security feature bypass|bypass|break out of its sandbox|sandbox escape|unauthori[sz]ed access|improper access control|missing authorization"),
]
DEFAULT_IMPACT = ("vuln", "⚠️", "vulnérabilité")

# Mise en forme des noms de produits issus des CPE
PRETTY = {
    "fortios": "FortiOS", "fortiproxy": "FortiProxy", "fortigate": "FortiGate", "fortimanager": "FortiManager",
    "fortianalyzer": "FortiAnalyzer", "fortiweb": "FortiWeb", "forticlient": "FortiClient", "fortisiem": "FortiSIEM",
    "fortinet": "Fortinet", "ios_xe": "IOS XE", "ios_xr": "IOS XR", "nx-os": "NX-OS", "pan-os": "PAN-OS",
    "paloaltonetworks": "Palo Alto Networks", "linux_kernel": "noyau Linux", "http_server": "Apache HTTP Server",
    "openssh": "OpenSSH", "openssl": "OpenSSL", "postgresql": "PostgreSQL", "mysql": "MySQL", "mariadb": "MariaDB",
    "vmware": "VMware", "esxi": "ESXi", "vcenter_server": "vCenter Server", "teamviewer": "TeamViewer",
    "gitlab": "GitLab", "github": "GitHub", "nginx": "nginx", "glpi": "GLPI", "zabbix": "Zabbix",
    "grafana": "Grafana", "kubernetes": "Kubernetes", "docker": "Docker", "jenkins": "Jenkins", "veeam": "Veeam",
    "sonicos": "SonicOS", "sonicwall": "SonicWall", "junos": "Junos OS", "routeros": "RouterOS", "mikrotik": "MikroTik",
    "exchange_server": "Exchange Server", "sql_server": "SQL Server", "sharepoint_server": "SharePoint Server",
    "connect_secure": "Connect Secure", "netscaler": "NetScaler", "big-ip": "BIG-IP", "pfsense": "pfSense",
    "opnsense": "OPNsense", "proxmox": "Proxmox", "samba": "Samba", "bind": "BIND", "glibc": "glibc", "sudo": "sudo",
}
VENDOR_DROP = {"microsoft", "linux", "fortinet", "paloaltonetworks", "isc", "redhat"}

VERSION = r"v?(\d+(?:\.\d+){1,3}(?:[-_.]?(?:p|r|build|patch|update)?\d+)?)"
FIX_PATTERNS = [
    re.compile(r"(?:fixed|patched|resolved|addressed|corrected) in (?:version[s]? )?" + VERSION, re.I),
    re.compile(r"upgrad(?:e|ing) to (?:version )?" + VERSION, re.I),
    re.compile(r"(?:prior to|before|earlier than) (?:version )?" + VERSION, re.I),
    re.compile(r"< ?" + VERSION, re.I),
]


MAX_BRANCHES = 8  # au-delà, la liste n'aide plus


@dataclass
class Insight:
    label: str
    impact_key: str
    impact: str
    impact_emoji: str
    remote: bool = False
    remote_unauth: bool = False
    access: str = ""
    risk: str = ""
    exploited: bool = False
    exploitation: str = ""
    action: str = ""
    fixed_versions: List[str] = field(default_factory=list)
    exploit_public: bool = False
    priority: str = ""      # quand corriger, et pourquoi
    shield: str = ""        # protection utile en attendant le correctif
    check: str = ""         # comment lire sa version (HTML)
    tags: List[str] = field(default_factory=list)

    @property
    def title(self) -> str:
        return f"{self.label} — {self.impact}"


def slug(text: str) -> str:
    t = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().lower()
    t = re.sub(r"[^a-z0-9]+", "_", t).strip("_")
    return t if t and not t[0].isdigit() else f"p_{t}"


KERNEL_PREFIX = re.compile(r"^In the Linux kernel, the following vulnerability has been resolved:\s*", re.I)


def clean_desc(text: str) -> str:
    """Retire le formatage Markdown et les préambules répétitifs (noyau Linux)."""
    text = KERNEL_PREFIX.sub("", (text or "").replace("**", "").strip())
    return text[:1].upper() + text[1:] if text else text


def product_tag(label: str) -> str:
    """#teamviewer pour « TeamViewer Remote », #noyau_linux pour « noyau Linux »."""
    base = label.split(" (+")[0].strip()
    first = base.split(" ")[0]
    return slug(first if first[:1].isupper() else base)


def classify(text: str, cwes: Iterable[str] = (), remote: bool = False) -> Tuple[str, str, str]:
    """Type d'impact à partir de la CWE puis de la description (anglaise)."""
    cwes = set(cwes)
    low = (text or "").lower()
    for key, emoji, label, cwe_set, pattern in IMPACTS:
        if re.search(pattern, low):
            return key, emoji, _remote_label(key, label, remote)
    for key, emoji, label, cwe_set, pattern in IMPACTS:
        if cwes & cwe_set:
            return key, emoji, _remote_label(key, label, remote)
    return DEFAULT_IMPACT


def _remote_label(key: str, label: str, remote: bool) -> str:
    return "exécution de code à distance" if key == "rce" and remote else label


def pretty_product(vendor: str, product: str) -> str:
    if vendor == "microsoft" and product.startswith("windows"):
        return "Windows"
    if product in PRETTY:
        name = PRETTY[product]
    else:
        words = []
        for w in product.replace("-", "_").split("_"):
            if w:
                words.append(PRETTY.get(w, w.upper() if len(w) <= 3 and w.isalpha() else w.capitalize()))
        name = " ".join(words)
    v = PRETTY.get(vendor, vendor.capitalize())
    if vendor not in VENDOR_DROP and vendor not in product and v.lower() not in name.lower():
        name = f"{v} {name}"
    return name


UNIDENTIFIED = "Produit non identifié"


def product_label(cpes: Sequence[Tuple[str, str]], description: str, products: Sequence = (), kev: Optional[Dict] = None) -> str:
    if kev and (kev.get("vendorProject") or kev.get("product")):
        vp, pr = kev.get("vendorProject", ""), kev.get("product", "")
        return pr if vp.lower() in pr.lower() else f"{vp} {pr}".strip()
    names: List[str] = []
    # Les CPE qui correspondent à la watchlist d'abord (ex. macOS plutôt que HomeView Software)
    cpes = sorted(cpes, key=lambda vp: not any(getattr(pr, "match_cpes", lambda x: False)([vp]) for pr in products))
    for v, p in cpes:
        n = pretty_product(v, p)
        if n not in names:
            names.append(n)
    if names:
        return names[0] + (f" (+{len(names) - 1})" if len(names) > 1 else "")
    for p in products:  # mot-clé précis qui a déclenché la correspondance
        kw = p.matched_keyword(description) if hasattr(p, "matched_keyword") else None
        if kw:
            return kw
    return products[0].name if products else UNIDENTIFIED


def vector_parts(vector: Optional[str]) -> Dict[str, str]:
    return dict(p.split(":", 1) for p in (vector or "").split("/") if ":" in p)


def access_words(vector: Optional[str]) -> str:
    v = vector_parts(vector)
    if not v:
        return ""
    av = {"N": "🌐 à distance", "A": "réseau local", "L": "accès local requis", "P": "accès physique requis"}.get(v.get("AV", ""), "")
    pr = {"N": "sans compte", "L": "compte simple requis", "H": "compte admin requis"}.get(v.get("PR", ""), "")
    if not pr and "Au" in v:
        pr = "sans compte" if v["Au"] == "N" else "compte requis"
    ui = {"N": "sans clic", "R": "si l'utilisateur clique ou ouvre", "P": "si l'utilisateur ouvre", "A": "avec action de l'utilisateur"}.get(v.get("UI", ""), "")
    return " · ".join(x for x in (av, pr, ui) if x)


def risk_bar(cvss: Optional[float]) -> str:
    if cvss is None:
        return "Risque non évalué"
    n = max(1, min(5, round(cvss / 2)))
    return f"Risque {'▰' * n}{'▱' * (5 - n)} {cvss:.1f}/10"


def epss_words(epss: Optional[float]) -> str:
    if epss is None:
        return ""
    pct = epss * 100
    word = "très faible" if epss < 0.01 else "faible" if epss < 0.1 else "élevée" if epss < 0.5 else "très élevée"
    num = f"{pct:.0f} %" if pct >= 1 else "< 1 %"
    return f"probabilité d'exploitation {word} ({num})"


NAMED_FIX = re.compile(r"fixed in (.+?)(?:\.\s|\.$|$)", re.I)
NAMED_VERSION = re.compile(r"((?:[A-Za-z][\w-]*\s){0,3})v?(\d+(?:\.\d+)+)")


def find_fixed_versions(text: str) -> List[str]:
    text = text or ""
    # « fixed in macOS Sequoia 15.8.3, iOS 26.7.3 » : on garde le nom du produit avec la version
    m = NAMED_FIX.search(text)
    if m:
        named = [re.sub(r"^(and|or|et|ou)\s+|\bversion\s+", "", f"{n.strip()} {v}".strip(), flags=re.I)
                 for n, v in NAMED_VERSION.findall(m.group(1))]
        named = [x for x in named if not x.lower().startswith("version")] or [v for _, v in NAMED_VERSION.findall(m.group(1))]
        if named:
            return list(dict.fromkeys(named))[:3]
    found: List[str] = []
    for pat in FIX_PATTERNS:
        for mm in pat.finditer(text):
            v = mm.group(1).rstrip(".")
            if v not in found:
                found.append(v)
        if found:
            break  # le motif le plus explicite l'emporte
    return found[:3]


def kev_action(kev: Dict) -> str:
    """Action CISA résumée en français (le texte officiel est un long paragraphe standard en anglais)."""
    raw = (kev.get("requiredAction") or "").lower()
    if "discontinue" in raw and "apply" not in raw:
        action = "cesser d'utiliser le produit (plus de correctif)"
    elif "discontinue" in raw:
        action = "appliquer le correctif de l'éditeur, ou cesser d'utiliser le produit s'il n'y en a pas"
    else:
        action = "appliquer en priorité le correctif ou les mesures de l'éditeur"
    if kev.get("dueDate"):
        action += f" (échéance CISA : {kev['dueDate']})"
    return action


def declared_product(affected: Sequence[str]) -> str:
    """Nom du produit déclaré par l'éditeur sur cve.org, s'il n'y en a qu'un et qu'il est lisible."""
    names = list(dict.fromkeys(a.strip() for a in affected if a.strip()))
    if len(names) != 1 or "n/a" in names[0].lower():
        return ""
    words = names[0].split()
    half = len(words) // 2
    if len(words) % 2 == 0 and [w.lower() for w in words[:half]] == [w.lower() for w in words[half:]]:
        words = words[half:]  # « Centreon Centreon »
    if len(words) > 1 and words[0].lower() == words[1].lower():
        words = words[1:]  # « Microsoft Microsoft SharePoint »
    name = " ".join(words)
    return name if len(name) <= 45 else ""


def label_from_vendor(cve, products: Sequence, label: str) -> str:
    """Nom déclaré par l'éditeur quand la description ne nomme pas le produit suivi, ou ne fait que le citer.

    « Bases de données » → « MongoDB Ops Manager », « OpenSSL » → « curl ».
    """
    if not products or cve.cpes or cve.kev or not cve.affected:
        return label
    if not only_mentioned(cve, products) and any(p.match_subject(cve.description) for p in products):
        return label
    matching = [a for a in cve.affected if any(p.match_subject(a) for p in products)]
    for name in map(lambda a: declared_product([a]), matching + list(cve.affected)):
        low, known = name.lower(), label.lower()
        if low.endswith(known) or (low.startswith(known) and len(cve.affected) > 1):
            return label  # « Apple macOS » → « macOS » ; « Grafana OSS » et « Enterprise » → « Grafana »
        if name:
            return name
    return label


def build(
    cve,
    products: Sequence = (),
    exploited_by: str = "",
    label: Optional[str] = None,
    level_word: str = "",
) -> Insight:
    """Insight complet pour une CVE (modèle CVE de cvebot.models)."""
    desc_en = cve.description or (cve.kev or {}).get("shortDescription", "")
    v = vector_parts(cve.cvss_vector)
    remote = v.get("AV") == "N"
    remote_unauth = remote and (v.get("PR") == "N" or v.get("Au") == "N")
    key, emoji, impact = classify(desc_en, cve.cwes, remote)
    lab = label or product_label(cve.cpes, desc_en, products, cve.kev)
    if not label:
        lab = label_from_vendor(cve, products, lab)
    tag = lab
    named = declared_product(cve.affected)
    if named and not label and lab == UNIDENTIFIED:
        lab = tag = named
    elif named and not label and named.lower().startswith(lab.lower()):
        lab = named  # « SolarWinds » → « SolarWinds Web Help Desk » ; le hashtag reste celui de la famille
    if not label and not cve.kev:  # la CISA nomme déjà bien ce qui est exploité
        lab = refine(lab, cve.declared, products)
    exploit_public = any("Exploit" in r.get("tags", []) for r in cve.references)

    exploited = bool(cve.kev) or bool(exploited_by)
    if cve.kev:
        exploitation = "🚨 <b>Oui, exploitée activement</b> (CISA)"
        if (cve.kev.get("knownRansomwareCampaignUse") or "").lower() == "known":
            exploitation += " · 💀 utilisée par des ransomwares"
    elif exploited_by:
        exploitation = f"🚨 <b>Oui, exploitée activement</b> ({exploited_by})"
    else:
        bits = ["pas d'exploitation connue"]
        if exploit_public:
            bits = ["💥 <b>un exploit public existe</b>"]
        if cve.epss is not None:
            bits.append(epss_words(cve.epss))
        exploitation = " · ".join(bits)
        exploitation = exploitation[0].upper() + exploitation[1:] if exploitation[0].isalpha() else exploitation

    # Versions corrigées : celles du texte, sinon celles déclarées par l'éditeur sur cve.org
    said = find_fixed_versions(desc_en)
    entries = entries_for(cve.declared, lab)
    if any(x[:1].isdigit() and version_status(entries, x) for x in said):
        said = []  # texte mal lu ou périmé (« 14.1-73 » pour 14.1-73.64) : la déclaration de l'éditeur l'emporte
    declared = first_fixed(entries)
    if declared and any(not x[:1].isdigit() for x in said):
        said = []  # « iOS 27.3, iPadOS 27.3 » sur une alerte macOS : on garde les versions du logiciel affiché
    fixed = said or declared or [x for x in cve.fixed_versions[:3] if version_status(entries, x) is not True]
    if not said and len(declared) > MAX_BRANCHES:
        fixed = []
    tagged_ref = any(t in r.get("tags", []) for r in cve.references for t in ("Patch", "Vendor Advisory"))
    resolved = re.search(r"has been resolved|has been (fixed|patched|addressed)|was addressed|is fixed|remediated", desc_en, re.I)
    if cve.kev:
        action = kev_action(cve.kev)
    elif fixed:
        action = f"mettre à jour vers {', '.join(fixed)} ou plus récent" + (" (selon ta branche)" if len(fixed) > 1 and not said else "")
    elif len(cve.ranges) == 1 and cve.ranges[0][3] and not any(a.get("defaultStatus") == "affected" for a in cve.declared):
        # « tout est touché sauf » : la seule version citée est celle où la faille est apparue
        action = f"installer une version plus récente que {cve.ranges[0][2]}"
    elif tagged_ref:
        action = "appliquer le correctif de l'éditeur (bouton ci-dessous)"
    elif resolved:
        action = f"un correctif existe : mettre à jour {lab.split(' (+')[0]}"
    elif cve.references:
        action = "consulter l'avis de l'éditeur (Détails) et corriger dès que possible"
    else:
        action = "pas encore de correctif référencé : surveiller l'éditeur"
    action = action[0].upper() + action[1:]

    if only_mentioned(cve, products):
        products = ()  # ni la commande de version ni la protection du produit cité ne conviennent
    family = products[0].name if products else ("Microsoft Windows" if "windows" in lab.lower() else "")
    tags = [product_tag(tag)]
    if level_word:
        tags.append(slug(level_word))
    if exploited:
        tags.append("exploitee")
    if exploit_public and not exploited:
        tags.append("exploit_public")
    return Insight(
        label=lab, impact_key=key, impact=impact, impact_emoji=emoji, remote=remote, remote_unauth=remote_unauth,
        access=access_words(cve.cvss_vector), risk=risk_bar(cve.cvss), exploited=exploited,
        exploitation=exploitation, action=action, priority=priority(cve, exploited, exploit_public, v),
        shield=shield(family, lab, key, v, exploited), check=check_version(family, lab), fixed_versions=fixed, exploit_public=exploit_public, tags=tags,
    )
