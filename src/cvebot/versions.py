"""Une version installée est-elle touchée ? Lecture des versions telles que les éditeurs les écrivent sur cve.org.

Trois réponses : True (touchée), False (hors des plages déclarées), None (impossible à dire).
Dire « non touchée » à tort ferait classer une vraie faille : au moindre doute, la réponse est None.
"""
from __future__ import annotations

import re
from typing import Dict, List, NamedTuple, Optional, Sequence, Tuple

Key = Tuple[int, ...]

# 2.4.1 · 14.1-73.64 (NetScaler) · 2.5.0p21 (Checkmk, OpenSSH) · 12.1.11-h1 (PAN-OS)
INSTALLED_RE = re.compile(r"^[vV]?\d+(?:(?:\.|-h?|p)\d+){1,6}$")
_PLAIN = re.compile(r"^v?(\d+(?:\.\d+)*)$", re.I)
_PATCH = re.compile(r"^v?(\d+(?:\.\d+)*)(?:p|-h)(\d+)$", re.I)
_BUILD = re.compile(r"^(\d+\.\d+)-(\d+\.\d+)$")
_PRE = re.compile(r"^v?(\d+(?:\.\d+)*)[-._]?(?:m|rc|alpha|beta|b)[-.]?\d*$", re.I)
_BRANCH = re.compile(r"^v?(\d+(?:\.\d+)*)(?:\.[x*])+$", re.I)
_SPAN = re.compile(r"^(\d+(?:\.\d+){2,})\s*-\s*(\d+(?:\.\d+){2,})$")
_COND = re.compile(r"^(<=|>=|<|>|=)\s*(\S+)$")
_NO_FLOOR = {"", "0", "0.0", "0.0.0", "*", "-", "n/a", "unspecified", "unknown"}


class Zone(NamedTuple):
    low: Key
    high: Optional[Key]  # borne exclue ; None = sans fin
    sure: bool = True    # False : on sait seulement que la réponse est quelque part là-dedans


def _ints(text: str) -> Key:
    return tuple(int(x) for x in text.split("."))


def _trim(key: Key) -> Key:
    while key and key[-1] == 0:
        key = key[:-1]
    return key


def _after(key: Key) -> Key:
    """Juste au-dessus de cette version précise."""
    return _trim(key) + (0,)


def _next(key: Key) -> Key:
    """Branche suivante : 5.10 -> 5.11."""
    return key[:-1] + (key[-1] + 1,)


def parse(text: str) -> Optional[Key]:
    text = text.strip()
    m = _PLAIN.match(text)
    if m:
        return _ints(m.group(1))
    m = _PATCH.match(text)
    if m:
        return _ints(m.group(1)) + (int(m.group(2)),)
    m = _BUILD.match(text)
    if m:
        return _ints(m.group(1)) + _ints(m.group(2))
    return None


def installed(text: str) -> Optional[Key]:
    if not isinstance(text, str) or len(text) > 60 or not INSTALLED_RE.fullmatch(text):
        return None
    return _ints(re.sub(r"-h|[-p]", ".", text.lstrip("vV")))


def _exact(key: Key) -> List[Zone]:
    # « 2.3.0 » seul : 2.3.0p40 en fait-elle partie ? Rien ne le dit
    return [Zone(_trim(key), _after(key)), Zone(_after(key), _next(key), False)]


def _upto(low: Key, key: Key) -> List[Zone]:
    # « jusqu'à 9.0 » : 9.0.5 est peut-être comprise
    return [Zone(low, _after(key)), Zone(_after(key), _next(key), False)]


def _conditions(text: str) -> Optional[List[Zone]]:
    """« < 9.5.2 », « >= 1.0, < 2.4 » (avis GitHub)."""
    low: Key = ()
    out: Optional[List[Zone]] = None
    for part in text.split(","):
        m = _COND.match(part.strip())
        key = parse(m.group(2)) if m else None
        if key is None:
            return None
        op = m.group(1)
        if op == ">=":
            low = _trim(key)
        elif op == ">":
            low = _after(key)
        elif out is not None:
            return None
        else:
            out = [Zone((), _trim(key))] if op == "<" else _upto((), key) if op == "<=" else _exact(key)
    if out is None:
        return [Zone(low, None)] if low else None
    return [z._replace(low=max(z.low, low)) for z in out]


def zones(entry: Dict) -> Optional[List[Zone]]:
    """Zones couvertes par une ligne « versions » de cve.org, ou None si elle est illisible."""
    text = str(entry.get("version") or "").strip()
    # Un commit git n'est pas une version ; certains éditeurs rangent pourtant « 7.3.1 » sous ce type
    commit = re.compile(r"^[0-9a-f]{7,40}$", re.I)
    ends = [str(entry.get(k) or "") for k in ("version", "lessThan", "lessThanOrEqual")]
    if entry.get("versionType") == "rpm" or any(commit.match(x) and "." not in x for x in ends):
        return None
    text = re.sub(r"\+[\w.-]+$", "", text)  # 10.4.18+security-01
    below = re.sub(r"\s+or later$", "", str(entry.get("lessThan") or "").strip(), flags=re.I)
    upto = str(entry.get("lessThanOrEqual") or "").strip()
    bound = below or upto

    if not bound:
        m = _SPAN.match(text)
        if m:
            return _upto(_trim(_ints(m.group(1))), _ints(m.group(2)))
        m = _BRANCH.match(text)
        if m:
            key = _ints(m.group(1))
            return [Zone(_trim(key), _next(key))]
        if text[:1] in "<>=" and text:
            return _conditions(text)
        key = parse(text)
        return _exact(key) if key else None

    branch = _BRANCH.match(text)
    pre = _PRE.match(text)
    if text.lower() in _NO_FLOOR:
        low: Optional[Key] = ()
    else:
        low = _ints(branch.group(1)) if branch else _ints(pre.group(1)) if pre else parse(text)
    if low is None:
        return None
    floor = _trim(low)
    if bound == "*":
        return [Zone(floor, None)]
    m = _BRANCH.match(bound)
    if m:
        key = _ints(m.group(1))
        return [Zone(floor, _next(key) if upto else _trim(key))]
    m = _PRE.match(bound)
    if m:  # 11.0.0-M11 vient avant 11.0.0
        return [Zone(floor, _trim(_ints(m.group(1))))]
    key = parse(bound)
    if key:
        return [Zone(floor, _trim(key))] if below else _upto(floor, key)
    if low and (branch or bound.startswith(text)):
        return [Zone(floor, _next(low), False)]  # « 8.0 » à « 8.0 U3m » : le doute s'arrête à la branche 8.0
    return None


def _has(zone: Zone, v: Key) -> bool:
    return zone.low <= v and (zone.high is None or v < zone.high)


def _open_low(found: List[Zone], v: Key) -> Tuple[Optional[bool], bool]:
    """« avant 15.8.4, avant 26.7.4, avant 27.3 » : une limite par branche. Renvoie (touchée ?, branche connue ?)."""
    bounds = sorted({z.high for z in found if z.high is not None})
    for size in (2, 1):
        same = [b for b in bounds if (b + (0, 0))[:size] == (v + (0, 0))[:size]]
        if same:
            return v < max(same), True
    if v < bounds[0]:
        return True, False
    return (False, False) if v >= bounds[-1] else (None, False)


def _entry_status(affected: Dict, v: Key) -> Optional[bool]:
    default = str(affected.get("defaultStatus") or "")
    hit: List[Zone] = []
    fine: List[Zone] = []
    gap = False
    for line in affected.get("versions") or []:
        found = zones(line)
        status = line.get("status")
        if status == "affected":
            if found is None:
                bound = str(line.get("lessThan") or "")
                variant = re.match(r"^(\S+) FIPS\b", bound)  # édition à part, numérotée plus bas que l'édition courante
                if variant and parse(variant.group(1)):
                    continue
                gap = True
            else:
                hit += found
        elif status == "unaffected" and found:
            fine += found
    if any(_has(z, v) for z in fine if z.sure) and not any(_has(z, v) for z in hit):
        return False
    if default == "affected" and fine:
        return True  # tout est touché sauf les versions citées
    if not hit:
        return None

    open_low = [z for z in hit if z.sure and not z.low]
    known_branch = True
    if len({z.high for z in open_low}) > 1:
        answer, known_branch = _open_low(open_low, v)
        if answer or answer is None:
            return answer
        hit = [z for z in hit if z not in open_low]
    if any(_has(z, v) for z in hit if z.sure):
        return True
    if gap or any(_has(z, v) for z in hit):
        return None
    if default == "unaffected":
        return False
    # L'éditeur ne dit rien des autres versions : on ne conclut que dans une branche citée, ou au-dessus de toutes
    sure = [z for z in hit + open_low if z.sure and z.high is not None]
    same = any((z.high + (0, 0))[:2] == (v + (0, 0))[:2] for z in sure)
    if default == "affected":
        return False if same and known_branch else None
    return False if same or (sure and all(z.high is not None for z in hit) and v >= max(z.high for z in sure)) else None


def status(affected: Sequence[Dict], version: str) -> Optional[bool]:
    """Réponse pour les déclarations d'un même logiciel (éditions comprises)."""
    v = installed(version)
    if v is None or not affected:
        return None
    v = _trim(v)

    def git_only(a: Dict) -> bool:
        lines = a.get("versions") or []
        return bool(lines) and all(x.get("versionType") == "git" and zones(x) is None for x in lines)

    # Noyau Linux : les mêmes plages en commits git, puis en numéros de version
    readable = [a for a in affected if not git_only(a)]
    if not readable:
        return None
    answers = {_entry_status(a, v) for a in readable}
    return answers.pop() if len(answers) == 1 else None


def first_fixed(affected: Sequence[Dict]) -> List[str]:
    """Première version saine de chaque branche, de la plus récente à la plus ancienne.

    Chaque version est relue avec status() : on ne conseille jamais une version que l'éditeur dit touchée.
    """
    found: Dict[Key, str] = {}
    for a in affected:
        for line in a.get("versions") or []:
            text = ""
            if line.get("status") == "affected":
                text = str(line.get("lessThan") or "")
            elif line.get("status") == "unaffected" and str(line.get("lessThanOrEqual") or "").endswith("*"):
                text = str(line.get("version") or "")  # noyau Linux : saine à partir de 6.12.118, dans 6.12.*
            text = re.sub(r"\s+or later$", "", text.strip(), flags=re.I).lstrip("vV")
            key = installed(text)
            if key and any(key) and status(affected, text) is False:
                found.setdefault(_trim(key), text)
    return [found[k] for k in sorted(found, reverse=True)]
