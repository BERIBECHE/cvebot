"""Bilan de la semaine en image (PNG 1080 px de large, lisible sur téléphone)."""
from __future__ import annotations

import io
import os
from datetime import date, datetime, timedelta
from typing import Any, Dict, List, Optional
from zoneinfo import ZoneInfo

from .state import parse_iso

DAYS_SHORT = ["lun.", "mar.", "mer.", "jeu.", "ven.", "sam.", "dim."]
SURFACE, INK, INK2, GRID = "#191919", "#efefef", "#9c9c9c", "#383838"
CRITICAL, HIGH, GOOD = "#dc3c3d", "#f18a59", "#0aac23"
W, PAD = 1080, 64
SCALE = 2  # dessiné en double puis réduit : bords et arrondis lisses
FONT = os.path.join(os.path.dirname(__file__), "assets", "DejaVuSans.ttf")  # fournie : accents garantis partout


def week_stats(state, last_day: date, tz: ZoneInfo) -> Dict[str, Any]:
    """Failles 🔴/🟠 des 7 jours finissant à last_day : une CVE compte une fois, à son niveau le plus haut."""
    first = last_day - timedelta(days=6)
    items: Dict[str, Dict] = {}
    before: Dict[str, int] = {}
    days_seen: List[date] = []
    for h in state["history"]:
        d = parse_iso(h["ts"]).astimezone(tz).date()
        days_seen.append(d)
        if h["level"] < 2:
            continue
        if first <= d <= last_day:
            cur = items.get(h["id"])
            if cur is None or h["level"] > cur["level"]:
                items[h["id"]] = {"level": h["level"], "day": d}
        elif first - timedelta(days=7) <= d < first:
            before[h["id"]] = max(before.get(h["id"], 0), h["level"])
    days = [first + timedelta(days=i) for i in range(7)]
    per_day = [{"day": d, "critical": sum(i["level"] == 3 and i["day"] == d for i in items.values()),
                "high": sum(i["level"] == 2 and i["day"] == d for i in items.values())} for d in days]
    products: Dict[str, int] = {}
    for cid in items:
        vendor = next((v for v in ("Fortinet", "Cisco") if v.lower() in cid.lower()), None)  # avis : id = lien
        names = (state["seen"].get(cid) or {}).get("products") or [vendor or "Hors liste suivie"]
        products[names[0]] = products.get(names[0], 0) + 1
    # Comparaison seulement si l'historique couvre toute la semaine précédente
    known = bool(days_seen) and min(days_seen) <= first - timedelta(days=7)
    done = sum(first <= parse_iso(v).astimezone(tz).date() <= last_day for v in state["handled"].values())
    return {
        "first": first, "last": last_day, "per_day": per_day,
        "critical": sum(d["critical"] for d in per_day), "high": sum(d["high"] for d in per_day), "handled": done,
        "previous": len(before) if known else None,
        "products": sorted(products.items(), key=lambda x: (-x[1], x[0])),
    }


def period_fr(s: Dict[str, Any]) -> str:
    from .formatter import MONTHS_NUM
    a, b = s["first"], s["last"]
    start = f"{a.day}" if a.month == b.month else f"{a.day} {MONTHS_NUM[a.month - 1]}"
    return f"{start} au {b.day} {MONTHS_NUM[b.month - 1]}"


def trend(s: Dict[str, Any]) -> str:
    total, prev = s["critical"] + s["high"], s["previous"]
    if prev is None:
        return ""
    if total == prev:
        return "autant que la semaine d'avant"
    return f"{abs(total - prev)} de {'plus' if total > prev else 'moins'} que la semaine d'avant"


def caption(s: Dict[str, Any]) -> str:
    total = s["critical"] + s["high"]
    text = f"📊 <b>Bilan du {period_fr(s)}</b>\n{total} faille{'s' if total > 1 else ''} importante{'s' if total > 1 else ''}"
    text += f", {trend(s)}" if trend(s) else ""
    return text + f" · 🔴 {s['critical']} · 🟠 {s['high']} · ✅ {s['handled']}\n#bilan"


class Canvas:
    """Dessin en coordonnées logiques, rendu à SCALE fois la taille."""

    def __init__(self, height: int):
        from PIL import Image, ImageDraw, ImageFont  # importé ici : inutile aux passages ordinaires

        self._image, self._font = Image, ImageFont
        self.size = (W, height)
        self.img = Image.new("RGB", (W * SCALE, height * SCALE), SURFACE)
        self.draw = ImageDraw.Draw(self.img)

    def font(self, size: int):
        return self._font.truetype(FONT, size * SCALE)

    def text(self, x: float, y: float, text: str, size: int, color: str = INK, anchor: str = "la") -> None:
        self.draw.text((x * SCALE, y * SCALE), text, font=self.font(size), fill=color, anchor=anchor)

    def fitted(self, text: str, size: int, width: float) -> str:
        font = self.font(size)
        if self.draw.textlength(text, font=font) <= width * SCALE:
            return text
        while text and self.draw.textlength(text + "…", font=font) > width * SCALE:
            text = text[:-1]
        return text.rstrip() + "…"

    def rect(self, x0: float, y0: float, x1: float, y1: float, color: str, radius: int = 0,
             corners=(True, True, True, True)) -> None:
        box = tuple(round(v * SCALE) for v in (x0, y0, x1, y1))
        self.draw.rounded_rectangle(box, radius * SCALE, fill=color, corners=corners)

    def png(self) -> bytes:
        out = io.BytesIO()
        self.img.resize(self.size, self._image.Resampling.LANCZOS).save(out, "PNG", optimize=True)
        return out.getvalue()


def render(s: Dict[str, Any]) -> bytes:
    rest = sum(n for _, n in s["products"][6:])
    rows = s["products"][:6] + ([("Autres", rest)] if rest else [])
    note = trend(s)
    y = 440 if note else 390  # haut du premier graphique
    c = Canvas(y + 480 + (80 + 60 * len(rows) if rows else 0))

    c.text(PAD, 52, "Bilan de la semaine", 50)
    c.text(PAD, 122, f"Du {period_fr(s)}", 30, INK2)

    # Trois chiffres
    col = (W - 2 * PAD) / 3
    for i, (value, label, color) in enumerate(
            ((s["critical"], "critiques", CRITICAL), (s["high"], "hautes", HIGH), (s["handled"], "traitées", GOOD))):
        x = PAD + i * col
        c.text(x, 196, str(value), 84)
        c.rect(x, 311, x + 20, 331, color, 5)
        c.text(x + 34, 321, label, 30, INK2, "lm")
    if note:
        c.text(PAD, 366, f"{s['critical'] + s['high']} failles importantes, {note}", 28, INK2)

    # Failles par jour (barres empilées)
    c.text(PAD, y, "Failles importantes par jour", 32)
    base, area, bar = y + 370, 250, 56
    peak = max([d["critical"] + d["high"] for d in s["per_day"]] + [1])
    slot = (W - 2 * PAD) / 7
    c.rect(PAD, base, W - PAD, base + 2, GRID)
    for i, day in enumerate(s["per_day"]):
        cx, top = PAD + slot * (i + 0.5), base
        parts = [(n, color) for n, color in ((day["critical"], CRITICAL), (day["high"], HIGH)) if n]
        for j, (n, color) in enumerate(parts):
            h = max(6, area * n / peak)
            is_last = j == len(parts) - 1
            c.rect(cx - bar / 2, top - h, cx + bar / 2, top, color, 5 if is_last else 0, (True, True, False, False))
            top -= h + 2  # filet entre deux segments
        if parts:
            c.text(cx, top - 6, str(day["critical"] + day["high"]), 26, INK, "ms")
        c.text(cx, base + 42, DAYS_SHORT[day["day"].weekday()], 26, INK2, "ms")

    # Produits les plus touchés
    if rows:
        y = base + 110
        c.text(PAD, y, "Produits les plus touchés", 32)
        y += 66
        label_w, most = 330, max(n for _, n in rows)
        for name, n in rows:
            color = GRID if name == "Autres" else "#338ced"
            c.text(PAD, y + 15, c.fitted(name, 25, label_w - 20), 25, INK, "lm")
            x0 = PAD + label_w
            x1 = x0 + max(8, (W - PAD - 70 - x0) * n / most)
            c.rect(x0, y, x1, y + 30, color, 5, (False, True, True, False))
            c.text(x1 + 14, y + 15, str(n), 26, INK, "lm")
            y += 60
    return c.png()


def last_full_day(now: datetime, tz: ZoneInfo, weekly: bool) -> date:
    """Bilan du lundi : semaine finissant la veille ; à la demande : les 7 derniers jours, aujourd'hui compris."""
    today = now.astimezone(tz).date()
    return today - timedelta(days=1) if weekly else today
