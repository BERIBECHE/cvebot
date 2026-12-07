"""Lisibilité : interprétation des CVE, taille des messages, garde-fous."""
from __future__ import annotations

import re
from datetime import datetime, timedelta

from cvebot.formatter import format_digest, format_group, fit
from cvebot.insights import build, classify, find_fixed_versions, product_label
from cvebot.matcher import Product
from cvebot.models import CVE
from cvebot.sources.nvd import parse_cve
from cvebot.telegram import TelegramClient
from conftest import nvd_item
from test_run import FakeNVD, bot  # noqa: F401


def balanced(text: str) -> bool:
    return text.count("<blockquote") == text.count("</blockquote>") and text.count("<b>") == text.count("</b>")


def test_impact_classification():
    assert classify("allows remote code execution", [], True)[2] == "exécution de code à distance"
    assert classify("Windows Kernel Elevation of Privilege Vulnerability")[0] == "privesc"
    assert classify("", ["CWE-89"])[0] == "sqli"
    assert classify("nothing special")[0] == "vuln"


def test_fix_extraction_and_action():
    assert find_fixed_versions("FortiOS 7.4.0 through 7.4.8 ... Fixed in 7.4.9.") == ["7.4.9"]
    c = parse_cve(nvd_item(desc="Zabbix before 7.0.12 allows SQL injection.", cpe=None))
    ins = build(c, [Product("Zabbix", keywords=["Zabbix"])])
    assert ins.label == "Zabbix" and ins.impact == "injection SQL"
    assert ins.action == "Mettre à jour vers 7.0.12 ou plus récent"


def test_label_from_keyword_when_no_cpe():
    p = Product("Accès distant", keywords=["TeamViewer", "AnyDesk"])
    assert product_label([], "A flaw in TeamViewer clients", [p]) == "TeamViewer"
    assert product_label([("fortinet", "fortios"), ("fortinet", "fortiproxy")], "", []) == "FortiOS (+1)"


def test_exploitation_wording():
    c = parse_cve(nvd_item())
    c.epss = 0.003
    assert "un exploit public existe" in build(c, []).exploitation  # référence « Exploit » dans la fixture
    c.references = []
    assert build(c, []).exploitation.startswith("Pas d'exploitation connue · probabilité d'exploitation très faible")


def test_big_group_and_digest_stay_under_telegram_limit():
    items = []
    for i in range(80):
        c = parse_cve(nvd_item(f"CVE-2026-{5000 + i}", desc="Remote code execution in Windows DNS Server " + "x" * 200))
        items.append((c, build(c, [])))
    g = format_group("Windows", items)
    assert len(g) < 4096 and balanced(g) and "… et" in g
    pending = [{"type": "cve", "id": f"CVE-2026-{i}", "cvss": 5.0, "label": f"Produit {i % 9}",
                "impact": "déni de service", "desc": "y" * 150} for i in range(198)]
    d = format_digest(pending, {3: 2, 2: 14}, top=[{"id": "CVE-1", "level": 3, "label": "FortiOS",
                      "impact": "exécution de code à distance", "kev": True, "fix": "Mettre à jour vers 7.4.9"}],
                      health="✅ Toutes les sources répondent", today=datetime(2026, 12, 8))
    assert len(d) < 4096 and balanced(d)
    assert d.startswith("📰 <b>Ta veille du mardi 8 décembre</b>")
    assert "1. 🔴" in d and "🚨 exploitée" in d


def test_fit_keeps_head_when_fold_is_huge():
    out = fit(["tête"], ["z" * 300] * 50, ["#tag"])
    assert out.startswith("tête") and out.endswith("#tag") and len(out) < 4096 and balanced(out)


def test_gap_alert(bot, monkeypatch):
    from cvebot.state import iso, now_utc
    bot.state["last_run"] = iso(now_utc() - timedelta(hours=2, minutes=5))
    bot.nvd = FakeNVD([])
    bot.run()
    assert any("n'a pas tourné pendant <b>2 h 05</b>" in m["text"] for m in bot.tg.messages)
    bot.tg.messages.clear()
    bot.run()
    assert not any("n'a pas tourné" in m["text"] for m in bot.tg.messages)


class FakeSession:
    def __init__(self):
        self.payloads = []

    def post(self, url, json=None, timeout=None):
        self.payloads.append(dict(json))
        ok = "parse_mode" not in json
        class R:
            status_code = 200
            def json(self_inner):
                return {"ok": True} if ok else {"ok": False, "description": "Bad Request: can't parse entities"}
        return R()


def test_telegram_falls_back_to_plain_text(monkeypatch):
    import cvebot.telegram as tgmod
    monkeypatch.setattr(tgmod.time, "sleep", lambda s: None)
    s = FakeSession()
    TelegramClient("t", "1", session=s).send("<b>Bonjour</b> &amp; <i>toi</i>")
    assert s.payloads[-1]["text"] == "Bonjour & toi" and "parse_mode" not in s.payloads[-1]
