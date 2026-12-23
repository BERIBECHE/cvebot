"""Bilan hebdomadaire, versions touchées, regroupement du digest et fausses escalades du matin."""
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

import cvebot.main as main_mod
from cvebot import bilan
from cvebot.formatter import night_lines
from cvebot.sources.cveorg import affected_versions
from cvebot.state import iso, now_utc

from test_run import FakeNVD, bot  # noqa: F401

TZ = ZoneInfo("Europe/Paris")


def test_versions_in_plain_french():
    v = lambda **k: {"status": "affected", "versionType": "custom", **k}
    one = lambda *vs, **k: {"affected": [{"product": "P", "defaultStatus": "unaffected", "versions": list(vs), **k}]}
    assert affected_versions(one(v(version="0", lessThanOrEqual="2026.2.1"))) == (["jusqu'à 2026.2.1"], [])
    assert affected_versions(one(v(version="25.10", lessThan="25.10.21"))) == (["avant 25.10.21 (depuis 25.10)"], ["25.10.21"])
    assert affected_versions(one(v(version="a" * 40, lessThan="b" * 40, versionType="git"))) == ([], [])
    assert affected_versions(one(v(version="< " + "a" * 40))) == ([], [])
    assert affected_versions(one(v(version="1.0", lessThan="*"))) == ([], [])
    assert affected_versions(one(v(version="1.0"), defaultStatus="affected")) == ([], [])
    two = {"affected": [{"product": "iOS", "versions": [v(version="0", lessThan="27.3")]},
                        {"product": "macOS", "versions": [v(version="0", lessThan="26.7.4")]}]}
    assert affected_versions(two) == (["iOS : avant 27.3", "macOS : avant 26.7.4"], [])  # pas de « corrigé en » ambigu


def test_week_stats_counts_each_cve_once(bot):  # noqa: F811
    st, mon = bot.state, datetime(2026, 12, 14, 9, tzinfo=timezone.utc)
    st.record_alert("CVE-A", 2, mon)
    st.record_alert("CVE-A", 3, mon + timedelta(days=1))
    st.record_alert("CVE-B", 2, mon + timedelta(days=6))
    st.record_alert("CVE-C", 2, mon - timedelta(days=2))
    st["seen"]["CVE-A"] = {"products": ["Zabbix"]}
    s = bilan.week_stats(st, (mon + timedelta(days=6)).date(), TZ)
    assert (s["critical"], s["high"], s["previous"]) == (1, 1, None)  # semaine d'avant incomplète : pas comparée
    assert ("Zabbix", 1) in s["products"]
    st.record_alert("CVE-D", 2, mon - timedelta(days=7))
    assert bilan.trend(bilan.week_stats(st, (mon + timedelta(days=6)).date(), TZ)) == "autant que la semaine d'avant"


def test_bilan_image(bot):  # noqa: F811
    pytest.importorskip("PIL")
    bot.send_bilan()  # semaine vide : ne doit pas planter
    bot.state.record_alert("CVE-A", 3)
    bot.send_bilan()
    assert all(p["png"].startswith(b"\x89PNG") for p in bot.tg.photos) and "🔴 1" in bot.tg.photos[1]["caption"]


def test_noisy_product_takes_one_line():
    items = [{"id": f"CVE-2026-{i}000", "type": "cve", "cvss": 7.0 + i / 10, "products": ["macOS"], "label": "macOS"} for i in range(1, 6)]
    items.append({"id": "CVE-2026-9000", "type": "cve", "cvss": 9.1, "products": ["Zabbix"], "label": "Zabbix"})
    shown, folded = night_lines(items)
    assert len(shown) == 2 and "Zabbix" in shown[0] and "5 failles, jusqu'à 7.5" in shown[1]
    assert len(folded) == 6


@pytest.mark.parametrize("entry,kev,epss,count", [
    ({"cvss": 8.8, "products": ["macOS"], "kev": False, "epss": None}, {}, 0.002, 0),   # rien de neuf
    ({"cvss": 9.8, "products": [], "kev": True, "epss": None}, {"CVE-2026-1": {}}, None, 0),  # KEV déjà connue, hors liste
    ({"cvss": 8.8, "products": ["macOS"], "kev": False, "epss": 0.01}, {}, 0.2, 1),     # EPSS franchit le seuil
    ({"cvss": 6.0, "products": ["macOS"], "kev": False, "epss": None}, {"CVE-2026-1": {}}, None, 1),  # entre au KEV
])
def test_morning_escalation_needs_a_change(bot, monkeypatch, entry, kev, epss, count):  # noqa: F811
    monkeypatch.setattr(main_mod, "fetch_kev", lambda s: kev)
    monkeypatch.setattr(main_mod, "fetch_epss", lambda ids, s: {"CVE-2026-1": (epss, 0.5)} if epss else {})
    bot.nvd = FakeNVD([])
    bot.state["seen"]["CVE-2026-1"] = {"level": 1, "ts": iso(now_utc()), "desc": "x", **entry}
    assert bot.check_escalations() == count


def test_product_named_by_its_publisher():
    from cvebot.insights import build
    from cvebot.models import CVE
    assert build(CVE(id="CVE-2026-1", description="SQL injection", affected=["Centreon Centreon"])).label == "Centreon"
    assert build(CVE(id="CVE-2026-1", description="SQL injection", affected=["A x", "B y"])).label == "Produit non identifié"
