"""Heures calmes : 🟠 gardées pour le digest la nuit et le week-end, 🔴 toujours envoyées."""
from datetime import datetime, timezone

import cvebot.main as main_mod
from cvebot.formatter import format_digest
from cvebot.models import CVE, Level

from test_run import bot  # noqa: F401  (fixture)

RCE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def utc(*a):
    return datetime(*a, tzinfo=timezone.utc)


def quiet(bot, now):  # noqa: F811
    return main_mod.Bot.is_quiet(bot, now)


def test_quiet_windows(bot):  # noqa: F811
    assert not quiet(bot, utc(2026, 12, 8, 12, 0))   # mardi 13:00 Paris
    assert quiet(bot, utc(2026, 12, 8, 19, 0))       # mardi 20:00 Paris
    assert quiet(bot, utc(2026, 12, 9, 5, 59))       # mercredi 06:59 Paris
    assert not quiet(bot, utc(2026, 12, 9, 6, 0))    # mercredi 07:00 Paris
    assert quiet(bot, utc(2026, 12, 12, 12, 0))      # samedi midi
    assert quiet(bot, utc(2026, 7, 1, 18, 30))       # été : 20:30 Paris
    bot.config["quiet"] = {"enabled": False}
    assert not quiet(bot, utc(2026, 12, 12, 12, 0))


def test_high_deferred_critical_sent(bot):  # noqa: F811
    bot.quiet = True
    p = bot.watchlist.products[:1]
    now = utc(2026, 12, 8, 21, 0)
    high = CVE(id="CVE-2026-11", cvss=8.1, cvss_vector=RCE, description="A vulnerability in Foo allows RCE.")
    crit = CVE(id="CVE-2026-12", cvss=9.8, cvss_vector=RCE, description="A vulnerability in Foo allows RCE.",
               kev={"cveID": "CVE-2026-12"})
    bot.alert(high, Level.HIGH, p, False, now)
    bot.alert(crit, Level.CRITICAL, p, False, now)
    assert len(bot.tg.messages) == 1 and not bot.tg.messages[0]["silent"]  # seule la 🔴, sonore
    night = [x for x in bot.state["pending_digest"] if x.get("level") == 2]
    assert [x["id"] for x in night] == ["CVE-2026-11"]
    assert any(h["id"] == "CVE-2026-11" for h in bot.state["history"])  # compte dans le Top 3 / compteurs


def test_digest_night_section():
    pending = [
        {"type": "cve", "id": "CVE-2026-11", "cvss": 8.1, "level": 2, "label": "Fortinet FortiOS",
         "impact": "exécution de code", "remote": True},
        {"type": "vendor", "id": "msrc-2026-Dec", "vendor": "Microsoft", "level": 2,
         "title": "Patch Tuesday décembre : 120 failles corrigées, dont 9 critiques", "link": "https://msrc"},
        {"type": "cve", "id": "CVE-2026-13", "cvss": 5.0, "desc": "minor", "products": ["Zabbix"]},
    ]
    text = format_digest(pending, {2: 1}, today=datetime(2026, 12, 9))
    assert "🌙 <b>Arrivées la nuit / le week-end (2)</b>" in text
    assert "Fortinet FortiOS — exécution de code</a> · 🌐" in text
    assert "Microsoft : <a" in text
    assert "🟡 <b>1</b> moyenne(s)" in text  # les 🟠 ne sont pas comptées comme moyennes
