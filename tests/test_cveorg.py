"""cve.org : alerter dès la publication par l'éditeur, avant la NVD (SolarWinds Web Help Desk, 10/12/2026)."""
import json
import os
from datetime import datetime, timezone

import cvebot.main as main_mod
from cvebot.sources.cveorg import parse_delta_head, parse_record

from test_run import FakeNVD, bot  # noqa: F401  (fixture)

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


def load(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as f:
        return f.read()


def test_delta_head_truncated_and_since():
    text = load("cveorg_deltalog_head.json")  # début tronqué du fichier : JSON invalide, à dessein
    every = parse_delta_head(text, datetime(2026, 12, 10, 0, 0, tzinfo=timezone.utc))
    ids = [cid for cid, _ in every]
    assert "CVE-2026-133966" in ids and "CVE-2026-28333" in ids
    assert "CVE-2026-119813" not in ids  # liste « updated » ignorée
    assert all(link.startswith("https://raw.githubusercontent.com/CVEProject/cvelistV5/") for _, link in every)
    recent = parse_delta_head(text, datetime(2026, 12, 10, 17, 25, tzinfo=timezone.utc))
    assert [cid for cid, _ in recent] == ["CVE-2026-133966", "CVE-2026-86998", "CVE-2026-87001", "CVE-2026-87002"]


def test_parse_record():
    c = parse_record(json.loads(load("cveorg_CVE-2026-28333.json")))
    assert c.id == "CVE-2026-28333" and c.cvss == 9.9 and c.cvss_vector.startswith("CVSS:3.1/AV:N")
    assert c.source == "cna@solarwinds.com"
    assert c.description.startswith("SolarWinds Web Help Desk")
    assert any("Web Help Desk" in a for a in c.affected)


def test_web_help_desk_alert_before_nvd(bot, monkeypatch):  # noqa: F811
    c = parse_record(json.loads(load("cveorg_CVE-2026-28333.json")))
    c.published = main_mod.iso(main_mod.now_utc())
    monkeypatch.setattr(main_mod, "fetch_cveorg", lambda s, since: [c])
    bot.nvd = FakeNVD([])  # la NVD ne l'a pas encore
    stats = bot.run()
    assert stats["alerts"] == 1 and stats["cveorg"] == 1
    m = bot.tg.messages[-1]
    assert "CVE-2026-28333" in m["text"] and m["text"].startswith("🟠")
    assert bot.state["seen"]["CVE-2026-28333"]["products"] == ["SolarWinds"]
    assert bot.state["last_cveorg_check"]

    # Revue au passage suivant (recouvrement, ou reprise par la NVD) : pas de seconde alerte
    bot.tg.messages.clear()
    assert bot.run()["alerts"] == 0
