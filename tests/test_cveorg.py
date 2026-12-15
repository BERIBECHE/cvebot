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
    monkeypatch.setattr(main_mod, "fetch_cveorg", lambda s, since: ([c], None))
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


def test_updated_list():
    text = load("cveorg_deltalog_head.json")
    upd = [cid for cid, _ in parse_delta_head(text, datetime(2026, 12, 10, 17, 25, tzinfo=timezone.utc), updated=True)]
    assert "CVE-2026-119813" in upd and "CVE-2026-133966" not in upd


def test_cisa_adp_score_when_cna_has_none():
    rec = json.loads(load("cveorg_CVE-2026-28333.json"))
    rec["containers"]["cna"]["metrics"] = []
    rec["containers"]["adp"] = [{"metrics": [{"cvssV3_1": {"baseScore": 8.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}}]}]
    c = parse_record(rec)
    assert c.cvss == 8.8 and c.cvss_source == "CISA"
    rec["containers"]["adp"] = []
    assert parse_record(rec).cvss is None


def test_unscored_then_scored_by_cisa_escalates(bot, monkeypatch):  # noqa: F811
    rec = json.loads(load("cveorg_CVE-2026-28333.json"))
    rec["containers"]["cna"]["metrics"] = []
    c = parse_record(rec)
    c.published = main_mod.iso(main_mod.now_utc())
    monkeypatch.setattr(main_mod, "fetch_cveorg", lambda s, since: ([c], None))
    bot.nvd = FakeNVD([])
    assert bot.run()["alerts"] == 0  # pas encore de score : digest
    assert bot.state["seen"]["CVE-2026-28333"]["level"] == 1
    c2 = parse_record(json.loads(load("cveorg_CVE-2026-28333.json")))  # fiche mise à jour, score 9.9
    c2.published = c.published
    monkeypatch.setattr(main_mod, "fetch_cveorg", lambda s, since: ([c2], None))
    assert bot.run()["alerts"] == 1


def test_late_batch_is_not_skipped(bot, monkeypatch):  # noqa: F811
    """Un lot qui apparaît en retard (cache GitHub) est lu au passage suivant : on reprend après le dernier lot lu."""
    seen_since = []

    def fake(s, since):
        seen_since.append(since)
        return [], "2026-12-15T20:30:04.670Z"

    monkeypatch.setattr(main_mod, "fetch_cveorg", fake)
    bot.nvd = FakeNVD([])
    bot.run()
    bot.run()
    assert bot.state["cveorg_mark"] == "2026-12-15T20:30:04.670Z"
    assert seen_since[-1] == main_mod.parse_iso("2026-12-15T20:30:04.670Z")  # pas l'heure du passage


def test_old_cve_found_late_goes_to_digest(bot, monkeypatch):  # noqa: F811
    c = parse_record(json.loads(load("cveorg_CVE-2026-28333.json")))
    from datetime import timedelta
    c.published = main_mod.iso(main_mod.now_utc() - timedelta(days=5))  # publiée il y a des jours, repérée maintenant
    monkeypatch.setattr(main_mod, "fetch_cveorg", lambda s, since: ([c], None))
    bot.nvd = FakeNVD([])
    assert bot.run()["alerts"] == 0
    assert bot.state["seen"]["CVE-2026-28333"]["level"] == 1
