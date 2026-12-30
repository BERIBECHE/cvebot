"""Run complet avec sources et Telegram simulés."""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import pytest

import cvebot.main as main_mod
from cvebot.sources.nvd import parse_cve
from conftest import nvd_item

CONFIG = os.path.join(os.path.dirname(__file__), "..", "config", "watchlist.yml")


class FakeTG:
    chat_id = "42"

    def __init__(self):
        self.messages = []
        self.updates = []

    def send(self, text, keyboard=None, silent=False, chat_id=None, reply_to=None):
        self.messages.append({"text": text, "silent": silent, "keyboard": keyboard, "reply_to": reply_to})

    def set_commands(self, commands):
        self.menu = commands

    def send_photo(self, png, caption, silent=True):
        self.photos = getattr(self, "photos", []) + [{"png": png, "caption": caption}]

    def get_updates(self, offset):
        out, self.updates = self.updates, []
        return out

    def answer_callback(self, callback_id, text=""):
        self.toasts = getattr(self, "toasts", []) + [text]

    def edit_keyboard(self, chat_id, message_id, keyboard):
        self.edits = getattr(self, "edits", []) + [keyboard]


class FakeNVD:
    def __init__(self, items):
        self.items = items

    def fetch_modified(self, start, end):
        return [parse_cve(i) for i in self.items]

    def get_cve(self, cve_id):
        return None

    def search(self, kw, days=7):
        return [parse_cve(i) for i in self.items]


@pytest.fixture
def bot(tmp_path, monkeypatch):
    monkeypatch.setattr(main_mod, "fetch_kev", lambda s: {"CVE-OLD-KEV": {"cveID": "CVE-OLD-KEV"}})
    monkeypatch.setattr(main_mod, "fetch_epss", lambda ids, s: {})
    monkeypatch.setattr(main_mod, "fetch_certfr", lambda s: [])
    monkeypatch.setattr(main_mod, "msrc_latest_docs", lambda s: [])
    monkeypatch.setattr(main_mod, "fetch_fortinet", lambda s: [])
    monkeypatch.setattr(main_mod, "fetch_cisco", lambda s: [])
    monkeypatch.setattr(main_mod, "fetch_cveorg", lambda s, since: ([], None))
    monkeypatch.setattr(main_mod, "fetch_cveorg_one", lambda s, cid: None)
    monkeypatch.delenv("DEEPL_API_KEY", raising=False)
    b = main_mod.Bot(CONFIG, str(tmp_path / "state.json"), dry_run=True)
    b.dry_run = False  # on veut sauver l'état et traiter les commandes, mais via FakeTG
    b.tg = FakeTG()
    b.digest_due = lambda now: None  # le digest automatique est testé à part (test_digest_schedule.py)
    b.is_quiet = lambda now: False  # heures calmes testées à part (test_quiet.py)
    return b


def run_with(bot, items, monkeypatch, kev=None, epss=None):
    if kev is not None:
        monkeypatch.setattr(main_mod, "fetch_kev", lambda s: kev)
    if epss is not None:
        monkeypatch.setattr(main_mod, "fetch_epss", lambda ids, s: epss)
    bot.nvd = FakeNVD(items)
    bot.tg.messages.clear()
    return bot.run()


def test_alert_then_no_duplicate(bot, monkeypatch):
    items = [
        nvd_item("CVE-2026-1000"),  # Fortinet 9.8 -> HAUTE (EPSS faible)
        nvd_item("CVE-2026-1001", desc="Zabbix XSS", cpe="cpe:2.3:a:zabbix:zabbix:*:*:*:*:*:*:*:*", score=5.4,
                 vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"),  # -> digest
        nvd_item("CVE-2026-1002", desc="WordPress plugin bug", cpe="cpe:2.3:a:x:wp:*:*:*:*:*:*:*:*"),  # ignorée
    ]
    stats = run_with(bot, items, monkeypatch)
    assert stats["alerts"] == 1
    assert "CVE-2026-1000" in bot.tg.messages[0]["text"] and bot.tg.messages[0]["silent"]
    assert [p["id"] for p in bot.state["pending_digest"]] == ["CVE-2026-1001"]

    run_with(bot, items, monkeypatch)
    assert bot.tg.messages == []  # rien de renvoyé


def test_new_kev_entry_escalates(bot, monkeypatch):
    run_with(bot, [nvd_item("CVE-2026-2000")], monkeypatch)  # 1er run : initialise kev_known
    kev = {"CVE-OLD-KEV": {}, "CVE-2026-2000": {"cveID": "CVE-2026-2000", "dueDate": "2026-12-30"}}
    run_with(bot, [nvd_item("CVE-2026-2000")], monkeypatch, kev=kev)
    texts = [m["text"] for m in bot.tg.messages]
    assert len(texts) == 1 and "Escalade" in texts[0] and "\n🔴 <b>" in texts[0]
    assert not bot.tg.messages[0]["silent"]


def test_old_cve_retouched_by_nvd_is_ignored(bot, monkeypatch):
    old = (datetime.now(timezone.utc) - timedelta(days=400)).strftime("%Y-%m-%dT%H:%M:%S.000")
    stats = run_with(bot, [nvd_item("CVE-2023-9999", published=old)], monkeypatch)
    assert stats["alerts"] == 0


def test_grouping_patch_tuesday(bot, monkeypatch):
    items = [
        nvd_item(f"CVE-2026-30{i:02d}", desc="Windows RCE", cpe="cpe:2.3:o:microsoft:windows_11_24h2:*:*:*:*:*:*:*:*",
                 score=8.8)
        for i in range(12)
    ]
    stats = run_with(bot, items, monkeypatch)
    assert stats["alerts"] == 12
    assert len(bot.tg.messages) == 1 and "12 failles importantes" in bot.tg.messages[0]["text"]
    assert len(bot.tg.messages[0]["text"]) < 4096


def test_mute_and_commands(bot, monkeypatch):
    bot.tg.updates = [
        {"update_id": 10, "message": {"chat": {"id": 42}, "text": "/mute fortinet 2d"}},
        {"update_id": 11, "message": {"chat": {"id": 999}, "text": "/unwatch zabbix"}},  # chat non autorisé
        {"update_id": 12, "message": {"chat": {"id": 42}, "text": "/watch Rocket.Chat"}},
    ]
    stats = run_with(bot, [nvd_item("CVE-2026-4000")], monkeypatch)
    assert stats["alerts"] == 0  # Fortinet en sourdine
    assert bot.state["tg_offset"] == 13
    assert bot.watchlist.find("Zabbix") is not None
    assert bot.watchlist.find("Rocket.Chat") is not None
    texts = " ".join(m["text"] for m in bot.tg.messages)
    assert "sourdine" in texts and "ajouté" in texts


def test_source_error_reported_once(bot, monkeypatch):
    def boom(s):
        raise RuntimeError("HTTP 503")

    monkeypatch.setattr(main_mod, "fetch_certfr", boom)
    run_with(bot, [], monkeypatch)
    assert bot.tg.messages == []  # microcoupure : pas de message tout de suite
    assert "CERT-FR" in bot.state["source_errors"]
    # Panne qui dure plus de 30 min : un seul message
    bot.state["source_errors"]["CERT-FR"]["since"] = "2026-01-01T00:00:00+00:00"
    run_with(bot, [], monkeypatch)
    assert len(bot.tg.messages) == 1 and "ne répond plus" in bot.tg.messages[0]["text"]
    run_with(bot, [], monkeypatch)
    assert bot.tg.messages == []  # déjà signalé
    monkeypatch.setattr(main_mod, "fetch_certfr", lambda s: [])
    run_with(bot, [], monkeypatch)
    assert "répond de nouveau" in bot.tg.messages[0]["text"]


def test_short_outage_is_silent(bot, monkeypatch):
    monkeypatch.setattr(main_mod, "fetch_certfr", lambda s: (_ for _ in ()).throw(RuntimeError("reset")))
    run_with(bot, [], monkeypatch)
    monkeypatch.setattr(main_mod, "fetch_certfr", lambda s: [])
    run_with(bot, [], monkeypatch)
    assert bot.tg.messages == [] and not bot.state["source_errors"]  # ni panne, ni rétablissement


def test_telegram_retries_connection_reset(monkeypatch):
    import requests
    from cvebot.telegram import TelegramClient

    calls = []

    class Resp:
        status_code = 200

        def json(self):
            return {"ok": True, "result": []}

    class Sess:
        def post(self, url, json=None, timeout=None):
            calls.append(url)
            if len(calls) < 3:
                raise requests.ConnectionError("Connection reset by peer")
            return Resp()

    monkeypatch.setattr("cvebot.telegram.time.sleep", lambda s: None)
    tg = TelegramClient("T", "42", session=Sess())
    assert tg.get_updates(0) == []
    assert len(calls) == 3


def test_digest_escalation_on_epss(bot, monkeypatch):
    run_with(bot, [nvd_item("CVE-2026-5000")], monkeypatch)  # HAUTE
    monkeypatch.setattr(main_mod, "fetch_epss", lambda ids, s: {"CVE-2026-5000": (0.35, 0.99)})
    bot.tg.messages.clear()
    bot.digest()
    texts = [m["text"] for m in bot.tg.messages]
    assert any("Escalade" in t and "\n🔴 <b>" in t for t in texts)
    assert "Ta veille du" in texts[-1] and "À traiter en priorité" in texts[-1]


def test_escalated_cve_leaves_the_digest(bot, monkeypatch):
    low = nvd_item("CVE-2026-1001", desc="Zabbix XSS", cpe="cpe:2.3:a:zabbix:zabbix:*:*:*:*:*:*:*:*", score=5.4,
                   vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N")
    other = {**low, "cve": {**low["cve"], "id": "CVE-2026-1002"}} if "cve" in low else {**low, "id": "CVE-2026-1002"}
    run_with(bot, [low, other], monkeypatch)
    assert {p["id"] for p in bot.state["pending_digest"]} == {"CVE-2026-1001", "CVE-2026-1002"}
    kev = {"CVE-OLD-KEV": {}, "CVE-2026-1001": {"cveID": "CVE-2026-1001", "dueDate": "2027-01-01"}}
    run_with(bot, [low, other], monkeypatch, kev=kev)
    assert len(bot.tg.messages) == 1 and "CVE-2026-1001" in bot.tg.messages[0]["text"]
    assert [p["id"] for p in bot.state["pending_digest"]] == ["CVE-2026-1002"]


def test_quiet_hours_replace_the_old_digest_entry(bot, monkeypatch):
    bot.state["pending_digest"] = [{"type": "cve", "id": "CVE-2026-1000", "cvss": 5.0, "products": [], "label": "x", "impact": "", "desc": ""}]
    bot.is_quiet = lambda now: True
    run_with(bot, [nvd_item("CVE-2026-1000")], monkeypatch)
    assert [(p["id"], p.get("level")) for p in bot.state["pending_digest"]] == [("CVE-2026-1000", 2)]


def test_absent_software_never_alerts_even_exploited(bot, monkeypatch):
    item = nvd_item("CVE-2026-2000")
    run_with(bot, [item], monkeypatch)
    label = bot.state["seen"]["CVE-2026-2000"]["label"]
    bot.state.set_absent(label.upper())
    kev = {"CVE-OLD-KEV": {}, "CVE-2026-2000": {"cveID": "CVE-2026-2000", "dueDate": "2026-12-30"}}
    run_with(bot, [item, nvd_item("CVE-2026-2001")], monkeypatch, kev=kev)
    assert bot.tg.messages == []
    assert bot.top_items(datetime.now(timezone.utc) - timedelta(days=7)) == []
    bot.state.set_present(label)
    run_with(bot, [nvd_item("CVE-2026-2001")], monkeypatch, kev=kev)
    assert len(bot.tg.messages) == 1


def test_names_are_refreshed_from_the_vendor_record(bot, monkeypatch):
    from cvebot.models import CVE
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    base = {"level": 2, "cvss": 8.0, "epss": None, "kev": False, "products": ["Fortinet"], "desc": "", "ts": now, "label": "Fortinet", "fix": ""}
    ids = [f"CVE-2026-1000{i}" for i in range(1, 5)]
    for i in ids:
        bot.state["seen"][i] = dict(base)
        bot.state.record_alert(i, 2)
    bot.state["seen"][ids[1]]["kev"] = True           # nommée par la CISA : intacte
    bot.state["seen"][ids[2]]["label"] = "Logiciel X"  # écarté sous ce nom : intact
    bot.state.set_absent("Logiciel X")
    php = {"vendor": "PHP Group", "product": "PHP", "defaultStatus": "unaffected", "versions": []}
    calls = []

    def fetch(_s, cid):
        calls.append(cid)
        return None if cid == ids[3] else CVE(id=cid, description="PHP bug", affected=["PHP Group PHP"], declared=[php], fixed_versions=["8.4.27"])

    monkeypatch.setattr(main_mod, "fetch_cveorg_one", fetch)
    assert bot.refresh_names() == 1
    seen = bot.state["seen"]
    assert [seen[i]["label"] for i in ids] == ["PHP", "Fortinet", "Logiciel X", "Fortinet"]
    assert "8.4.27" in seen[ids[0]]["fix"]
    for _ in range(5):
        bot.refresh_names()
    assert calls.count(ids[0]) == 1 and calls.count(ids[3]) == 3 and ids[1] not in calls
