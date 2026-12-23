"""Messages libres et conseils par règles : justes, prudents, et rien de privé dans l'état public."""
import json

import pytest

import cvebot.answers as answers
import cvebot.main as main_mod
import cvebot.sources.cveorg as cveorg
from cvebot.commands import process_updates
from cvebot.insights import build
from cvebot.knowledge import PRODUCTS
from cvebot.models import CVE
from cvebot.sources.cveorg import version_ranges
from cvebot.state import iso, now_utc

from test_run import FakeNVD, bot  # noqa: F401

WHD = [("Web Help Desk", "", "2026.2.1", True)]
APPLE = [("macOS", "", v, False) for v in ("15.8.4", "26.7.4", "27.3")]
BRANCHES = [("Centreon", low, high, False) for low, high in (("26.10", "26.10.3"), ("25.10", "25.10.21"))]


@pytest.mark.parametrize("ranges,version,expected", [
    (WHD, "2026.2", True), (WHD, "2026.2.1", True), (WHD, "2026.2.1.0", True), (WHD, "2026.2.2", False),
    (BRANCHES, "25.10.20", True), (BRANCHES, "25.10.21", False), (BRANCHES, "26.10.2", True),
    (APPLE, "26.7.4", False), (APPLE, "26.7.3", True), (APPLE, "15.8.3", True), (APPLE, "14.0", True),
    (APPLE, "20.1", None), (APPLE, "28.0", False), ([], "1.0", None),
    ([("A", "", "2.0", False), ("B", "", "9.0", False)], "5.0", None),  # deux logiciels : lequel ?
])
def test_version_status(ranges, version, expected):
    assert answers.version_status(CVE(id="CVE-2026-1", ranges=ranges, ranges_complete=True), version) is expected


def test_never_says_safe_when_the_record_is_partly_unreadable():
    cna = {"affected": [{"product": "X", "versions": [
        {"status": "affected", "version": "0", "lessThan": "2.0"}, {"status": "affected", "version": "Yokohama Patch 3"}]}]}
    ranges, complete = version_ranges(cna)
    cve = CVE(id="CVE-2026-1", ranges=ranges, ranges_complete=complete)
    assert answers.version_status(cve, "1.5") is True and answers.version_status(cve, "3.0") is None


def say(b, text, replied=None):
    msg = {"chat": {"id": 42}, "message_id": 5, "text": text}
    if replied:
        msg["reply_to_message"] = {"text": replied}
    b.tg.messages.clear()
    b.tg.updates = [{"update_id": 1, "message": msg}]
    process_updates(b)
    return b.tg.messages[-1]


@pytest.fixture
def known(bot, monkeypatch):  # noqa: F811
    cve = lambda s, cid: CVE(id=cid, cvss=9.9, description="Web Help Desk rce", ranges=WHD, ranges_complete=True,
                             versions=["jusqu'à 2026.2.1"], affected=["SolarWinds Web Help Desk"])
    monkeypatch.setattr(main_mod, "fetch_cveorg_one", cve)
    monkeypatch.setattr(cveorg, "fetch_one", cve)
    bot.nvd = FakeNVD([])
    bot.state["seen"]["CVE-2026-28333"] = {"level": 2, "cvss": 9.9, "ts": iso(now_utc()), "products": ["SolarWinds"],
                                           "label": "SolarWinds", "impact": "exécution de code"}
    return bot


def test_product_and_version(known):
    m = say(known, "on est en SolarWinds Web Help Desk 2026.1.7, touchés ?")
    assert "2026.1.7 : touchée par 1 faille" in m["text"] and "plus récente que 2026.2.1" in m["text"] and m["reply_to"] == 5
    assert "2026.1.7" not in json.dumps(known.state.data)
    assert "hors des versions touchées" in say(known, "SolarWinds 2026.3")["text"]


def test_reply_to_an_alert_with_a_version(known):
    assert "2026.2 est touchée" in say(known, "2026.2", "alerte CVE-2026-28333")["text"]
    assert "n'est pas dans les versions touchées" in say(known, "et en 2026.3 ?", "alerte CVE-2026-28333")["text"]


def test_other_messages(known):
    assert "1 faille en 30 jours" in say(known, "solarwinds ?")["text"]
    assert "Aucune alerte sur Apache Tomcat" in say(known, "tomcat")["text"]
    assert "Sans commande" in say(known, "salut <b>")["text"]
    known.state.record_alert("CVE-2026-28333", 2)
    assert "Par où commencer" in say(known, "quoi traiter ?")["text"]


def test_priorities_ignore_products_you_do_not_follow(bot):  # noqa: F811
    for cid, label in (("CVE-2026-1", "Ping Identity"), ("CVE-2026-2", "Microsoft Windows")):
        bot.state["seen"][cid] = {"level": 3, "cvss": 9.0, "kev": True, "ts": iso(now_utc()), "products": [], "label": label}
        bot.state.record_alert(cid, 3)
    assert [t["id"] for t in bot.top_items(now_utc().replace(year=2020))] == ["CVE-2026-2"]


def test_advice_matches_the_attack(bot):  # noqa: F811
    p = [x for x in bot.watchlist.products if x.name == "Fortinet"]
    remote = build(CVE(id="C", cvss=9.8, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N", description="remote code execution"), p)
    assert "SSL-VPN" in remote.shield and remote.priority.startswith("cette semaine") and "get system status" in remote.check
    local = build(CVE(id="C", cvss=7.8, cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N", description="privilege escalation"), p)
    assert not local.shield and local.priority.startswith("prochaine maintenance")
    kev = build(CVE(id="C", cvss=5.0, kev={"knownRansomwareCampaignUse": "Known"}), p)
    assert kev.priority.startswith("sans attendre")


def test_knowledge_names_exist_in_the_watchlist(bot):  # noqa: F811
    assert set(PRODUCTS) <= {p["name"] for p in bot.config["products"]}
