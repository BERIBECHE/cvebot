"""Avis éditeurs (Microsoft, Fortinet, Cisco) et traduction DeepL."""
from __future__ import annotations

import feedparser
import pytest

import cvebot.main as main_mod
from cvebot.sources.vendors import Advisory, MsVuln, parse_cisco, parse_fortinet, parse_ms_vuln
from cvebot.translate import Translator
from test_run import FakeNVD, FakeTG, bot  # noqa: F401  (fixture)

FORTI_RSS = b"""<?xml version="1.0"?><rss version="2.0"><channel>
<item><title>Heap overflow in sslvpnd - CVE-2026-1111</title>
<link>https://fortiguard.fortinet.com/psirt/FG-IR-26-900</link>
<description>&lt;p&gt; &lt;strong&gt; CVSSv3 Score: &lt;/strong&gt; 9.8 &lt;/p&gt; &lt;p&gt; A heap overflow in FortiOS SSL-VPN may allow a remote unauthenticated attacker to execute code. &lt;/p&gt; &lt;p&gt; &lt;em&gt; Revised on 2026-12-04 00:00:00 &lt;/em&gt; &lt;/p&gt;</description>
<pubDate>Tue, 08 Dec 2026 00:00:00 -0700</pubDate></item></channel></rss>"""

CISCO_RSS = b"""<?xml version="1.0"?><rss version="2.0"><channel>
<item><title>Cisco IOS XE Software Web UI Privilege Escalation Vulnerability</title>
<link>https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxe-webui-ABC?vs_f=x</link>
<description>&lt;p&gt;A vulnerability in the web UI of Cisco IOS XE (CVE-2026-2222) could allow an unauthenticated, remote attacker to create an account.&lt;/p&gt; &lt;p&gt;This advisory is available at the following link: https://x&lt;/p&gt; &amp;lt;br/&amp;gt;Security Impact Rating: Critical</description>
<pubDate>2026-12-04 21:28:40.0</pubDate></item></channel></rss>"""


def ms_raw(cve, severity="Important", exploited=False, cna="Microsoft", score=7.8, action="Yes"):
    return {
        "CVE": cve,
        "Title": {"Value": f"Windows Kernel Elevation of Privilege Vulnerability {cve}"},
        "Notes": [{"Type": 7, "Value": "Windows Kernel"}, {"Type": 8, "Value": cna},
                  {"Type": 6, "Title": "Customer Action Required", "Value": action}],
        "Threats": [
            {"Type": 3, "Description": {"Value": severity}},
            {"Type": 1, "Description": {"Value": f"Publicly Disclosed:No;Exploited:{'Yes' if exploited else 'No'};"}},
        ],
        "CVSSScoreSets": [{"BaseScore": score, "Vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}],
        "RevisionHistory": [{"Date": "2026-12-08T08:00:00"}],
        "CWE": [{"ID": "CWE-416"}],
    }


# ---------- parsing ----------
def test_parse_fortinet_and_cisco():
    f = parse_fortinet(feedparser.parse(FORTI_RSS).entries[0])
    assert f.cvss == 9.8 and f.cves == ["CVE-2026-1111"] and "Revised" not in f.summary
    assert f.summary.startswith("A heap overflow")
    multi = parse_fortinet({"title": "NGINX", "link": "l", "summary":
                            "CVSSv3 Score: 8.1 CVE-2026-1001 (high)This affects A.CVE-2026-1002 (medium)That affects B."})
    assert multi.summary == "CVE-2026-1001 (high) : This affects A. ; CVE-2026-1002 (medium) : That affects B."
    c = parse_cisco(feedparser.parse(CISCO_RSS).entries[0])
    assert c.rating == "Critical" and c.cves == ["CVE-2026-2222"]
    assert "?" not in c.link and "advisory is available" not in c.summary


def test_parse_ms_filters_third_party_and_reads_threats():
    assert parse_ms_vuln(ms_raw("CVE-2026-1", cna="Chrome")) is None
    v = parse_ms_vuln(ms_raw("CVE-2026-2", severity="Critical", exploited=True))
    assert v.exploited and v.severity == "Critical" and v.component == "Windows Kernel" and v.cvss == 7.8


# ---------- flux complets ----------
def setup_vendors(monkeypatch, forti=(), cisco=(), ms=None):
    monkeypatch.setattr(main_mod, "fetch_fortinet", lambda s: list(forti))
    monkeypatch.setattr(main_mod, "fetch_cisco", lambda s: list(cisco))
    if ms is not None:
        docs, vulns = ms
        monkeypatch.setattr(main_mod, "msrc_latest_docs", lambda s: docs)
        monkeypatch.setattr(main_mod, "fetch_msrc_doc", lambda s, url: ("doc", [parse_ms_vuln(v) for v in vulns]))


def adv(vendor, n, cvss=None, rating="", cves=()):
    return Advisory(vendor=vendor, id=f"{vendor}-{n}", title=f"{vendor} advisory {n}", link=f"https://x/{n}",
                    summary="Remote code execution.", cvss=cvss, rating=rating, cves=list(cves))


def run(bot, monkeypatch):
    bot.nvd = FakeNVD([])
    bot.tg.messages.clear()
    return bot.run()


def test_fortinet_cisco_bootstrap_then_alert(bot, monkeypatch):
    setup_vendors(monkeypatch, forti=[adv("Fortinet", 1, 9.8)], cisco=[adv("Cisco", 1, rating="High")])
    run(bot, monkeypatch)
    assert bot.tg.messages == []  # premier passage : initialisation silencieuse
    setup_vendors(
        monkeypatch,
        forti=[adv("Fortinet", 2, 9.8, cves=["CVE-2026-1111"]), adv("Fortinet", 3, 4.0), adv("Fortinet", 1, 9.8)],
        cisco=[adv("Cisco", 2, rating="High"), adv("Cisco", 1, rating="High")],
    )
    stats = run(bot, monkeypatch)
    texts = [m["text"] for m in bot.tg.messages]
    assert stats["alerts"] == 2
    # CVSS 9.8 sans exploitation signalée : 🟠, plus 🔴
    assert any(t.startswith("🟠 <b>Fortinet — ") and "#avis_editeur" in t for t in texts)
    assert any(t.startswith("🟠 <b>Cisco — ") for t in texts)
    assert [p["id"] for p in bot.state["pending_digest"]] == ["Fortinet-3"]  # CVSS 4 -> digest
    assert bot.state["seen"]["CVE-2026-1111"]["level"] == 2  # la NVD ne la renverra pas
    kb = [b["callback_data"] for m in bot.tg.messages for r in (m.get("keyboard") or []) for b in r if "callback_data" in b]
    assert "unw:Fortinet" in kb and "unw:Cisco" in kb


def test_vendor_mute(bot, monkeypatch):
    setup_vendors(monkeypatch, forti=[adv("Fortinet", 1, 9.8)])
    run(bot, monkeypatch)
    bot.state.mute("Fortinet", main_mod.now_utc() + main_mod.timedelta(days=1))
    setup_vendors(monkeypatch, forti=[adv("Fortinet", 2, 9.8), adv("Fortinet", 1, 9.8)])
    assert run(bot, monkeypatch)["alerts"] == 0


def test_microsoft_patch_tuesday_and_zero_day(bot, monkeypatch):
    nov = [{"ID": "2026-Nov", "InitialReleaseDate": "2026-11-10", "CurrentReleaseDate": "a", "CvrfUrl": "u"}]
    setup_vendors(monkeypatch, ms=(nov, [ms_raw("CVE-2026-0001")]))
    run(bot, monkeypatch)
    assert bot.tg.messages == []  # initialisation

    today = main_mod.now_utc().strftime("%Y-%m-%dT08:00:00Z")  # bulletin du jour (un ancien est ignoré)
    dec = nov + [{"ID": "2026-Dec", "InitialReleaseDate": today, "CurrentReleaseDate": "b", "CvrfUrl": "u2"}]
    vulns = [ms_raw(f"CVE-2026-90{i:02d}") for i in range(20)]
    vulns += [ms_raw("CVE-2026-9100", severity="Critical", score=9.8), ms_raw("CVE-2026-9101", exploited=True),
              ms_raw("CVE-2026-9102", severity="Critical", score=10.0, action="No")]  # cloud : exclue
    setup_vendors(monkeypatch, ms=(dec, vulns))
    run(bot, monkeypatch)
    texts = [m["text"] for m in bot.tg.messages]
    assert len(texts) == 2
    assert "zero-day" in texts[0] and "CVE-2026-9101" in texts[0] and not bot.tg.messages[0]["silent"]
    assert "décembre 2026" in texts[0]  # « installer les mises à jour de décembre 2026 »
    assert "Patch Tuesday Microsoft — décembre 2026" in texts[1] and "<b>22</b> failles" in texts[1]
    assert "CVE-2026-9102" not in texts[1]
    assert "Windows Kernel" in texts[1]  # critiques regroupées par composant
    assert bot.state["seen"]["CVE-2026-9005"]["level"] == 2  # couvertes par la synthèse

    # Document inchangé : rien de nouveau. Puis une CVE devient exploitée : escalade.
    run(bot, monkeypatch)
    assert bot.tg.messages == []
    dec[1]["CurrentReleaseDate"] = "c"
    vulns[0] = ms_raw("CVE-2026-9000", exploited=True)
    setup_vendors(monkeypatch, ms=(dec, vulns))
    run(bot, monkeypatch)
    assert len(bot.tg.messages) == 1 and "Escalade" in bot.tg.messages[0]["text"]


def test_new_kev_on_already_critical_cve_is_still_reported(bot, monkeypatch):
    from conftest import nvd_item
    item = nvd_item("CVE-2026-7000", score=9.8)
    monkeypatch.setattr(main_mod, "fetch_epss", lambda ids, s: {"CVE-2026-7000": (0.5, 0.99)})
    bot.nvd = FakeNVD([item]); bot.run()  # CRITIQUE via CVSS + EPSS
    monkeypatch.setattr(main_mod, "fetch_kev", lambda s: {"CVE-OLD-KEV": {}, "CVE-2026-7000": {"dueDate": "2026-12-30"}})
    bot.tg.messages.clear(); bot.run()
    assert len(bot.tg.messages) == 1 and "exploitée activement" in bot.tg.messages[0]["text"]


# ---------- traduction ----------
class FakeResp:
    def __init__(self, data, status=200):
        self.data, self.status_code = data, status

    def json(self):
        return self.data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class FakeDeepL:
    def __init__(self, count=0, limit=500000):
        self.calls, self.count, self.limit = [], count, limit

    def post(self, url, headers=None, json=None, timeout=None):
        self.calls.append(json["text"])
        assert url.startswith("https://api-free.deepl.com") and headers["Authorization"].startswith("DeepL-Auth-Key")
        return FakeResp({"translations": [{"text": "FR: " + t} for t in json["text"]]})

    def get(self, url, headers=None, timeout=None):
        return FakeResp({"character_count": self.count, "character_limit": self.limit})


def test_translator_cache_and_quota():
    cache = {}
    fake = FakeDeepL()
    t = Translator("abc:fx", cache, fake)
    assert t.translate_many(["Hello", "World", "Hello", ""]) == ["FR: Hello", "FR: World", "FR: Hello", ""]
    assert t.translate_many(["Hello"]) == ["FR: Hello"]
    assert len(fake.calls) == 1  # 2e appel servi par le cache
    assert Translator("", {}, fake).translate_many(["x"]) == ["x"]  # sans clé : inchangé
    full = Translator("abc:fx", {}, FakeDeepL(count=490000))
    assert "quota" in full.check_quota() and not full.enabled


def test_alerts_are_translated(bot, monkeypatch):
    from conftest import nvd_item
    bot.translator = Translator("abc:fx", bot.state["translations"], FakeDeepL())
    bot.nvd = FakeNVD([nvd_item("CVE-2026-8000")])
    bot.run()
    assert "FR: A heap overflow" in bot.tg.messages[0]["text"]


def test_last_resends_translated(bot, monkeypatch):
    from conftest import nvd_item
    from cvebot.sources.nvd import parse_cve
    bot.nvd = FakeNVD([nvd_item("CVE-2026-8100")])
    bot.run()
    bot.translator = Translator("abc:fx", bot.state["translations"], FakeDeepL())
    bot.nvd.get_cve = lambda cid: parse_cve(nvd_item(cid))
    bot.tg.messages.clear()
    bot.tg.updates = [{"update_id": 1, "message": {"chat": {"id": 42}, "text": "/last"}}]
    bot.nvd.items = []
    bot.run()
    assert len(bot.tg.messages) == 1
    t = bot.tg.messages[0]["text"]
    assert t.startswith("🔁 <i>Renvoi</i>") and "CVE-2026-8100" in t and "FR: A heap overflow" in t


def test_vendor_burst_is_one_message(bot, monkeypatch):
    setup_vendors(monkeypatch, forti=[adv("Fortinet", 0, 9.8)])
    run(bot, monkeypatch)
    burst = [adv("Fortinet", n, 9.8 if n % 2 else 7.5) for n in range(1, 8)]
    burst[0].summary = "Fortinet has observed this to be exploited in the wild."
    setup_vendors(monkeypatch, forti=burst)
    stats = run(bot, monkeypatch)
    assert stats["alerts"] == 7
    assert len(bot.tg.messages) == 1
    m = bot.tg.messages[0]
    assert m["text"].startswith("🔴 <b>Fortinet : 7 nouveaux avis") and not m["silent"]  # un exploité
    assert m["keyboard"] == [[{"text": "🗑 Ne plus suivre Fortinet", "callback_data": "unw:Fortinet"}]]


def test_unwatched_vendor_feed_is_skipped(bot, monkeypatch):
    setup_vendors(monkeypatch, forti=[adv("Fortinet", 0, 9.8)])
    run(bot, monkeypatch)
    bot.state["removed_watch"].append("Fortinet")
    bot.reload_watchlist()
    setup_vendors(monkeypatch, forti=[adv("Fortinet", 1, 9.8)])
    assert run(bot, monkeypatch)["alerts"] == 0
