from __future__ import annotations

import os
from datetime import timedelta

import yaml

from cvebot.formatter import describe_vector, format_cve, format_digest, split_message
from cvebot.matcher import Watchlist, product_from_term
from cvebot.models import Level
from cvebot.scorer import DEFAULT_THRESHOLDS as TH
from cvebot.scorer import score
from cvebot.sources.nvd import parse_cve
from cvebot.state import State, iso, now_utc

CONFIG = os.path.join(os.path.dirname(__file__), "..", "config", "watchlist.yml")


def load_wl():
    with open(CONFIG, encoding="utf-8") as f:
        return Watchlist.build(yaml.safe_load(f))


# ---------- parsing NVD ----------
def test_parse_cve(make_item):
    c = parse_cve(make_item())
    assert c.id == "CVE-2026-0001"
    assert c.cvss == 9.8 and c.cvss_version == "3.1" and c.cvss_source == "NVD"
    assert c.cpes == [("fortinet", "fortios")]
    assert c.cwes == ["CWE-122"]
    assert c.description.startswith("A heap overflow")


def test_parse_cve_cna_score_and_unscored(make_item):
    assert parse_cve(make_item(metric_type="Secondary")).cvss_source == "CNA"
    c = parse_cve(make_item(score=None, cpe=None, status="Awaiting Analysis"))
    assert c.cvss is None and c.cpes == []


# ---------- matcher ----------
def test_match_by_cpe(make_item):
    names = [p.name for p in load_wl().match(parse_cve(make_item()))]
    assert names == ["Fortinet"]


def test_match_by_keyword_when_no_cpe(make_item):
    c = parse_cve(make_item(desc="Zabbix Server 7.0 allows SQL injection.", cpe=None))
    assert [p.name for p in load_wl().match(c)] == ["Zabbix"]


def test_apache_tomcat_is_not_apache_httpd(make_item):
    c = parse_cve(make_item(desc="Apache Tomcat request smuggling.", cpe="cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*"))
    assert [p.name for p in load_wl().match(c)] == ["Apache Tomcat"]
    c2 = parse_cve(make_item(desc="Apache Tomcat request smuggling.", cpe=None))
    assert "Apache HTTP Server" not in [p.name for p in load_wl().match(c2)]


def test_keyword_word_boundary(make_item):
    c = parse_cve(make_item(desc="The mysudoku app has an XSS.", cpe=None))
    assert load_wl().match(c) == []


def test_unrelated_cve_not_matched(make_item):
    c = parse_cve(make_item(desc="WordPress plugin XSS.", cpe="cpe:2.3:a:someone:wp_plugin:*:*:*:*:*:*:*:*"))
    assert load_wl().match(c) == []


def test_watch_term_and_removed():
    wl = Watchlist.build({"products": []}, extra=[product_from_term("Rocket.Chat").to_dict()])
    p = wl.products[0]
    assert p.match_cpes([("rocket.chat", "rocket.chat")])
    wl2 = Watchlist.build(yaml.safe_load(open(CONFIG, encoding="utf-8")), removed=["fortinet"])
    assert wl2.find("Fortinet") is None


# ---------- scorer ----------
def test_score_rules():
    assert score(5.0, False, True, None, TH) == Level.CRITICAL          # KEV hors watchlist
    assert score(9.8, True, False, 0.2, TH) == Level.CRITICAL
    assert score(9.8, True, False, 0.01, TH) == Level.HIGH              # EPSS encore faible
    assert score(7.5, True, False, None, TH) == Level.HIGH
    assert score(5.0, True, False, None, TH) == Level.MEDIUM
    assert score(None, True, False, None, TH) == Level.MEDIUM           # non scorée -> digest
    assert score(2.0, True, False, None, TH) is None
    assert score(9.8, False, False, 0.01, TH) is None                   # hors watchlist
    assert score(6.0, False, False, 0.7, TH) == Level.HIGH              # EPSS très élevé


# ---------- formatter ----------
def test_format_cve_escapes_html(make_item):
    c = parse_cve(make_item(desc="XSS via <script>alert(1)</script> & co"))
    c.epss, c.epss_percentile = 0.42, 0.97
    c.kev = {"dueDate": "2026-12-28", "knownRansomwareCampaignUse": "Known", "requiredAction": "Patch"}
    from cvebot.insights import build
    text, kb = format_cve(c, Level.CRITICAL, build(c, []))
    assert "&lt;script&gt;" in text and "<script>" not in text
    assert "exploitée activement" in text and "ransomwares" in text and "42.00 %" in text
    assert "🌐 à distance · sans compte · sans clic" in text  # AV:N/PR:N/UI:N en mots
    assert text.splitlines()[0].startswith("🔴 <b>FortiOS — ")
    assert "<blockquote expandable>" in text and "#fortios" in text and "#critique" in text
    labels = [b["text"] for row in kb for b in row]
    assert "📄 Avis éditeur" in labels and "💥 Exploit" in labels and "🔍 Détails" in labels


def test_describe_vector():
    assert describe_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == (
        "🌐 Réseau, sans authentification, sans interaction"
    )
    assert describe_vector(None) == ""


def test_split_message():
    text = "\n".join(f"ligne {i} " + "x" * 50 for i in range(300))
    chunks = split_message(text, 1000)
    assert all(len(c) <= 1000 for c in chunks)
    assert "\n".join(chunks) == text


def test_digest_empty_and_full():
    assert "Aucune alerte importante" in format_digest([], {})
    d = format_digest(
        [{"type": "cve", "id": "CVE-2026-1", "cvss": 5.0, "products": ["Zabbix"], "desc": "x"},
         {"type": "certfr", "title": "Avis <Cisco>", "link": "https://cert.ssi.gouv.fr/a"}],
        {3: 1, 2: 4},
    )
    assert "CVE-2026-1" in d and "&lt;Cisco&gt;" in d and "🔴 <b>1</b>" in d
    assert d.count("<blockquote expandable>") == 1 and d.count("</blockquote>") == 1


# ---------- state ----------
def test_state_roundtrip_and_prune(tmp_path):
    path = str(tmp_path / "state.json")
    s = State(path)
    old = now_utc() - timedelta(days=200)
    s["seen"]["CVE-OLD"] = {"level": 2, "ts": iso(old)}
    s["seen"]["CVE-NEW"] = {"level": 2, "ts": iso(now_utc())}
    s.mute("Cisco", now_utc() + timedelta(days=1))
    s.mute("Expired", now_utc() - timedelta(days=1))
    s.prune()
    s.save()
    s2 = State(path)
    assert list(s2["seen"]) == ["CVE-NEW"]
    assert s2.is_muted("cisco") and not s2.is_muted("expired")


def test_linux_kernel_per_product_thresholds(make_item):
    from cvebot.scorer import effective
    wl = load_wl()
    kernel = [wl.find("Linux Kernel")]
    th, skip = effective(TH, kernel)
    assert skip and th["min_cvss_alert"] == 9.0
    assert score(7.8, True, False, None, th, skip) == Level.MEDIUM      # digest seulement
    assert score(5.5, True, False, None, th, skip) is None
    assert score(None, True, False, None, th, skip) is None             # non scorée ignorée
    assert score(5.5, True, True, None, th, skip) == Level.CRITICAL     # KEV passe toujours
    # Si un autre produit plus permissif est concerné, son seuil s'applique
    th2, skip2 = effective(TH, kernel + [wl.find("Debian / Ubuntu")])
    assert th2["min_cvss_alert"] == 7.0 and not skip2
