"""Moins de bruit : mots-clés comme sujet, HAUTES non urgentes au digest, un message par passage."""
import pytest

from cvebot.formatter import format_batch
from cvebot.insights import build
from cvebot.matcher import Product, Watchlist, subject_zone
from cvebot.models import CVE, Level
from cvebot.scorer import DEFAULT_THRESHOLDS, is_urgent

WL = Watchlist([
    Product("Bases de données", cpe=["postgresql:postgresql"], keywords=["PostgreSQL", "Redis"]),
    Product("Fortinet", cpe=["fortinet:*"], keywords=["Fortinet", "FortiOS"]),
    Product("Veeam", cpe=["veeam:*"], keywords=["Veeam"]),
    Product("macOS", cpe=["apple:macos"], keywords=["macOS"]),
    Product("Red Hat", cpe=["redhat:*"], keywords=["OpenShift"]),
    Product("GitLab", cpe=["gitlab:*"], keywords=["GitLab"]),
    Product("Docker / Kubernetes", cpe=["kubernetes:*"], keywords=["Kubernetes"]),
])


def names(desc, cpes=()):
    return [p.name for p in WL.match(CVE(id="CVE-2026-1", description=desc, cpes=list(cpes)))]


@pytest.mark.parametrize("desc", [
    "django-tenants 3.4.8 before 4.0.1 contains an SQL injection vulnerability in its PostgreSQL backend.",
    "NginxPulse 1.5.0 before 1.6.26 contains an unauthenticated sql injection ... stored in PostgreSQL.",
    "RedisVectorStore is vulnerable to RediSearch query injection, Redis filter expressions...",
    "Istio is an open platform to connect microservices. From 1.30.0, when Kubernetes Gateway API...",
    "DeepAudit 2.0.0 through 3.8.0 contains an information disclosure ... GitLab token.",
])
def test_mention_is_not_subject(desc):
    assert names(desc) == []


@pytest.mark.parametrize("desc,expected", [
    ("A vulnerability in Veeam Backup & Replication allows an authenticated user to...", "Veeam"),
    ("A path traversal: '../filedir' vulnerability in Fortinet FortiOS 8.0.0 through 8.0.1 allows", "Fortinet"),
    ("Use after free in PostgreSQL plperl allows an object creator to execute code.", "Bases de données"),
    ("A privilege escalation flaw was found in OpenShift Operator Lifecycle Manager (OLMv0).", "Red Hat"),
    ("A logic issue was addressed with improved checks. This issue is fixed in macOS Sequoia 15.2.", "macOS"),
    ("GitLab has remediated an issue in GitLab EE affecting all versions from 17.0.", "GitLab"),
])
def test_subject_matches(desc, expected):
    assert names(desc) == [expected]


def test_analyzed_cve_trusts_cpes():
    # analysée par NVD pour un autre produit : la mention de PostgreSQL ne compte pas
    assert names("PostgreSQL client in Foo allows...", cpes=[("foo", "bar")]) == []
    assert names("Anything", cpes=[("postgresql", "postgresql")]) == ["Bases de données"]


def test_subject_zone():
    assert subject_zone("A flaw was found in the Foo daemon. It allows") == "the Foo daemon"
    assert subject_zone("Bar 1.2.3 contains") == "Bar "


TH = dict(DEFAULT_THRESHOLDS)


@pytest.mark.parametrize("cvss,vector,epss,urgent", [
    (8.5, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 0.002, False),   # local, compte requis
    (8.8, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 0.005, False),   # à distance mais compte requis
    (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 0.001, True),    # à distance sans compte
    (9.3, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 0.001, True),    # très grave
    (7.8, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 0.20, True),     # exploitation probable
    (8.0, None, None, True),                                                # vecteur inconnu : prudence
])
def test_is_urgent(cvss, vector, epss, urgent):
    assert is_urgent(cvss, vector, epss, TH) is urgent


def test_urgency_can_be_disabled():
    assert is_urgent(8.5, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 0, {**TH, "immediate_only_if_exposed": False})


def test_bot_demotes_non_urgent_high(tmp_path):
    from test_run import CONFIG
    import cvebot.main as main_mod
    b = main_mod.Bot(CONFIG, str(tmp_path / "s.json"), dry_run=True)
    p = b.watchlist.products[:1]
    local = CVE(id="CVE-2026-2", cvss=8.5, cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", epss=0.001)
    remote = CVE(id="CVE-2026-3", cvss=7.5, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", epss=0.001)
    assert b.level_for(local, p) == Level.MEDIUM
    assert b.level_for(remote, p) == Level.HIGH


def test_format_batch_multi_products():
    def item(i, prod, vec="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"):
        c = CVE(id=f"CVE-2026-{i}", cvss=9.8, cvss_vector=vec, description=f"A vulnerability in {prod} allows remote code execution.")
        return c, build(c, [Product(prod)])
    text = format_batch([("Fortinet", [item(1, "Fortinet"), item(2, "Fortinet")]), ("Ivanti", [item(3, "Ivanti")])])
    assert text.startswith("🟠 <b>3 failles importantes</b> · Fortinet, Ivanti")
    assert "<b>Fortinet</b>" in text and "<b>Ivanti</b>" in text
    assert "#fortinet" in text and "#ivanti" in text
    assert len(text) < 4096


# ---------------------------------------------------------------- Patch Tuesday, cloud, doublons
from datetime import datetime, timedelta, timezone  # noqa: E402

import cvebot.main as main_mod  # noqa: E402
from cvebot.matcher import is_cloud_only  # noqa: E402

RCE_NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def test_user_interaction_not_urgent():
    assert not is_urgent(8.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 0.01, TH)
    assert is_urgent(7.5, RCE_NET, 0.01, TH)


@pytest.mark.parametrize("desc,cloud", [
    ("Heap-based buffer overflow in Microsoft Exchange Online allows an unauthorized attacker", True),
    ("Incorrect authorization in Microsoft Azure Kubernetes Service allows", True),
    ("Use after free in Microsoft Exchange Server allows an unauthorized attacker", False),
    ("Azure CLI before 2.60 allows", False),
])
def test_cloud_only(desc, cloud):
    assert is_cloud_only(desc) is cloud


def _bot(tmp_path):
    from test_run import CONFIG
    return main_mod.Bot(CONFIG, str(tmp_path / "s.json"), dry_run=True)


def test_microsoft_cna_goes_to_digest_unless_kev(tmp_path):
    b = _bot(tmp_path)
    p = b.watchlist.products[:1]
    ms = CVE(id="CVE-2026-5", cvss=9.8, cvss_vector=RCE_NET, source="secure@microsoft.com",
             description="Use after free in Microsoft Exchange Server allows")
    assert b.level_for(ms, p) == Level.MEDIUM
    ms.kev = {"cveID": "CVE-2026-5"}
    assert b.level_for(ms, p) == Level.CRITICAL
    cloud = CVE(id="CVE-2026-6", cvss=9.8, cvss_vector=RCE_NET, description="Overflow in Microsoft Exchange Online allows")
    assert b.level_for(cloud, p) is None


def test_msrc_refresh_due():
    now = datetime(2026, 12, 8, 19, 0, tzinfo=timezone.utc)
    due = main_mod.Bot.msrc_refresh_due
    assert due("2026-12-08T08:00:00Z", None, now)
    assert due("2026-12-08T08:00:00Z", "2026-12-08T18:00:00+00:00", now)
    assert not due("2026-12-08T08:00:00Z", "2026-12-08T18:45:00+00:00", now)
    assert not due("2026-11-10T08:00:00Z", "2026-11-11T00:00:00+00:00", now)


def test_same_cve_in_two_msrc_docs_alerts_once(tmp_path, monkeypatch):
    from cvebot.sources.vendors import MsVuln
    b = _bot(tmp_path)
    sent = []
    monkeypatch.setattr(b, "alert_microsoft", lambda did, new, flipped, *a: sent.append((did, [v.cve for v in new + flipped])))
    zd = MsVuln(cve="CVE-2026-9", title="Exchange", exploited=True, customer_action=True)
    docs = [{"ID": "Dec-2026", "InitialReleaseDate": "2026-12-03T08:00:00Z", "CurrentReleaseDate": "2026-12-08T08:00:00Z", "CvrfUrl": "a"},
            {"ID": "2026-Dec", "InitialReleaseDate": "2026-12-08T08:00:00Z", "CurrentReleaseDate": "2026-12-08T08:00:00Z", "CvrfUrl": "b"}]
    monkeypatch.setattr(main_mod, "msrc_latest_docs", lambda s: docs)
    monkeypatch.setattr(main_mod, "fetch_msrc_doc", lambda s, url: ("t", [zd]))
    vs = b.state["vendor_state"]
    vs["msrc_docs"] = {"2026-Nov": "x"}  # pas un premier démarrage
    b.process_microsoft(vs, datetime(2026, 12, 8, 19, 0, tzinfo=timezone.utc), {})
    assert [c for _, cves in sent for c in cves] == ["CVE-2026-9"]


def test_old_msrc_doc_newly_tracked_is_silent(tmp_path, monkeypatch):
    from cvebot.sources.vendors import MsVuln
    b = _bot(tmp_path)
    sent = []
    monkeypatch.setattr(b, "alert_microsoft", lambda did, *a: sent.append(did))
    docs = [{"ID": "2026-Nov", "InitialReleaseDate": "2026-11-10T08:00:00Z", "CurrentReleaseDate": "2026-12-08T01:00:00Z", "CvrfUrl": "a"}]
    monkeypatch.setattr(main_mod, "msrc_latest_docs", lambda s: docs)
    monkeypatch.setattr(main_mod, "fetch_msrc_doc", lambda s, url: ("t", [MsVuln(cve="CVE-2026-7", title="x", exploited=True, customer_action=True)]))
    vs = b.state["vendor_state"]
    vs["msrc_docs"] = {"2026-Dec": "x"}
    b.process_microsoft(vs, datetime(2026, 12, 8, 20, 0, tzinfo=timezone.utc), {})
    assert sent == [] and "CVE-2026-7" in vs["msrc_seen"]["2026-Nov"]


def test_kev_outside_watchlist_goes_to_digest(tmp_path):
    b = _bot(tmp_path)
    wa = CVE(id="CVE-2026-7", cvss=3.5, source="security@meta.com", kev={"cveID": "CVE-2026-7"},
             description="Incomplete validation in WhatsApp for Android allows")
    assert b.level_for(wa, []) == Level.MEDIUM
    assert b.level_for(wa, b.watchlist.products[:1]) == Level.CRITICAL  # dans ta watchlist : 🔴
    net = CVE(id="CVE-2026-8", cvss=9.8, source="secure@microsoft.com", kev={"cveID": "CVE-2026-8"},
              description="Code injection in .NET Framework allows")
    assert b.level_for(net, []) == Level.CRITICAL  # Microsoft exploitée : parc Windows


def test_fortinet_cna_high_not_sent_twice(tmp_path):
    b = _bot(tmp_path)
    p = [b.watchlist.find("Fortinet")]
    c = CVE(id="CVE-2026-9", cvss=9.8, cvss_vector=RCE_NET, source="psirt@fortinet.com",
            description="A path traversal vulnerability in Fortinet FortiAnalyzer 8.0.0 allows")
    assert b.level_for(c, p) == Level.MEDIUM  # l'avis PSIRT a déjà alerté
    c.kev = {"cveID": "CVE-2026-9"}
    assert b.level_for(c, p) == Level.CRITICAL


@pytest.mark.parametrize("text,exploited", [
    ("Fortinet has observed this to be exploited in the wild.", True),
    ("Fortinet is aware of an instance of this vulnerability being exploited", True),
    ("The Cisco PSIRT is aware of attempted exploitation of this vulnerability", True),
    ("The Cisco PSIRT is not aware of any public announcements or malicious use", False),
    ("A path traversal vulnerability in FortiOS may allow an attacker", False),
])
def test_exploited_re(text, exploited):
    assert bool(main_mod.EXPLOITED_RE.search(text)) is exploited


@pytest.mark.parametrize("desc,source,cpes", [
    ("SolarWinds Web Help Desk is found to be affected by a SAML authentication bypass", "", []),
    ("Serv-U is affected by a privilege escalation vulnerability", "", []),
    ("A command injection vulnerability could lead to compromise of the host.", "psirt@solarwinds.com", []),
    ("SAML bypass", "", [("solarwinds", "web_help_desk")]),
])
def test_all_solarwinds_products(tmp_path, desc, source, cpes):
    b = _bot(tmp_path)
    c = CVE(id="CVE-2026-10", description=desc, source=source, cpes=cpes)
    assert "SolarWinds" in [p.name for p in b.watchlist.match(c)]


def test_web_help_desk_keyword_is_specific(tmp_path):
    b = _bot(tmp_path)
    c = CVE(id="CVE-2026-11", description="The JS Help Desk plugin for WordPress is vulnerable to XSS")
    assert "SolarWinds" not in [p.name for p in b.watchlist.match(c)]


# ---------------------------------------------------------------- produit suivi seulement cité
def _seen(desc, affected, **kw):
    kw = {"cvss": 9.1, "cvss_vector": RCE_NET, "epss": 0.003, **kw}
    return CVE(id="CVE-2026-20", description=desc, affected=affected, **kw)


GITEA = ("The Debian package parser read every control.tar member of an uploaded package", ["Gitea Gitea"])
CURL = ("When performing transfers using OpenSSL 3 providers, libcurl can cache a CA store", ["curl curl"])
IDRAC = ("Dell iDRAC Service Module (iSM), versions prior to 6.2.0.0, contains a Heap-based Buffer Overflow",
         ["Dell iDRAC Service Module for Windows", "Dell iDRAC Service Module for ESXi"])


@pytest.mark.parametrize("case,label", [(GITEA, "Gitea"), (CURL, "curl"), (IDRAC, "Dell iDRAC Service Module for ESXi")])
def test_mentioned_product_goes_to_digest_with_real_name(tmp_path, case, label):
    b = _bot(tmp_path)
    c = _seen(*case)
    p = b.watchlist.match(c)
    assert p and b.level_for(c, p) == Level.MEDIUM
    ins = build(c, p)
    assert ins.label == label
    assert "openssl version" not in ins.check  # pas la commande du produit seulement cité


def test_mentioned_product_never_hides_critical(tmp_path):
    b = _bot(tmp_path)
    c = _seen(*IDRAC, epss=0.2)
    assert b.level_for(c, b.watchlist.match(c)) == Level.CRITICAL
    c = _seen(*IDRAC, kev={"cveID": "CVE-2026-20"})
    assert b.level_for(c, b.watchlist.match(c)) == Level.CRITICAL


@pytest.mark.parametrize("desc,affected", [
    ("In the Linux kernel, the following vulnerability has been resolved: dlm: fix", ["Linux Linux"]),
    ("A flaw was found in OpenSSH. It allows", ["Red Hat Red Hat Enterprise Linux 9"]),  # distribution
    ("A flaw was found in OpenSSH. It allows", ["n/a n/a"]),
    ("A flaw was found in OpenSSH. It allows", []),
    ("HAProxy before 3.4.8 allows a crash", ["HAProxy HAProxy", "HAProxy HAProxy Kubernetes Ingress Controller"]),
    ("A vulnerability in Veeam Agent allows", ["Veeam Agent for Microsoft Windows"]),
])
def test_real_product_still_alerts(tmp_path, desc, affected):
    b = _bot(tmp_path)
    c = _seen(desc, affected)
    p = b.watchlist.match(c)
    assert p and b.level_for(c, p) == Level.HIGH


@pytest.mark.parametrize("desc,affected,label", [
    ("A flaw in password reset handling in the Ops Manager login service", ["MongoDB Ops Manager"], "MongoDB Ops Manager"),
    ("HAProxy before 3.4.8 allows a crash", ["HAProxy HAProxy", "HAProxy HAProxy Kubernetes Ingress Controller"],
     "HAProxy Kubernetes Ingress Controller"),
    ("A user with the Editor role can move a dashboard", ["Grafana Grafana OSS", "Grafana Grafana Enterprise"], "Grafana"),
    ("An issue was addressed. This issue is fixed in iOS 27.3, macOS Tahoe 26.7.4.", ["Apple iOS and iPadOS", "Apple macOS"], "macOS"),
])
def test_label_uses_declared_product(tmp_path, desc, affected, label):
    b = _bot(tmp_path)
    c = _seen(desc, affected)
    assert build(c, b.watchlist.match(c)).label == label


@pytest.mark.parametrize("desc,cwes,key", [
    ("Missing authentication allows an attacker to bypass administrator authentication", ["CWE-306"], "auth"),
    ("A denial-of-service issue was addressed with improved input validation.", [], "dos"),
    ("An inefficient regular expression in Ops Manager", ["CWE-1333"], "dos"),
    ("An app may be able to break out of its sandbox.", [], "bypass"),
    ("A crafted beacon makes the walk read up to 1020 bytes past the end of the buffer.", [], "mem"),
])
def test_impact_no_longer_vague(desc, cwes, key):
    from cvebot.insights import classify
    assert classify(desc, cwes)[0] == key
