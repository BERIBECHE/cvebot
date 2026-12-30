"""Versions et noms tels que les éditeurs les publient sur cve.org (extraits réels)."""
from __future__ import annotations

import pytest

from cvebot.naming import also_hits, clean_name, entries_for, refine
from cvebot.matcher import Product
from cvebot.versions import INSTALLED_RE, first_fixed, installed, status


def decl(product, *lines, default="unaffected", vendor=""):
    versions = [{"status": "affected", **x} for x in lines]
    return {"vendor": vendor, "product": product, "defaultStatus": default, "versions": versions}


def below(high, low="0"):
    return {"version": low, "lessThan": high}


NETSCALER = decl("NetScaler ADC", below("14.1-73.64"), below("13.1-64.43"), below("14.1-73.64 FIPS"),
                 below("13.1-37.296 FIPS and NDcPP"), default="affected")
CHECKMK = decl("Checkmk", below("2.5.0p21", "2.5.0"), below("2.4.0p42", "2.4.0"), {"version": "2.3.0"})
MYSQL = decl("MySQL Server", {"version": "8.4.0-8.4.13"}, {"version": "9.7.0-9.7.4"}, {"version": "26.10"}, default=None)
MACOS = decl("macOS", below("15.8.4"), below("26.7.4"), below("27.3"), default=None)
TOMCAT = decl("Apache Tomcat", {"version": "11.0.0-M1", "lessThanOrEqual": "11.0.0-M11"}, {"version": "9.0.0-M1", "lessThanOrEqual": "9.0.81"})
VCENTER = decl("VMware vCenter Server", below("9.1.2", "9.1.x.x"), below("9.0.2.0300", "9.0.x.x"), below("8.0 U3m", "8.0"))
GLPI = decl("glpi", {"version": "< 9.5.2"}, default=None)
UNKNOWN = decl("X", below("2.0"), {"version": "12.4.3-03670 (platform-hotfix) and older versions"}, default="unknown")
LINUX = {"product": "Linux", "defaultStatus": "affected", "versions": [
    {"version": "4.10", "status": "affected"}, {"version": "0", "lessThan": "4.10", "status": "unaffected"},
    {"version": "6.12.118", "lessThanOrEqual": "6.12.*", "status": "unaffected"},
    {"version": "7.4", "lessThanOrEqual": "*", "status": "unaffected"}]}
PANOS = decl("PAN-OS", below("12.1.11-h1", "12.1.0"))


@pytest.mark.parametrize("entry, version, expected", [
    (NETSCALER, "14.1-73.63", True), (NETSCALER, "14.1-73.64", False), (NETSCALER, "13.1-64.42", True),
    (NETSCALER, "13.1-64.43", False), (NETSCALER, "12.1-9.9", True), (NETSCALER, "15.0-1.1", None),
    (CHECKMK, "2.5.0p20", True), (CHECKMK, "2.5.0p21", False), (CHECKMK, "2.4.0p42", False),
    (CHECKMK, "2.3.0p40", None), (CHECKMK, "2.3.0", True),
    (MYSQL, "8.4.13", True), (MYSQL, "8.4.14", False), (MYSQL, "8.0.40", None), (MYSQL, "27.1", False),
    (MACOS, "15.8.3", True), (MACOS, "15.8.4", False), (MACOS, "14.7.1", True), (MACOS, "26.7.3", True),
    (MACOS, "27.3", False), (MACOS, "16.0", None),
    (TOMCAT, "9.0.81", True), (TOMCAT, "9.0.82", False), (TOMCAT, "11.0.0", False),
    (VCENTER, "9.1.1", True), (VCENTER, "9.1.2", False), (VCENTER, "8.0.3", None), (VCENTER, "7.0.3", False),
    (GLPI, "9.5.1", True), (GLPI, "9.5.2", False), (GLPI, "10.0.1", False),
    (UNKNOWN, "1.9", True), (UNKNOWN, "2.1", None),
    (LINUX, "6.12.117", True), (LINUX, "6.12.118", False), (LINUX, "6.13.1", True), (LINUX, "4.9.1", False), (LINUX, "7.5", False),
    (PANOS, "12.1.11", True), (PANOS, "12.1.11-h1", False), (PANOS, "12.1.10-h9", True),
    (decl("X", {"version": "0", "lessThanOrEqual": "9.0"}), "9.0.5", None),
    (decl("X", {"version": "a1b2c3d4e5f6a7", "lessThan": "b1b2c3d4e5f6a7", "versionType": "git"}), "1.0", None),
    (decl("X", default="affected"), "1.0", None), (decl("X"), "1.0", None),
])
def test_status(entry, version, expected):
    assert status([entry], version) is expected


def test_conflicting_editions_and_git_twin():
    a, b = decl("Grafana OSS", below("12.0")), decl("Grafana Enterprise", below("11.0"))
    assert status([a, b], "11.5") is None and status([a, b], "12.0") is False
    git = {"product": "Linux", "defaultStatus": "unaffected", "versions": [
        {"version": "905dd4184e0732de", "lessThan": "a5c4de68302e695b", "status": "affected", "versionType": "git"}]}
    assert status([git, LINUX], "6.12.118") is False and status([git], "6.12.118") is None
    assert status([], "1.0") is None


@pytest.mark.parametrize("text, ok", [("2.4.1", True), ("v14.1-73.64", True), ("2.5.0p21", True), ("12.1.11-h1", True),
                                      ("2", False), ("8.0 U3", False), ("1.2;rm", False), ("1.2\n", False), ("1." * 40 + "1", False)])
def test_installed_format(text, ok):
    assert bool(INSTALLED_RE.fullmatch(text)) is ok
    assert (installed(text) is not None) is ok


@pytest.mark.parametrize("vendor, product, name", [
    ("Apache Software Foundation", "Apache Tomcat", "Apache Tomcat"), ("PHP Group", "PHP", "PHP"),
    ("Checkmk GmbH", "Checkmk", "Checkmk"), ("Nagios Enterprises, LLC", "Nagios XI", "Nagios XI"),
    ("Proxmox Server Solutions GmbH", "vncterm", "Proxmox vncterm"), ("glpi-project", "glpi", "glpi"), ("Red Hat", "n/a", ""),
])
def test_clean_name(vendor, product, name):
    assert clean_name(vendor, product) == name


def test_refine_uses_the_declared_software():
    symfony = [decl("symfony/cache", vendor="Symfony"), decl("symfony/symfony", vendor="Symfony")]
    assert refine("Redis", symfony) == "symfony/cache (+1)"
    assert refine("Fortinet", [decl("PHP", vendor="PHP Group")]) == "PHP"
    adc = [decl("NetScaler ADC", vendor="Citrix"), decl("NetScaler Gateway", vendor="Citrix")]
    assert refine("NetScaler", adc) == "NetScaler" and entries_for(adc, "NetScaler") == adc
    assert refine("Kubernetes", [decl("Red Hat Satellite", vendor="Red Hat")]) == "Kubernetes"  # distribution
    assert refine("macOS", [decl("macOS", vendor="Apple"), decl("tvOS", vendor="Apple")]) == "macOS"
    assert refine("Zabbix", []) == "Zabbix"


def test_absent_software_does_not_hide_another_watched_one():
    fortinet = Product(name="Fortinet", keywords=["FortiAnalyzer", "FortiManager"])
    both = [decl("FortiManager", vendor="Fortinet"), decl("FortiAnalyzer", vendor="Fortinet")]
    assert also_hits("FortiManager", both, [fortinet])
    assert not also_hits("FortiManager", both[:1], [fortinet])


def test_first_fixed_is_never_an_affected_version():
    assert first_fixed([NETSCALER]) == ["14.1-73.64", "13.1-64.43"]
    assert first_fixed([CHECKMK]) == ["2.5.0p21", "2.4.0p42"]
    assert first_fixed([LINUX]) == ["7.4", "6.12.118"]
    assert first_fixed([MYSQL]) == [] and first_fixed([]) == []


@pytest.mark.parametrize("desc, entry, products, wanted, banned", [
    ("Bug in NetScaler ADC before 14.1-73.64", NETSCALER, ["NetScaler"], "14.1-73.64, 13.1-64.43", "14.1-73,"),
    ("Kernel bug", {**LINUX, "vendor": "Linux"}, ["Linux kernel"], "7.4, 6.12.118", "4.10"),
    ("Fixed in iOS 27.3, iPadOS 27.3, tvOS 27.3.", MACOS, ["macOS"], "27.3, 26.7.4, 15.8.4", "iOS"),
])
def test_action_gives_the_vendor_versions(desc, entry, products, wanted, banned):
    from cvebot.insights import build
    from cvebot.models import CVE
    cve = CVE(id="CVE-2026-1", description=desc, declared=[entry], affected=[entry["product"]], ranges=[("Linux", "", "4.10", True)])
    action = build(cve, [Product(name=p, keywords=[p]) for p in products]).action
    assert wanted in action and banned not in action
