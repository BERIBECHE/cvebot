from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest


def nvd_item(
    cve_id="CVE-2026-0001",
    desc="A heap overflow in FortiOS SSL-VPN allows remote code execution.",
    cpe="cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
    score=9.8,
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    status="Analyzed",
    published=None,
    metric_type="Primary",
):
    published = published or (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.000")
    cve = {
        "id": cve_id,
        "published": published,
        "lastModified": published,
        "vulnStatus": status,
        "descriptions": [{"lang": "en", "value": desc}, {"lang": "es", "value": "otra"}],
        "metrics": {},
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-122"}]}],
        "configurations": [],
        "references": [
            {"url": "https://fortiguard.com/psirt/FG-IR-26-001", "tags": ["Vendor Advisory"]},
            {"url": "https://github.com/x/poc", "tags": ["Exploit"]},
        ],
    }
    if score is not None:
        cve["metrics"]["cvssMetricV31"] = [
            {"type": metric_type, "cvssData": {"baseScore": score, "vectorString": vector}}
        ]
    if cpe:
        cve["configurations"] = [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": cpe}]}]}]
    return {"cve": cve}


@pytest.fixture
def make_item():
    return nvd_item
