from __future__ import annotations

import json
import os
from datetime import timedelta

import pytest
import requests
from werkzeug.security import generate_password_hash

from cvebot.models import CVE
from cvebot.state import iso, now_utc
from cvebot.translate import _key
from cvebot.web.action_queue import ACTION_ID_RE
from cvebot.web.app import HASH_METHOD, create_app, hash_password
from cvebot.web.data import WebData
from cvebot.formatter import truncate
from cvebot.web.state_source import StateSource

CONFIG = os.path.join(os.path.dirname(__file__), "..", "config", "watchlist.yml")
ACTION_ID = "1700000000000-a1b2c3d4"


def example_state():
    return {
        "last_run": iso(now_utc()),
        "last_nvd_check": None,
        "last_cveorg_check": None,
        "last_digest": None,
        "last_run_stats": {"nvd": 2, "cveorg": 1, "matched": 1, "alerts": 1},
        "source_errors": {},
        "kev_known": [],
        "translations": {},
        "seen": {
            "CVE-2026-12345": {
                "level": 2, "cvss": 8.2, "epss": 0.3, "kev": False, "remote": True,
                "products": ["Zabbix"], "label": "Zabbix", "impact": "injection SQL",
                "fix": "Mettre à jour", "desc": "<script>alert(1)</script> description",
                "ts": iso(now_utc()),
            }
        },
        "handled": {},
        "mutes": {},
        "history": [{"ts": iso(now_utc()), "id": "CVE-2026-12345", "level": 2}],
        "pending_digest": [],
        "extra_watch": [],
        "removed_watch": [],
        "threshold_override": None,
        "applied_actions": [],
    }


class FakeSource:
    repo = "owner/cvebot"
    state_file = None

    def __init__(self, state=None):
        self.state = state or example_state()

    def get(self):
        return json.loads(json.dumps(self.state))


class FakeQueue:
    configured = True

    def __init__(self):
        self.actions = {}
        self.deleted = []

    def list_ids(self, refresh=False):
        return sorted(self.actions)

    def read(self, action_id):
        return self.actions.get(action_id)

    read_cached = read

    def create(self, action):
        created = {"id": ACTION_ID, **action}
        self.actions[ACTION_ID] = created
        return created

    def delete(self, action_id):
        if action_id not in self.actions:
            return False
        self.deleted.append(action_id)
        del self.actions[action_id]
        return True


class FakeData(WebData):
    def __init__(self):
        super().__init__(CONFIG)

    def lookup_cve(self, cve_id):
        return CVE(
            id=cve_id, description="A SQL injection <script>bad()</script>",
            cvss=8.2, ranges=[("Zabbix", "", "7.0.5", False)], ranges_complete=True,
            declared=[{"vendor": "Zabbix", "product": "Zabbix", "defaultStatus": "unaffected",
                       "versions": [{"status": "affected", "version": "0", "lessThan": "7.0.5"}]}],
            references=[{"url": "javascript:alert(1)", "tags": ["Patch"]}],
        )

    def cve(self, state, cve_id):
        return self.cve_view(state, self.lookup_cve(cve_id))


def configured_app(monkeypatch, local=False, queue=None, state=None, data=None, password="a very long test password"):
    monkeypatch.setenv("WEB_PASSWORD_HASH", generate_password_hash(password, method="pbkdf2:sha256:1000"))
    monkeypatch.setenv("WEB_SESSION_SECRET", "s" * 48)
    monkeypatch.setenv("STATE_REPO", "owner/cvebot")
    monkeypatch.setenv("ACTIONS_REPO", "owner/cvebot-actions")
    monkeypatch.setenv("ACTIONS_TOKEN", "test-token")
    return create_app(
        local=local,
        state_source=FakeSource(state),
        queue=queue or FakeQueue(),
        data=data or FakeData(),
        config_path=CONFIG,
    )


def csrf(origin="https://localhost", **extra):
    return {"Origin": origin, "X-CVEBot": "1", "Content-Type": "application/json", **extra}


def login(client):
    response = client.post(
        "/api/login",
        base_url="https://localhost",
        headers=csrf(),
        json={"password": "a very long test password"},
    )
    assert response.status_code == 200
    return response


def test_hosted_api_fails_closed_without_auth_config(monkeypatch):
    monkeypatch.delenv("WEB_PASSWORD_HASH", raising=False)
    monkeypatch.delenv("WEB_SESSION_SECRET", raising=False)
    app = create_app(local=False, state_source=FakeSource(), queue=FakeQueue(), data=FakeData(), config_path=CONFIG)
    client = app.test_client()
    assert client.get("/api/session").json == {"authenticated": False, "auth_required": True}
    assert client.get("/api/state").status_code == 503
    assert client.get("/api/cve/CVE-2026-12345").status_code == 503
    assert client.post("/api/actions", base_url="https://localhost", headers=csrf(), json={}).status_code == 503


def test_auth_is_default_deny_for_every_other_api_route(monkeypatch):
    app = configured_app(monkeypatch)
    client = app.test_client()
    route_examples = {
        "/api/cve/<cve_id>": "/api/cve/CVE-2026-12345",
        "/api/actions/<action_id>": "/api/actions/" + ACTION_ID,
    }
    for rule in app.url_map.iter_rules():
        if not rule.rule.startswith("/api/"):
            continue
        example = route_examples.get(rule.rule, rule.rule)
        for method in rule.methods - {"HEAD", "OPTIONS"}:
            if (method, rule.rule) in (("GET", "/api/session"), ("POST", "/api/login"), ("POST", "/api/logout")):
                continue
            response = client.open(example, method=method, base_url="https://localhost")
            assert response.status_code == 401, (rule.rule, method, response.status_code)


def test_login_logout_and_password_change_revokes_cookie(monkeypatch):
    app = configured_app(monkeypatch)
    client = app.test_client()
    bad = client.post("/api/login", base_url="https://localhost", headers=csrf(), json={"password": "wrong"})
    assert bad.status_code == 401
    good = login(client)
    cookie = good.headers.get("Set-Cookie", "")
    assert "__Host-cvebot=" in cookie and "Secure" in cookie and "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie and "Path=/" in cookie
    assert client.get("/api/state", base_url="https://localhost").status_code == 200

    app2 = configured_app(monkeypatch, password="a different long password")
    client2 = app2.test_client()
    cookie_value = cookie.split(";", 1)[0].split("=", 1)[1]
    client2.set_cookie("__Host-cvebot", cookie_value, domain="localhost", path="/", secure=True)
    assert client2.get("/api/state", base_url="https://localhost").status_code == 401

    assert client.post("/api/logout", base_url="https://localhost", headers=csrf()).json == {"authenticated": False}


def test_login_throttle(monkeypatch):
    app = configured_app(monkeypatch)
    client = app.test_client()
    for _ in range(5):
        assert client.post("/api/login", base_url="https://localhost", headers=csrf(), json={"password": "wrong"}).status_code == 401
    result = client.post("/api/login", base_url="https://localhost", headers=csrf(), json={"password": "wrong"})
    assert result.status_code == 429
    assert result.json["error"]["code"] == "too_many"


def test_csrf_requires_json_token_and_same_origin(monkeypatch):
    app = configured_app(monkeypatch)
    client = app.test_client()
    login(client)
    assert client.post("/api/actions", base_url="https://localhost", json={}).status_code == 403
    assert client.post(
        "/api/actions", base_url="https://localhost",
        headers={"Origin": "https://evil.example", "X-CVEBot": "1", "Content-Type": "application/json"},
        json={},
    ).status_code == 403
    assert client.post(
        "/api/actions", base_url="https://localhost",
        headers=csrf(**{"Sec-Fetch-Site": "cross-site"}), json={},
    ).status_code == 403
    assert client.post(
        "/api/actions", base_url="https://localhost",
        headers={"Origin": "https://localhost", "X-CVEBot": "1", "Content-Type": "text/plain"},
        data="{}",
    ).status_code == 403


def test_local_mode_host_and_no_password(monkeypatch):
    monkeypatch.delenv("WEB_PASSWORD_HASH", raising=False)
    monkeypatch.delenv("WEB_SESSION_SECRET", raising=False)
    app = create_app(local=True, state_source=FakeSource(), queue=FakeQueue(), data=FakeData(), config_path=CONFIG)
    client = app.test_client()
    assert client.get("/api/session").json == {"authenticated": True, "auth_required": False}
    assert client.get("/api/state").status_code == 200
    assert client.get("/api/state", headers={"Host": "evil.example"}).status_code == 403


def test_security_headers_on_api_and_static_responses(monkeypatch):
    app = configured_app(monkeypatch)
    client = app.test_client()
    for response in (
        client.get("/api/session", base_url="https://localhost"),
        client.get("/", base_url="https://localhost"),
    ):
        assert response.headers["Content-Security-Policy"] == (
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; "
            "form-action 'self'; frame-ancestors 'none'"
        )
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert response.headers["Referrer-Policy"] == "no-referrer"
        assert response.headers["Permissions-Policy"]
        assert response.headers["Cross-Origin-Opener-Policy"] == "same-origin"
        assert response.headers["Cross-Origin-Resource-Policy"] == "same-origin"
        assert response.headers["X-Robots-Tag"] == "noindex"
        assert response.headers["Strict-Transport-Security"].startswith("max-age=")
    assert client.get("/api/session", base_url="https://localhost").headers["Cache-Control"] == "no-store"


def test_state_contract_shape_plain_text_and_etag(monkeypatch):
    app = configured_app(monkeypatch)
    client = app.test_client()
    login(client)
    response = client.get("/api/state", base_url="https://localhost")
    assert response.status_code == 200
    payload = response.json
    assert set(payload) == {
        "generated_at", "capabilities", "health", "cves", "todo", "history",
        "digest_queue", "watchlist", "absent", "mutes", "pending_actions",
    }
    assert set(payload["health"]) == {
        "last_run", "last_nvd_check", "last_cveorg_check", "last_digest",
        "last_run_stats", "errors", "kev_known", "translations",
    }
    assert set(payload["cves"][0]) == {
        "id", "level", "cvss", "epss", "kev", "remote", "products", "label", "impact", "fix",
        "desc", "lang", "ts", "handled_at", "muted_until",
    }
    assert payload["cves"][0]["desc"] == "<script>alert(1)</script> description"  # brut, jamais amputé
    assert response.headers["Cache-Control"] == "private, no-cache, must-revalidate"
    etag = response.headers["ETag"]
    not_modified = client.get("/api/state", base_url="https://localhost", headers={"If-None-Match": etag})
    assert not_modified.status_code == 304
    assert not_modified.data == b""


def test_action_validation_and_queue_write_delete(monkeypatch):
    queue = FakeQueue()
    app = configured_app(monkeypatch, queue=queue)
    client = app.test_client()
    login(client)
    for body in (
        {"type": "done", "targets": ["CVE-2026-1"], "value": None},
        {"type": "threshold", "targets": [], "value": True},
        {"type": "threshold", "targets": [], "value": float("nan")},
        {"type": "mute", "targets": ["unknown product"], "value": 7},
        {"type": "watch", "targets": ["x"], "value": None},
        {"type": "unknown", "targets": [], "value": None},
        {"type": "done", "targets": ["CVE-2026-12345"], "value": None, "id": ACTION_ID},
    ):
        assert client.post("/api/actions", base_url="https://localhost", headers=csrf(), json=body).status_code == 400
    valid = {"type": "done", "targets": ["CVE-2026-12345"], "value": None}
    created = client.post("/api/actions", base_url="https://localhost", headers=csrf(), json=valid)
    assert created.status_code == 202
    assert set(created.json["action"]) == {"id", "type", "targets", "value", "created_at"}
    assert ACTION_ID_RE.fullmatch(created.json["action"]["id"])
    assert client.delete(
        "/api/actions/not-an-id", base_url="https://localhost", headers=csrf(),
    ).status_code == 400
    assert client.delete(
        "/api/actions/" + ACTION_ID, base_url="https://localhost", headers=csrf(),
    ).json == {"deleted": True}


def test_applied_action_cannot_be_cancelled(monkeypatch):
    queue = FakeQueue()
    queue.actions[ACTION_ID] = {"id": ACTION_ID}
    state = example_state()
    state["applied_actions"] = [ACTION_ID]
    app = configured_app(monkeypatch, queue=queue, state=state)
    client = app.test_client()
    login(client)
    response = client.delete(
        "/api/actions/" + ACTION_ID, base_url="https://localhost", headers=csrf(),
    )
    assert response.status_code == 404
    assert ACTION_ID in queue.actions


def test_cve_links_are_filtered_and_version_is_not_logged(monkeypatch, caplog):
    app = configured_app(monkeypatch)
    client = app.test_client()
    login(client)
    detail = client.get("/api/cve/CVE-2026-12345", base_url="https://localhost")
    assert detail.status_code == 200
    assert detail.json["links"] == []
    assert detail.json["description_en"] == "A SQL injection <script>bad()</script>"
    assert "bouton ci-dessous" not in detail.json["action"]
    assert client.get("/api/cve/../x", base_url="https://localhost").status_code in (400, 404)
    version = "7.0.4"
    result = client.post(
        "/api/check-version", base_url="https://localhost", headers=csrf(),
        json={"cve": "CVE-2026-12345", "version": version},
    )
    assert result.status_code == 200
    assert result.json["status"] == "affected"
    assert version not in caplog.text
    assert client.post(
        "/api/check-version", base_url="https://localhost", headers=csrf(),
        json={"cve": "CVE-2026-12345", "version": True},
    ).status_code == 400


class Response:
    def __init__(self, status, body=b"", headers=None):
        self.status_code = status
        self.content = body if isinstance(body, bytes) else body.encode()
        self.headers = headers or {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError("upstream")


class Session:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def get(self, url, headers=None, timeout=None):
        self.calls.append((url, headers or {}))
        value = self.responses.pop(0)
        if isinstance(value, Exception):
            raise value
        return value


def test_state_source_etag_304_and_stale_if_error():
    payload = json.dumps({"seen": {}}).encode()
    session = Session([Response(200, payload, {"ETag": '"abc"'}), Response(304), requests.ConnectionError(), requests.ConnectionError()])
    source = StateSource(repo="owner/repo", session=session, ttl=0)
    assert source.get() == {"seen": {}}
    assert source.get() == {"seen": {}}
    assert session.calls[1][1]["If-None-Match"] == '"abc"'
    assert source.get() == {"seen": {}}
    assert len(session.calls) == 4
    assert "api.github.com/repos/owner/repo/contents/state.json?ref=state" in session.calls[0][0]
    assert session.calls[0][1]["Accept"] == "application/vnd.github.raw+json"


def test_state_source_reads_local_file(tmp_path):
    path = tmp_path / "state.json"
    path.write_text('{"seen":{"CVE-2026-12345":{}}}', encoding="utf-8")
    source = StateSource(state_file=str(path), ttl=0)
    assert source.get()["seen"]["CVE-2026-12345"] == {}


def test_hash_password_prompts_twice_and_prints_only_the_hash(monkeypatch, capsys):
    answers = iter(("a sufficiently long password", "a sufficiently long password"))
    monkeypatch.setattr("cvebot.web.app.getpass.getpass", lambda _prompt: next(answers))
    hash_password()
    output = capsys.readouterr().out.strip()
    assert output.startswith(HASH_METHOD.split(":")[0])
    assert "a sufficiently long password" not in output

    answers = iter(("short", "short"))
    monkeypatch.setattr("cvebot.web.app.getpass.getpass", lambda _prompt: next(answers))
    with pytest.raises(SystemExit):
        hash_password()
    assert capsys.readouterr().out == ""


def test_state_uses_translation_key_saved_by_the_bot(monkeypatch):
    state = example_state()
    original = "A description longer than one of the display truncations " * 4
    key = _key(truncate(original, 110))
    state["seen"]["CVE-2026-12345"]["desc"] = truncate(original, 160)
    state["seen"]["CVE-2026-12345"]["desc_translation_key"] = key
    state["translations"] = {key: "Texte  français <b>brut</b>"}
    app = configured_app(monkeypatch, state=state)
    client = app.test_client()
    login(client)
    item = client.get("/api/state", base_url="https://localhost").json["cves"][0]
    assert item["desc"] == "Texte français <b>brut</b>"
    assert item["lang"] == "fr"


def test_cve_detail_reuses_bot_enrichment_without_bot_or_deepl(monkeypatch):
    import cvebot.main as main_mod
    import cvebot.web.data as data_mod

    record = CVE(id="CVE-2026-12345", description="A SQL injection", cvss=8.2)
    monkeypatch.setattr(data_mod, "fetch_cveorg_one", lambda _session, _id: record)
    monkeypatch.setattr(data_mod, "fetch_kev", lambda _session: {"CVE-2026-12345": {"dateAdded": "2026-01-01"}})
    monkeypatch.setattr(
        main_mod, "fetch_epss",
        lambda ids, _session: {"CVE-2026-12345": (0.25, 0.8)} if "CVE-2026-12345" in ids else {},
    )
    detail = WebData(CONFIG).lookup_cve("CVE-2026-12345")
    assert detail.kev["dateAdded"] == "2026-01-01"
    assert detail.epss == 0.25 and detail.epss_percentile == 0.8


class APIResponse:
    def __init__(self, status, body=None):
        self.status_code = status
        self._body = body

    def json(self):
        return self._body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError("upstream")


class APIRequestSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return self.responses.pop(0)


def test_action_queue_handles_empty_directory_and_409_retry():
    from cvebot.web.action_queue import ActionQueue

    empty_session = APIRequestSession([APIResponse(200, [])])
    queue = ActionQueue("owner/actions", "token", session=empty_session)
    assert queue.list_ids() == []
    assert len(empty_session.calls) == 1

    write_session = APIRequestSession([
        APIResponse(409), APIResponse(409), APIResponse(409), APIResponse(201, {}),
    ])
    queue = ActionQueue("owner/actions", "token", session=write_session)
    result = queue.create({"type": "done", "targets": ["CVE-2026-12345"], "value": None})
    assert ACTION_ID_RE.fullmatch(result["id"])
    assert len(write_session.calls) == 4
    assert len({call[1] for call in write_session.calls}) == 2


def test_todo_ignores_cves_never_alerted(monkeypatch):
    state = example_state()
    state["seen"]["CVE-2026-99999"] = {**state["seen"]["CVE-2026-12345"]}  # couverte par une synthèse seulement
    client = configured_app(monkeypatch, state=state, local=True).test_client()
    payload = client.get("/api/state", base_url="http://localhost").json
    assert len(payload["cves"]) == 2 and payload["todo"] == ["CVE-2026-12345"]


def test_login_throttle_is_per_visitor_behind_vercel(monkeypatch):
    client = configured_app(monkeypatch).test_client()

    def attempt(ip, password):
        return client.post("/api/login", base_url="https://localhost", json={"password": password},
                           headers=csrf(**{"X-Vercel-Forwarded-For": ip})).status_code

    assert [attempt("203.0.113.1", "wrong") for _ in range(6)][-1] == 429
    assert attempt("203.0.113.2", "a very long test password") == 200


def test_static_files_have_content_etag_and_no_fallback(monkeypatch):
    client = configured_app(monkeypatch, local=True).test_client()
    first = client.get("/index.html", base_url="http://localhost")
    if first.status_code == 200:
        again = client.get("/index.html", base_url="http://localhost", headers={"If-None-Match": first.headers["ETag"]})
        assert again.status_code == 304 and "Last-Modified" not in first.headers
    for path in ("/js/absent.js", "/../app.py", "/%2e%2e/app.py"):
        assert client.get(path, base_url="http://localhost").status_code == 404


def test_lookup_is_cached_and_nvd_outage_is_short(monkeypatch):
    import cvebot.main as main_mod
    import cvebot.web.data as data_mod

    calls = {"org": 0, "kev": 0, "nvd": 0}

    def org(_session, cve_id):
        calls["org"] += 1
        return CVE(id=cve_id, description="x")

    def kev(_session):
        calls["kev"] += 1
        return {}

    def nvd(*_args, **_kwargs):
        calls["nvd"] += 1
        raise requests.ConnectionError()

    monkeypatch.setattr(data_mod, "fetch_cveorg_one", org)
    monkeypatch.setattr(data_mod, "fetch_kev", kev)
    monkeypatch.setattr(main_mod, "fetch_epss", lambda *_: {})
    data = WebData(CONFIG)
    monkeypatch.setattr(data.session, "get", nvd)
    for cve_id in ("CVE-2026-0001", "CVE-2026-0001", "CVE-2026-0002"):
        assert data.lookup_cve(cve_id)
    assert calls == {"org": 2, "kev": 1, "nvd": 2}


def test_missing_queue_dir_is_empty_when_repo_exists():
    from cvebot.web.action_queue import ActionQueue, QueueUnavailable

    class Session:
        def __init__(self, repo_status):
            self.repo_status = repo_status

        def request(self, _method, url, **_kwargs):
            return APIResponse(404)

        def get(self, url, **_kwargs):
            # GitHub répond 404 à la même adresse suivie d'une barre oblique
            return APIResponse(self.repo_status if url == "https://api.github.com/repos/owner/actions" else 404, {})

    assert ActionQueue("owner/actions", "token", session=Session(200)).list_ids() == []
    with pytest.raises(QueueUnavailable):
        ActionQueue("owner/actions", "token", session=Session(404)).list_ids()


@pytest.mark.parametrize("code, ok", [
    ("48201957", True), ("12345678", False), ("87654321", False), ("11112222", False), ("4820195", False), ("abcd1234", False),
])
def test_hash_password_accepts_a_non_trivial_8_digit_code(monkeypatch, capsys, code, ok):
    monkeypatch.setattr("cvebot.web.app.getpass.getpass", lambda _prompt: code)
    if ok:
        hash_password()
        assert capsys.readouterr().out.startswith(HASH_METHOD.split(":")[0])
    else:
        with pytest.raises(SystemExit):
            hash_password()


def test_login_closes_after_30_failures_from_many_addresses(monkeypatch):
    client = configured_app(monkeypatch).test_client()
    codes = [client.post("/api/login", base_url="https://localhost", json={"password": "wrong"},
                         headers=csrf(**{"X-Vercel-Forwarded-For": f"203.0.113.{i}"})).status_code for i in range(31)]
    assert codes == [401] * 30 + [429]


# ---------- « Je n'ai pas ce produit » et « J'ai mis à jour » ----------
def test_absent_software_leaves_todo_and_is_listed(monkeypatch):
    state = example_state()
    state["seen"]["CVE-2026-12345"]["label"] = "Zabbix Agent"
    assert configured_app(monkeypatch, local=True, state=state).test_client().get("/api/state").json["todo"] == ["CVE-2026-12345"]
    state["absent"] = {"zabbix  AGENT": iso(now_utc())}
    payload = configured_app(monkeypatch, local=True, state=state).test_client().get("/api/state").json
    assert payload["todo"] == []
    assert payload["absent"][0]["label"] == "zabbix AGENT"
    assert [c["id"] for c in payload["cves"]] == ["CVE-2026-12345"]  # reste visible dans Explorer


def test_todo_drops_products_no_longer_watched(monkeypatch):
    state = example_state()
    state["removed_watch"] = ["Zabbix"]
    assert configured_app(monkeypatch, local=True, state=state).test_client().get("/api/state").json["todo"] == []


@pytest.mark.parametrize("target, ok", [
    ("pluginsGLPI genericobject", True), ("A" * 200, True), ("A" * 201, False), ("x", False), ("a<b>", False),
    ("Zabbix", False), ("zabbix", False), ("Microsoft", False), ("Fortinet", False), ("Produit non identifié", False),
])
def test_absent_refuses_watched_products_and_whole_vendors(monkeypatch, target, ok):
    client = configured_app(monkeypatch, local=True).test_client()
    r = client.post("/api/actions", headers=csrf("http://localhost"), json={"type": "absent", "targets": [target], "value": None})
    assert r.status_code == (202 if ok else 400)


@pytest.mark.parametrize("declared, label, same", [
    ("macOS", "macOS", True), ("Grafana OSS", "Grafana", True), ("MySQL Server", "MySQL", True),
    ("Service Provider Console", "Veeam Service Provider Console", True),
    ("symfony/redis-messenger", "Redis", False), ("vncterm", "Proxmox", False), ("PostgreSQL Anonymizer", "PostgreSQL", False),
    ("iOS and iPadOS", "macOS", False), ("Console", "Veeam Service Provider Console", False), ("", "macOS", False),
])
def test_same_software(declared, label, same):
    from cvebot.naming import same_software
    assert same_software(declared, label) is same


def test_check_versions_never_says_safe_for_another_software(monkeypatch, caplog):
    import cvebot.web.data as data_mod
    sheets = {
        "CVE-2026-10001": CVE(id="CVE-2026-10001", description="", declared=[{"product": "Redis", "defaultStatus": "unaffected", "versions": [{"status": "affected", "version": "0", "lessThan": "8.0"}]}]),
        "CVE-2026-10002": CVE(id="CVE-2026-10002", description="", declared=[{"product": "symfony/cache", "defaultStatus": "unaffected", "versions": [{"status": "affected", "version": "0", "lessThan": "6.4"}]}]),
        "CVE-2026-10003": CVE(id="CVE-2026-10003", description="", declared=[{"product": "Redis", "defaultStatus": "unaffected", "versions": [{"status": "affected", "version": "0", "lessThan": "9.5"}]}]),
        "CVE-2026-10004": CVE(id="CVE-2026-10004", description="", declared=[{"product": "Redis", "defaultStatus": "unknown", "versions": [{"status": "affected", "version": "0", "lessThan": "8.0"}, {"status": "affected", "version": "toutes les anciennes"}]}]),
    }
    monkeypatch.setattr(data_mod, "fetch_cveorg_one", lambda s, cid: sheets.get(cid))
    client = configured_app(monkeypatch, local=True, data=WebData(CONFIG)).test_client()
    ids = [*sheets, "CVE-2026-10005"]
    with caplog.at_level("DEBUG"):
        r = client.post("/api/check-versions", headers=csrf("http://localhost"), json={"cves": ids, "version": "9.1.77", "product": "Redis"})
    assert [x["status"] for x in r.json["results"]] == ["safe", "unknown", "affected", "unknown", "unknown"]
    assert "9.1.77" not in caplog.text
    for bad in ({"cves": [], "version": "1.2", "product": "Redis"}, {"cves": ["CVE-2026-10001"] * 41, "version": "1.2", "product": "Redis"},
                {"cves": ["x"], "version": "1.2", "product": "Redis"}, {"cves": ids, "version": "abc", "product": "Redis"},
                {"cves": ids, "version": "1.2", "product": " "}, {"cves": ids, "version": "1.2"}):
        assert client.post("/api/check-versions", headers=csrf("http://localhost"), json=bad).status_code == 400
