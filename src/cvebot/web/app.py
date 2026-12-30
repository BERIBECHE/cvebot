"""Application Flask du tableau de bord."""
from __future__ import annotations

import getpass
import hashlib
import hmac
import logging
import os
import re
import subprocess
import threading
import time
from collections import defaultdict, deque
from datetime import timedelta
from typing import Any, Deque, Dict, Optional, Tuple
from urllib.parse import urlsplit

from flask import Flask, jsonify, request, send_from_directory, session
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

from ..state import iso, now_utc
from .action_queue import ACTION_ID_RE, ActionQueue, QueueConflict, QueueUnavailable, REPO_RE
from .data import WebData, plain_text
from .state_source import StateSource, StateUnavailable
from .validation import CVE_ID_RE, valid_created_at, validate_action

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))

# scrypt, ou PBKDF2 quand le Python local ne le fournit pas (LibreSSL de macOS)
HASH_METHOD = "scrypt" if hasattr(hashlib, "scrypt") else "pbkdf2:sha256:1000000"

ALLOWLIST = {
    ("GET", "/api/session"),
    ("POST", "/api/login"),
    ("POST", "/api/logout"),
}
VERSION_RE = re.compile(r"^[vV]?\d+(?:\.\d+){1,6}$")


def _load_dotenv(path: str) -> None:
    if not os.path.isfile(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                if value.strip():
                    os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


def _remote_repo() -> str:
    try:
        result = subprocess.run(
            ["git", "remote", "get-url", "origin"],
            cwd=ROOT, capture_output=True, text=True, timeout=2, check=False,
        )
        remote = result.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""
    match = re.search(r"github\.com[:/]([^/:\s]+/[^/:\s]+?)(?:\.git)?$", remote)
    return match.group(1) if match else ""


def _token(local: bool) -> str:
    token = os.environ.get("ACTIONS_TOKEN", "").strip()
    if token or not local:
        return token
    try:
        result = subprocess.run(
            ["gh", "auth", "token"], capture_output=True, text=True, timeout=3, check=False,
        )
        return result.stdout.strip() if result.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _json_error(code: str, message: str, status: int):
    return jsonify({"error": {"code": code, "message": message}}), status


def _auth_configured(password_hash: str, secret: str) -> bool:
    return bool(password_hash.startswith(("scrypt:", "pbkdf2:sha256:")) and len(secret.encode("utf-8")) >= 32)


def _is_authenticated(password_hash: str) -> bool:
    fingerprint = session.get("password_fingerprint")
    expected = hashlib.sha256(password_hash.encode("utf-8")).hexdigest()
    return isinstance(fingerprint, str) and hmac.compare_digest(fingerprint, expected)


def _csrf_valid() -> bool:
    if request.headers.get("X-CVEBot") != "1":
        return False
    if request.mimetype != "application/json":
        return False
    fetch_site = request.headers.get("Sec-Fetch-Site")
    if fetch_site and fetch_site.lower() != "same-origin":
        return False
    origin = request.headers.get("Origin", "")
    try:
        parsed = urlsplit(origin)
        return parsed.scheme in ("http", "https") and parsed.netloc.lower() == request.host.lower()
    except ValueError:
        return False


def _local_host_valid() -> bool:
    try:
        hostname = urlsplit("//" + request.host).hostname
    except ValueError:
        return False
    return hostname in ("localhost", "127.0.0.1")


def _pending(queue: ActionQueue, state: Dict[str, Any], watchlist) -> Tuple[bool, list]:
    if not queue.configured:
        return False, []
    applied = tuple(sorted(x for x in (state.get("applied_actions") or []) if isinstance(x, str)))
    cached = getattr(queue, "_pending_view", None)
    if cached is not None and time.monotonic() < getattr(queue, "_pending_until", 0) and cached[0] == applied:
        return cached[1], list(cached[2])
    try:
        ids = queue.list_ids()
        applied_set = set(applied)
        out = []
        for action_id in ids:
            if action_id in applied_set:
                continue
            raw = queue.read_cached(action_id)
            if (
                not isinstance(raw, dict)
                or set(raw) != {"id", "type", "targets", "value", "created_at"}
                or raw.get("id") != action_id
            ):
                continue
            action, _ = validate_action(raw, watchlist)
            if not action:
                continue
            created_at = raw.get("created_at")
            if not valid_created_at(created_at):
                continue
            out.append({
                "id": action_id, "type": action["type"],
                "targets": [plain_text(x) for x in action["targets"]],
                "value": action["value"], "created_at": plain_text(created_at),
            })
        queue._pending_view = (applied, True, list(out))
        queue._pending_until = time.monotonic() + 2.0
        return True, out
    except Exception:
        return False, []


def create_app(
    local: bool = False,
    state_source: Optional[StateSource] = None,
    queue: Optional[ActionQueue] = None,
    data: Optional[WebData] = None,
    config_path: Optional[str] = None,
) -> Flask:
    _load_dotenv(os.path.join(ROOT, ".env"))
    remote = _remote_repo()
    state_repo = os.environ.get("STATE_REPO", "").strip() or remote
    owner = state_repo.split("/", 1)[0] if REPO_RE.fullmatch(state_repo or "") else ""
    actions_repo = os.environ.get("ACTIONS_REPO", "").strip() or (owner + "/cvebot-actions" if owner else "")
    token = _token(local)
    password_hash = os.environ.get("WEB_PASSWORD_HASH", "").strip()
    secret = os.environ.get("WEB_SESSION_SECRET", "")
    static_dir = os.path.join(os.path.dirname(__file__), "static")
    app = Flask(__name__, static_folder=None)
    app.config.update(
        MAX_CONTENT_LENGTH=16 * 1024,
        SESSION_COOKIE_NAME="__Host-cvebot",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_PATH="/",
        PERMANENT_SESSION_LIFETIME=timedelta(days=30),
        SECRET_KEY=secret if len(secret.encode("utf-8")) >= 32 else os.urandom(32),
    )
    source = state_source or StateSource(
        repo=state_repo if REPO_RE.fullmatch(state_repo or "") else "",
        state_file=os.environ.get("STATE_FILE") or None,
        token=token,
    )
    action_queue = queue or ActionQueue(actions_repo, token)
    web_data = data or WebData(config_path or os.path.join(ROOT, "config", "watchlist.yml"))
    app.extensions["cvebot_state_source"] = source
    app.extensions["cvebot_action_queue"] = action_queue
    app.extensions["cvebot_data"] = web_data
    # Limitation assumée : cette protection en mémoire est propre à une instance Vercel.
    login_attempts: Dict[str, Deque[float]] = defaultdict(deque)
    login_lock = threading.RLock()

    @app.before_request
    def protect_request():
        if local and not _local_host_valid():
            return _json_error("forbidden", "Hôte local invalide.", 403)
        if not request.path.startswith("/api/"):
            return None
        is_public_auth_route = (request.method, request.path) in ALLOWLIST
        configured = local or _auth_configured(password_hash, secret)
        if not configured and not is_public_auth_route:
            return _json_error("not_configured", "Authentification non configurée.", 503)
        if not is_public_auth_route and not local and not _is_authenticated(password_hash):
            return _json_error("unauthorized", "Connexion requise.", 401)
        if request.method in ("POST", "DELETE") and not _csrf_valid():
            return _json_error("forbidden", "Requête non autorisée.", 403)
        return None

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; "
            "form-action 'self'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["X-Robots-Tag"] = "noindex"
        if not local:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = (
                "private, no-cache, must-revalidate" if request.path == "/api/state" else "no-store"
            )
        return response

    @app.errorhandler(413)
    def too_large(_error):
        return _json_error("invalid", "Requête trop volumineuse.", 400)

    @app.errorhandler(Exception)
    def unexpected(_error):
        if isinstance(_error, HTTPException):
            if request.path.startswith("/api/"):
                return _json_error("not_found", "Ressource introuvable.", _error.code or 404)
            return _error
        if request.path.startswith("/api/"):
            return _json_error("upstream", "Service temporairement indisponible.", 502)
        return "Erreur interne.", 500

    @app.get("/")
    def index():
        return static_file("index.html")

    @app.get("/<path:filename>")
    def static_file(filename: str):
        if filename.startswith("api/"):
            return _json_error("not_found", "Ressource introuvable.", 404)
        response = send_from_directory(static_dir, filename, etag=False, conditional=False)
        response.direct_passthrough = False
        # ETag sur le contenu : les dates des fichiers ne sont pas fiables une fois déployés
        del response.headers["Last-Modified"]
        response.set_etag(hashlib.sha256(response.get_data()).hexdigest()[:32])
        response.headers["Cache-Control"] = "no-cache"
        return response.make_conditional(request)

    @app.get("/api/session")
    def api_session():
        authenticated = local or (_auth_configured(password_hash, secret) and _is_authenticated(password_hash))
        return jsonify({"authenticated": bool(authenticated), "auth_required": not local})

    @app.post("/api/login")
    def api_login():
        if not _auth_configured(password_hash, secret):
            return _json_error("not_configured", "Authentification non configurée.", 503)
        # Vercel écrase cet en-tête : le client ne peut pas le forger. remote_addr y serait celle du proxy,
        # et cinq erreurs d'un inconnu bloqueraient tout le monde.
        ip = request.headers.get("X-Vercel-Forwarded-For") or request.remote_addr or "unknown"
        now = time.monotonic()
        with login_lock:
            if len(login_attempts) > 1000:
                login_attempts.clear()
            # Un code à 8 chiffres se devine : au-delà de 30 échecs, toutes adresses confondues, on ferme 15 min
            recent = sum(now - t <= 900 for q in login_attempts.values() for t in q)
            attempts = login_attempts[ip]
            while attempts and now - attempts[0] > 900:
                attempts.popleft()
            if len(attempts) >= 5 or recent >= 30:
                return _json_error("too_many", "Trop de tentatives. Réessaie plus tard.", 429)
        body = request.get_json(silent=True)
        password = body.get("password") if isinstance(body, dict) else None
        if not isinstance(password, str) or len(password) > 1024:
            valid = False
        else:
            try:
                valid = check_password_hash(password_hash, password)
            except (ValueError, TypeError):
                valid = False
        if not valid:
            with login_lock:
                login_attempts[ip].append(now)
            return _json_error("unauthorized", "Mot de passe incorrect.", 401)
        with login_lock:
            login_attempts.pop(ip, None)
        session.clear()
        session.permanent = True
        session["password_fingerprint"] = hashlib.sha256(password_hash.encode("utf-8")).hexdigest()
        return jsonify({"authenticated": True})

    @app.post("/api/logout")
    def api_logout():
        session.clear()
        return jsonify({"authenticated": False})

    @app.get("/api/state")
    def api_state():
        if not source.repo and not source.state_file:
            return _json_error("not_configured", "Dépôt d'état non configuré.", 503)
        try:
            state = source.get()
        except StateUnavailable:
            return _json_error("upstream", "État temporairement indisponible.", 502)
        watchlist = web_data.watchlist(state)
        actions_available, pending = _pending(action_queue, state, watchlist)
        payload = web_data.state_view(state, pending, actions_available)
        response = jsonify(payload)
        response.set_etag(hashlib.sha256(response.get_data()).hexdigest())
        if request.if_none_match.contains_weak(response.get_etag()[0]):
            response.status_code = 304
            response.set_data(b"")
        return response

    @app.get("/api/cve/<cve_id>")
    def api_cve(cve_id: str):
        if not CVE_ID_RE.fullmatch(cve_id):
            return _json_error("invalid", "Identifiant CVE invalide.", 400)
        try:
            state = source.get()
        except StateUnavailable:
            return _json_error("upstream", "État temporairement indisponible.", 502)
        result = web_data.cve(state, cve_id.upper())
        if result is None:
            return _json_error("not_found", "CVE introuvable.", 404)
        return jsonify(result)

    @app.post("/api/check-version")
    def api_check_version():
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or set(body) != {"cve", "version"}:
            return _json_error("invalid", "Données invalides.", 400)
        cve_id, version = body.get("cve"), body.get("version")
        if not isinstance(cve_id, str) or not CVE_ID_RE.fullmatch(cve_id):
            return _json_error("invalid", "Identifiant CVE invalide.", 400)
        if not isinstance(version, str) or len(version) > 60 or not VERSION_RE.fullmatch(version):
            return _json_error("invalid", "Version invalide.", 400)
        try:
            state = source.get()
        except StateUnavailable:
            return _json_error("upstream", "État temporairement indisponible.", 502)
        cve = web_data.lookup_cve(cve_id.upper())
        if cve is None:
            return _json_error("not_found", "CVE introuvable.", 404)
        from ..answers import version_status
        status_value = version_status(cve, version)
        status = "affected" if status_value is True else "safe" if status_value is False else "unknown"
        insight = web_data.cve_view(state, cve)
        message = {
            "affected": "Cette version est dans une plage déclarée touchée.",
            "safe": "Cette version est hors des plages déclarées touchées.",
            "unknown": "Les plages publiées ne permettent pas de conclure.",
        }[status]
        return jsonify({
            "cve": cve.id, "version": version, "status": status, "message": message,
            "action": insight["action"],
        })

    @app.post("/api/check-versions")
    def api_check_versions():
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or set(body) != {"cves", "version", "product"}:
            return _json_error("invalid", "Données invalides.", 400)
        cves, version, product = body["cves"], body["version"], body["product"]
        if (
            not isinstance(cves, list) or not 1 <= len(cves) <= 40
            or any(not isinstance(c, str) or not CVE_ID_RE.fullmatch(c) for c in cves)
        ):
            return _json_error("invalid", "Liste de CVE invalide.", 400)
        if not isinstance(version, str) or len(version) > 60 or not VERSION_RE.fullmatch(version):
            return _json_error("invalid", "Version invalide.", 400)
        if not isinstance(product, str) or not 1 <= len(product.strip()) <= 200:
            return _json_error("invalid", "Produit invalide.", 400)
        ids = list(dict.fromkeys(c.upper() for c in cves))
        return jsonify({"version": version, "results": web_data.check_versions(ids, version, product)})

    @app.post("/api/actions")
    def api_create_action():
        if not action_queue.configured:
            return _json_error("not_configured", "File d'actions non configurée.", 503)
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or set(body) != {"type", "targets", "value"}:
            return _json_error("invalid", "Données invalides.", 400)
        try:
            action_queue.list_ids()
        except Exception:
            return _json_error("not_configured", "File d'actions indisponible.", 503)
        state = source.get()
        action, message = validate_action(body, web_data.watchlist(state))
        if action is None:
            return _json_error("invalid", message, 400)
        action["created_at"] = iso(now_utc())
        try:
            created = action_queue.create(action)
        except (QueueUnavailable, QueueConflict):
            return _json_error("upstream", "Impossible d'enregistrer l'action.", 502)
        except Exception:
            return _json_error("upstream", "Impossible d'enregistrer l'action.", 502)
        created["targets"] = [plain_text(x) for x in created.get("targets", [])]
        return jsonify({"action": created}), 202

    @app.delete("/api/actions/<action_id>")
    def api_delete_action(action_id: str):
        if not ACTION_ID_RE.fullmatch(action_id):
            return _json_error("invalid", "Identifiant d'action invalide.", 400)
        if not action_queue.configured:
            return _json_error("not_configured", "File d'actions non configurée.", 503)
        try:
            state = source.get()
            if action_id in set(state.get("applied_actions") or []):
                return _json_error("not_found", "Action introuvable ou déjà appliquée.", 404)
            deleted = action_queue.delete(action_id)
        except QueueUnavailable:
            return _json_error("not_configured", "File d'actions indisponible.", 503)
        except Exception:
            return _json_error("upstream", "Impossible d'annuler l'action.", 502)
        if not deleted:
            return _json_error("not_found", "Action introuvable ou déjà appliquée.", 404)
        return jsonify({"deleted": True})

    return app


def hash_password() -> None:
    first = getpass.getpass("Code à 8 chiffres (ou mot de passe de 16 caractères) : ")
    second = getpass.getpass("Confirmer : ")
    if first != second:
        raise SystemExit("Les mots de passe ne correspondent pas.")
    if re.fullmatch(r"[0-9]{8,15}", first):
        if len(set(first)) < 4 or first in "01234567890123456789" or first in "98765432109876543210":
            raise SystemExit("Code trop facile à deviner : évite les suites et les répétitions.")
    elif len(first) < 16:
        raise SystemExit("Il faut un code d'au moins 8 chiffres, ou un mot de passe d'au moins 16 caractères.")
    print(generate_password_hash(first, method=HASH_METHOD))
