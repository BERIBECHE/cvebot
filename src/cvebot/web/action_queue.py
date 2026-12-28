"""Accès strict à la file d'actions du dépôt GitHub privé."""
from __future__ import annotations

import base64
import json
import re
import time
import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import quote

import requests

ACTION_ID_RE = re.compile(r"^\d{13}-[0-9a-f]{8}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class QueueUnavailable(Exception):
    """La file n'est pas accessible."""


class QueueConflict(Exception):
    """Écriture concurrente impossible après plusieurs tentatives."""


class ActionQueue:
    def __init__(self, repo: str, token: str, session: Optional[requests.Session] = None, ttl: float = 2.0):
        self.repo = repo if REPO_RE.fullmatch(repo or "") else ""
        self.token = token or ""
        self.session = session or requests.Session()
        self.ttl = ttl
        self._ids: Optional[List[str]] = None
        self._until = 0.0
        self._shas: Dict[str, str] = {}
        self._bodies: Dict[str, Optional[Dict[str, Any]]] = {}
        self._pending_view = None
        self._pending_until = 0.0

    @property
    def configured(self) -> bool:
        return bool(self.repo and self.token)

    def _url(self, path: str) -> str:
        return "https://api.github.com/repos/{}/{}".format(quote(self.repo, safe="/"), path).rstrip("/")

    def _headers(self, raw: bool = False) -> Dict[str, str]:
        return {
            "Authorization": "Bearer " + self.token,
            "Accept": "application/vnd.github.raw+json" if raw else "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def list_ids(self, refresh: bool = False) -> List[str]:
        if not self.configured:
            raise QueueUnavailable()
        if self._ids is not None and not refresh and time.monotonic() < self._until:
            return list(self._ids)
        url = self._url("contents/queue?ref=main")
        response = self._request("GET", url, headers=self._headers())
        if response.status_code == 404:
            repo = self.session.get(self._url(""), headers=self._headers(), timeout=12)
            if repo.status_code == 404:
                raise QueueUnavailable()
            repo.raise_for_status()
            files = []
        else:
            response.raise_for_status()
            try:
                files = response.json()
            except ValueError:
                raise QueueUnavailable()
        if not isinstance(files, list):
            raise QueueUnavailable()
        ids = []
        self._shas = {}
        for item in files:
            if not isinstance(item, dict) or item.get("type") != "file":
                continue
            name = item.get("name", "")
            if not isinstance(name, str) or not name.endswith(".json"):
                continue
            action_id = name[:-5]
            if ACTION_ID_RE.fullmatch(action_id):
                ids.append(action_id)
                if isinstance(item.get("sha"), str):
                    self._shas[action_id] = item["sha"]
        self._ids = sorted(set(ids))
        self._until = time.monotonic() + self.ttl
        return list(self._ids)

    def read(self, action_id: str) -> Optional[Dict[str, Any]]:
        if not self.configured or not ACTION_ID_RE.fullmatch(action_id or ""):
            return None
        response = self._request(
            "GET",
            self._url("contents/queue/{}.json?ref=main".format(action_id)),
            headers=self._headers(),
        )
        if response.status_code == 404:
            return None
        response.raise_for_status()
        obj = response.json()
        if not isinstance(obj, dict):
            return None
        self._shas[action_id] = str(obj.get("sha") or "")
        try:
            content = base64.b64decode(obj.get("content", ""), validate=False).decode("utf-8")
            data = json.loads(content)
        except (ValueError, UnicodeError, TypeError):
            return None
        return data if isinstance(data, dict) else None

    def read_cached(self, action_id: str) -> Optional[Dict[str, Any]]:
        """Un fichier déposé ne change jamais : une seule lecture par action."""
        if action_id not in self._bodies:
            if len(self._bodies) >= 500:
                self._bodies.clear()
            self._bodies[action_id] = self.read(action_id)
        return self._bodies[action_id]

    def create(self, action: Dict[str, Any]) -> Dict[str, Any]:
        if not self.configured:
            raise QueueUnavailable()
        for _ in range(4):
            created = dict(action)
            created["id"] = "{}-{}".format(int(time.time() * 1000), uuid.uuid4().hex[:8])
            raw = json.dumps(created, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            body = {
                "message": "Ajouter une action CVE",
                "content": base64.b64encode(raw).decode("ascii"),
                "branch": "main",
            }
            response = self._request(
                "PUT",
                self._url("contents/queue/{}.json".format(created["id"])),
                headers=self._headers(),
                json=body,
            )
            if response.status_code == 409:
                continue
            response.raise_for_status()
            self.invalidate()
            return created
        raise QueueConflict()

    def delete(self, action_id: str) -> bool:
        if not self.configured or not ACTION_ID_RE.fullmatch(action_id or ""):
            return False
        for _ in range(3):
            if action_id not in self._shas:
                ids = self.list_ids(refresh=True)
                if action_id not in ids:
                    return False
            sha = self._shas.get(action_id)
            if not sha:
                self.read(action_id)
                sha = self._shas.get(action_id)
            if not sha:
                return False
            response = self._request(
                "DELETE",
                self._url("contents/queue/{}.json".format(action_id)),
                headers=self._headers(),
                json={"message": "Annuler une action CVE", "sha": sha, "branch": "main"},
            )
            if response.status_code == 404:
                self.invalidate()
                return False
            if response.status_code == 409:
                self._shas.pop(action_id, None)
                continue
            response.raise_for_status()
            self.invalidate()
            return True
        raise QueueConflict()

    def invalidate(self) -> None:
        self._ids = None
        self._until = 0.0
        self._pending_view = None
        self._pending_until = 0.0

    def _request(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        for attempt in range(3):
            response = self.session.request(method, url, timeout=12, **kwargs)
            if response.status_code != 409 or attempt == 2:
                return response
        return response
