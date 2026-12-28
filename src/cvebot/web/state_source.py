"""Lecture en cache de l'état publié par le bot."""
from __future__ import annotations

import json
import os
import threading
import time
from typing import Any, Dict, Optional
from urllib.parse import quote

import requests


class StateUnavailable(Exception):
    """L'état n'a pu être lu et aucun cache utilisable n'existe."""


class StateSource:
    def __init__(
        self,
        repo: str = "",
        state_file: Optional[str] = None,
        token: Optional[str] = None,
        session: Optional[requests.Session] = None,
        ttl: float = 20.0,
    ):
        self.repo = repo
        self.state_file = state_file
        self.token = token or ""
        self.session = session or requests.Session()
        self.ttl = ttl
        self._data: Optional[Dict[str, Any]] = None
        self._etag: Optional[str] = None
        self._until = 0.0
        self._lock = threading.RLock()

    def get(self) -> Dict[str, Any]:
        with self._lock:
            now = time.monotonic()
            if self._data is not None and now < self._until:
                return json.loads(json.dumps(self._data))
            try:
                data = self._read()
                self._data = data
                self._until = now + self.ttl
                return json.loads(json.dumps(data))
            except Exception:
                if self._data is not None:
                    self._until = now + self.ttl
                    return json.loads(json.dumps(self._data))
                raise StateUnavailable()

    def _read(self) -> Dict[str, Any]:
        if self.state_file:
            with open(self.state_file, encoding="utf-8") as f:
                return self._parse(f.read())
        if not self.repo:
            raise StateUnavailable()

        headers = {"Accept": "application/vnd.github.raw+json"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        if self._etag:
            headers["If-None-Match"] = self._etag
        url = "https://api.github.com/repos/{}/contents/state.json?ref=state".format(
            quote(self.repo, safe="/")
        )
        try:
            response = self.session.get(url, headers=headers, timeout=15)
            if response.status_code == 304 and self._data is not None:
                return self._data
            response.raise_for_status()
            self._etag = response.headers.get("ETag")
            return self._parse(response.content.decode("utf-8"))
        except (requests.RequestException, UnicodeError, ValueError):
            fallback = "https://raw.githubusercontent.com/{}/state/state.json".format(
                quote(self.repo, safe="/")
            )
            response = self.session.get(fallback, timeout=15)
            response.raise_for_status()
            return self._parse(response.content.decode("utf-8"))

    @staticmethod
    def _parse(raw: str) -> Dict[str, Any]:
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("État invalide")
        return data
