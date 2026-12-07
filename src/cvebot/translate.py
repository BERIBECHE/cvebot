"""Traduction EN → FR via l'API DeepL (offre gratuite : 500 000 caractères / mois).

- Sans clé DEEPL_API_KEY : les textes restent en anglais, le bot fonctionne normalement.
- Cache dans l'état : un même texte n'est jamais traduit (ni facturé) deux fois.
- Garde-fou de quota : au-delà de 95 % du quota mensuel, on repasse en anglais.
"""
from __future__ import annotations

import hashlib
import logging
from typing import Dict, Iterable, List, Optional

import requests

log = logging.getLogger(__name__)

BATCH = 50
CACHE_MAX = 4000
QUOTA_GUARD = 0.95


def _key(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8")).hexdigest()[:16]


class Translator:
    def __init__(self, api_key: Optional[str], cache: Dict[str, str], session: Optional[requests.Session] = None):
        self.api_key = (api_key or "").strip()
        self.cache = cache
        self.session = session or requests.Session()
        free = self.api_key.endswith(":fx")
        self.base = "https://api-free.deepl.com/v2" if free else "https://api.deepl.com/v2"
        self.enabled = bool(self.api_key)
        self.chars_sent = 0

    def _headers(self) -> Dict[str, str]:
        return {"Authorization": f"DeepL-Auth-Key {self.api_key}"}

    def usage(self) -> Dict[str, int]:
        r = self.session.get(f"{self.base}/usage", headers=self._headers(), timeout=20)
        r.raise_for_status()
        return r.json()

    def check_quota(self) -> Optional[str]:
        """Désactive la traduction si le quota est presque épuisé ; renvoie un message le cas échéant."""
        if not self.enabled:
            return None
        u = self.usage()
        count, limit = u.get("character_count", 0), u.get("character_limit", 0)
        if limit and count >= QUOTA_GUARD * limit:
            self.enabled = False
            return f"quota DeepL presque épuisé ({count:,}/{limit:,} caractères) : textes en anglais jusqu'au mois prochain"
        return None

    def translate_many(self, texts: Iterable[str]) -> List[str]:
        texts = list(texts)
        if not self.enabled:
            return texts
        todo = sorted({t for t in texts if t and t.strip() and _key(t) not in self.cache})
        for i in range(0, len(todo), BATCH):
            chunk = todo[i : i + BATCH]
            r = self.session.post(
                f"{self.base}/translate",
                headers=self._headers(),
                json={"text": chunk, "source_lang": "EN", "target_lang": "FR", "preserve_formatting": True},
                timeout=60,
            )
            if r.status_code == 456:
                self.enabled = False
                raise RuntimeError("quota DeepL épuisé")
            r.raise_for_status()
            for src, tr in zip(chunk, r.json().get("translations", [])):
                self.cache[_key(src)] = tr.get("text", src)
            self.chars_sent += sum(len(t) for t in chunk)
        self._prune()
        return [self.cache.get(_key(t), t) if t else t for t in texts]

    def tr(self, text: str) -> str:
        return self.translate_many([text])[0] if text else text

    def _prune(self) -> None:
        extra = len(self.cache) - CACHE_MAX
        if extra > 0:
            for k in list(self.cache)[:extra]:
                del self.cache[k]
