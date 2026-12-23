"""Client minimal de l'API Telegram Bot."""
from __future__ import annotations

import html
import json
import logging
import re
import time
from typing import Dict, List, Optional

import requests

from .formatter import Keyboard, split_message

log = logging.getLogger(__name__)


class TelegramClient:
    def __init__(self, token: str, chat_id: str, dry_run: bool = False, session: Optional[requests.Session] = None):
        self.base = f"https://api.telegram.org/bot{token}"
        self.chat_id = str(chat_id)
        self.dry_run = dry_run
        self.session = session or requests.Session()
        self.sent = 0

    def _call(self, method: str, payload: Dict, files: Optional[Dict] = None) -> Dict:
        for attempt in range(5):
            try:
                body = {"data": payload, "files": files} if files else {"json": payload}
                r = self.session.post(f"{self.base}/{method}", timeout=40, **body)
            except (requests.ConnectionError, requests.Timeout) as exc:
                # Microcoupure réseau (« Connection reset by peer ») : on réessaie après une courte pause
                if attempt == 4:
                    raise RuntimeError(f"Telegram {method}: réseau indisponible ({type(exc).__name__})") from None
                log.warning("Telegram %s : %s, nouvel essai", method, type(exc).__name__)
                time.sleep(2 * (attempt + 1))
                continue
            if r.status_code == 429:
                wait = r.json().get("parameters", {}).get("retry_after", 5)
                log.warning("Telegram 429, attente %ss", wait)
                time.sleep(wait + 1)
                continue
            if r.status_code >= 500:
                time.sleep(3 * (attempt + 1))
                continue
            data = r.json()
            if not data.get("ok"):
                # Ne jamais logguer l'URL (elle contient le token)
                raise RuntimeError(f"Telegram {method}: {data.get('description')}")
            return data
        raise RuntimeError(f"Telegram {method}: échecs répétés")

    def send(self, text: str, keyboard: Keyboard = None, silent: bool = False, chat_id: Optional[str] = None,
             reply_to: Optional[int] = None) -> Optional[int]:
        """Envoie un message ; renvoie son identifiant (pour le compléter ensuite avec edit_text)."""
        chunks = split_message(text)
        message_id = None
        for i, chunk in enumerate(chunks):
            payload: Dict = {
                "chat_id": chat_id or self.chat_id,
                "text": chunk,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
                "disable_notification": silent,
            }
            if reply_to and i == 0:
                payload["reply_parameters"] = {"message_id": reply_to, "allow_sending_without_reply": True}
            if keyboard and i == len(chunks) - 1:
                payload["reply_markup"] = {"inline_keyboard": keyboard}
            if self.dry_run:
                print("─" * 60)
                print(("[silencieux] " if silent else "[sonore] ") + chunk)
                if keyboard and i == len(chunks) - 1:
                    print("  boutons:", json.dumps([[b["text"] for b in row] for row in keyboard], ensure_ascii=False))
            else:
                try:
                    sent = self._call("sendMessage", payload)
                except RuntimeError as exc:
                    if "parse entities" not in str(exc) and "unsupported" not in str(exc).lower():
                        raise
                    # Secours : HTML refusé par Telegram -> même message en texte brut, plutôt que rien
                    log.warning("HTML refusé par Telegram, envoi en texte brut : %s", exc)
                    payload["text"] = html.unescape(re.sub(r"<[^>]+>", "", chunk))
                    payload.pop("parse_mode", None)
                    sent = self._call("sendMessage", payload)
                message_id = (sent.get("result") or {}).get("message_id")
                time.sleep(1.1)  # limite ~1 msg/s par chat
            self.sent += 1
        return message_id

    def edit_text(self, message_id: int, text: str, keyboard: Keyboard = None) -> None:
        """Complète un message déjà envoyé (sans nouvelle notification)."""
        if self.dry_run:
            print("─" * 60 + f"\n[message {message_id} complété] {text}")
            return
        try:
            self._call("editMessageText", {
                "chat_id": self.chat_id, "message_id": message_id, "text": text, "parse_mode": "HTML",
                "disable_web_page_preview": True, "reply_markup": {"inline_keyboard": keyboard or []},
            })
        except RuntimeError as exc:
            if "not modified" not in str(exc):
                raise

    def send_photo(self, png: bytes, caption: str, silent: bool = True) -> None:
        if self.dry_run:
            print("─" * 60 + f"\n[image de {len(png) // 1024} Ko] {caption}")
            return
        self._call("sendPhoto", {"chat_id": self.chat_id, "caption": caption, "parse_mode": "HTML",
                                 "disable_notification": "true" if silent else "false"},
                   files={"photo": ("bilan.png", png, "image/png")})
        self.sent += 1

    def get_updates(self, offset: int) -> List[Dict]:
        if self.dry_run:
            return []
        data = self._call("getUpdates", {"offset": offset, "timeout": 0, "allowed_updates": ["message", "callback_query"]})
        return data.get("result", [])

    def answer_callback(self, callback_id: str, text: str = "") -> None:
        """Petit message éphémère après un tap ; peut échouer si le tap date de plus de quelques minutes."""
        if self.dry_run:
            return
        try:
            self._call("answerCallbackQuery", {"callback_query_id": callback_id, "text": text})
        except RuntimeError as exc:
            log.info("Réponse au bouton ignorée (%s)", exc)

    def edit_keyboard(self, chat_id: str, message_id: int, keyboard: Keyboard) -> None:
        if self.dry_run:
            return
        try:
            self._call("editMessageReplyMarkup", {
                "chat_id": chat_id, "message_id": message_id, "reply_markup": {"inline_keyboard": keyboard or []},
            })
        except RuntimeError as exc:
            if "not modified" not in str(exc):
                raise

    def set_commands(self, commands: List[Dict[str, str]]) -> None:
        if not self.dry_run:
            self._call("setMyCommands", {"commands": commands})
