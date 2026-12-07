#!/usr/bin/env python3
"""Assistant de configuration Telegram pour cvebot.

  python3 scripts/setup_telegram.py

1. demande le token (saisie masquée) et le nettoie (espaces, préfixe « bot ») ;
2. vérifie le token auprès de Telegram et affiche le nom du bot ;
3. attend que tu écrives au bot, puis trouve ton chat_id ;
4. t'envoie un message de test ;
5. enregistre TELEGRAM_BOT_TOKEN et TELEGRAM_CHAT_ID dans les secrets GitHub (via gh)
   et, si tu veux, dans .env pour les tests locaux.

Le token n'est jamais affiché ni passé en argument de commande.
Uniquement la bibliothèque standard : fonctionne avec le python3 de macOS.
"""
from __future__ import annotations

import getpass
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TOKEN_RE = re.compile(r"^\d{5,}:[A-Za-z0-9_-]{30,}$")
WAIT_SECONDS = 180
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def clean_token(raw: str) -> str:
    t = re.sub(r"\s+", "", raw)
    if t.lower().startswith("bot") and ":" in t:
        t = t[3:]
    return t.strip("\"'<>")


def api(token: str, method: str, params: dict | None = None) -> dict:
    url = f"https://api.telegram.org/bot{token}/{method}"
    data = urllib.parse.urlencode(params or {}).encode() if params else None
    try:
        with urllib.request.urlopen(url, data=data, timeout=30) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        try:
            return json.load(e)
        except ValueError:
            return {"ok": False, "description": f"HTTP {e.code}"}
    except urllib.error.URLError as e:
        return {"ok": False, "description": f"réseau : {e.reason}"}


def ask_yes(question: str, default: bool = True) -> bool:
    ans = input(f"{question} [{'O/n' if default else 'o/N'}] ").strip().lower()
    return default if not ans else ans in ("o", "oui", "y", "yes")


def find_chats(token: str) -> dict:
    res = api(token, "getUpdates", {"timeout": 0})
    if not res.get("ok"):
        desc = res.get("description", "")
        if "webhook" in desc.lower():
            api(token, "deleteWebhook")
            return {}
        raise SystemExit(f"❌ getUpdates : {desc}")
    chats = {}
    for u in res.get("result", []):
        msg = u.get("message") or u.get("channel_post") or {}
        chat = msg.get("chat") or {}
        if "id" in chat:
            name = chat.get("title") or " ".join(
                x for x in (chat.get("first_name"), chat.get("last_name")) if x
            ) or chat.get("username", "")
            chats[str(chat["id"])] = f"{name} ({chat.get('type')})"
    return chats


def set_secret(repo: str, name: str, value: str) -> bool:
    # La valeur passe par l'entrée standard, jamais en argument (invisible dans ps / l'historique)
    r = subprocess.run(["gh", "secret", "set", name, "-R", repo], input=value, text=True, capture_output=True)
    if r.returncode != 0:
        print(f"   ❌ {name} : {r.stderr.strip()}")
        return False
    print(f"   ✅ {name} enregistré sur {repo}")
    return True


def detect_repo() -> str:
    try:
        r = subprocess.run(
            ["gh", "repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner"],
            cwd=ROOT, text=True, capture_output=True, timeout=30,
        )
        return r.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def main() -> None:
    print("🤖 Configuration Telegram de cvebot\n")
    print("Colle le token donné par @BotFather (la saisie est masquée, c'est normal) puis Entrée.")
    token = ""
    for _ in range(3):
        token = clean_token(getpass.getpass("Token : "))
        if not token:
            print("   Rien n'a été collé. Réessaie (Cmd+V puis Entrée).")
            continue
        if not TOKEN_RE.match(token):
            print(f"   Format inattendu ({len(token)} caractères) : un token ressemble à 123456789:AAH… (≈46 car.).")
        me = api(token, "getMe")
        if me.get("ok"):
            break
        print(f"   ❌ Telegram refuse ce token : {me.get('description')}. Recopie-le depuis @BotFather → /mybots → API Token.")
        token = ""
    if not token:
        raise SystemExit("Abandon : aucun token valide.")

    username = me["result"]["username"]
    print(f"\n✅ Token valide — ton bot est @{username}")
    print(f"   👉 Ouvre https://t.me/{username} , appuie sur « Démarrer » et envoie « salut ».")

    chats = find_chats(token)
    if not chats:
        print(f"\n⏳ J'attends ton message (jusqu'à {WAIT_SECONDS // 60} min, Ctrl+C pour arrêter)…")
        deadline = time.time() + WAIT_SECONDS
        while not chats and time.time() < deadline:
            time.sleep(3)
            chats = find_chats(token)
    if not chats:
        raise SystemExit(f"❌ Aucun message reçu par @{username}. Vérifie que tu écris bien à ce bot-là.")

    items = list(chats.items())
    if len(items) == 1:
        chat_id = items[0][0]
    else:
        print("\nPlusieurs conversations trouvées :")
        for i, (cid, label) in enumerate(items, 1):
            print(f"   {i}. {cid} — {label}")
        choice = input("Numéro à utiliser [1] : ").strip() or "1"
        chat_id = items[int(choice) - 1][0]
    print(f"\n✅ chat_id : {chat_id} ({chats[chat_id]})")

    test = api(token, "sendMessage", {
        "chat_id": chat_id,
        "text": "✅ cvebot est connecté. Les alertes CVE arriveront ici. Tape /help pour les commandes.",
    })
    if test.get("ok"):
        print("✅ Message de test envoyé : regarde Telegram.")
    else:
        print(f"⚠️ Envoi du message de test impossible : {test.get('description')}")

    repo = detect_repo()
    if repo and ask_yes(f"\nEnregistrer le token et le chat_id dans les secrets GitHub de {repo} ?"):
        set_secret(repo, "TELEGRAM_BOT_TOKEN", token)
        set_secret(repo, "TELEGRAM_CHAT_ID", chat_id)
    elif not repo:
        print("\n(gh introuvable ou pas de dépôt GitHub : secrets non enregistrés)")

    env_path = os.path.join(ROOT, ".env")
    if ask_yes("Écrire aussi .env pour les tests locaux (ignoré par git) ?", default=False):
        lines = []
        if os.path.exists(env_path):
            with open(env_path, encoding="utf-8") as f:
                lines = [l for l in f.read().splitlines() if not l.startswith(("TELEGRAM_BOT_TOKEN=", "TELEGRAM_CHAT_ID="))]
        lines += [f"TELEGRAM_BOT_TOKEN={token}", f"TELEGRAM_CHAT_ID={chat_id}"]
        fd = os.open(env_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        print("   ✅ .env écrit (droits 600)")

    print("\n🎉 Terminé. Lance le premier passage :")
    print(f'   gh workflow run "CVE watch" -R {repo or "<compte>/cvebot"} -f since=48h')


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrompu.")
        sys.exit(1)
