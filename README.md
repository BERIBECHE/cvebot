# cvebot — veille CVE sur Telegram

Bot qui surveille les nouvelles vulnérabilités (NVD, CISA KEV, EPSS, CERT-FR) et t'alerte sur Telegram
quand elles touchent les OS, équipements et logiciels de la supervision, de la sécurité et de l'admin
système / réseau. Il tourne gratuitement sur **GitHub Actions** (toutes les 10 min).

## Ce que fait le bot

| Niveau | Règle | Envoi |
|---|---|---|
| 🔴 CRITIQUE | CVE entrée dans le catalogue **CISA KEV** (exploitée activement), ou watchlist + CVSS ≥ 9 + EPSS ≥ 10 % | immédiat, sonore |
| 🟠 HAUTE | watchlist + CVSS ≥ 7, ou EPSS ≥ 50 % | immédiat, silencieux (groupé si > 5 pour un même produit, ex. Patch Tuesday) |
| 🟡 MOYENNE | watchlist + CVSS 4–6.9, ou CVE pas encore scorée | digest du matin |
| ⬆️ ESCALADE | une CVE déjà signalée entre dans KEV ou voit son EPSS grimper | immédiat |
| 🇫🇷 CERT-FR | chaque nouvelle **alerte** CERT-FR ; les **avis** qui touchent ta watchlist | immédiat / digest |

Chaque alerte indique le CVSS et ce qu'il veut dire (⚠️ = exploitable à distance sans authentification),
l'EPSS, le statut KEV (avec l'échéance et l'usage par des ransomwares), la CWE, avec des boutons vers NVD,
l'avis de l'éditeur, le correctif et l'exploit public s'il y en a un.

Le bot prévient une seule fois si une source tombe en panne, puis quand elle revient.

## Mise en place (~15 min)

1. **Créer le bot** : sur Telegram, écrire à [@BotFather](https://t.me/BotFather) → `/newbot` → noter le **token**.
   Puis, dans un terminal : `python3 scripts/setup_telegram.py` — vérifie le token, trouve ton chat_id,
   envoie un message de test et enregistre les secrets GitHub (étapes 2 et 5 automatisées).
2. **Récupérer ton chat_id** : envoyer un message à ton bot, puis ouvrir
   `https://api.telegram.org/bot<TOKEN>/getUpdates` et noter `message.chat.id`
   (pour un groupe : ajouter le bot au groupe, l'id commence par `-100`).
3. **Clé NVD** (gratuite, 10× plus de requêtes autorisées) :
   <https://nvd.nist.gov/developers/request-an-api-key>
4. **Créer un dépôt GitHub privé** et y pousser ce dossier :
   ```bash
   git init && git add . && git commit -m "cvebot initial"
   git remote add origin git@github.com:<toi>/cvebot.git && git push -u origin main
   ```
5. Dans le dépôt : **Settings → Secrets and variables → Actions** → créer
   `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `NVD_API_KEY`.
6. **Actions → CVE watch → Run workflow** pour un premier passage (mettre `48h` dans *since* pour avoir
   tout de suite des exemples). Les passages suivants sont automatiques.
7. (Facultatif) enregistrer le menu des commandes dans Telegram, en local :
   ```bash
   PYTHONPATH=src python -m cvebot.main set-commands
   ```

## Commandes Telegram

| Commande | Effet |
|---|---|
| `/watch <produit>` / `/unwatch <produit>` | ajouter / retirer un produit ou éditeur |
| `/list` | watchlist et seuils |
| `/cve CVE-2024-3400` | fiche complète d'une CVE |
| `/search <mot>` | CVE publiées ces 7 derniers jours |
| `/digest` | envoyer le digest maintenant |
| `/mute <produit\|CVE> [12h\|7d\|2w]` / `/unmute` | mettre en sourdine |
| `/threshold <cvss>` / `/threshold reset` | seuil d'alerte immédiate |
| `/status` | dernière exécution, compteurs, sources en erreur |

Sur GitHub Actions le bot n'est pas actif en permanence : les commandes sont lues au passage suivant,
**la réponse arrive donc sous ~10 minutes**. Pour des réponses instantanées, voir « Passer sur un serveur ».

Seul le chat configuré dans `TELEGRAM_CHAT_ID` peut piloter le bot.

## Personnaliser la watchlist

`config/watchlist.yml` contient ~45 familles de produits (OS, pare-feux, VPN, virtualisation,
supervision, services d'infrastructure, sauvegarde…). Pour chaque produit :

- `cpe` : motifs `vendeur:produit` (jokers `*`) comparés aux CPE de la NVD — la méthode la plus fiable ;
- `keywords` : recherchés dans la description, pour les CVE pas encore analysées par la NVD.

Les seuils sont en haut du fichier. Les ajouts faits avec `/watch` sont stockés dans `state/state.json`.

## Tester en local

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
# Ce qui aurait été envoyé sur les dernières 48 h, sans rien envoyer ni sauvegarder :
PYTHONPATH=src .venv/bin/python -m cvebot.main run --dry-run --since 48h
```

Pour un envoi réel depuis ton poste, copier `.env.example` en `.env` et le remplir (`.env` est ignoré par git).

## Passer sur un serveur (VPS, Docker)

Le même code tourne en continu :

```bash
PYTHONPATH=src python -m cvebot.main run --loop 300     # toutes les 5 min
```

avec un cron `0 6 * * 1-5` pour `python -m cvebot.main digest`. Désactiver alors les workflows GitHub.

## Architecture

```
src/cvebot/
  sources/nvd.py      NVD API 2.0 (CVE publiées/modifiées, CVSS, CPE, CWE, références)
  sources/kev.py      catalogue CISA KEV
  sources/epss.py     FIRST EPSS
  sources/certfr.py   flux RSS CERT-FR
  matcher.py          watchlist ↔ CPE / mots-clés
  scorer.py           niveau de priorité
  formatter.py        messages Telegram (HTML)
  telegram.py         API Bot (anti-flood, découpage)
  commands.py         commandes Telegram
  state.py            état persistant (commité par le workflow)
  main.py             orchestration (run / digest / set-commands)
```

## Feuille de route

- **v1.1** — avis éditeurs directs (Microsoft MSRC / Patch Tuesday, Fortinet PSIRT, Cisco, Palo Alto,
  Broadcom), plus rapides que la NVD ; détection de PoC publics (GitHub, Exploit-DB).
- **v1.2** — inventaire réel : import des versions depuis Zabbix / Centreon / GLPI / CSV pour ne
  signaler que ce qui est réellement installé (plages de versions CPE).
- **v1.3** — résumé en français et piste de mitigation générés par IA ; boutons
  « ✅ traité / 🕒 planifié / ❌ non concerné » et statistiques de délai de traitement.
- **v2** — serveur dédié avec webhook (réponses instantanées), SQLite, envoi vers Zabbix/Grafana,
  rapport hebdomadaire, plusieurs canaux par équipe.
