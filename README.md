# cvebot — veille CVE sur Telegram

Bot qui surveille les nouvelles vulnérabilités (NVD, CISA KEV, EPSS, CERT-FR, avis Microsoft, Fortinet
et Cisco) et t'alerte sur Telegram, en français,
quand elles touchent les OS, équipements et logiciels de la supervision, de la sécurité et de l'admin
système / réseau. Il tourne gratuitement sur **GitHub Actions** (dépôt public, toutes les 2 min).
**Source principale : cve.org** — une CVE y apparaît ~4 min après sa publication par l'éditeur, souvent
plusieurs heures avant la NVD, qui sert de complément (CPE précis, scores NVD, EPSS).

## Ce que fait le bot

| Niveau | Règle | Envoi |
|---|---|---|
| 🔴 CRITIQUE | CVE de ta watchlist (ou Microsoft) entrée dans le catalogue **CISA KEV** (exploitée activement) — hors watchlist : digest —, ou watchlist + CVSS ≥ 9 + EPSS ≥ 10 % | immédiat, sonore |
| 🟠 HAUTE | watchlist + CVSS ≥ 7, ou EPSS ≥ 50 %, **et** urgente : exploitable à distance sans compte, CVSS ≥ 9 ou EPSS ≥ 10 % | immédiat, silencieux ; à partir de 3 dans un même passage, **un seul message récapitulatif** |
| 🟡 MOYENNE | watchlist + CVSS 4–6.9, CVE pas encore scorée, ou HAUTE non urgente (accès local, compte requis, ou produit suivi seulement cité : l’éditeur déclare un autre logiciel) | digest du matin |
| ⬆️ ESCALADE | une CVE déjà signalée entre dans KEV ou voit son EPSS grimper | immédiat |
| 📮 cve.org | **source principale** : les CVE dès leur publication par l'éditeur, **avant la NVD** (souvent plusieurs heures) ; les fiches modifiées sont relues (score ajouté par l'éditeur ou la CISA → réévaluation) ; lecture au commit exact (pas de cache GitHub) et reprise après le dernier lot lu : aucun lot sauté ; une CVE publiée il y a plus de 48 h et repérée seulement après coup (CPE ajouté par la NVD) va au digest ; mêmes règles que les CVE NVD, sans doublon quand la NVD les reprend | comme ci-dessus |
| 🇫🇷 CERT-FR | chaque nouvelle **alerte** CERT-FR ; les **avis** qui touchent ta watchlist | immédiat / digest |
| 🪟 Microsoft | les CVE Microsoft ne sont **pas** envoyées une par une depuis la NVD (digest) ; seuls comptent le bulletin MSRC — relu toutes les 30 min le jour de sa sortie — et ses **zero-day** (« Exploited: Yes » selon Microsoft) ; **synthèse Patch Tuesday** (chiffres, critiques par composant, CVSS ≥ 8.8) ; les services cloud corrigés par Microsoft sont écartés | 🔴 immédiat / synthèse silencieuse |
| 🛡 Fortinet PSIRT | avis **exploité** (selon Fortinet ou la CISA) → 🔴, CVSS ≥ 7 → 🟠, sinon digest ; plus de 2 avis d'un coup → **un seul message** ; les CVE Fortinet de la NVD ne sont pas renvoyées en double | immédiat / digest |
| 🌉 Cisco PSIRT | avis **exploité** → 🔴, sévérité Critical ou High → 🟠, sinon digest ; mêmes regroupement et dédoublonnage | immédiat / digest |

Une faille qui demande une action de la victime (ouvrir un fichier, se connecter à un serveur piégé) n'est
pas « urgente » ; une faille de service en ligne corrigé par l'éditeur (Exchange Online, Azure…) est écartée,
sauf exploitation active.

Pour limiter les faux positifs, une CVE déjà analysée par la NVD n'est reconnue que par ses CPE ; une CVE
pas encore analysée l'est si le produit est le **sujet** de la description (« A vulnerability in Veeam… »),
pas une simple mention (« … in its PostgreSQL backend »). Réglages : `group_after` et
`immediate_only_if_exposed` dans `config/watchlist.yml`.

Les avis éditeurs arrivent souvent avant la NVD ; une CVE déjà signalée par l'éditeur n'est pas renvoyée
par la NVD (sauf escalade, par exemple une entrée dans CISA KEV).

Chaque alerte se lit en 5 secondes :

```
🔴 Microsoft Exchange Server — script intersite (XSS)
Risque ▰▰▰▰▰ 9.3/10 · 🌐 à distance · sans compte · si l'utilisateur clique
Exploitée ? 🚨 Oui, exploitée activement (CISA)
À faire : Appliquer en priorité le correctif ou les mesures de l'éditeur (échéance CISA : …)
▸ Détails (dépliable) : description, CVE, CWE, vecteur CVSS, EPSS
#microsoft #exploitee #critique
```

avec des boutons vers le correctif, l'avis de l'éditeur, l'exploit public, la fiche NVD et le catalogue
CISA. Les hashtags permettent de retrouver toutes les alertes d'un produit d'un clic.

**Heures calmes** : de 20 h à 7 h et le week-end (heure de Paris), les alertes 🟠 ne sonnent pas et
n'arrivent pas : elles sont gardées pour le digest, dans une section « 🌙 Arrivées la nuit / le week-end ».
Les 🔴 (exploitées activement, critiques) arrivent toujours tout de suite. Réglage : `quiet:` dans
`config/watchlist.yml`.

Le **digest du matin** (7 jours sur 7, premier passage après 7 h, heure de Paris ; réglable dans `digest:` de la watchlist) donne les compteurs, l'état du bot, le **Top 3 à traiter** et
replie le reste par produit.

Le bot prévient une seule fois si une source tombe en panne, puis quand elle revient, et signale
s'il n'a pas tourné depuis plus d'une heure.

### En français

Tout le texte du bot est en français. Les descriptions des CVE et des avis (publiées en anglais) sont
traduites avec **DeepL** si le secret `DEEPL_API_KEY` est défini :

1. créer un compte **DeepL API Free** (gratuit, 500 000 caractères / mois) : <https://www.deepl.com/pro-api> ;
2. copier la clé (elle finit par `:fx`) dans le Terminal :
   `gh secret set DEEPL_API_KEY -R <compte>/cvebot`

Les traductions sont mises en cache (un texte n'est jamais traduit deux fois) et le bot repasse en anglais
de lui-même, en te prévenant, si le quota mensuel atteint 95 %. Sans clé, tout fonctionne, en anglais.

### Aide à la décision

Chaque alerte donne une **priorité** motivée, une protection **en attendant** le correctif quand il y en a une utile,
et comment **vérifier sa version** (bloc replié). Ce sont des règles écrites dans `src/cvebot/knowledge.py`,
par produit et par type de faille : gratuites, sans service externe.

### Messages libres

Écris au bot sans commande, ou réponds à une alerte :

- `Web Help Desk 2026.2` : cette version est-elle touchée par les failles récentes ? (plages déclarées sur cve.org)
- `2026.2` en réponse à une alerte : même question pour cette CVE ;
- `Zabbix` : les alertes récentes du produit ; `CVE-2026-28333` : la fiche ; `quoi traiter ?` : les priorités.

Les versions que tu écris ne sont ni enregistrées ni journalisées (l'état du bot est sur une branche publique).

### Bilan de la semaine

Chaque lundi avec le digest, et à la demande avec `/bilan` : une image avec les failles par jour et par produit.

## Mise en place (~15 min)

1. **Créer le bot** : sur Telegram, écrire à [@BotFather](https://t.me/BotFather) → `/newbot` → noter le **token**.
   Puis, dans un terminal : `python3 scripts/setup_telegram.py` — vérifie le token, trouve ton chat_id,
   envoie un message de test et enregistre les secrets GitHub (étapes 2 et 5 automatisées).
2. **Récupérer ton chat_id** : envoyer un message à ton bot, puis ouvrir
   `https://api.telegram.org/bot<TOKEN>/getUpdates` et noter `message.chat.id`
   (pour un groupe : ajouter le bot au groupe, l'id commence par `-100`).
3. **Clé NVD** (gratuite, 10× plus de requêtes autorisées) :
   <https://nvd.nist.gov/developers/request-an-api-key>
4. **Créer un dépôt GitHub** (public : minutes Actions illimitées ; aucun secret n'est dans le code) et y pousser ce dossier :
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

## Fiabilité (recommandé)

Les crons GitHub sont « au mieux » : ils peuvent prendre 20 à 60 min de retard. Deux réglages gratuits :

1. **Déclencheur externe** — sur <https://cron-job.org>, créer une tâche toutes les 2 min (un passage dure ~35 s) :
   - URL : `https://api.github.com/repos/<compte>/cvebot/dispatches`, méthode **POST** ;
   - en-têtes : `Authorization: Bearer <PAT>`, `Accept: application/vnd.github+json` ;
   - corps : `{"event_type":"cve-watch"}`.

   Le PAT est un *fine-grained token* limité à ce dépôt, permission **Contents : Read and write**.
   Deux passages simultanés sont impossibles (groupe de concurrence), donc cron GitHub et déclencheur
   externe cohabitent sans risque.
2. **Supervision du bot** — sur <https://healthchecks.io>, créer un check (période 10 min, grâce 30 min),
   puis : `gh secret set HEALTHCHECK_URL -R <compte>/cvebot` avec l'URL de ping. Le bot pingue à chaque
   passage (`/fail` en cas d'erreur) : healthchecks.io te prévient s'il se tait.

L'état (CVE déjà vues, réglages, cache de traduction) vit sur la branche **`state`**, réécrite à chaque
passage en un seul commit : l'historique de `main` reste propre. Si cette branche ne peut pas être lue,
le passage ne sauvegarde rien plutôt que d'écraser l'état.

## Commandes Telegram

Sous chaque alerte, des boutons de suivi :

- **✅ Traité** — la CVE sort du « Top 3 à traiter » du digest, qui compte aussi les CVE traitées ;
- **🔕 Sourdine 7 j** — plus de ré-alerte (escalade) pour cette CVE pendant 7 jours ;
- **🗑 Ne plus suivre <produit>** — retire le produit de la watchlist, comme `/unwatch` (aussi sous les
  messages récapitulatifs et les avis Fortinet / Cisco). Il devient « … n'est plus suivi · annuler » ;
  `/watch <produit>` le remet aussi.

Les messages reçus avant l'arrivée de ce bouton (Telegram ne laisse pas un bot relire ses anciens
messages) : le bouton 🗑 s'ajoute dès qu'on touche ✅ Traité ou 🔕 Sourdine, et **répondre `/unwatch`**
à n'importe quelle alerte retire le ou les produits dont elle parle.

Le bouton devient « ✅ Traité · annuler » ou « 🔕 En sourdine jusqu'au … · annuler ». Comme le bot tourne
sur GitHub Actions, le tap est pris en compte au passage suivant (quelques minutes).

| Commande | Effet |
|---|---|
| `/watch <produit>` / `/unwatch <produit>` | ajouter / retirer un produit ou éditeur |
| `/list` | watchlist et seuils |
| `/cve CVE-2024-3400` | fiche complète d'une CVE |
| `/search <mot>` | CVE publiées ces 7 derniers jours |
| `/last [CVE]` | renvoyer la dernière alerte (ou une CVE précise), traduite |
| `/digest` | envoyer le digest maintenant |
| `/mute <produit\|éditeur\|CVE> [12h\|7d\|2w]` / `/unmute` | mettre en sourdine (éditeurs : `microsoft`, `fortinet`, `cisco`) |
| `/threshold <cvss>` / `/threshold reset` | seuil d'alerte immédiate |
| `/bilan` | bilan des 7 derniers jours, en image |
| `/status` | dernière exécution, compteurs, sources en erreur |

Sur GitHub Actions le bot n'est pas actif en permanence : les commandes sont lues au passage suivant,
**la réponse arrive donc sous 2 à 3 minutes** (avec le déclencheur externe). Pour des réponses instantanées, voir « Passer sur un serveur ».

Seul le chat configuré dans `TELEGRAM_CHAT_ID` peut piloter le bot.

## Interface web

En plus de Telegram, un tableau de bord lit l'état publié par le bot. Contrat d'API : `docs/web-api.md`.

```bash
.venv/bin/pip install -r requirements.txt
PYTHONPATH=src .venv/bin/python -m cvebot.web     # puis http://127.0.0.1:8787
```

En local, il n'est accessible que depuis ta machine, sans mot de passe, et utilise la connexion de `gh`.

**Boutons (Traité, Sourdine, watchlist…)** : chaque action est un fichier déposé dans un dépôt **privé**
`cvebot-actions`, que le bot applique au passage suivant. Sans ce dépôt, l'interface reste en lecture seule.

1. Créer le dépôt : `gh repo create cvebot-actions --private --add-readme`
2. Créer un *fine-grained token* limité à **ce seul dépôt**, permission **Contents : Read and write**.
3. Le donner au bot : `gh secret set ACTIONS_TOKEN -R <compte>/cvebot`

**Mise en ligne sur Vercel** : dans les réglages du projet, définir `STATE_REPO`, `ACTIONS_REPO`, `ACTIONS_TOKEN`,
`WEB_PASSWORD_HASH` et `WEB_SESSION_SECRET`
(`openssl rand -hex 32` ; `scripts/vercel_secrets.sh` enregistre le code et le jeton), activer **Deployment Protection → Vercel Authentication → All Deployments**, puis
déployer avec `npx vercel --prod`. Sans mot de passe configuré, l'API refuse tout accès. Ne pas relier Vercel au
dépôt Git : la branche `state`, réécrite à chaque passage, pourrait déclencher un déploiement à chaque fois.
Un changement de `config/watchlist.yml` demande un nouveau déploiement.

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

le digest du matin part tout seul (réglage `digest:` de la watchlist). Désactiver alors les workflows GitHub.

## Architecture

```
src/cvebot/
  sources/nvd.py      NVD API 2.0 (CVE publiées/modifiées, CVSS, CPE, CWE, références)
  sources/kev.py      catalogue CISA KEV
  sources/epss.py     FIRST EPSS
  sources/certfr.py   flux RSS CERT-FR
  sources/vendors.py  avis Microsoft (API CVRF MSRC), Fortinet et Cisco (RSS PSIRT)
  translate.py        traduction DeepL (cache, garde-fou de quota)
  matcher.py          watchlist ↔ CPE / mots-clés
  scorer.py           niveau de priorité
  formatter.py        messages Telegram (HTML)
  telegram.py         API Bot (anti-flood, découpage)
  commands.py         commandes Telegram
  state.py            état persistant (branche git `state`, voir scripts/state.sh)
  insights.py         lecture « humaine » : produit, impact, accès, correctif à appliquer
  main.py             orchestration (run / digest / set-commands)
```

## Feuille de route

- **v1.1** — ✅ Microsoft, Fortinet, Cisco, ✅ traduction française. Reste : Palo Alto, Broadcom/VMware,
  Ivanti ; détection de PoC publics (GitHub, Exploit-DB).
- **v1.2** — inventaire réel : import des versions depuis Zabbix / Centreon / GLPI / CSV pour ne
  signaler que ce qui est réellement installé (plages de versions CPE).
- **v1.3** — résumé en français et piste de mitigation générés par IA ; boutons
  « ✅ traité / 🕒 planifié / ❌ non concerné » et statistiques de délai de traitement.
- **v2** — serveur dédié avec webhook (réponses instantanées), SQLite, envoi vers Zabbix/Grafana,
  rapport hebdomadaire, plusieurs canaux par équipe.
