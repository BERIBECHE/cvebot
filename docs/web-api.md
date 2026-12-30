# Interface web : contrat d'API

Une application Flask (`cvebot.web`) sert l'interface (fichiers statiques) et une API JSON.
Le même code tourne en local (`python -m cvebot.web`) et sur Vercel (`app.py` à la racine).

Principes :

- l'interface **lit** l'état publié sur la branche `state` ; elle ne l'écrit **jamais** (le bot le réécrit à chaque passage) ;
- une action de l'utilisateur est un fichier déposé dans le dépôt **privé** `cvebot-actions`, appliqué par le bot au passage suivant ;
- la coquille HTML/CSS/JS est publique (aucune donnée dedans), **toute l'API** hors session/connexion exige une session.

## Conventions

- Dates : ISO 8601 UTC. `null` = inconnu. `epss` est entre 0 et 1.
- `level` : 3 critique, 2 haute, 1 moyenne.
- Erreur : statut HTTP + `{"error": {"code": "…", "message": "phrase en français"}}`.
  Codes : `unauthorized` 401, `forbidden` 403, `not_found` 404, `invalid` 400, `too_many` 429,
  `not_configured` 503, `upstream` 502.
- Toute requête POST / DELETE envoie `Content-Type: application/json` et `X-CVEBot: 1` (sinon 403).
- Les textes sont **bruts** (jamais de HTML) : l'interface les insère avec `textContent`.
- Les URL renvoyées sont en http(s) ; l'interface revérifie le schéma avant d'en faire un lien.

## Session

| Méthode | Réponse |
|---|---|
| `GET /api/session` | `{"authenticated": bool, "auth_required": bool}` |
| `POST /api/login` `{"password"}` | `{"authenticated": true}` + cookie, ou 401 / 429 |
| `POST /api/logout` | `{"authenticated": false}` |

`auth_required` vaut `false` en local (le bouton de déconnexion est alors masqué).

## `GET /api/state`

Tout ce qu'il faut aux écrans, en une fois ; recherche, tri et filtres se font dans le navigateur.
Accepte `If-None-Match` (réponse 304). L'interface le relit toutes les 60 s et au retour sur l'onglet.

```json
{
  "generated_at": "2026-12-28T21:20:00+00:00",
  "capabilities": {"actions": true},
  "health": {
    "last_run": "…", "last_nvd_check": "…", "last_cveorg_check": "…",
    "last_digest": "2026-12-28",
    "last_run_stats": {"nvd": 12, "cveorg": 5, "matched": 1, "alerts": 0},
    "errors": [{"source": "NVD", "since": "…"}],
    "kev_known": 1870, "translations": 1555
  },
  "cves": [{
    "id": "CVE-2026-97861", "level": 2, "cvss": 8.7, "epss": null, "kev": false, "remote": false,
    "products": ["Checkmk"], "label": "Checkmk", "impact": "exécution de code à distance",
    "fix": "Mettre à jour vers 2.5.0p23 ou plus récent",
    "desc": "texte court, en français si la traduction est en cache", "lang": "fr",
    "ts": "date de l'alerte", "handled_at": null, "muted_until": null
  }],
  "todo": ["CVE-…"],
  "history": [{"ts": "…", "id": "CVE-… ou lien d'avis", "level": 3}],
  "digest_queue": [{"type": "cve|vendor|certfr", "id": "…", "title": "…", "link": "… ou null", "level": 1, "cvss": 5.4, "products": []}],
  "watchlist": {
    "products": [{"name": "Zabbix", "category": "Supervision", "origin": "config|added", "muted_until": null, "count_30d": 4}],
    "removed": ["PRTG"],
    "thresholds": {"min_cvss_alert": 7.0, "min_cvss_digest": 4.0, "critical_cvss": 9.0, "critical_epss": 0.1, "high_epss": 0.5},
    "threshold_override": null
  },
  "mutes": [{"key": "microsoft", "until": "…"}],
  "absent": [{"label": "pluginsGLPI genericobject", "since": "…"}],
  "pending_actions": [{"id": "…", "type": "done", "targets": ["CVE-…"], "value": null, "created_at": "…"}]
}
```

- `remote` : exploitable à distance sans compte. `kev` : exploitée activement (CISA ou éditeur).
- `label`, `impact`, `fix` peuvent être des chaînes vides : afficher alors `products[0]`, et rien pour les autres.
- `todo` : CVE 🔴/🟠 signalées depuis 30 jours, ni traitées ni en sourdine, sur un produit suivi (ou Microsoft),
  déjà triées : exploitées, niveau, à distance sans compte, CVSS.
  Un logiciel de `absent` ou un produit retiré du suivi n'y figure plus.
- `absent` : logiciels que l'utilisateur n'a pas (« Je n'ai pas ce produit »), sans limite de durée. La comparaison
  porte sur le `label` exact, sans tenir compte de la casse. Le bot n'alerte plus dessus, même si la faille est exploitée.
- `pending_actions` : déposées mais pas encore appliquées. `cves` et `watchlist` montrent l'état **confirmé** par le bot ;
  c'est l'interface qui superpose les actions en attente.

## `GET /api/cve/<id>`

Fiche complète, relue sur cve.org (NVD en secours), même pour une CVE hors watchlist.

```json
{
  "id": "CVE-…", "title": "Checkmk — exécution de code à distance", "label": "Checkmk", "impact": "…",
  "level": 2, "products": ["Checkmk"], "tracked": true,
  "description": "…", "lang": "fr", "description_en": "…",
  "published": "…", "modified": "…",
  "cvss": 8.7, "cvss_version": "4.0", "cvss_vector": "CVSS:4.0/…", "cvss_source": "…",
  "epss": 0.02, "epss_percentile": 0.8, "cwes": ["CWE-862"],
  "access": "à distance · compte simple requis", "exploited": false, "exploit_public": false,
  "kev": {"date_added": "…", "due_date": "…", "ransomware": false},
  "priority": "cette semaine — …", "action": "…", "shield": "…", "check": "omd version",
  "versions": ["avant 2.5.0p23"], "fixed_versions": ["2.5.0p23"], "version_check": true,
  "links": [{"label": "Correctif", "url": "https://…"}],
  "handled_at": null, "muted_until": null
}
```

`kev` peut être `null`. `version_check` : l'éditeur publie des plages exploitables par `/api/check-version`.

## `POST /api/check-version`

Corps `{"cve": "CVE-…", "version": "2.4.0"}`. Réponse
`{"cve": "…", "version": "2.4.0", "status": "affected|safe|unknown", "message": "…", "action": "… ou vide"}`.
La version décrit le parc de l'utilisateur : jamais dans une URL, jamais enregistrée ni journalisée.

## `POST /api/check-versions`

La même vérification pour 1 à 40 CVE d'un logiciel : `{"cves": ["CVE-…"], "version": "2.4.0", "product": "macOS"}`.
Réponse `{"version": "2.4.0", "results": [{"cve": "CVE-…", "status": "affected|safe|unknown"}]}`.
Seules les plages du logiciel `product` (le `label` de la faille) sont comparées, à l'éditeur ou l'édition près : une alerte
« Redis » peut viser un module Symfony, numéroté autrement. Aucune plage à ce nom : `unknown`. `safe` = hors des plages déclarées touchées.
Fiche illisible ou plages incomplètes : `unknown`, jamais `safe`.
Versions acceptées : `2.4.1`, `14.1-73.64` (NetScaler), `2.5.0p21` (Checkmk), `12.1.11-h1` (PAN-OS). Lecture : `cvebot/versions.py`. Le classement qui suit est une action `done` ordinaire.

## Actions

`POST /api/actions` → 202 `{"action": {id, type, targets, value, created_at}}` (même forme que `pending_actions`).

| `type` | `targets` | `value` |
|---|---|---|
| `done`, `undo` | 1 à 100 ID CVE | `null` |
| `mute` | 1 à 100 ID CVE, produits suivis, ou `Microsoft`, `Fortinet`, `Cisco` | jours, 1 à 365 |
| `unmute` | comme `mute` | `null` |
| `watch`, `unwatch` | 1 nom de produit (2 à 60 caractères) | `null` |
| `absent`, `present` | 1 libellé de logiciel (2 à 200 caractères) ; `absent` refuse un produit suivi ou un éditeur entier | `null` |
| `threshold` | `[]` | 0 à 10, ou `null` pour revenir au réglage par défaut |

`DELETE /api/actions/<id>` annule une action pas encore appliquée : `{"deleted": true}`, ou 404 si le bot l'a déjà prise.

### File `cvebot-actions`

Un fichier `queue/<id>.json` par action, `id` = `<epoch ms sur 13 chiffres>-<8 hex>` (l'ordre des noms est l'ordre d'application).
Au début d'un passage, le bot liste `queue/` :

1. l'id est déjà dans `state["applied_actions"]` (état relu, donc bien publié) → il supprime le fichier ;
2. sinon il applique l'action et ajoute l'id à `applied_actions` (500 derniers) **sans** supprimer le fichier.

Un passage interrompu avant la publication de l'état rejoue donc l'action, et rien n'est perdu.
L'API considère en attente les fichiers dont l'id n'est pas dans `applied_actions`.

## Configuration

| Variable | Où | Rôle |
|---|---|---|
| `ACTIONS_REPO` | Vercel, GitHub Actions | `<compte>/cvebot-actions` |
| `ACTIONS_TOKEN` | Vercel, GitHub Actions (secret) | jeton fin, **limité à ce dépôt**, Contents : lecture et écriture |
| `STATE_REPO` | Vercel | `<compte>/cvebot` |
| `WEB_PASSWORD_HASH` | Vercel | sortie de `python -m cvebot.web hash-password` |
| `WEB_SESSION_SECRET` | Vercel | au moins 32 octets aléatoires |

Sans mot de passe ou secret de session, l'application hébergée répond 503 partout sur `/api/` : jamais d'accès ouvert par défaut.
