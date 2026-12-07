#!/usr/bin/env bash
# Persistance de l'état du bot sur la branche « state » (un seul commit, réécrit à chaque passage),
# pour ne pas remplir l'historique de main.
#   scripts/state.sh load   -> récupère state/state.json depuis la branche state (si elle existe)
#   scripts/state.sh save   -> publie state/state.json sur la branche state
set -euo pipefail
FILE=state/state.json
MARK=state/.loaded
REMOTE="https://x-access-token:${GITHUB_TOKEN}@github.com/${GITHUB_REPOSITORY}.git"

case "${1:-}" in
  load)
    rm -f "$MARK"
    # ls-remote : 0 = branche présente, 2 = absente, autre = erreur réseau -> on échoue sans rien sauvegarder
    set +e; git ls-remote --exit-code --heads origin state >/dev/null; rc=$?; set -e
    if [ $rc -eq 0 ]; then
      git fetch -q origin state
      git show FETCH_HEAD:state.json > "$FILE"
      echo "État chargé depuis la branche state"
    elif [ $rc -eq 2 ]; then
      echo "Pas encore de branche state : état initial de main"
    else
      echo "Impossible de lire la branche state (code $rc)" >&2; exit 1
    fi
    touch "$MARK"
    ;;
  save)
    # Jamais de sauvegarde si l'état n'a pas été chargé : on écraserait le bon état par l'ancien
    [ -f "$MARK" ] || { echo "État non chargé : sauvegarde ignorée"; exit 0; }
    [ -f "$FILE" ] || { echo "Aucun état à sauvegarder"; exit 0; }
    tmp=$(mktemp -d)
    cp "$FILE" "$tmp/state.json"
    cd "$tmp"
    git init -q -b state
    git add state.json
    git -c user.name=cvebot -c user.email=cvebot@users.noreply.github.com commit -qm "État du bot"
    git push -qf "$REMOTE" state:state
    echo "État sauvegardé sur la branche state"
    ;;
  *) echo "usage: $0 load|save" >&2; exit 2 ;;
esac
