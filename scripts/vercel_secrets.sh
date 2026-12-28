#!/usr/bin/env bash
# Enregistre dans Vercel le code de connexion (haché) et le jeton de la file d'actions, sans rien afficher.
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH=src

save() {  # la valeur est prête avant l'appel : Vercel n'attend pas une saisie en cours
  if printf %s "$2" | npx --yes vercel@latest env add "$1" production --sensitive --force >/tmp/vercel_env.$$ 2>&1; then
    echo "✅ $1 enregistré"
  else
    echo "❌ $1 non enregistré :"; tail -3 /tmp/vercel_env.$$
  fi
  rm -f /tmp/vercel_env.$$
}

hash=$(.venv/bin/python -W ignore -m cvebot.web hash-password)
save WEB_PASSWORD_HASH "$hash"

printf "Jeton GitHub github_pat_… (Entrée pour passer) : "
read -rs token; echo
if [ -z "$token" ]; then
  echo "Jeton ignoré : l'interface en ligne sera en lecture seule."
elif [[ "$token" != github_pat_* ]]; then
  echo "❌ Ce n'est pas un jeton github_pat_… : rien d'enregistré."
else
  save ACTIONS_TOKEN "$token"
fi
