#!/usr/bin/env bash
# Crée le dépôt GitHub PRIVÉ et applique les protections.
# Prérequis : GitHub CLI (gh) authentifié — `gh auth login`.
# Usage : ./scripts/bootstrap_github.sh <proprietaire> <nom-depot>
set -euo pipefail

OWNER="${1:?proprietaire requis}"
REPO="${2:-fwaudit}"

# 1. Remplacer le propriétaire dans CODEOWNERS.
sed -i.bak "s/@OWNER/@${OWNER}/g" .github/CODEOWNERS && rm -f .github/CODEOWNERS.bak

# 2. Premier commit (sur main, avant activation du hook no-commit-to-branch).
git init -b main
git add .
git commit -m "chore: initialisation du dépôt (structure, garde-fous, CI, prompt maître)"

# 3. Création du dépôt PRIVÉ et push.
gh repo create "${OWNER}/${REPO}" --private --source=. --remote=origin --push \
  --description "Audit, durcissement et conversion de configurations firewall — hors ligne"

# 4. Fonctions de sécurité GitHub.
gh api -X PATCH "repos/${OWNER}/${REPO}" \
  -F security_and_analysis[secret_scanning][status]=enabled \
  -F security_and_analysis[secret_scanning_push_protection][status]=enabled || \
  echo "Secret scanning : à activer manuellement si non disponible sur votre offre."
gh api -X PUT "repos/${OWNER}/${REPO}/vulnerability-alerts" || true
gh api -X PATCH "repos/${OWNER}/${REPO}" -F delete_branch_on_merge=true -F allow_merge_commit=false

# 5. Protection de la branche main : PR + CI verte + relecture.
gh api -X PUT "repos/${OWNER}/${REPO}/branches/main/protection" --input - <<'JSON'
{
  "required_status_checks": { "strict": true, "contexts": ["quality", "dependencies", "codeql"] },
  "enforce_admins": true,
  "required_pull_request_reviews": { "required_approving_review_count": 1, "require_code_owner_reviews": true },
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false,
  "required_linear_history": true
}
JSON

# 6. Labels.
for l in "bug:d73a4a" "enhancement:a2eeef" "audit-rule:5319e7" "security:b60205" \
         "vendor/paloalto:fa7f1e" "vendor/fortinet:c5221f" "vendor/checkpoint:e6007e" \
         "vendor/cisco:049fd9" "vendor/juniper:84b135" "nir:0e8a16" "phase-0:ededed"; do
  gh label create "${l%%:*}" --color "${l##*:}" --force -R "${OWNER}/${REPO}"
done

echo "Dépôt ${OWNER}/${REPO} prêt. Lancer ensuite : uv sync --all-groups && uv run pre-commit install"
