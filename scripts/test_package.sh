#!/usr/bin/env bash
# Essaie le paquet comme un administrateur : exécute les commandes des guides, sur une machine jetable.
# Usage : scripts/test_package.sh REPERTOIRE_DU_PAQUET VERSION
# Installe dans /opt/fwaudit : refuse de tourner si ce répertoire ou un volume fwaudit existe déjà.
set -euo pipefail
dir=$(cd "$1" && pwd) version=$2
root=$(cd "$(dirname "$0")/.." && pwd)
if [ -e /opt/fwaudit ] || docker volume inspect fwaudit_data > /dev/null 2>&1; then
  echo "une installation de fwaudit existe déjà sur cette machine" >&2; exit 1
fi
# Les commandes arrivent par l'entrée standard, comme un texte collé dans un terminal : une commande
# qui la lirait avalerait la suite. Le fichier témoin prouve que le guide est allé jusqu'au bout.
run() {
  (cd "$dir" && { python3 "$root/scripts/guide_commands.py" "$1"; echo "touch '$dir/fini'"; } \
    | PAQUET=$dir bash -euxo pipefail)
  rm "$dir/fini"
}
guide() { echo "=== $1"; run "$root/docs/guides/$1.md"; }
fwaudit() { (cd /opt/fwaudit && docker compose exec -T web fwaudit "$@"); }
health() { curl --silent --show-error --fail --insecure --noproxy '*' https://127.0.0.1:8443/api/v1/health; }
admin() { printf '%s\n%s\n' "$password" "$password" | fwaudit create-admin --username "$1" --display-name "$1"; }
password=$(openssl rand -hex 16)

# Signature jetable : la vraie clé n'est jamais ici.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$dir/essai.key"
openssl pkey -in "$dir/essai.key" -pubout -out "$dir/fwaudit-signature.pub"
openssl dgst -sha256 -sign "$dir/essai.key" -out "$dir/fwaudit-$version.tar.sig" "$dir/fwaudit-$version.tar"
rm "$dir/essai.key"

guide installation
health
identifier=$(docker image inspect -f '{{.Id}}' "fwaudit:$version")
grep --fixed-strings "$identifier" /opt/fwaudit/fwaudit-"$version"/IMAGE.txt

echo "=== un processus par conteneur, journal du worker"
for service in web worker; do
  id=$(cd /opt/fwaudit && docker compose ps -q "$service")
  test "$(docker inspect -f '{{.State.Running}} {{.RestartCount}}' "$id")" = "true 0"
  test "$(docker top "$id" -o pid | wc -l)" = 2
done

echo "=== sauvegarde et restauration : un compte créé après la sauvegarde disparaît"
admin avant
if admin second 2> /dev/null; then echo "un second premier administrateur est accepté" >&2; exit 1; fi
guide sauvegarde
health
if admin second 2> /dev/null; then echo "le compte sauvegardé a disparu" >&2; exit 1; fi

echo "=== mise à jour : données, clé et réglages conservés"
# Base ramenée au schéma précédent : la mise à jour doit la migrer.
schema() {
  (cd /opt/fwaudit && docker compose run --rm --no-deps -T --entrypoint python worker -c \
    "from fwaudit.db import migrate as m; $1")
}
(cd /opt/fwaudit && docker compose down)
schema "m.downgrade('sqlite:////data/fwaudit.db', '0004')"
before=$(sudo sha256sum /opt/fwaudit/secrets/*)
guide mise-a-jour
health
schema "assert m.is_current('sqlite:////data/fwaudit.db')"
test "$before" = "$(sudo sha256sum /opt/fwaudit/secrets/*)"
if admin second 2> /dev/null; then echo "les comptes ont disparu" >&2; exit 1; fi

echo "=== retour arrière et désinstallation"
sed -n '/^## Revenir/,$p' "$root/docs/guides/mise-a-jour.md" > "$dir/retour.md"
run "$dir/retour.md"
health
sed -n '/^## Désinstaller/,$p' "$root/docs/guides/installation.md" \
  | sed '/essai: arrêt/d' > "$dir/desinstaller.md"
run "$dir/desinstaller.md"
test ! -e /opt/fwaudit
if docker volume inspect fwaudit_data > /dev/null 2>&1; then echo "volume conservé" >&2; exit 1; fi
rm "$dir/retour.md" "$dir/desinstaller.md" "$dir/fwaudit-signature.pub" "$dir/fwaudit-$version.tar.sig"
echo "Paquet essayé avec succès."
