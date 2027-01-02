#!/usr/bin/env bash
# Essaie deploy/podman/deployer.sh sur une machine jetable avec systemd.
# Usage (root) : scripts/test_deployer.sh REPERTOIRE_DU_PAQUET VERSION
# Crée le compte « fwaudit » : refuse de tourner s'il existe déjà.
set -euo pipefail
dir=$(cd "$1" && pwd) version=$2
if id fwaudit > /dev/null 2>&1; then echo "le compte fwaudit existe déjà" >&2; exit 1; fi
work=$(mktemp -d) password=$(openssl rand -hex 16)
log=$work/log
# Aucun compte nouveau n'a accès au réseau pendant l'essai : tout doit venir du paquet.
first=$(awk -F: '$3 >= 1000 && $3 < 60000 && $3 >= max { max = $3 + 1 } END { print max ? max : 1000 }' /etc/passwd)
offline() { iptables "$1" OUTPUT -m owner --uid-owner "$first" ! -o lo -j REJECT; }
offline -I
trap 'rm -rf "$work"; offline -D' EXIT
user() {
  cd /
  sudo -u fwaudit env HOME=/home/fwaudit XDG_RUNTIME_DIR="/run/user/$(id -u fwaudit)" "$@"
}
health() { curl --silent --show-error --fail --insecure --noproxy '*' "https://$1:8443/api/v1/health" && echo; }
admin() {
  printf '%s\n%s\n' "$password" "$password" \
    | user podman exec -i fwaudit-web fwaudit create-admin --username "$1" --display-name "$1"
}
refuse() { if "$@"; then echo "aurait dû échouer : $*" >&2; exit 1; fi; }

# Le script essayé est celui du paquet.
tar -xf "$dir/fwaudit-$version.tar" -C "$work" "fwaudit-$version/podman/deployer.sh"
deploy() { bash "$work/fwaudit-$version/podman/deployer.sh" "$work/fwaudit-$version.tar" "$@"; }
openssl ecparam -name secp384r1 -genkey -noout -out "$work/editeur.key"
openssl pkey -in "$work/editeur.key" -pubout -out "$work/editeur.pub"
cp "$dir/fwaudit-$version.tar" "$work/"
openssl dgst -sha256 -sign "$work/editeur.key" -out "$work/fwaudit-$version.tar.sig" "$work/fwaudit-$version.tar"
echo "=== refus : sans clé, signature incorrecte ; rien n'est modifié"
refuse deploy
deploy --cle-publique "$work/editeur.pub" --verifier
cp "$work/fwaudit-$version.tar.sig" "$work/bonne.sig"
openssl dgst -sha256 -sign "$work/editeur.key" -out "$work/fwaudit-$version.tar.sig" "$work/editeur.pub"
refuse deploy --cle-publique "$work/editeur.pub"
refuse deploy --cle-publique "$work/editeur.pub" --verifier --nom "$(printf 'a%.0s' $(seq 65))"
mv "$work/bonne.sig" "$work/fwaudit-$version.tar.sig"
refuse id fwaudit
echo "=== port déjà pris : échec signalé, puis la même commande relancée aboutit"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
  -subj /CN=occupant.example.com -keyout "$work/tls.key" -out "$work/tls.crt"
openssl s_server -quiet -accept 127.0.0.1:8443 -key "$work/tls.key" -cert "$work/tls.crt" < /dev/zero > /dev/null 2>&1 &
occupant=$!
refuse deploy --cle-publique "$work/editeur.pub" --nom fwaudit.example.com
test "$(id -u fwaudit)" = "$first"  # celui dont le réseau est coupé
kill "$occupant"
echo "=== première installation, avec administrateur"
printf '%s\n%s\n' "$password" "$password" \
  | deploy --cle-publique "$work/editeur.pub" --nom fwaudit.example.com --admin avant | tee "$log"
health 127.0.0.1
# Les deux rappels subsistent après une première tentative interrompue.
grep -F "cat /home/fwaudit/fwaudit/secrets/master.key" "$log"
grep -F "cat /home/fwaudit/fwaudit/secrets/tls.csr" "$log"
secret=$(user podman unshare cat /home/fwaudit/fwaudit/secrets/master.key)
test -n "$secret"
refuse grep -qF "$secret" "$log"
key_hash=$(sha256sum <<< "$secret")
echo "=== par-dessus : certificat, ouverture au réseau ; données et clé conservées"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
  -subj /CN=autre.example.com -keyout "$work/tls.key" -out "$work/tls.crt"
refuse deploy --cle-publique "$work/editeur.pub" --certificat "$work/tls.crt"
deploy --cle-publique "$work/editeur.pub" --certificat "$work/tls.crt" --cle-tls "$work/tls.key" --ecoute 0.0.0.0
health "$(hostname -I | awk '{ print $1 }')"
openssl s_client -connect 127.0.0.1:8443 < /dev/null 2> /dev/null | openssl x509 -noout -subject | grep autre.example.com
refuse admin second  # « avant » existe toujours
test "$(user podman unshare cat /home/fwaudit/fwaudit/secrets/master.key | sha256sum)" = "$key_hash"
user podman unshare ls /home/fwaudit/fwaudit/sauvegardes | grep 'fwbackup$'
echo "=== refus d'une version plus ancienne que celle installée"
user sed -i "s/:$version\$/:99.0.0/" /home/fwaudit/.config/containers/systemd/fwaudit-web.container
refuse deploy --cle-publique "$work/editeur.pub"
loginctl disable-linger fwaudit
loginctl terminate-user fwaudit || true
for _ in $(seq 20); do pgrep -u "$first" > /dev/null || break; sleep 1; done
userdel --remove fwaudit
echo "Déploiement automatique essayé avec succès."
