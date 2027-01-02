#!/usr/bin/env bash
# Installe ou met à jour fwaudit avec Podman sans privilège, sans internet.
# Mêmes étapes que le guide podman.md. Relancer le script est sans danger : ce qui existe est
# conservé, et une sauvegarde précède toute modification d'une installation.
set -euo pipefail

usage() {
  cat <<'FIN'
Usage : sudo bash deployer.sh PAQUET.tar (--cle-publique FICHIER | --sans-signature) [options]

  --cle-publique FICHIER  clé de l'éditeur ; PAQUET.tar.sig doit se trouver à côté du paquet
  --sans-signature        essai seulement : ne vérifie pas l'origine du paquet
  --verifier              contrôle le serveur et le paquet, sans rien modifier
  --nom NOM               nom du serveur dans le certificat (par défaut : celui de la machine)
  --certificat FICHIER    certificat signé par votre autorité (PEM, chaîne comprise)
  --cle-tls FICHIER       sa clé privée, sans phrase de passe ; inutile si le certificat répond à
                          la demande tls.csr créée par ce script
  --ecoute ADRESSE        0.0.0.0 pour ouvrir au réseau (par défaut : 127.0.0.1)
  --port PORT             port d'écoute, 1024 ou plus (par défaut : 8443)
  --admin NOM             crée le premier administrateur ; le mot de passe est demandé, ou lu sur
                          l'entrée standard (deux lignes identiques)
FIN
}
say() { echo "== $*"; }
die() { echo "ERREUR : $*" >&2; exit 1; }

package='' public_key='' unsigned='' check_only='' server='' certificate='' tls_key=''
address='' port='' admin=''
while [ $# -gt 0 ]; do
  case $1 in
    --sans-signature) unsigned=1; shift; continue ;;
    --verifier) check_only=1; shift; continue ;;
    -h | --help) usage; exit 0 ;;
    --*) [ $# -ge 2 ] || die "$1 attend une valeur" ;;
  esac
  case $1 in
    --cle-publique) public_key=$(realpath -e -- "$2") ;;
    --nom) server=$2 ;;
    --certificat) certificate=$(realpath -e -- "$2") ;;
    --cle-tls) tls_key=$(realpath -e -- "$2") ;;
    --ecoute) address=$2 ;;
    --port) port=$2 ;;
    --admin) admin=$2 ;;
    --*) usage >&2; die "option inconnue : $1" ;;
    *) [ -z "$package" ] || die "un seul paquet attendu"
       package=$(realpath -e -- "$1"); shift; continue ;;
  esac
  shift 2
done

# --- Contrôles, sans rien modifier -----------------------------------------------------------
[ -n "$package" ] || { usage >&2; exit 2; }
[ "$(id -u)" = 0 ] || die "à lancer avec sudo : le script crée le compte fwaudit"
[[ $(basename "$package") =~ ^fwaudit-([0-9]+\.[0-9]+\.[0-9]+)\.tar$ ]] \
  || die "nom de paquet inattendu : $(basename "$package")"
version=${BASH_REMATCH[1]}
if [ -z "$server" ]; then
  server=$(hostname -f 2> /dev/null || hostname)
  # Un certificat limite ce nom à 64 caractères : au-delà, le nom court.
  [ ${#server} -le 64 ] || server=${server%%.*}
fi
[[ $server =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,62}[A-Za-z0-9])?$ ]] || die "nom de serveur invalide (64 caractères au plus) : $server ; précisez --nom"
[[ -z $address || $address =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || die "adresse IPv4 invalide : $address"
[[ -z $port || $port =~ ^[1-9][0-9]{3,4}$ ]] && [ "${port:-1024}" -ge 1024 ] && [ "${port:-1024}" -le 65535 ] \
  || die "port invalide (1024 à 65535) : $port"
[[ -z $admin || $admin =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "nom d'administrateur invalide : $admin"
[ -z "$tls_key" ] || [ -n "$certificate" ] || die "--cle-tls demande aussi --certificat"

say "Serveur"
[ "$(uname -m)" = x86_64 ] || die "l'image est faite pour x86-64, pas $(uname -m)"
for tool in podman openssl systemctl loginctl runuser useradd tar; do
  command -v "$tool" > /dev/null || die "commande absente : $tool"
done
podman_version=$(podman --version | awk '{ print $3 }')
[ "$(printf '%s\n' 4.6 "$podman_version" | sort -V | head -n 1)" = 4.6 ] \
  || die "Podman 4.6 ou plus récent est nécessaire (trouvé : $podman_version)"
[ "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs ] || die "cgroups v2 est nécessaire"
[ "$(awk '/^MemTotal/ { print int($2 / 1024) }' /proc/meminfo)" -ge 4600 ] \
  || echo "Attention : moins de 5 Go de mémoire, les gros imports peuvent échouer."
[ "$(df --output=avail -m /home | tail -n 1)" -ge 2048 ] || die "moins de 2 Go libres dans /home"

say "Paquet fwaudit $version"
if [ -n "$public_key" ]; then
  [ -f "$package.sig" ] || die "signature absente : $package.sig"
  openssl dgst -sha256 -verify "$public_key" -signature "$package.sig" "$package" \
    || die "signature incorrecte : n'installez pas ce paquet"
elif [ -n "$unsigned" ]; then
  echo "Attention : origine du paquet non vérifiée, à réserver à un essai."
else
  die "indiquez --cle-publique, ou --sans-signature pour un essai"
fi
public() { openssl x509 -in "$1" -noout -pubkey; }
if [ -n "$certificate" ]; then
  openssl x509 -in "$certificate" -noout -checkend 0 > /dev/null || die "certificat illisible ou expiré"
  if [ -n "$tls_key" ]; then
    [ "$(openssl pkey -in "$tls_key" -passin pass: -pubout)" = "$(public "$certificate")" ] \
      || die "la clé TLS ne correspond pas au certificat"
  fi
fi

# Commandes du compte fwaudit, avec un environnement neuf : rien de celui de root n'y passe.
user() {
  runuser -u fwaudit -- env -i HOME="$home" USER=fwaudit LOGNAME=fwaudit LANG=C.UTF-8 \
    PATH=/usr/local/bin:/usr/bin:/bin XDG_RUNTIME_DIR="/run/user/$uid" TERM="${TERM:-dumb}" "$@"
}
installed='' uid='' home=''
if id fwaudit > /dev/null 2>&1; then
  uid=$(id -u fwaudit) home=$(getent passwd fwaudit | cut -d: -f6)
  unit=$home/.config/containers/systemd/fwaudit-web.container
  [ ! -f "$unit" ] || installed=$(user sed -n 's/^Image=.*:\([0-9.]*\)$/\1/p' "$unit")
fi
if [ -n "$installed" ]; then
  echo "Version installée : $installed"
  [ "$(printf '%s\n' "$installed" "$version" | sort -V | tail -n 1)" = "$version" ] \
    || die "version installée plus récente ; pour revenir en arrière, voir l'étape 6 de podman.md"
fi
[ -z "$check_only" ] || { say "Contrôles réussis, rien n'a été modifié"; exit 0; }

# --- Compte dédié ----------------------------------------------------------------------------
if [ -z "$uid" ]; then
  say "Compte fwaudit"
  useradd --create-home --shell /bin/bash fwaudit
  uid=$(id -u fwaudit) home=$(getent passwd fwaudit | cut -d: -f6)
fi
grep -q '^fwaudit:' /etc/subuid && grep -q '^fwaudit:' /etc/subgid \
  || die "aucune plage pour fwaudit dans /etc/subuid et /etc/subgid (voir usermod --add-subuids)"
loginctl enable-linger fwaudit
for _ in $(seq 30); do [ -S "/run/user/$uid/bus" ] && break; sleep 1; done
[ -S "/run/user/$uid/bus" ] || die "la session systemd du compte fwaudit n'a pas démarré"
cd /  # répertoire lisible par le compte
trap 'status=$?; [ $status = 0 ] || { journalctl --no-pager -n 30 _UID="$uid" >&2 || true
  echo "ERREUR : déploiement interrompu. Corrigez, puis relancez la même commande." >&2
  [ "${installed:-$version}" = "$version" ] || echo "Retour à la version $installed : étape 6 de podman.md." >&2; }' EXIT

base=$home/fwaudit secrets=$home/fwaudit/secrets
release=$base/fwaudit-$version
units=$home/.config/containers/systemd timers=$home/.config/systemd/user

# --- Sauvegarde, puis image ------------------------------------------------------------------
# Sans base, rien à sauvegarder : une première installation a été interrompue.
database() { user podman unshare test -s "$(user podman volume inspect -f '{{.Mountpoint}}' fwaudit_data)/fwaudit.db"; }
if [ -n "$installed" ] && user podman volume exists fwaudit_data && database; then
  say "Sauvegarde avant modification"
  user systemctl --user start fwaudit-sauvegarde
  user podman unshare ls "$base/sauvegardes" | grep 'fwbackup$' | tail -n 1
fi
say "Chargement de l'image"
user mkdir -p "$units" "$timers" "$base"
for directory in secrets sauvegardes; do
  user test -d "$base/$directory" || user mkdir "$base/$directory"
  user podman unshare chown 10001:10001 "$base/$directory"
  user podman unshare chmod 0700 "$base/$directory"
done
user tar -xf - -C "$base" < "$package"
user podman load -q -i "$release/image.tar"
identifier=$(user podman image inspect -f '{{.Id}}' "fwaudit:$version")
user grep -qF "$identifier" "$release/IMAGE.txt" || die "l'image chargée n'est pas celle du paquet"

# --- Secrets : jamais affichés, jamais remplacés sans demande --------------------------------
inside() { user podman unshare "$@"; }
if ! inside test -e "$secrets/master.key"; then
  say "Clé maîtresse"
  [ -z "$installed" ] || die "clé maîtresse absente : remettez-la dans $secrets/master.key"
  user podman run --rm --network none -v "$secrets:/secrets:z" "fwaudit:$version" \
    generate-master-key /secrets/master.key < /dev/null > /dev/null
fi
say "Certificat TLS"
put() { inside sh -c 'umask 077; cat > "$1.nouveau" && mv -f "$1.nouveau" "$1"' sh "$secrets/$1" < "$2"; }
if [ -n "$certificate" ]; then
  if [ -z "$tls_key" ]; then
    inside test -e "$secrets/tls.key" || die "aucune clé TLS sur ce serveur : ajoutez --cle-tls"
    [ "$(inside openssl pkey -in "$secrets/tls.key" -pubout)" = "$(public "$certificate")" ] \
      || die "ce certificat ne répond pas à la demande tls.csr de ce serveur"
  else
    put tls.key "$tls_key"
    inside rm -f "$secrets/tls.csr"  # cette demande portait sur l'ancienne clé
  fi
  put tls.crt "$certificate"
elif ! inside test -e "$secrets/tls.crt"; then
  # Une demande déjà faite est peut-être en cours de signature : elle est gardée.
  inside test -s "$secrets/tls.key" -a -s "$secrets/tls.csr" \
    || inside openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -subj "/CN=$server" -addext "subjectAltName=DNS:$server" \
      -keyout "$secrets/tls.key" -out "$secrets/tls.csr"
  inside openssl req -x509 -key "$secrets/tls.key" -in "$secrets/tls.csr" -days 90 \
    -copy_extensions copy -out "$secrets/tls.crt"
fi
inside chown 10001:10001 "$secrets/tls.key" "$secrets/tls.crt"
inside chmod 0400 "$secrets/tls.key" "$secrets/tls.crt"

# --- Réglages et services --------------------------------------------------------------------
say "Services"
user test -e "$base/fwaudit.env" || user cp "$release/fwaudit.env.exemple" "$base/fwaudit.env"
setting() { user sed -n "s/^$1=//p" "$base/reseau.env" 2> /dev/null | tail -n 1 || true; }
address=${address:-$(setting FWAUDIT_BIND)} port=${port:-$(setting FWAUDIT_PORT)}
address=${address:-127.0.0.1} port=${port:-8443}
printf 'FWAUDIT_BIND=%s\nFWAUDIT_PORT=%s\n' "$address" "$port" | user tee "$base/reseau.env" > /dev/null
[ -z "$installed" ] || user systemctl --user stop fwaudit-web fwaudit-worker
user sh -c 'cp "$1"/podman/*.container "$1"/podman/*.network "$1"/podman/*.volume "$2"/
  cp "$1"/podman/*.timer "$3"/' sh "$release" "$units" "$timers"
user systemctl --user daemon-reload
user systemctl --user start fwaudit-web fwaudit-worker
user systemctl --user enable --now fwaudit-sauvegarde.timer
healthy=''
for _ in $(seq 60); do
  if user podman healthcheck run fwaudit-web < /dev/null > /dev/null 2>&1; then healthy=1; break; fi
  sleep 1
done
[ -n "$healthy" ] || die "l'application ne répond pas"
user podman exec fwaudit-web fwaudit verify-audit-log < /dev/null
# Le port publié répond aussi, avec le bon certificat.
local_address=$address; [ "$address" != 0.0.0.0 ] || local_address=127.0.0.1
host=$address; [ "$address" != 0.0.0.0 ] || host=$server
served=$(openssl s_client -connect "$local_address:$port" < /dev/null 2> /dev/null | openssl x509 -noout -pubkey)
[ "$served" = "$(inside openssl x509 -in "$secrets/tls.crt" -noout -pubkey)" ] \
  || die "le port $port ne présente pas le certificat installé"

# --- Premier administrateur et bilan ---------------------------------------------------------
create=(podman exec -i fwaudit-web fwaudit create-admin)
[ ! -t 0 ] || create=(podman exec -it fwaudit-web fwaudit create-admin)
if [ -n "$admin" ]; then
  say "Administrateur $admin"
  user "${create[@]}" --username "$admin" --display-name "$admin" \
    || die "administrateur non créé ; l'application, elle, fonctionne"
fi

say "fwaudit $version fonctionne : https://$host:$port"
echo "Pour les commandes ci-dessous, ouvrez d'abord le compte : sudo -iu fwaudit"
echo "- La clé maîtresse doit être dans votre coffre-fort : sans elle, les données sont perdues. L'afficher :"
echo "    podman unshare cat $secrets/master.key"
field() { inside openssl x509 -in "$secrets/tls.crt" -noout "-$1" | sed 's/^[a-z]*=//'; }
if [ "$(field subject)" = "$(field issuer)" ] && inside test -e "$secrets/tls.csr"; then
  echo "- Certificat provisoire, 90 jours. Faites signer cette demande, puis relancez avec --certificat :"
  echo "    podman unshare cat $secrets/tls.csr"
fi
[ -n "$admin$installed" ] || echo "- Créez le premier administrateur : relancez avec --admin NOM."
[ "$address" != 0.0.0.0 ] || echo "- Ouvert au réseau : limitez l'accès au port $port avec le pare-feu de l'hôte."
echo "- Sauvegarde chaque nuit à 2 h 30 dans $base/sauvegardes : copiez-la sur un autre serveur."
