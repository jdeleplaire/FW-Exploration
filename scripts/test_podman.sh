#!/usr/bin/env bash
# Essaie le guide Podman sur une machine jetable avec systemd, en exécutant ses commandes.
# Usage (root) : scripts/test_podman.sh REPERTOIRE_DU_PAQUET VERSION
# Crée le compte « fwaudit » : refuse de tourner s'il existe déjà.
set -euo pipefail
dir=$(cd "$1" && pwd) version=$2
root=$(cd "$(dirname "$0")/.." && pwd)
guide=$root/docs/guides/podman.md
if id fwaudit > /dev/null 2>&1; then echo "le compte fwaudit existe déjà" >&2; exit 1; fi

commands() { python3 "$root/scripts/guide_commands.py" "$guide" "$1"; }
# Les commandes arrivent par l'entrée standard, comme un texte collé ; « GUIDE FINI » prouve que
# rien ne les a avalées.
as_user() { { cat; echo 'echo GUIDE FINI'; } | sudo -iu fwaudit bash -euxo pipefail | tee "$log"; grep -qx 'GUIDE FINI' "$log"; }
step() { echo "=== $1"; commands "$1" | as_user; }
user() { sudo -iu fwaudit env XDG_RUNTIME_DIR="/run/user/$(id -u fwaudit)" "$@"; }
health() { curl --silent --show-error --fail --insecure --noproxy '*' "https://$1:8443/api/v1/health" && echo; }
admin() {
  printf '%s\n%s\n' "$password" "$password" \
    | user podman exec -i fwaudit-web fwaudit create-admin --username "$1" --display-name "$1"
}
refuse() { if "$@"; then echo "aurait dû échouer : $*" >&2; exit 1; fi; }
# Limite de mémoire réellement appliquée par le noyau : au conteneur, ou à un groupe qui le contient.
memory_limit() {
  local group
  group=/sys/fs/cgroup$(cut -d: -f3 "/proc/$1/cgroup")
  while [ "$(cat "$group/memory.max")" = max ]; do group=$(dirname "$group"); done
  echo "$group : $(cat "$group/memory.max")"
  case $group in *fwaudit-*.service*) ;; *) echo "aucune limite propre au service" >&2; exit 1 ;; esac
}
remove_account() {
  local uid; uid=$(id -u fwaudit)
  loginctl disable-linger fwaudit
  loginctl terminate-user fwaudit || true
  for _ in $(seq 20); do pgrep -u "$uid" > /dev/null || break; sleep 1; done
  userdel --remove fwaudit
}
log=$(mktemp) password=$(openssl rand -hex 16)
trap 'status=$?; rm -f "$log"; if [ $status != 0 ] && id fwaudit > /dev/null; then
  journalctl --no-pager -n 40 _UID="$(id -u fwaudit)" >&2 || true; fi' EXIT

echo "=== compte dédié"
(cd "$dir" && commands "## 1." | bash -euxo pipefail)
# Le compte n'a aucun accès au réseau pendant l'essai : tout doit venir du paquet.
offline() { iptables "$1" OUTPUT -m owner --uid-owner "$(id -u fwaudit)" ! -o lo -j REJECT; }
offline -I
step "## 2."
health 127.0.0.1
identifier=$(user podman image inspect -f '{{.Id}}' "fwaudit:$version")
grep --fixed-strings "$identifier" "/home/fwaudit/fwaudit/fwaudit-$version/IMAGE.txt"

echo "=== sans privilège, durci, un processus par conteneur"
test "$(user podman info -f '{{.Host.Security.Rootless}}')" = true
for name in fwaudit-web fwaudit-worker; do
  test "$(user podman inspect -f '{{.HostConfig.ReadonlyRootfs}} {{.EffectiveCaps}} {{.HostConfig.SecurityOpt}}' $name)" \
    = "true [] [no-new-privileges]"
  pid=$(user podman inspect -f '{{.State.Pid}}' $name)
  test -e "/proc/$pid" && test -z "$(pgrep -P "$pid")"  # aucun processus enfant
  memory_limit "$pid"
done

echo "=== le réseau de l'application ne donne pas accès à internet ; le réseau ordinaire, si"
offline -D
reach() {
  user podman run --rm --pull never ${1:+--network "$1"} --entrypoint python "fwaudit:$version" -c \
    'import socket, sys; socket.create_connection((sys.argv[1], 443), 5)' "$address"
}
address=$(getent ahostsv4 github.com | awk 'NR == 1 { print $1 }')
reach ""
refuse reach fwaudit
offline -I

echo "=== sauvegarde et restauration"
admin avant
refuse admin second
step "## 4."
step "## 5."
health 127.0.0.1
refuse admin second

echo "=== accès par le réseau, puis mise à jour depuis le schéma précédent : tout est conservé"
echo FWAUDIT_BIND=0.0.0.0 | user tee /home/fwaudit/fwaudit/reseau.env
user systemctl --user stop fwaudit-web fwaudit-worker
schema() {
  user podman run --rm --network none --entrypoint python -v fwaudit_data:/data "fwaudit:$version" -c \
    "from fwaudit.db import migrate as m; $1"
}
schema "m.downgrade('sqlite:////data/fwaudit.db', '0004')"
step "## 6."
schema "assert m.is_current('sqlite:////data/fwaudit.db')"
refuse admin second
health "$(hostname -I | awk '{ print $1 }')"

echo "=== désinstallation"
step "## 7."
refuse health 127.0.0.1
test -z "$(user podman ps -aq)$(user podman volume ls -q)$(user podman images -q)"
test ! -e /home/fwaudit/fwaudit
offline -D
remove_account
echo "Paquet essayé avec succès sous Podman."
