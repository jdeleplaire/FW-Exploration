#!/usr/bin/env bash
# Lance une commande sur une « machine » jetable, sans aucun réseau et avec un Docker vide.
# Usage (root) : scripts/offline_machine.sh COMMANDE [ARGUMENTS…]
# Espace réseau neuf, réduit à la boucle locale ; second démon Docker, séparé de celui de l'hôte.
set -euo pipefail
if [ "${1:-}" != --inside ]; then
  exec unshare --net --mount --propagation private "$0" --inside "$@"
fi
shift
unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy DOCKER_HOST
ip link set lo up
mount -t tmpfs tmpfs /run
store=$(mktemp -d /var/lib/docker-essai.XXXXXX)
dockerd --data-root "$store" > "$store/dockerd.log" 2>&1 &
daemon=$!
finish() {
  status=$?
  if [ "$status" != 0 ]; then tail -n 20 "$store/dockerd.log" >&2; fi
  kill "$daemon" && wait "$daemon" || true
  rm -rf "$store"
  exit "$status"
}
trap finish EXIT
for _ in $(seq 30); do
  if docker info > /dev/null 2>&1; then ready=1; break; fi
  sleep 1
done
test "${ready:-0}" = 1
test -z "$(docker image ls -q)"
test "$(ip -o link show up | wc -l)" -le 2  # boucle locale et pont Docker, rien d'autre
"$@"
