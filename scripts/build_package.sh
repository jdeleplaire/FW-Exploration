#!/usr/bin/env bash
# Assemble le paquet hors ligne à partir d'une image déjà construite et du dossier SSI de son scan.
# Usage : scripts/build_package.sh VERSION DOSSIER_SSI SORTIE
# Produit SORTIE/fwaudit-VERSION.tar et son empreinte. La signature se fait ensuite, hors ligne :
# voir docs/guides/publication.md.
set -euo pipefail
version=$1 ssi=$2 out=$3
name=fwaudit-$version
root=$(cd "$(dirname "$0")/.." && pwd)
declared=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/pyproject.toml")
if [ "$version" != "$declared" ]; then
  echo "version demandée $version, version du projet $declared" >&2; exit 1
fi
mkdir -p "$out"
if [ -e "$out/$name" ] || [ -e "$out/$name.tar" ]; then
  echo "$out contient déjà $name" >&2; exit 1
fi
package=$out/$name
mkdir -p "$package/guides" "$package/ssi" "$package/podman"
docker save -o "$package/image.tar" "fwaudit:$version"
cp "$root/deploy/docker/compose.yaml" "$root/deploy/fwaudit.env.exemple" "$package/"
cp "$root"/deploy/podman/* "$package/podman/"
cp "$root/CHANGELOG.md" "$package/"
cp "$root"/docs/guides/*.md "$package/guides/"
cp "$ssi"/* "$package/ssi/"
cp "$root/docs/securite/modele-menaces.md" "$package/ssi/"
# Selon le moteur, l'identifiant affiché par Docker est celui du manifeste ou de la configuration.
python3 "$root/scripts/image_digests.py" "$package/image.tar" > "$package/IMAGE.txt"
chmod -R u=rwX,go=rX "$package"
tar --sort=name --owner=0 --group=0 --numeric-owner -C "$out" -cf "$out/$name.tar" "$name"
(cd "$out" && sha256sum "$name.tar" > "$name.tar.sha256")
echo "Paquet : $out/$name.tar"
