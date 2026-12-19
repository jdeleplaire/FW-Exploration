#!/usr/bin/env bash
# Assemble le système de fichiers minimal de l'image d'exécution (ADR-0009, amendement 2).
#
# Principe (même méthode que les images « distroless ») :
#   1. on élague la bibliothèque standard de Python des modules inutiles à fwaudit ;
#   2. on calcule, par ldd, les bibliothèques partagées réellement chargées par l'interpréteur,
#      ses extensions et celles des dépendances installées ;
#   3. on extrait dans la racine cible les seuls paquets Debian qui fournissent ces bibliothèques,
#      et on enregistre chacun dans /var/lib/dpkg/status.d/ pour que les scanners (Grype) voient
#      exactement ce qui est embarqué : aucun composant n'est caché à l'inventaire ;
#   4. on vérifie dans un chroot que l'application et chaque extension se chargent.
#
# L'image finale ne contient ni shell, ni gestionnaire de paquets, ni compilateur.
#
# Usage : build-rootfs.sh <racine_cible>   (exécuté en root dans l'étape de construction)
set -euo pipefail

ROOTFS="${1:?racine cible manquante}"
PY_PREFIX=/usr/local
VENV=/opt/fwaudit
PY_VERSION="$("${PY_PREFIX}/bin/python3" -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')"
PY_LIB="${PY_PREFIX}/lib/python${PY_VERSION}"
# Paquets toujours embarqués : base-files fournit /etc/os-release, indispensable aux scanners
# pour rattacher les paquets à la bonne distribution.
ALWAYS_PACKAGES=(base-files)

# --- 1. Élagage de la bibliothèque standard ---------------------------------------------------
# Modules sans usage dans fwaudit et dont les bibliothèques système portent des CVE
# (sqlite, ncurses, readline, gdbm, util-linux, Tk, bzip2 : ADR-0011) ; outils et tests.
prune_stdlib() {
  local dynload="${PY_LIB}/lib-dynload"
  rm -rf "${PY_LIB}"/{ensurepip,idlelib,tkinter,turtledemo,test,sqlite3,curses,dbm,site-packages/*}
  rm -f "${PY_LIB}"/turtle.py
  rm -f "${dynload}"/_sqlite3.* "${dynload}"/_curses*.* "${dynload}"/readline.* \
        "${dynload}"/_dbm.* "${dynload}"/_gdbm.* "${dynload}"/_tkinter.* "${dynload}"/_uuid.* \
        "${dynload}"/_bz2.*
  find "${PY_PREFIX}/bin" -mindepth 1 \
       ! -name "python${PY_VERSION}" ! -name python3 ! -name python -delete
}

# --- 2. Fermeture des bibliothèques partagées -------------------------------------------------
list_elf_files() {
  find "${PY_PREFIX}/bin" "${PY_PREFIX}/lib" "${VENV}" -type f \
       \( -name '*.so' -o -name '*.so.*' -o -perm -u+x \) -print0 \
    | while IFS= read -r -d '' f; do
        if head -c 4 "$f" | grep -qa $'\x7fELF'; then printf '%s\n' "$f"; fi
      done
}

# Affiche les chemins des bibliothèques système (hors /usr/local et /opt) requises par les ELF.
system_libraries() {
  local out
  while IFS= read -r elf; do
    out="$(ldd "$elf" 2>&1 || true)"
    if grep -q 'not found' <<<"$out"; then
      echo "Bibliothèque introuvable pour $elf :" >&2
      echo "$out" >&2
      exit 1
    fi
    awk '/=> \// {print $3} /^\t\// {print $1}' <<<"$out"
  done < <(list_elf_files) | grep -vE "^(${PY_PREFIX}|${VENV})/" | sort -u
}

# Paquet Debian propriétaire d'un fichier (tolère /lib ↔ /usr/lib, système à /usr fusionné).
owner_package() {
  local path="$1" real candidate
  real="$(readlink -f "$path")"
  for candidate in "$path" "$real" "/usr${path}" "/usr${real}" "${path#/usr}" "${real#/usr}"; do
    if dpkg-query -S "$candidate" >/dev/null 2>&1; then
      # Ignore les lignes « diversion by … » ; « paquet:arch, autre: chemin » → paquet.
      dpkg-query -S "$candidate" | grep -v '^diversion ' | head -n1 | cut -d: -f1 | cut -d, -f1
      return 0
    fi
  done
  echo "Aucun paquet Debian ne fournit $path" >&2
  exit 1
}

# --- 3. Extraction des paquets et inventaire dpkg ---------------------------------------------
install_packages() {
  local workdir pkg deb
  workdir="$(mktemp -d)"
  mkdir -p "${ROOTFS}/var/lib/dpkg/status.d"
  apt-get update -qq
  (cd "$workdir" && apt-get download -qq "$@")
  for deb in "$workdir"/*.deb; do
    pkg="$(dpkg-deb -f "$deb" Package)"
    dpkg-deb -x "$deb" "$ROOTFS"
    dpkg-deb -f "$deb" > "${ROOTFS}/var/lib/dpkg/status.d/${pkg}"
    dpkg-deb -I "$deb" md5sums > "${ROOTFS}/var/lib/dpkg/status.d/${pkg}.md5sums" 2>/dev/null || true
    echo "Paquet embarqué : ${pkg} $(dpkg-deb -f "$deb" Version)"
  done
  rm -rf "$workdir" /var/lib/apt/lists/*
}

# Liens du système à /usr fusionné, si les paquets ne les ont pas créés.
merged_usr_links() {
  local d
  for d in bin sbin lib lib64; do
    if [ ! -e "${ROOTFS}/${d}" ] && [ -d "${ROOTFS}/usr/${d}" ]; then
      ln -s "usr/${d}" "${ROOTFS}/${d}"
    fi
  done
  if [ ! -e "${ROOTFS}/lib64/ld-linux-x86-64.so.2" ]; then
    mkdir -p "${ROOTFS}/usr/lib64"
    [ -e "${ROOTFS}/lib64" ] || ln -s usr/lib64 "${ROOTFS}/lib64"
    ln -s ../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "${ROOTFS}/usr/lib64/ld-linux-x86-64.so.2"
  fi
}

# Comptes, répertoires d'exécution et application.
finalize_tree() {
  mkdir -p "${ROOTFS}/etc" "${ROOTFS}/tmp" "${ROOTFS}/var/lib/fwaudit" "${ROOTFS}/etc/fwaudit" \
           "${ROOTFS}${PY_PREFIX}" "${ROOTFS}/opt"
  printf 'root:x:0:0:root:/root:/nonexistent\nfwaudit:x:10001:10001:fwaudit:/nonexistent:/nonexistent\n' \
    > "${ROOTFS}/etc/passwd"
  printf 'root:x:0:\nfwaudit:x:10001:\n' > "${ROOTFS}/etc/group"
  chmod 1777 "${ROOTFS}/tmp"
  chown 10001:10001 "${ROOTFS}/var/lib/fwaudit"
  cp -a "${PY_PREFIX}/." "${ROOTFS}${PY_PREFIX}/"
  cp -a "${VENV}" "${ROOTFS}/opt/"
  # En-têtes, bibliothèque statique et pages de manuel : inutiles à l'exécution.
  rm -rf "${ROOTFS}${PY_PREFIX}"/{include,share,sbin} "${ROOTFS}${PY_PREFIX}"/lib/pkgconfig \
         "${ROOTFS}${PY_LIB}"/config-* \
         "${ROOTFS}"/usr/share/{man,info,lintian,locale} "${ROOTFS}"/var/cache/*
}

# Cache de l'éditeur de liens : l'interpréteur dépend de libpython dans /usr/local/lib.
linker_cache() {
  printf 'include /etc/ld.so.conf.d/*.conf\n%s/lib\n' "$PY_PREFIX" > "${ROOTFS}/etc/ld.so.conf"
  ldconfig -r "$ROOTFS"
}

# --- 4. Vérification dans un chroot ------------------------------------------------------------
verify_rootfs() {
  chroot "$ROOTFS" "${VENV}/bin/python" -I - <<'PY'
"""Charge chaque extension native et les modules critiques de fwaudit."""
import ctypes
import importlib
import pathlib

roots = [pathlib.Path("/opt/fwaudit"), pathlib.Path("/usr/local/lib")]
count = 0
for root in roots:
    for so in root.rglob("*.so*"):
        if so.is_file():
            ctypes.CDLL(str(so))
            count += 1
for name in ("ssl", "hashlib", "zlib", "lzma", "json", "decimal", "uuid", "secrets",
             "psycopg", "cryptography.hazmat.primitives.kdf.argon2", "sqlalchemy", "alembic",
             "fastapi", "uvicorn", "jinja2", "python_multipart", "fwaudit.web.main", "fwaudit.cli.main"):
    importlib.import_module(name)
print(f"Vérification de la racine : {count} bibliothèques chargées, modules critiques importés.")
PY
  chroot "$ROOTFS" "${VENV}/bin/fwaudit" --help >/dev/null
}

main() {
  local libs=() packages=() lib pkg listing
  prune_stdlib
  listing="$(mktemp)"
  system_libraries > "$listing"
  mapfile -t libs < "$listing"
  for lib in "${libs[@]}"; do
    [ -n "$lib" ] || continue
    pkg="$(owner_package "$lib")"
    packages+=("$pkg")
  done
  mapfile -t packages < <(printf '%s\n' "${ALWAYS_PACKAGES[@]}" "${packages[@]}" | grep -v '^$' | sort -u)
  echo "Paquets Debian nécessaires : ${packages[*]}"
  install_packages "${packages[@]}"
  merged_usr_links
  finalize_tree
  linker_cache
  verify_rootfs
}

main "$@"
