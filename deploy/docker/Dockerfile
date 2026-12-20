# Image applicative fwaudit (web et worker) — ADR-0009 (amendement 2 : image minimale).
# Étape 1 : installation de l'application avec uv dans /opt/fwaudit (empreintes de uv.lock).
# Étape 2 : assemblage d'une racine minimale (build-rootfs.sh) : interpréteur, application et les
#           seuls paquets Debian dont les bibliothèques sont chargées, inventoriés pour les scanners.
# Image finale : FROM scratch, sans shell, sans gestionnaire de paquets, sans compilateur, non root.
# Les images de base sont épinglées par empreinte au moment de la release (Dependabot les tient à jour).
ARG PYTHON_IMAGE=python:3.15-slim-trixie

FROM ${PYTHON_IMAGE} AS build
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
RUN pip install --no-cache-dir "uv==0.14.0"
WORKDIR /src
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
# Dépendances d'exécution seulement, versions et empreintes figées par uv.lock.
RUN uv venv /opt/fwaudit \
 && uv export --locked --no-dev --no-emit-project --format requirements-txt -o /tmp/req.txt \
 && uv pip install --python /opt/fwaudit/bin/python --require-hashes -r /tmp/req.txt \
 && uv pip install --python /opt/fwaudit/bin/python --no-deps .

# Assemblage de la racine minimale (vérifiée dans un chroot à la fin du script).
COPY deploy/docker/build-rootfs.sh /usr/local/sbin/build-rootfs.sh
RUN bash /usr/local/sbin/build-rootfs.sh /rootfs

FROM scratch AS runtime
COPY --from=build /rootfs /
# Packs de règles d'audit (YAML, lecture seule pour l'utilisateur applicatif).
COPY rules /opt/fwaudit/rules
ENV PATH=/opt/fwaudit/bin:/usr/local/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FWAUDIT_CONFIG=/etc/fwaudit/fwaudit.toml
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD ["/opt/fwaudit/bin/python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=3).status == 200 else 1)"]
ENTRYPOINT ["/opt/fwaudit/bin/fwaudit"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
