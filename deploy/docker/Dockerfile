# Image applicative fwaudit (web et worker) — ADR-0009.
# Construction en deux étapes : les wheels sont construites avec uv, l'image finale ne contient ni
# compilateur, ni uv, ni pip ; elle tourne sous un utilisateur non privilégié.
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

FROM ${PYTHON_IMAGE} AS runtime
# Retrait des outils d'installation de l'image d'exécution (surface d'attaque et CVE réduites).
RUN python -m pip uninstall -y pip setuptools wheel 2>/dev/null || true \
 && groupadd --system --gid 10001 fwaudit \
 && useradd --system --uid 10001 --gid fwaudit --no-create-home --shell /usr/sbin/nologin fwaudit \
 && mkdir -p /var/lib/fwaudit && chown fwaudit:fwaudit /var/lib/fwaudit
COPY --from=build /opt/fwaudit /opt/fwaudit
ENV PATH=/opt/fwaudit/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FWAUDIT_CONFIG=/etc/fwaudit/fwaudit.toml
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=3).status == 200 else 1)"]
ENTRYPOINT ["fwaudit"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
