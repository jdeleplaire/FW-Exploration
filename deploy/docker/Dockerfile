# Image unique de fwaudit (web et worker).
# Étape 1 : installation verrouillée par empreintes, puis assemblage d'une racine minimale.
# Étape 2 : FROM scratch. Ni shell, ni BusyBox, ni pip, ni gestionnaire de paquets, ni compilateur.
# La base de paquets Alpine est conservée : elle permet aux scanners d'identifier les bibliothèques.
FROM docker.io/library/python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b AS build
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_NO_CACHE=1
WORKDIR /src
COPY deploy/docker/uv.txt /tmp/uv.txt
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r /tmp/uv.txt
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN set -eu; \
    uv export --locked --no-dev --no-emit-project --format requirements-txt -o /tmp/run.txt -q; \
    uv export --locked --only-group build --format requirements-txt -o /tmp/build.txt -q; \
    uv venv -q /tmp/build-env; \
    uv pip install -q --python /tmp/build-env --require-hashes --only-binary :all: -r /tmp/build.txt; \
    /tmp/build-env/bin/python -m hatchling build -t wheel -d /tmp/wheel; \
    uv venv -q /opt/fwaudit; \
    uv pip install -q --python /opt/fwaudit --require-hashes --only-binary :all: -r /tmp/run.txt; \
    uv pip install -q --python /opt/fwaudit --no-deps --offline /tmp/wheel/*.whl

# Racine finale : paquets Alpine à jour au moment de la construction, signatures vérifiées par apk.
RUN set -eu; \
    apk add --root /rootfs --initdb --no-cache --no-scripts \
        --keys-dir /etc/apk/keys --repositories-file /etc/apk/repositories \
        alpine-release musl libbz2 libcrypto3 libffi libssl3 mpdecimal sqlite-libs xz-libs \
        zlib zstd-libs; \
    mkdir -p /rootfs/usr/local/bin /rootfs/usr/local/lib /rootfs/opt /rootfs/tmp /rootfs/data; \
    python -m compileall -q /usr/local/lib/python3.15 || true; \
    tar -C /usr/local/lib -cf - \
        --exclude='python3.15/ensurepip' --exclude='python3.15/idlelib' \
        --exclude='python3.15/tkinter' --exclude='python3.15/turtledemo' \
        --exclude='python3.15/test' --exclude='python3.15/pydoc_data' \
        --exclude='python3.15/config-*' --exclude='python3.15/site-packages/*' \
        --exclude='*/lib-dynload/_tkinter.*' --exclude='*/lib-dynload/_curses*' \
        --exclude='*/lib-dynload/readline.*' --exclude='*/lib-dynload/_gdbm.*' \
        --exclude='*/lib-dynload/_dbm.*' --exclude='*/lib-dynload/_uuid.*' \
        --exclude='*/lib-dynload/_test*' --exclude='*/lib-dynload/_ctypes_test.*' \
        --exclude='*/lib-dynload/xx*' --exclude='pkgconfig' . \
        | tar -C /rootfs/usr/local/lib -xf -; \
    cp -a /usr/local/bin/python3.15 /usr/local/bin/python3 /usr/local/bin/python /rootfs/usr/local/bin/; \
    cp -a /opt/fwaudit /rootfs/opt/; \
    printf 'root:x:0:0:root:/:/nologin\nfwaudit:x:10001:10001:fwaudit:/:/nologin\n' > /rootfs/etc/passwd; \
    printf 'root:x:0:\nfwaudit:x:10001:\n' > /rootfs/etc/group; \
    chown 10001:10001 /rootfs/data; chmod 0700 /rootfs/data; chmod 1777 /rootfs/tmp; \
    test ! -e /rootfs/bin/sh; \
    chroot /rootfs /opt/fwaudit/bin/fwaudit --help > /dev/null; \
    chroot /rootfs /opt/fwaudit/bin/python -c \
        "import bz2, lzma, sqlite3, ssl, zlib, uvicorn, fwaudit.web.main, fwaudit.parsers.registry"

FROM scratch
COPY --from=build /rootfs /
# Packs de règles d'audit (YAML), non modifiables par l'utilisateur applicatif.
COPY rules /opt/fwaudit/rules
ENV PATH=/opt/fwaudit/bin:/usr/local/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONSAFEPATH=1 \
    FWAUDIT_RULES_DIR=/opt/fwaudit/rules
USER 10001:10001
VOLUME ["/data"]
EXPOSE 8443
HEALTHCHECK --interval=60s --timeout=5s --start-period=20s CMD ["/opt/fwaudit/bin/fwaudit", "healthcheck"]
ENTRYPOINT ["/opt/fwaudit/bin/fwaudit"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8443"]
