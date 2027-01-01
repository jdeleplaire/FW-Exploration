"""Outils communs aux tests d'intégration."""

from __future__ import annotations

import base64
import ssl
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from typing import override

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sqlalchemy.orm import Session

from fwaudit.auth import totp
from fwaudit.auth.rbac import Role
from fwaudit.auth.service import AuthContext, AuthService
from fwaudit.core.clock import FixedClock
from fwaudit.core.crypto import SecretBox
from fwaudit.db.models import RoleBindingRow, User

PASSWORD = "une phrase de passe solide"  # noqa: S105 - mot de passe de test synthétique


def current_code(secret: str, clock: FixedClock) -> str:
    """Code TOTP valide à l'instant de ``clock``."""
    padding = "=" * (-len(secret) % 8)
    key = base64.b32decode(secret + padding)
    return totp.hotp(key, totp.time_step(clock.now().timestamp()))


def make_user(
    db: Session,
    username: str,
    *,
    role: Role | None = None,
    project_id: int | None = None,
    must_change: bool = False,
) -> User:
    """Crée directement un utilisateur (mot de passe :data:`PASSWORD`)."""
    from fwaudit.auth.passwords import hash_password  # noqa: PLC0415

    user = User(
        username=username,
        display_name=username.title(),
        password_hash=hash_password(PASSWORD),
        must_change_password=must_change,
        totp_enabled=False,
        failed_attempts=0,
        is_active=True,
    )
    db.add(user)
    db.flush()
    if role is not None:
        db.add(RoleBindingRow(user_id=user.id, role=role.value, project_id=project_id))
        db.flush()
        db.refresh(user)
    return user


def full_login(
    svc: AuthService, username: str, clock: FixedClock, box: SecretBox
) -> tuple[str, AuthContext, str]:
    """Connexion complète avec enrôlement TOTP ; retourne (jeton, contexte, secret TOTP)."""
    pending = svc.login(username, PASSWORD)
    secret = svc.start_totp_enrollment(pending)
    token = svc.confirm_totp_enrollment(pending, current_code(secret, clock))
    ctx = svc.resolve(token)
    assert ctx is not None
    return token, ctx, secret


def self_signed(directory: Path) -> Path:
    """Crée ``tls.crt`` (retourné) et ``tls.key`` : certificat de test autosigné."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fwaudit.example.com")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    (directory / "tls.key").write_bytes(pem)
    (directory / "tls.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return directory / "tls.crt"


class _Ok(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.end_headers()

    @override
    def log_message(self, format: str, *args: object) -> None:
        """Silence."""


@contextmanager
def http_server(context: ssl.SSLContext) -> Iterator[int]:
    """Serveur HTTPS local qui répond 200 ; donne son port."""
    with HTTPServer(("127.0.0.1", 0), _Ok) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            thread.join()
