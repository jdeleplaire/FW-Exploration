"""Hiérarchie d'exceptions de l'application.

Pourquoi une hiérarchie propre : les couches web et CLI traduisent ces exceptions en réponses
(codes HTTP, messages) sans connaître le détail du domaine, et sans jamais exposer de trace
technique à l'utilisateur.
"""


class FwauditError(Exception):
    """Classe de base de toutes les erreurs métier de fwaudit."""


class ConfigurationError(FwauditError):
    """La configuration de l'application est invalide ou incomplète."""


class AuthenticationError(FwauditError):
    """Échec d'authentification (identifiants, MFA, compte verrouillé ou désactivé).

    Le message est volontairement générique : il ne doit pas révéler si l'identifiant existe.
    """


class PermissionDeniedError(FwauditError):
    """L'utilisateur authentifié n'a pas le droit d'effectuer l'action demandée."""


class NotFoundError(FwauditError):
    """La ressource demandée n'existe pas ou n'est pas visible pour l'utilisateur."""


class ValidationError(FwauditError):
    """Une donnée fournie ne respecte pas les règles métier."""


class IntegrityError(FwauditError):
    """Une vérification d'intégrité a échoué (ex. chaîne du journal d'audit rompue)."""
