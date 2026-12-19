"""Catalogue des chaînes de l'interface (ADR-0006 : français seul en v1, i18n préparée).

Les templates appellent ``_("cle")`` ; une clé absente est rendue telle quelle, ce qui la rend
visible en recette plutôt que de produire une page vide.
"""

from __future__ import annotations

CATALOG: dict[str, dict[str, str]] = {
    "fr": {
        "app.name": "fwaudit",
        "nav.home": "Accueil",
        "nav.users": "Utilisateurs",
        "nav.perimeters": "Périmètres",
        "nav.audit": "Journal d'audit",
        "nav.password": "Mot de passe",
        "nav.logout": "Se déconnecter",
        "login.title": "Connexion",
        "login.username": "Identifiant",
        "login.password": "Mot de passe",
        "login.submit": "Se connecter",
        "mfa.title": "Second facteur",
        "mfa.code": "Code à 6 chiffres de votre application d'authentification",
        "mfa.submit": "Valider",
        "mfa.setup.title": "Enrôlement du second facteur",
        "mfa.setup.intro": (
            "Le second facteur est obligatoire. Ajoutez ce compte dans votre application "
            "d'authentification (saisie manuelle de la clé ci-dessous), puis saisissez le code "
            "affiché pour confirmer."
        ),
        "mfa.setup.secret": "Clé secrète",
        "mfa.setup.uri": "URI de configuration",
        "password.title": "Changer de mot de passe",
        "password.required": "Vous devez définir un nouveau mot de passe avant de continuer.",
        "password.current": "Mot de passe actuel",
        "password.new": "Nouveau mot de passe (12 caractères au moins)",
        "password.confirm": "Confirmation",
        "password.mismatch": "La confirmation ne correspond pas.",
        "password.changed": "Mot de passe modifié.",
        "home.title": "Accueil",
        "home.welcome": "Bienvenue",
        "home.roles": "Vos attributions",
        "home.none": "Aucune attribution : contactez un administrateur.",
        "users.title": "Utilisateurs",
        "users.new": "Créer un utilisateur",
        "users.display_name": "Nom affiché",
        # Libellé d'interface, pas un secret (faux positif bandit B105).
        "users.temp_password": "Mot de passe temporaire",  # nosec B105
        "users.status": "État",
        "users.active": "actif",
        "users.inactive": "désactivé",
        "users.locked": "verrouillé",
        "users.mfa": "MFA",
        "users.create": "Créer",
        "user.bindings": "Attributions",
        "user.grant": "Attribuer",
        "user.revoke": "Retirer",
        "user.role": "Rôle",
        "user.perimeter": "Périmètre",
        "user.global": "global",
        "user.actions": "Actions sur le compte",
        # Libellé d'interface, pas un secret (faux positif bandit B105).
        "user.reset_password": "Réinitialiser le mot de passe",  # nosec B105
        "user.reset_mfa": "Réinitialiser le MFA",
        "user.unlock": "Déverrouiller",
        "user.disable": "Désactiver",
        "user.enable": "Réactiver",
        "perimeters.title": "Périmètres",
        "perimeters.name": "Nom",
        "perimeters.parent": "Parent",
        "perimeters.root": "(racine : nouveau client)",
        "perimeters.create": "Créer",
        "perimeters.kind.client": "client",
        "perimeters.kind.site": "site",
        "perimeters.kind.project": "projet",
        "audit.title": "Journal d'audit applicatif",
        "audit.verify": "Vérifier l'intégrité de la chaîne",
        "audit.valid": "Chaîne intègre",
        "audit.broken": "Chaîne rompue à l'événement",
        "audit.checked": "événements vérifiés",
        "audit.when": "Date (UTC)",
        "audit.actor": "Auteur",
        "audit.action": "Action",
        "audit.target": "Cible",
        "audit.details": "Détails",
        "pager.previous": "Précédent",
        "pager.next": "Suivant",
        "error.title": "Erreur",
        "error.403": "Accès refusé.",
        "error.404": "Ressource introuvable.",
        "error.400": "Requête invalide.",
        "error.back": "Retour à l'accueil",
        "done": "Opération effectuée.",
    }
}


def translate(key: str, lang: str = "fr") -> str:
    """Retourne la chaîne ``key`` dans la langue ``lang`` (la clé elle-même si absente)."""
    return CATALOG.get(lang, {}).get(key, key)
