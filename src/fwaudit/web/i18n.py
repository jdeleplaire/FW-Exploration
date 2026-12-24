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
        "nav.imports": "Imports",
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
        "imports.title": "Imports de configurations",
        "imports.new": "Importer une configuration",
        "imports.perimeter": "Périmètre",
        "imports.file": "Fichier",
        "imports.max": "maximum",
        "imports.help": (
            "Format détecté d'après le contenu : PAN-OS, export Panorama, sauvegarde FortiOS "
            "(FortiGate, ou révision téléchargée depuis FortiManager), politique "
            "Check Point (archive ou JSON de la Management API), système Gaia "
            "(show configuration), Cisco ASA et FTD (show running-config) politique Cisco FMC "
            "(archive ou JSON de l'API REST) et Juniper SRX (show configuration, de préférence "
            "avec « | display set »). Le fichier est chiffré, puis analysé dans un "
            "processus isolé ; l'original n'est jamais restitué."
        ),
        "imports.submit": "Importer",
        "imports.when": "Date (UTC)",
        "imports.filename": "Fichier",
        "imports.parser": "Analyseur",
        "imports.status": "État",
        "imports.status.queued": "en attente",
        "imports.status.succeeded": "analysé",
        "imports.status.failed": "refusé",
        "imports.job.queued": "en file",
        "imports.job.running": "en cours",
        "imports.job.succeeded": "terminé",
        "imports.job.failed": "échec",
        "imports.job.cancelled": "annulé",
        "imports.issues": "Bloquants / pertes / alertes",
        "imports.issues_legend": "Points du rapport : bloquants / pertes / avertissements.",
        "imports.none": "Aucun import visible.",
        "imports.detail": "Import",
        "imports.size": "Taille",
        "imports.error": "Motif",
        "imports.pending": "Analyse en attente ou en cours.",
        "imports.refresh": "Actualiser",
        "imports.summary": "Synthèse",
        "imports.stats.devices": "Équipements",
        "imports.stats.contexts": "Contextes (vsys)",
        "imports.stats.security_rules": "Règles de sécurité",
        "imports.stats.nat_rules": "Règles NAT",
        "imports.stats.addresses": "Objets et groupes d'adresses",
        "imports.stats.services": "Objets et groupes de services",
        "imports.stats.unparsed": "Blocs conservés sans analyse",
        "imports.download_nir": "Télécharger le NIR (JSON)",
        "imports.download_native": "Exporter la configuration régénérée",
        "imports.native_unavailable": (
            "Export natif indisponible pour un export de console centrale : la politique est "
            "recomposée par pare-feu géré."
        ),
        "imports.export_note": (
            "Export seulement : rien n'est jamais envoyé à un équipement. Les secrets ne sont pas "
            "restitués (références FWAUDIT-SECRET-REF à ressaisir)."
        ),
        "imports.report": "Rapport d'analyse",
        "imports.truncated": "Affichage limité aux premiers points :",
        "imports.severity": "Criticité",
        "imports.feature": "Fonction",
        "imports.element": "Élément",
        "imports.explanation": "Explication",
        "imports.action": "Action proposée",
        "imports.delete": "Supprimer l'import",
        "imports.back": "Retour aux imports",
        "severity.info": "information",
        "severity.warning": "avertissement",
        "severity.loss": "perte",
        "severity.blocking": "bloquant",
        "audits.title": "Audits",
        "audits.packs": "Packs de règles",
        "audits.run": "Lancer l'audit",
        "audits.none": "Aucun audit pour cet import.",
        "audits.detail": "Audit",
        "audits.import": "Import audité",
        "audits.requested": "Demandé le (UTC)",
        "audits.status.queued": "en attente",
        "audits.status.succeeded": "terminé",
        "audits.status.failed": "échec",
        "audits.pending": "Audit en attente ou en cours.",
        "audits.summary": "Synthèse",
        "audits.rules": "règles appliquées",
        "audits.with_findings": "avec au moins un constat",
        "audits.errors": "en erreur",
        "audits.downloads": "Rapports",
        "audits.warnings": "Avertissements",
        "audits.rule_errors": "Règles non évaluées (erreur) : leurs constats éventuels manquent.",
        "audits.coverage": "Couverture de l'analyse : points non examinés.",
        "audits.to_verify": (
            "Références à vérifier : la référence exacte de ces règles n'a pas encore été "
            "confirmée sur le document source."
        ),
        "audits.findings": "Constats",
        "audits.truncated": "Affichage limité aux premiers constats ; les rapports sont complets :",
        "audits.rule": "Règle",
        "audits.element": "Élément",
        "audits.message": "Constat",
        "audits.reference": "Référence",
        "audits.verify": "à vérifier",
        "audits.remediation": "Remédiation",
        "audits.no_findings": "Aucun constat.",
        "audits.back": "Retour à l'import",
        "audit_severity.critical": "Critique",
        "audit_severity.high": "Élevée",
        "audit_severity.medium": "Moyenne",
        "audit_severity.low": "Faible",
        "audit_severity.info": "Information",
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
