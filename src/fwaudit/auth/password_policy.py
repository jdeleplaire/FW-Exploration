"""Politique de mot de passe.

Orientation : l'ANSSI privilégie la **longueur** à la complexité imposée, et rappelle qu'un second
facteur réduit les exigences sur le mot de passe (*Recommandations relatives à l'authentification
multifacteur et aux mots de passe*, ANSSI, 2021). Les seuils exacts ci-dessous sont un choix du
projet, compatible avec cette orientation (``reference_a_verifier: true`` sur les valeurs).

Règles :
    * 12 à 128 caractères ;
    * différent de l'identifiant (et ne le contient pas) ;
    * pas un mot de passe trivial connu ;
    * pas une répétition d'un seul caractère.
"""

from __future__ import annotations

MIN_LENGTH = 12
MAX_LENGTH = 128  # borne haute : évite un déni de service par hachage de très longues entrées

# Courte liste embarquée de mots de passe triviaux (aucune liste distante : C5).
_TRIVIAL = frozenset(
    {
        "123456789012",
        "azertyuiopqs",
        "qwertyuiopas",
        "motdepasse123",
        "password1234",
        "administrateur",
        "fwaudit-admin",
        "changeme1234",
    }
)


def password_problems(password: str, *, username: str) -> list[str]:
    """Liste les règles non respectées par ``password``.

    Args:
        password: Mot de passe proposé.
        username: Identifiant du compte concerné.

    Returns:
        La liste des problèmes (messages en français), vide si le mot de passe est acceptable.
    """
    problems: list[str] = []
    if len(password) < MIN_LENGTH:
        problems.append(f"Le mot de passe doit contenir au moins {MIN_LENGTH} caractères.")
    if len(password) > MAX_LENGTH:
        problems.append(f"Le mot de passe ne doit pas dépasser {MAX_LENGTH} caractères.")
    lowered = password.lower()
    if username and username.lower() in lowered:
        problems.append("Le mot de passe ne doit pas contenir l'identifiant.")
    if lowered in _TRIVIAL:
        problems.append("Ce mot de passe est trop courant.")
    if password and len(set(password)) == 1:
        problems.append("Le mot de passe ne doit pas répéter un seul caractère.")
    return problems
