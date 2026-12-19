"""Modèle neutre (NIR) : schémas versionnés, opérations ensemblistes, sérialisation.

Point d'entrée des parseurs, de l'audit, de la conversion et du durcissement : aucune de ces
fonctions ne manipule la syntaxe d'un constructeur sans passer par ce modèle (C9).
"""

from fwaudit.model.document import NIR_VERSION, NirDocument, from_json, json_schema_text, to_json
from fwaudit.model.equivalence import nir_equivalent

__all__ = [
    "NIR_VERSION",
    "NirDocument",
    "from_json",
    "json_schema_text",
    "nir_equivalent",
    "to_json",
]
