# Guide — ajouter un constructeur

Ce guide décrit l'ajout d'un format de configuration (parseur et renderer). PAN-OS
(`parsers/paloalto`, `renderers/paloalto`) sert d'exemple de référence. Règles absolues :
- aucune traduction directe entre constructeurs : tout passe par le NIR ;
- jeux synthétiques uniquement (RFC 5737 / 3849, `example.com`) ;
- aucune dépendance nouvelle sans ADR.

## 1. ADR de correspondance
Rédiger `docs/adr/NNNN-correspondance-<constructeur>-nir.md` sur le modèle de l'ADR-0012. Il
décrit :
- la structure (équipement, contextes, objets) et les règles ;
- ce qui reste non analysé ;
- les approximations et leur criticité dans le rapport.

Toute valeur par défaut ou tout comportement constructeur dont la référence exacte n'est pas
certaine est listé sous **« Points à vérifier — `reference_a_verifier: true` »** et signalé au
responsable.

## 2. Constantes
Créer `src/fwaudit/vendors/<constructeur>.py` :
- `PARSER_NAME` (`<constructeur>.<format>`) et `PARSER_VERSION` ;
- les clés d'extension, **toutes** préfixées `<constructeur>.` (le NIR refuse les autres) ;
- les tables de correspondance (actions, protocoles, objets prédéfinis), avec leur source.

Parseur et renderer importent ces constantes ; ils ne s'importent jamais l'un l'autre (test
d'architecture).

## 3. Parseur
Le paquet `src/fwaudit/parsers/<constructeur>/` expose une classe conforme au protocole
`fwaudit.parsers.base.Parser` :
- `detect(data)` : reconnaissance **par le contenu** (premiers kilo-octets), rapide et sans
  expression régulière à risque (ancrée, sans quantificateurs imbriqués) ;
- `parse(request)` : produit un `ParseResult` (NIR validé et rapport) ou lève `ValidationError`.

Exigences :
- XML via `fwaudit.core.xml` uniquement : lxml n'est importé nulle part ailleurs, aucun `DOCTYPE`
  n'est accepté, la profondeur est bornée.
- Les secrets sont masqués **avant** toute analyse (`fwaudit.model.secrets`).
- Le parseur est sans perte : ce qui n'est pas compris devient un `UnparsedBlock` (secrets
  masqués), avec ce qu'il faut en extension pour le réinsérer à sa place.
- Le parseur n'élargit jamais une règle : un critère absent ou ambigu n'est pas « any ». La règle
  reste non analysée et le rapport reçoit un point BLOQUANT.
- Il ne fait ni accès à la base, ni appel réseau, ni écriture de fichier : il s'exécute dans le
  sous-processus borné (ADR-0008).

Enregistrer le parseur dans `PARSERS` (`src/fwaudit/parsers/registry.py`). L'ordre compte : la
première détection positive l'emporte.

## 4. Renderer
Le paquet `src/fwaudit/renderers/<constructeur>/` expose une classe conforme à
`fwaudit.renderers.base.Renderer`, enregistrée dans `RENDERERS`.

Le renderer :
- ne produit qu'un texte exporté et ne pousse jamais rien vers un équipement ;
- signale chaque élément NIR non traduisible en LOSS et chaque secret à ressaisir en WARNING ;
- réinsère les blocs non analysés de son propre constructeur ; ceux d'un autre constructeur
  donnent un point LOSS ;
- adapte un NIR venu d'un autre constructeur (noms valides et uniques, objets sans équivalent) : voir
  `renderers/foreign.py`, qui le fait à partir d'un `Traits` ;
- n'écrit jamais active une autorisation qui a perdu un critère.

## 5. Tests
- Fixtures synthétiques dans `tests/fixtures/synthetic/parsers/<constructeur>/` : un cas simple, un
  cas multi-contextes et un cas limite. Le hook `block-real-data` doit passer sans exception.
- **Aller-retour** : natif → NIR → natif → NIR, équivalent (`nir_equivalent`) sur chaque fixture.
  Le rendu doit être stable (deux rendus identiques).
- **Propriétés** (hypothesis) :
  - mutations de fixtures (suppression, duplication, texte) ;
  - octets et arbres aléatoires.

  Attendu : jamais d'exception autre que `ValidationError`, jamais de NIR invalide.
- Couverture ≥ 95 % sur `parsers/`.
- **Conversion** : ajouter les fixtures à `SOURCES` dans `tests/unit/conversion/test_engine.py`. Chaque
  équipement y est converti vers tous les autres constructeurs, relu, et toute règle qui diffère doit
  figurer au rapport (ADR-0020).

## 6. Intégration
L'import web et API, le worker et le stockage sont génériques : un parseur enregistré est
utilisable sans autre changement. Mettre à jour :
- le `CHANGELOG.md` ;
- le texte d'aide de la page d'import (`imports.help` dans `web/i18n.py`).
