# ADR-0014 — Rapports PDF par un générateur interne, sans dépendance

- **Statut :** proposé (phase 4) — **à valider par le responsable du projet**
- **Date :** 2026-12-20
- **Décideurs :** responsable du projet (validation), agent de développement (proposition)

## Contexte
Critère de sortie de la phase 4 : « Rapport PDF/HTML généré ». Le HTML est produit par Jinja2,
déjà retenu (ADR-0003). Le PDF demande un outil.

Contraintes :
- C2 : dépendances largement adoptées, maintenues, en nombre minimal ;
- C7 : zéro CVE connue, CI bloquante ;
- C5 : hors ligne ;
- C1 : Python uniquement.

Les rapports contiennent des valeurs importées (noms d'objets, commentaires), donc non fiables.

## Options envisagées
1. **reportlab** (BSD) : mature et très répandu, mais dépend de Pillow, une bibliothèque de
   décodage d'images à l'historique de CVE fourni. Cette surface d'attaque est inutile pour des
   rapports qui ne contiennent aucune image. Il faudrait deux dépendances de plus à surveiller
   (C7), et le paquet est lourd.
2. **fpdf2** (LGPL-3.0) : léger et maintenu, mais dépend de Pillow, fontTools et defusedxml.
   La LGPL est à examiner pour une redistribution dans l'image.
3. **WeasyPrint** (HTML → PDF) : très bon rendu, mais nombreuses dépendances Python et
   bibliothèques système (Pango, HarfBuzz…), qui alourdissent l'image minimale (ADR-0009).
4. **Générateur interne minimal** (`reports/pdf.py`, environ 250 lignes) : texte seul, polices
   standard (Courier et Courier-Bold, jamais embarquées), encodage WinAnsi, flux compressés
   par zlib (bibliothèque standard), pages A4 numérotées.

## Décision proposée
Option 4.
- **Aucune dépendance, aucun décodeur d'images.** La surface d'attaque se limite à ce que le
  projet écrit et teste.
- **Échappement des valeurs importées.** Les caractères `(`, `)` et `\` sont échappés, et les
  octets hors ASCII imprimable écrits en octal : une valeur importée ne peut pas injecter
  d'opérateur PDF.
- **Chasse fixe.** Elle rend le retour à la ligne exact sans métriques de police.
- **Sortie déterministe**, ce qui la rend testable octet à octet.
- **Taille bornée.** 2 000 pages au plus ; au-delà, le rapport est tronqué avec une mention, les
  rapports CSV et JSON restant complets.
- **Validation.** La structure est vérifiée par les tests (en-tête, table de références croisées
  à 20 octets par entrée, `startxref`, `%%EOF`, nombre de pages). En développement, le fichier a
  été relu sans erreur par poppler (`pdfinfo`, `pdftotext`, `pdftoppm`).

## Conséquences
- **Limites assumées** :
  - mise en page sobre, en police à chasse fixe ;
  - pas d'images ni de graphiques ;
  - pas de PDF/A, pas de balisage d'accessibilité ;
  - un caractère hors cp1252 (par exemple `≠`) devient `?`.

  Le rapport HTML, autonome et complet, reste le format de lecture recommandé ; le PDF sert à
  l'archivage et à la diffusion.
- **Réversibilité.** Le contenu est préparé par `reports/view.py`, commun à tous les formats.
  Adopter une bibliothèque plus tard ne toucherait que `reports/pdf.py` et `reports/pdf_report.py`.
- **Révision** si le besoin évolue (graphiques, chartes graphiques clients, PDF/A) : une
  bibliothèque sera alors proposée par un nouvel ADR, avec sa fiche de dépendance.
