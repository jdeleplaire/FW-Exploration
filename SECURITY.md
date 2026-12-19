# Politique de sécurité

## Signaler une vulnérabilité
Ne pas ouvrir d'issue publique. Utiliser **GitHub → Security → Report a vulnerability**
(signalement privé) ou contacter directement le mainteneur.

## Engagements du projet
- Aucune dépendance avec CVE connue au moment d'une release (contrôle `pip-audit` + scan d'image, bloquant en CI).
- Scan quotidien des dépendances ; correctif publié sous forme de paquet de mise à jour signé.
- SBOM CycloneDX publié avec chaque release.
- Aucune donnée réelle dans le dépôt ; secrets détectés par gitleaks avant commit et en CI.

## Clé de signature des mises à jour
La clé privée Ed25519 n'est **jamais** stockée dans le dépôt ni sur un poste de développement connecté
de manière permanente. Sa gestion (génération, stockage, rotation, révocation) est décrite dans un ADR dédié.
