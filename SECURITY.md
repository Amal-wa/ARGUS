# Politique de sécurité

ARGUS est un **projet de stage** : c'est un démonstrateur, sans version maintenue en production.
Les signalements restent les bienvenus. Ils sont traités au mieux, sans délai garanti.

## Signaler une vulnérabilité

- N'ouvrez **pas** d'issue publique contenant des détails exploitables.
- Utilisez le signalement privé de GitHub : onglet **Security** du dépôt, puis
  **Report a vulnerability**.
- Indiquez le composant concerné, les étapes pour reproduire et l'impact observé.

## Périmètre

| Dans le périmètre | Hors périmètre |
|---|---|
| `services/` (gateway, Isolation Forest, jobs ML, détecteur, dashboard) | `tools/traffic-generator` : outil de démonstration lancé depuis l'hôte |
| `policies/` (politiques Rego) | Identifiants de développement du compose : connus et documentés |
| `docker/` (compose, initialisation de Vault et des certificats mTLS) | Compromission de l'hôte ou du démon Docker |

## Mesures en place

Les contrôles de sécurité, chacun avec un lien vers son code, sont décrits dans la section
[Fonctions de sécurité du README](README.md#fonctions-de-sécurité). Les menaces considérées, avec
les mesures et les risques résiduels, sont dans le [modèle de menaces](docs/threat-model.md).

## Limites connues

Elles sont listées dans le [README](README.md#limites-connues). Les principales :
- Vault tourne en mode dev ;
- les échanges Gateway↔{Vault, PostgreSQL, Redis} sont en clair ;
- la liste de révocation des `jti` n'est jamais alimentée.

## Secrets

- Les fichiers `.env` et `tools/traffic-generator/persona_secrets.json` sont exclus du dépôt
  ([`.gitignore`](.gitignore)).
- La clé de signature des JWT et la clé de chiffrement des secrets TOTP restent dans Vault
  Transit : le gateway ne les manipule jamais en clair.
- Les identifiants présents dans le dépôt sont des valeurs de développement : celles du compose
  et les valeurs par défaut des scripts de démonstration.
