# Modèle de menaces — ARGUS (STRIDE)

Ce modèle de menaces est volontairement court. Chaque mesure citée renvoie au code qui
l'implémente, et chaque risque résiduel correspond à une limite connue du
[README](../README.md#limites-connues).

## Actifs

| Actif | Où il vit |
|---|---|
| Clé de signature des JWT (Ed25519) | Vault Transit, clé `gateway-jwt` : elle n'en sort jamais |
| Secrets TOTP | PostgreSQL, chiffrés par Vault Transit (clé `totp-encryption`) |
| Mots de passe | PostgreSQL, hachés en Argon2 |
| Refresh tokens | Cookie httpOnly côté client ; seul leur hash SHA-256 est stocké en base |
| Journal des décisions | Table `opa_decision_log`, chaînée par hash |
| Modèles ML et seuils | Volume `models-volume` et clés Redis `model:*` |
| Politiques d'autorisation | Bundle Rego `policies/`, monté en lecture seule dans OPA |

## Frontières de confiance

1. **Client → gateway** : le seul point d'entrée public (port 8000, réseau `dmz_net`).
2. **Gateway → OPA et Isolation Forest** : mTLS, réseau `internal_net`. Ces deux services ne sont
   pas publiés sur l'hôte.
3. **Gateway → Vault, PostgreSQL et Redis** : réseau `internal_net`, **en clair**.
4. **Dashboard → gateway** : le dashboard (`monitoring_net`) passe par le port publié du gateway,
   comme un client ordinaire.
5. **Jobs ML → `models-volume`** : volume partagé entre `ml-trainer`, `canary-validator` et
   `isolation-forest`.

## Menaces STRIDE

| | Menace | Mesure en place | Risque résiduel |
|---|---|---|---|
| **S** | Jeton forgé ou altéré | Signature EdDSA vérifiée avec la clé publique de Vault ; `alg` imposé à `EdDSA` ; contrôle de `iss`, `aud` et `exp` ([`core/security.py`](../services/api-gateway/app/core/security.py)) | — |
| **S** | Jeton d'accès volé et rejoué | Durée de vie courte (15 min par défaut) ; step-up TOTP sur les actions sensibles ; règle « IP distinctes » ([`adaptive_access.rego`](../policies/risk/adaptive_access.rego)) | Révocation par `jti` jamais alimentée : le jeton reste valide jusqu'à `exp`, même après une déconnexion |
| **S** | Vol de refresh token | Cookie httpOnly ; rotation à usage unique ; un jeton rejoué révoque toute la famille ([`services/auth.py`](../services/api-gateway/app/services/auth.py)) | — |
| **S** | Force brute sur les mots de passe ou les codes TOTP | Limitation de débit par IP et par utilisateur ([`rate_limit.py`](../services/api-gateway/app/middleware/rate_limit.py)) ; verrouillage MFA ; anti-rejeu des codes TOTP ([`mfa_challenge.py`](../services/api-gateway/app/services/mfa_challenge.py)) | — |
| **S** | Usurpation d'OPA ou d'Isolation Forest par un conteneur interne | mTLS avec une CA émise par Vault PKI ; échec au démarrage si un certificat manque ([`core/tls.py`](../services/api-gateway/app/core/tls.py)) | Pas de mTLS vers Vault, PostgreSQL et Redis |
| **S** | IP falsifiée via `X-Forwarded-For` | En-tête pris en compte seulement si le pair direct est un proxy de confiance ([`middleware/context.py`](../services/api-gateway/app/middleware/context.py)) | — |
| **T** | Altération silencieuse du journal de décisions | Chaîne de hash SHA-256 et script de vérification ([`audit_hash_chain.py`](../services/api-gateway/app/core/audit_hash_chain.py), [`verify_audit_integrity.py`](../services/api-gateway/scripts/verify_audit_integrity.py)) | La table `events` n'est pas chaînée |
| **T** | Modèle ML empoisonné ou dégradé | Promotion manuelle uniquement ; refus si la distribution de scores manque, si les dimensions diffèrent, ou si une revue canary l'a rejeté ([`promote_model.py`](../services/api-gateway/scripts/promote_model.py)) | Volume de modèles monté en écriture par tous les services qui l'utilisent |
| **T** | État MFA forgé directement dans Redis | Redis protégé par mot de passe ([`docker-compose.yml`](../docker/docker-compose.yml)) | Mot de passe partagé entre les services, sans ACL par service |
| **R** | Contestation d'une décision d'accès | Chaque décision OPA est journalisée (utilisateur, `jti`, ressource, action, IP, score, politique appliquée), puis chaînée ([`core/repositories.py`](../services/api-gateway/app/core/repositories.py)) | — |
| **I** | Lecture cross-origin des réponses ou de la session | CORS en liste blanche, jamais `*` ([`app/main.py`](../services/api-gateway/app/main.py)) ; en-têtes CSP et `nosniff` ([`security_headers.py`](../services/api-gateway/app/middleware/security_headers.py)) | — |
| **I** | Fuite de secrets TOTP depuis la base | Secrets chiffrés par Vault Transit ([`mfa_enrollment.py`](../services/api-gateway/app/services/mfa_enrollment.py)) | Vault en mode dev, en mémoire, avec un token racine de développement |
| **I** | Écoute du trafic interne | mTLS sur Gateway↔OPA et Gateway↔Isolation Forest | Gateway↔{Vault, PostgreSQL, Redis} en clair |
| **D** | Saturation de l'API | Limitation de débit par IP et par utilisateur | — |
| **D** | Panne d'OPA ou d'Isolation Forest | Refus par défaut : réponse 503, jamais d'accès accordé ([`middleware/gateway.py`](../services/api-gateway/app/middleware/gateway.py)) | Disponibilité dégradée volontairement : la sécurité prime |
| **E** | Lecteur ou éditeur accédant à `/users` ou `/monitoring` | Ces routes sont réservées à `admin` pour toute action ([`rbac.rego`](../policies/authz/rbac.rego)) | — |
| **E** | Abus d'un compte légitime : énumération, action destructive | Règles adaptatives indépendantes du score ML : step-up, puis refus pour une énumération massive ; ticket MFA à usage unique lié à l'action ([`decision.rego`](../policies/authz/decision.rego), [`mfa.rego`](../policies/risk/mfa.rego)) | — |
| **E** | Jeton d'enrôlement MFA utilisé hors enrôlement | Jeton cantonné à `/mfa/enroll`, réponse 403 ailleurs ([`middleware/gateway.py`](../services/api-gateway/app/middleware/gateway.py)) | — |

## Hors périmètre

- Compromission de l'hôte ou du démon Docker.
- Chaîne d'approvisionnement : il n'y a pas encore de scan de dépendances.
- Durcissement de production de Vault (stockage persistant, unseal, politiques d'accès).
