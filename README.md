# ARGUS — passerelle API Zero Trust

> **Projet de stage.** Démonstrateur, pas un déploiement de production : les limites connues sont
> listées [plus bas](#limites-connues).

ARGUS est une passerelle API où aucune requête n'est approuvée d'office, même avec un jeton
valide. Chaque requête est authentifiée, notée par un modèle de détection d'anomalies (Isolation
Forest), puis autorisée par un moteur de politiques (OPA). Celui-ci combine RBAC, score de risque
et règles adaptatives indépendantes du score. Chaque décision est journalisée dans une chaîne de
hash SHA-256 vérifiable.

---

## Problème adressé

Une API protégée par un simple jeton fait confiance à tout porteur de ce jeton. Un jeton volé,
un mot de passe compromis ou un compte légitime qui énumère des ressources passent donc
inaperçus. ARGUS applique les principes Zero Trust de NIST SP 800-207 :

- le **gateway** est le point d'application des politiques (PEP) ;
- **OPA** est le point de décision (PDP) ;
- la décision tient compte du contexte (comportement récent, IP, sensibilité de l'action) et pas
  seulement de l'identité ;
- une action sensible exige une nouvelle preuve (step-up TOTP).

---

## Architecture

```mermaid
flowchart LR
    B[Navigateur] --> D["Dashboard<br/>React · :5173"]
    D -->|"REST · :8000"| G
    C[Client API] -->|"REST · :8000"| G["API Gateway<br/>FastAPI · PEP"]
    G -->|mTLS| O["OPA<br/>politiques Rego · PDP"]
    G -->|mTLS| IF["Isolation Forest<br/>score de risque"]
    G --> V["Vault<br/>Transit · PKI"]
    G --> P[("PostgreSQL<br/>événements · journal chaîné")]
    G --> R[("Redis<br/>fenêtres glissantes · anti-rejeu")]
    BD["Behavioral detector<br/>daemon"] --> R
    BD --> P
    T["ml-trainer<br/>job"] --> P
    T --> M[("models-volume")]
    CV["canary-validator<br/>job"] --> M
    IF --> M
```

### Parcours d'une requête

Implémenté dans [`middleware/gateway.py`](services/api-gateway/app/middleware/gateway.py) :

1. limitation de débit par IP ;
2. vérification du JWT : signature EdDSA, émetteur, audience, expiration ;
3. limitation de débit par utilisateur ;
4. contrôle de la liste de révocation des `jti` ;
5. construction du vecteur de 16 caractéristiques, puis score Isolation Forest ;
6. décision OPA : `allow`, `deny` (403) ou `step_up` (401 avec un défi TOTP) ;
7. écriture de la décision dans `opa_decision_log`, chaînée par hash.

Si OPA est injoignable, le gateway refuse la requête (503) : il ne la laisse jamais passer.

### Les trois couches de décision

Elles sont **indépendantes** et doivent toutes être franchies :

| Couche | Rôle | Code |
|---|---|---|
| RBAC | `reader` lit, `editor`/`admin` écrivent, seul `admin` supprime ou accède à `/users` et `/monitoring` | [`policies/authz/rbac.rego`](policies/authz/rbac.rego) |
| Score ML | Comportement récent comparé au seuil calibré du modèle actif ; absent tant qu'aucun modèle n'est promu | [`services/isolation-forest`](services/isolation-forest/app/main.py), [`services/feature_vector.py`](services/api-gateway/app/services/feature_vector.py) |
| Règles adaptatives | IP distinctes, énumération de ressources, actions sensibles (`delete`, `/users`), accès à l'audit, modèle indisponible : step-up ou deny **même sans score ML** | [`policies/risk/adaptive_access.rego`](policies/risk/adaptive_access.rego) |

Les trois sont combinées dans [`policies/authz/decision.rego`](policies/authz/decision.rego). La
validation du step-up MFA est décrite dans [`policies/risk/mfa.rego`](policies/risk/mfa.rego).

---

## Fonctions de sécurité

| Fonction | Implémentation | Code |
|---|---|---|
| Signature des JWT | EdDSA (Ed25519) signé par **Vault Transit** : la clé privée ne quitte jamais Vault ; tout `alg` autre que `EdDSA` est rejeté | [`services/token_service.py`](services/api-gateway/app/services/token_service.py), [`core/vault.py`](services/api-gateway/app/core/vault.py), [`core/security.py`](services/api-gateway/app/core/security.py) |
| Mots de passe | Argon2 ; vérification à temps constant, y compris pour un e-mail inconnu (hash factice) | [`services/auth.py`](services/api-gateway/app/services/auth.py) |
| Refresh tokens | Cookie httpOnly, stocké haché (SHA-256), rotatif et à usage unique : un jeton rejoué révoque toute sa famille de sessions | [`services/auth.py`](services/api-gateway/app/services/auth.py), [`core/refresh_cookie.py`](services/api-gateway/app/core/refresh_cookie.py) |
| MFA TOTP | Secrets chiffrés par Vault Transit ; anti-rejeu d'un code dans Redis ; verrouillage après échecs répétés | [`core/totp.py`](services/api-gateway/app/core/totp.py), [`services/mfa_enrollment.py`](services/api-gateway/app/services/mfa_enrollment.py), [`services/mfa_challenge.py`](services/api-gateway/app/services/mfa_challenge.py) |
| Step-up sur action sensible | Ticket à usage unique, lié à (utilisateur, `jti`, route, action), indépendant du score ML | [`policies/risk/mfa.rego`](policies/risk/mfa.rego), [`services/mfa_challenge.py`](services/api-gateway/app/services/mfa_challenge.py) |
| mTLS interne | Gateway↔OPA et Gateway↔Isolation Forest ; certificats émis par la PKI de Vault au démarrage ; échec au démarrage si un certificat manque, jamais de repli en clair | [`core/tls.py`](services/api-gateway/app/core/tls.py), [`core/opa_client.py`](services/api-gateway/app/core/opa_client.py), [`docker/vault-init.sh`](docker/vault-init.sh) |
| Journal d'audit chaîné | Chaque ligne de `opa_decision_log` contient le hash SHA-256 de la précédente ; script de vérification en lecture seule | [`core/audit_hash_chain.py`](services/api-gateway/app/core/audit_hash_chain.py), [`core/repositories.py`](services/api-gateway/app/core/repositories.py), [`scripts/verify_audit_integrity.py`](services/api-gateway/scripts/verify_audit_integrity.py) |
| Limitation de débit | Compteurs Redis par IP et par utilisateur, fenêtre de 60 s, seuils configurables | [`middleware/rate_limit.py`](services/api-gateway/app/middleware/rate_limit.py) |
| IP client | `X-Forwarded-For` n'est pris en compte que si le pair direct est un proxy de confiance (`TRUSTED_PROXIES`) | [`middleware/context.py`](services/api-gateway/app/middleware/context.py) |
| CORS | Liste blanche explicite (`CORS_ALLOWED_ORIGINS`), jamais `*` | [`app/main.py`](services/api-gateway/app/main.py) |
| En-têtes HTTP | CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy` ; HSTS si les cookies sont `Secure` | [`middleware/security_headers.py`](services/api-gateway/app/middleware/security_headers.py) |
| Cloisonnement réseau | Trois réseaux Docker (`dmz_net`, `internal_net`, `monitoring_net`) ; OPA et Isolation Forest ne sont pas publiés sur l'hôte ; Redis protégé par mot de passe | [`docker/docker-compose.yml`](docker/docker-compose.yml) |

---

## Cycle de vie du modèle ML

```
ml-trainer → candidat (.joblib + Redis)
   → canary-validator (compare au modèle actif sur le trafic réel)
      → revue humaine (dashboard : Confirm / Reject)
         → scripts/promote_model.py (acte humain, jamais automatique)
            → modèle actif (Isolation Forest le recharge)
```

[`promote_model.py`](services/api-gateway/scripts/promote_model.py) refuse un candidat dans trois cas :
- il n'a pas de distribution de scores ;
- ses dimensions ne correspondent plus au vecteur actuel ;
- un humain a **rejeté** une comparaison canary pour cette version.

Un candidat jamais revu peut être promu : le rejet est un veto, la revue n'est pas obligatoire.

---

## Composants

| Composant | Nature | Rôle |
|---|---|---|
| [`api-gateway`](services/api-gateway) | REST (FastAPI) | Seul point d'entrée public : authentification, scoring, autorisation, audit |
| [`policies/`](policies) | Bundle OPA / Rego | RBAC, règles adaptatives et MFA, avec leurs tests |
| [`isolation-forest`](services/isolation-forest) | REST interne (mTLS) | `/score` et `/health`, non publié sur l'hôte |
| [`ml-trainer`](services/ml-trainer) | Job (profil `jobs`) | Entraîne un modèle candidat puis s'arrête |
| [`canary-validator`](services/canary-validator) | Job (profil `jobs`) | Compare un candidat au modèle actif puis s'arrête |
| [`behavioral-detector`](services/behavioral-detector) | Daemon | Analyse périodique des fenêtres Redis (énumération de ressources, IP multiples) |
| [`dashboard`](services/dashboard) | SPA React | Supervision des décisions, anomalies, audit et revue canary ; ne parle qu'au gateway |
| [`tools/traffic-generator`](tools/traffic-generator) | Outil hors conteneur | Trafic synthétique : personas normales et scénarios d'attaque |

---

## Démarrage rapide (Windows · PowerShell · Docker)

Prérequis : Docker Desktop et Git.

```powershell
git clone https://github.com/Amal-wa/ARGUS.git
cd ARGUS
Copy-Item services\api-gateway\.env.example services\api-gateway\.env
docker compose -f docker/docker-compose.yml up -d
docker compose -f docker/docker-compose.yml ps
```

Les services `postgres`, `redis`, `vault`, `opa`, `isolation-forest` et `behavioral-detector` ont un
healthcheck. `api-gateway` et `dashboard` n'en ont pas : l'état `Up` suffit pour eux.

| Service | URL locale |
|---|---|
| API Gateway (Swagger) | http://localhost:8000/docs |
| Dashboard | http://localhost:5173 |

Créer les comptes de démonstration et les données métier, une fois les conteneurs démarrés :

```powershell
docker exec zt-api poetry run python scripts/seed_users.py
docker exec zt-api poetry run python scripts/seed_business_data.py
```

Le mot de passe des comptes de démonstration vient de `SEED_USER_PASSWORD`, avec une valeur par
défaut dans [`scripts/seed_users.py`](services/api-gateway/scripts/seed_users.py).

Entraîner puis comparer un modèle :

```powershell
docker compose -f docker/docker-compose.yml run --rm ml-trainer
docker compose -f docker/docker-compose.yml run --rm canary-validator
```

Vérifier l'intégrité du journal d'audit (lecture seule) :

```powershell
docker exec zt-api poetry run python scripts/verify_audit_integrity.py
```

Arrêter : `docker compose -f docker/docker-compose.yml down` (ajoutez `-v` pour effacer aussi les volumes).

> ⚠️ **Redémarrer après un `down`** : Vault (mode dev) repart vide, alors que le volume
> `mtls-certs` garde les certificats du lancement précédent. `vault-init` détecte ce désaccord et
> s'arrête, ce qui bloque le démarrage. Videz ce volume, qui ne contient que des certificats
> régénérés à chaque lancement, puis relancez :
>
> ```powershell
> docker compose -f docker/docker-compose.yml down
> docker volume rm docker_mtls-certs
> docker compose -f docker/docker-compose.yml up -d
> ```

---

## Tests

Chaque service Python a sa suite pytest :

```powershell
cd services\api-gateway
poetry install
poetry run pytest
```

La même commande s'applique dans `services/isolation-forest`, `services/ml-trainer`,
`services/canary-validator`, `services/behavioral-detector` et `tools/traffic-generator`. Certains
tests du gateway exigent un PostgreSQL actif : ils sont ignorés (`skipped`) sinon.

Politiques Rego, sans installer OPA :

```powershell
docker run --rm -v "${PWD}\policies:/policies:ro" openpolicyagent/opa:1.18.1 test /policies -v
```

Dashboard :

```powershell
cd services\dashboard
npm ci
npm test
```

---

## Stack technique

| Couche | Technologies |
|---|---|
| Gateway | Python 3.11+, FastAPI 0.115, SQLAlchemy 2 (asyncio), Alembic, `cryptography`, `argon2-cffi`, Redis |
| Politiques | Open Policy Agent 1.18 (Rego), schéma d'entrée JSON ([`policies/schemas/input.json`](policies/schemas/input.json)) |
| ML | scikit-learn (Isolation Forest), NumPy, joblib |
| Secrets & PKI | HashiCorp Vault 1.20 (moteurs Transit et PKI) |
| Données | PostgreSQL 15 (image `pgvector/pgvector`), Redis 7 |
| Dashboard | React 18, TypeScript, Vite, Recharts, Vitest |
| Conteneurs | Docker Compose ([`docker/docker-compose.yml`](docker/docker-compose.yml)) |

---

## Limites connues

- **Vault en mode dev** : stockage en mémoire, régénéré à chaque `docker compose up`, avec un
  token racine de développement.
- **Le mTLS ne couvre que Gateway↔OPA et Gateway↔Isolation Forest.** Les échanges
  Gateway↔{Vault, PostgreSQL, Redis} restent en clair sur `internal_net`.
- **Redis : un mot de passe partagé entre les services connectés**, sans ACL par service.
- **Seul `opa_decision_log` est chaîné par hash.** La table `events` (échecs d'authentification,
  dépassements de débit) ne l'est pas.
- **La liste de révocation des `jti` est lue mais jamais alimentée.** Le gateway refuse un jeton
  dont le `jti` figure dans Redis (`revoked:jti:<jti>`), mais aucun code du dépôt, hors tests,
  n'écrit cette clé. Un jeton d'accès reste donc valide jusqu'à son expiration, même après une
  déconnexion.
- **Identifiants de développement dans le compose** (PostgreSQL, Redis, Vault).
- **Redémarrage après un `down`** : il faut vider le volume `mtls-certs` (voir le démarrage rapide),
  car Vault en mode dev ne conserve pas la PKI qui a signé les certificats.
- **Pas de scan de dépendances.** La CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) lance
  pytest pour chaque service, ruff, `tsc` + vitest du dashboard, `opa test` et Gitleaks, mais
  n'audite pas les dépendances.

---

## Contexte

Projet réalisé dans le cadre d'un stage.

## Auteur

**Amel Ben Khalifa** — [github.com/Amal-wa](https://github.com/Amal-wa)
