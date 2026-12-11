# consigne

Coffre + règles + relais + interception TLS locale + journal. **Go, bibliothèque standard seule, `CGO_ENABLED=0`, 0 dépendance** (`go.mod` sans `require`, pas de `go.sum`). Pas d'application graphique : un binaire en ligne de commande. Licence Apache-2.0.

Les agents ne manipulent que des faux jetons ; la vraie clé n'existe que dans le coffre et, au dernier moment, sur le fil vers l'hôte autorisé. L'adaptateur TypeScript du contrat `Broker` est `@agentproto/secrets-broker-local`.

## Ce que l'agent voit / ne voit pas
L'agent ne reçoit qu'un **faux jeton** (même préfixe, alphabet et longueur qu'une vraie clé, ASCII strict). La vraie valeur n'existe que dans des tampons hors tas (`mmap` + `mlock`, effacés au verrouillage) et, au dernier moment, sur le fil vers l'hôte autorisé : le proxy met un marqueur à la place du jeton dans la requête Go, et la connexion (`injectConn`) remplace le marqueur à l'écriture, dans un tampon temporaire effacé aussitôt.

## Commandes
```
consigne init  [--state DIR]           # coffre AES-256-GCM (PBKDF2-HMAC-SHA256 600 000 tours), AC locale
consigne serve [--listen 127.0.0.1:8899] [--unknown open|closed] [--auto-lock 30m] [--passphrase-file F]
consigne unlock | lock | status | list | log [-n N] | verify-log
consigne add NOM --origin https://api.exemple.com [--env VAR] [--location header:authorization:bearer] [--allow-write] < valeur
consigne run [--label L] -- COMMANDE…  # session propre, faux jetons en variables, proxy + AC dans 7 variables
```
Lecture seule par défaut (`GET/HEAD/OPTIONS`), écriture : `--allow-write`. La valeur se lit sur l'entrée standard (sans écho au terminal), jamais dans les arguments.

## Modes
- **Relais** : `/relay/<nom-du-secret-en-minuscules>/…` ; la route désigne l'amont, jamais l'en-tête Host.
- **Proxy HTTP** (forme absolue) et **CONNECT** : hôte à règle → interception TLS (AC locale, SNI et Host intérieur = hôte du CONNECT) ; hôte sans règle → tunnel aveugle (`--unknown open`) ou refus (`closed`).
- Pas de connexion persistante côté proxy (une requête par connexion), HTTP/1.1 dans le tunnel intercepté (HTTP/2 passe en tunnel aveugle).

## Build d'essai
`go build -tags testadapter` ajoute l'adaptateur `/_test/*` (contrat d'une suite d'attaques en boîte noire, hors dépôt). **Jamais dans le binaire de production.**

## Vérifications
`go test ./...` · `scripts/e2e.mjs <binaire>` (production, bout en bout) · `scripts/memcheck.mjs <binaire testadapter>` · `scripts/leakcheck.sh <binaire testadapter> <suite-d-attaques.mjs> <dossier>`.

## CLI, scellement, doctor, sessions fermées
- `consigne help` : toutes les commandes ; options inconnues = erreur.
- `run --` : session **fermée par défaut** (hôtes sans règle refusés, y compris tunnels aveugles) ; `--allow-host H` pour des exceptions, `--open` pour l'ancien comportement.
- `doctor [--json]` : droits 0700/0600, socket, coffre, AC locale, chaîne du journal, environnement (noms seulement).
- Scellement `@agentproto/secrets` seal v1 (X25519 + HKDF-SHA256 + AES-256-GCM) : `seal-key`, `import`, `seal`, `unseal`, `seal-keygen`. Interop vérifiée : `scripts/interop-seal.mjs BIN BUNDLE_TS`.

## Profils fournisseurs et re-signature
- `consigne profiles` : anthropic, openai, github, qonto, stripe, fireworks (jeton injecté), ovh (`$1$`) et aws (SigV4) (re-signature).
- `add NOM --profile P` pré-remplit origines, méthodes, chemins, emplacement et préfixe du faux jeton ; `--allow-write`, `--read-only`, `--origin`, `--user` ajustent.
- Secrets composés (aws : 2-3 lignes sur l'entrée standard ; ovh : 3 lignes) : l'agent reçoit de faux AKID/clé/jeton ou AK/AS/CK, signe avec eux ; le courtier recalcule la signature avec les vraies clés (HMAC-SHA256 / SHA-1 écrits sur des tampons hors-tas, `internal/sign`).
- `migrate-env FICHIER.env [--apply] [--out MODELE]` : plan sans valeurs, modèle `$$SECRET[NOM]$$` / `$$SECRET[NOM.partie]$$`.
- Preuves : `scripts/e2e-profiles.mjs` (vrai `aws` CLI contre un serveur qui vérifie SigV4 avec les vraies clés).

## Serveur MCP et demandes d'accès
- `consigne mcp` : MCP (JSON-RPC 2.0, stdio) ; outils `secrets_list`, `secrets_profiles`, `secrets_status`, `secrets_audit_tail`, `secrets_request_access`, `secrets_request_status`. Jamais de valeur, de faux jeton ni de phrase de passe ; schémas fermés ; il ne parle qu'à `agent.sock` (API minimale, 0600).
- `requests [--all] [--json]`, `approve ID`, `deny ID` : l'humain décide ; `approve` étend la règle du secret (méthodes / préfixes de chemin), journalisé.
- Preuve : `scripts/e2e-mcp.mjs BINAIRE`. Contrat : AIP-19 v2 (manifeste `secrets/v2` et interface `Broker`, paquet `@agentproto/secrets`).
