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
- `consigne profiles` : anthropic, openai, github, qonto, stripe, fireworks (jeton injecté), ovh (`$1$`) et aws (SigV4) (re-signature), plus vos profils utilisateur.
- **Profils utilisateur** : `profile create NOM --origin https://hôte [--method M…] [--path-prefix P…] [--location header:NOM:SCHÉMA[:UTILISATEUR]] [--env VAR] [--fake-prefix P…] [--title T] [--note T]`, `profile list|show|update|rm`. Stockés dans `<état>/profiles.d/NOM.json` (0600, rien de secret) et fusionnés avec le catalogue intégré : un profil utilisateur du même nom le surcharge (`profile rm` retire la surcharge). Origines en `https://` seulement, joker uniquement en tête d'un domaine (`https://*.exemple.com`), noms en `[a-z0-9][a-z0-9_-]*`. `profile rm` refuse un profil purement intégré et un profil encore utilisé par un secret (sauf `--force`). `add --profile`, `profiles` et le serveur MCP (`secrets_profiles`) utilisent la fusion.
- **Noms de secrets** : forme libre `service/compte/environnement` (`stripe/acme/test`, `google/alice@example.com/password`) ; segments en `[A-Za-z0-9_.@+-]` séparés par `/`, 128 caractères au plus ; refusés : segment vide, `.`, `..`, `/` initial ou final, octet de contrôle. Le nom n'est jamais un chemin de fichier (coffre unique) ni une variable d'environnement (`--env`). Dans le relais, `/` devient `~` : `/relay/stripe~acme~test/…`. La valeur garde ses 8 octets minimum.
- **Cycle de vie des secrets** : `list [PRÉFIXE]` (ex. `list stripe/`), `update NOM [--origin … --method … --path-prefix … --location … --allow-write|--read-only --allow-private|--deny-private]` (règle seulement, jamais la valeur), `rotate NOM` (nouvelle valeur sur l'entrée standard, règle et variable conservées ; secrets composés : une ligne par partie), `rename ANCIEN NOUVEAU` (même valeur, règle et faux jeton ; refuse si le nouveau nom existe ; les demandes d'accès en attente suivent). Chaque geste est journalisé ; aucune valeur n'est affichée ni passée en argument.
- `add NOM --profile P` pré-remplit origines, méthodes, chemins, emplacement et préfixe du faux jeton ; `--allow-write`, `--read-only`, `--origin`, `--user` ajustent.
- Secrets composés (aws : 2-3 lignes sur l'entrée standard ; ovh : 3 lignes) : l'agent reçoit de faux AKID/clé/jeton ou AK/AS/CK, signe avec eux ; le courtier recalcule la signature avec les vraies clés (HMAC-SHA256 / SHA-1 écrits sur des tampons hors-tas, `internal/sign`).
- `migrate-env FICHIER.env [--apply] [--out MODELE]` : plan sans valeurs, modèle `$$SECRET[NOM]$$` / `$$SECRET[NOM.partie]$$`.
- Preuves : `scripts/e2e-profiles.mjs` (vrai `aws` CLI contre un serveur qui vérifie SigV4 avec les vraies clés).

## Valeurs courtes, exec et fill (saisie guidée)
- `add … --allow-short` : autorise, pour CE secret seulement, une valeur de moins de 8 octets (1 minimum). Le défaut reste 8. L'option est dans la règle (visible dans `list`, « valeur courte permise ») et la création est tracée au journal chaîné. Retirer : `update NOM --deny-short`.
- `exec --secret NOM [--secret …] [--stdin-secret NOM [--stdin-newline]] -- CMD ARGS…` : le courtier lance la commande, remplace `{NOM}` dans les **arguments** (jamais dans l'environnement de l'enfant : PATH fixe `/usr/bin:/bin:/usr/sbin:/sbin`, HOME, LANG), filtre stdout/stderr (valeur et formes url, pour cent en deux casses, base64 et noyaux de concaténation `Basic base64(utilisateur:valeur)`, base32, hex, JSON ASCII, HTML, shell, `$'…'`, `%s` d'adb → `***` ; base64 coupé en lignes : sortie entièrement masquée) **avant** de tronquer à 8 Mio, et renvoie le code de sortie ; au délai, tout le groupe de processus est tué. Garde-fous dans la règle du secret :
  - `--exec-allow CMD[:préfixe d'arguments]` : liste blanche, chemin absolu résolu (liens suivis). Un préfixe dont le dernier mot est `{SECRET}` est **exact** : `--exec-allow '/usr/bin/adb:shell input text {SECRET}'` n'accepte que `shell input text {NOM}` (aucun argument libre, donc pas de `; echo {NOM}`). Les interpréteurs, lanceurs et outils réseau ou d'évaluation (`sh`, `env`, `python`, `curl`, `git`, `jq`, `sqlite3`…, noms versionnés compris : `python3.14`, `node22`) exigent un préfixe précis, sans `-c`/`-e`/`--eval`.
  - Le binaire (et ses dossiers parents) ne doit être modifiable ni par le groupe ni par tous, ni appartenir à un tiers ; sinon `--exec-pin` épingle son empreinte SHA-256 (`/chemin@sha256=…`), vérifiée à chaque appel.
  - `{NOM}` dans les arguments exige `--exec-argv` (la valeur est alors visible dans `ps`) ; sans cela, seul `--stdin-secret` est permis.
  - Valeur de moins de 8 octets (`--allow-short`) : exec refusé (un filtre par motifs sur une valeur courte est un oracle).
  Journal : noms des secrets, commande **modèle** (jamais la valeur), code de sortie ; les refus sont journalisés (`exec-denied`).
- `fill --secret NOM --cdp http://127.0.0.1:PORT --selector 'input[type=password]' [--page-url-prefix URL]` : écrit le secret dans un champ via Chrome DevTools (client WebSocket minimal, stdlib seule). Garde-fous :
  - point CDP : `127.0.0.1` ou `[::1]` seulement (pas de nom d'hôte, pas de redirection) ; `--fill-cdp URL` (règle) le fixe côté humain ; sinon le processus qui écoute doit être un navigateur Chromium connu (`lsof`), vérifié **avant** tout envoi de la valeur ; `--fill-cdp-any` lève ce contrôle (explicite).
  - `--fill-allow-host H…` (hôte, hôte:port ou `*.domaine`) : sans port, seul 443 est accepté ; jokers refusés sur les suffixes publics courants (`*.github.io`…) ; https exigé (http seulement sur la boucle locale) ; `--fill-field-types` (défaut `password`).
  - La garde (origine, iframe, type de champ) tourne dans un **monde isolé** de la page et se refait dans l'appel qui écrit ; la valeur ne figure dans aucun texte de script (argument de `Runtime.callFunctionOn`). Jamais de relecture du champ ni de retour de la valeur ; journal `fill` / `fill-denied`.
- `update` qui **élargit** la règle (origine, méthode, chemin, emplacement, `--exec-allow`, `--fill-allow-host`, `--fill-cdp`, `--allow-short`, `--allow-private`, `--exec-argv`) exige `--widen` et est journalisé `rule-widen` avec le détail (sans valeur) ; un rétrécissement reste libre.
- `profile create|update` d'un nom de profil intégré exige `--override-builtin` (journalisé) ; `add --profile` signale à l'écran une surcharge utilisateur et ses origines.
- Preuve : `scripts/e2e-fill.mjs BINAIRE` (Chrome sans tête sur une page de test locale `http://127.0.0.1`, aucune requête externe) : refus d'hôte, refus de champ `text`, remplissage, absence de la valeur dans la sortie de l'agent, valeur reçue par la page de test, journal sans valeur.

## Voie agent : utiliser un secret sans pouvoir administrer
Installation isolée : le démon tourne sous un utilisateur dédié, l'état est en 0700 et l'utilisateur normal (l'agent) n'atteint plus `admin.sock`. Pour qu'il puisse quand même **utiliser** des secrets :
- `serve --agent-sock-public` (désactivé par défaut) place `agent.sock` seul dans `<état>/pub/` (dossier 0711, socket 0666) ; le dossier d'état passe de 0700 à 0711 (traversable, non listable ; vault, `admin.sock`, journal et sous-dossiers restent 0600/0700). `--agent-sock-dir DIR` choisit un autre dossier, hors de l'état si on veut garder l'état en 0700.
- Sur `agent.sock`, en plus de la lecture et des demandes d'accès, **uniquement** : `POST /v1/run/session` (session de faux jetons, fermée, limitée aux secrets demandés, 8 h au plus), `DELETE /v1/run/session/{id}` (ses propres sessions seulement), `POST /v1/exec`, `POST /v1/fill`, et seulement dans la règle de chaque secret (origines, `exec-allow`, `fill-allow-host`…). Tout le reste (add, update, rename, rotate, rm, import, approve/deny, unlock/lock, profils, valeurs) répond 403 ou 404 ; le serveur MCP n'utilise pas ces routes.
- Chaque appel, accepté ou refusé, est journalisé au journal chaîné avec `"via":"agent"` (session, exec, fill, `agent-call`, `agent-denied` ; les refus d'administration sont plafonnés à 30 lignes par minute puis résumés), sans valeur.
- CLI : `consigne run|exec|fill` prennent `agent.sock` avec `--agent`, avec `CONSIGNE_AGENT_SOCK=/chemin/agent.sock`, ou automatiquement quand `admin.sock` existe mais est inaccessible (permission refusée) et qu'un `agent.sock` est trouvé (`<état>/pub/agent.sock` puis `<état>/agent.sock`). `run` : le processus lancé tourne sous l'utilisateur appelant, avec les faux jetons, le proxy et l'autorité locale (bundle CA écrit dans un dossier temporaire de l'appelant) ; la session est fermée (pas de `--open`) et `--secret NOM…` la limite à ces secrets (aussi côté administration). `exec` et `fill` s'exécutent dans le démon, appelés par `agent.sock`.
- Preuve : `scripts/e2e-agent.mjs BINAIRE` (25 contrôles : droits des sockets et dossiers, exec filtré, refus hors liste blanche, session limitée, 11 chemins d'administration refusés, journal « agent »).

## Serveur MCP et demandes d'accès
- `consigne mcp` : MCP (JSON-RPC 2.0, stdio) ; outils `secrets_list`, `secrets_profiles`, `secrets_status`, `secrets_audit_tail`, `secrets_request_access`, `secrets_request_status`. Jamais de valeur, de faux jeton ni de phrase de passe ; schémas fermés ; il ne parle qu'à `agent.sock` (API minimale, 0600).
- `requests [--all] [--json]`, `approve ID`, `deny ID` : l'humain décide ; `approve` étend la règle du secret (méthodes / préfixes de chemin), journalisé.
- Preuve : `scripts/e2e-mcp.mjs BINAIRE`. Contrat : AIP-19 v2 (manifeste `secrets/v2` et interface `Broker`, paquet `@agentproto/secrets`).
