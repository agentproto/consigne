# Limites connues (honnêtes)

1. **Mémoire** : la valeur vit hors tas et est effacée au verrouillage. Les copies que nous ne contrôlons pas existent : phrase de passe (l'API `pbkdf2` standard prend un `string`), corps JSON d'API local, en-têtes de réponse que le serveur amont renvoie (chaînes Go, masquées avant d'être transmises mais non effacées), tampons du noyau. Mesuré seulement par vidage du tas Go (objets vivants) ; **pas de vidage du processus** : le mode développeur macOS est désactivé (lldb/gcore exigent un droit administrateur).
2. **Corps de requête** : bufferisé jusqu'à 8 Mio (au-delà : 413). Pas de téléversement en flux avec jeton.
3. **Réponses** : nettoyage en flux (valeur brute, base64, base64url, hex) sauf SSE et WebSocket, volontairement non nettoyés. Encodage de réponse hors gzip/deflate : refus (fail-closed).
4. **HTTP/2** : pas dans le tunnel intercepté (HTTP/1.1 négocié) ni vers l'amont ; passe en tunnel aveugle. **HTTP/2 vers le proxy lui-même** : non (CONNECT et forme absolue en HTTP/1.1).
5. **Signatures** (AWS SigV4, OVH) : non prises en charge (le faux jeton ne suffit pas) — voir les profils (aws, ovh) ci-dessous.
6. **L'AC n'est pas limitée aux hôtes par contrainte de nom** (impossible dynamiquement) : le cœur n'émet de certificat que pour un hôte à règle.
7. **Identité du pair** (utilisateur système séparé, signature du programme de session) : non fournie par cette version (installation isolée à venir). Ici, l'API locale est un socket Unix en 0600 dans un dossier 0700 ; le proxy écoute en boucle locale sans authentification de processus (la session identifie l'appelant).
8. **Phrase de passe** : pas de Touch ID/Secure Enclave dans cette version.

## Limites de la re-signature
- AWS : seule la forme « en-tête Authorization » est re-signée. Refusés (403) : URL pré-signées (`X-Amz-Credential` en requête), corps `aws-chunked`/flux (`STREAMING-…`, dont les envois S3 avec somme de contrôle finale), SigV4A. La portée (date/région/service) est celle choisie par le client ; seul l'hôte est borné (`*.amazonaws.com`). `+` dans une requête est traité comme un `+` littéral (encodé `%2B`). Dérive d'horloge (`X-Amz-Date`) non vérifiée.
- OVH : le consommateur (CK) est obligatoire ; l'horodatage de l'agent est repris (sinon heure du courtier). Aucun vecteur numérique officiel publié n'a été trouvé : la formule est recoupée avec `crypto/sha1`, un client Python et un vérificateur JS.
- Les profils d'inférence (anthropic, openai, fireworks) autorisent POST sur leurs chemins d'API, faute de quoi ils sont inutilisables ; `--read-only` les limite à GET/HEAD.
- Le secret d'accès et les clés ne sont jamais copiés dans le tas Go (HMAC-SHA256 et SHA-1 réécrits sur secmem) ; mais l'agent obtient, par construction, un oracle de signature restreint par origine, méthode et chemin.

## MCP et demandes d'accès
- L'isolation entre l'agent et l'API d'administration est celle du système : `agent.sock` n'expose que lecture et demande, mais un agent qui s'exécute sous le **même utilisateur** peut atteindre `admin.sock`. L'isolation réelle demande un autre utilisateur ou une sandbox.
- `approve` étend la règle du secret de façon permanente (pas de durée) ; la raison d'une demande est un texte d'agent non fiable (nettoyé des caractères de contrôle, 500 car. max).
- La garde exacte (valeurs du coffre) est dans le démon ; celle du processus MCP est une garde de forme (clés de fournisseurs, Bearer, JWT, clé privée).
