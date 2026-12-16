# Socket console (lecture seule)

Le démon peut exposer un socket Unix **séparé** pour une console locale en lecture seule. Ce socket ne donne aucun accès aux valeurs des secrets ni aux faux jetons, et ne permet aucune action d'administration.

## Démarrage

```sh
consigne serve --state /chemin/etat \
  --console-sock /chemin/etat/console.sock \
  --console-uid 501
```

- `--console-sock` : chemin absolu du socket Unix.
- `--console-uid` : UID système autorisé à se connecter. Le pair est identifié via les credentials du socket Unix ; un autre UID est refusé.

Les deux options doivent être fournies ensemble. Le socket est créé en mode `0600`.

## API

Routes disponibles (liste blanche) :

- `GET /v1/console/secrets` : métadonnées par secret (`name`, règle, variable d'environnement, profil, note, dates de création / dernier remplacement, dernière utilisation). Aucune valeur, aucun faux jeton.
- `GET /v1/console/log?secret=&before=&n=` : lignes du journal d'audit filtrées par secret, paginées vers le passé (`before` = nombre d'entrées récentes à sauter, `n` = taille de page). La réponse inclut l'état de la chaîne du journal (`ok`, nombre de lignes vérifiées, et `altered_after` quand la chaîne est rompue).
- `GET /v1/console/status` : état verrouillé/déverrouillé, version, liste des passkeys (vide pour l'instant), empreinte UI (champ prévu).

Toute autre route est refusée avec `404` et journalisée. Tout appel accepté est journalisé avec le PID/UID du pair.

## CLI

```sh
consigne console status --console-sock /chemin/etat/console.sock
consigne console list --console-sock /chemin/etat/console.sock --json
consigne console log --console-sock /chemin/etat/console.sock --secret svc/prod --n 20 --json
```

Le chemin du socket peut aussi venir de `CONSIGNE_CONSOLE_SOCK`. La CLI n'accepte aucune option permettant de fournir une valeur de secret.

## Notes sur les secrets

`add` et `update` acceptent `--note "..."` pour associer un texte non secret à un secret (visible via la console). `update --clear-note` efface la note. La note n'est jamais une valeur de secret.
