# Configuration

Toute la configuration se fait par variables d'environnement `MCP_SMB_*`.
Un fichier YAML reste possible (voir `config.example.yaml`) : il est lu
d'abord, puis chaque variable d'environnement définie le remplace.

| Fichier YAML | Comportement |
| --- | --- |
| `MCP_SMB_CONFIG` définie | Ce fichier est lu ; s'il est absent, le serveur refuse de démarrer |
| `MCP_SMB_CONFIG` non définie | `/etc/mcp/config.yaml` est lu s'il existe, sinon ignoré |

Règle de nommage : `MCP_SMB_<SECTION>_<CLÉ>`, en majuscules. Par exemple la
clé YAML `jwt.audience` devient `MCP_SMB_JWT_AUDIENCE`.

Le serveur valide tout au démarrage (keytab présent, regex compilables,
algorithmes JWT asymétriques) et s'arrête avec un message explicite en cas
d'erreur.

## Serveur HTTP

| Variable | Défaut | Description |
| --- | --- | --- |
| `MCP_SMB_SERVER_HOST` | `127.0.0.1` (`0.0.0.0` dans l'image) | Adresse d'écoute |
| `MCP_SMB_SERVER_PORT` | `8000` | Port d'écoute |
| `MCP_SMB_SERVER_PATH` | `/mcp` | Chemin de l'endpoint MCP |
| `MCP_SMB_SERVER_PUBLIC_URL` | `http://127.0.0.1:8000/mcp` | URL publique, telle que Portkey l'appelle (métadonnées OAuth) |

## Kerberos

| Variable | Défaut | Description |
| --- | --- | --- |
| `MCP_SMB_KERBEROS_REALM` | requis | Realm AD, ex. `CORP.LOCAL` |
| `MCP_SMB_KERBEROS_SERVICE_ACCOUNT` | requis | sAMAccountName du compte de service, ex. `svc-mcp` |
| `MCP_SMB_KERBEROS_KEYTAB` | requis (`/etc/mcp/svc-mcp.keytab` dans l'image) | Chemin du keytab, voir [keytab.md](keytab.md) |
| `MCP_SMB_KERBEROS_KDC` | résolution DNS du realm | Contrôleur de domaine à interroger |
| `MCP_SMB_KERBEROS_TGT_REFRESH_SECONDS` | `14400` | Durée de réutilisation du TGT du service |
| `MCP_SMB_KERBEROS_TICKET_MARGIN_SECONDS` | `300` | Un ticket `cifs/` est renouvelé ce délai avant son expiration |

## JWT

| Variable | Défaut | Description |
| --- | --- | --- |
| `MCP_SMB_JWT_ISSUER` | requis | Valeur attendue du claim `iss` |
| `MCP_SMB_JWT_AUDIENCE` | requis | Valeur attendue du claim `aud` |
| `MCP_SMB_JWT_JWKS_URL` | requis | URL des clés publiques de signature |
| `MCP_SMB_JWT_ALGORITHMS` | `RS256` | Liste séparée par des virgules ; HS* et `none` sont refusés |
| `MCP_SMB_JWT_LEEWAY_SECONDS` | `30` | Tolérance d'horloge sur `exp` et `nbf` |
| `MCP_SMB_JWT_USER_CLAIM` | `upn` | Claim portant l'identité de l'utilisateur |
| `MCP_SMB_JWT_USER_FORMAT` | `upn` | `upn` (S4U en NT-ENTERPRISE) ou `samaccountname` (S4U en NT-PRINCIPAL) |
| `MCP_SMB_JWT_REQUIRED_SCOPES` | aucun | Scopes exigés, séparés par des virgules |

## SMB

| Variable | Défaut | Description |
| --- | --- | --- |
| `MCP_SMB_SMB_TIMEOUT_SECONDS` | `30` | Délai de connexion et d'opération |
| `MCP_SMB_SMB_MAX_READ_BYTES` | `104857600` (100 Mio) | Taille maximale d'un fichier lu |
| `MCP_SMB_SMB_MAX_WRITE_BYTES` | `104857600` (100 Mio) | Taille maximale d'un fichier écrit ; la taille maximale d'une requête HTTP en découle (4/3 de cette valeur + 1 Mio, pour le base64) |

Les fichiers lus et écrits transitent entièrement en mémoire : compter environ
4 à 5 fois la taille du fichier par appel en cours (contenu, base64, JSON). Avec
la limite de 100 Mio, prévoir jusqu'à 500 Mio de RAM par transfert simultané,
et vérifier que la gateway accepte des réponses et requêtes de cette taille.

## Accès

| Variable | Défaut | Description |
| --- | --- | --- |
| `MCP_SMB_ALLOWED_PATHS` | requis | Liste blanche de regex, voir ci-dessous |
| `MCP_SMB_READ_ONLY` | `false` | `true` désactive `write_file`, `create_directory`, `delete` et `move` |

Booléens acceptés : `true`/`false`, `1`/`0`, `yes`/`no`, `on`/`off`.

### Liste blanche `MCP_SMB_ALLOWED_PATHS`

Deux formats, au choix :

- une regex par ligne (pratique dans un ConfigMap Kubernetes) ;
- un tableau JSON, si la valeur commence par `[` (attention à doubler les
  `\` dans le JSON).

```yaml
# ConfigMap Kubernetes
data:
  MCP_SMB_ALLOWED_PATHS: |
    //fs01\.corp\.local/partage(/.*)?
    //fs01\.corp\.local/projets/[A-Za-z0-9_-]+(/.*)?
    //fs02\.corp\.local/rh/public(/.*)?
```

```bash
# Tableau JSON
export MCP_SMB_ALLOWED_PATHS='["//fs01\\.corp\\.local/partage(/.*)?"]'
```

Chaque chemin demandé est normalisé en `//serveur.fqdn/partage/dossier/fichier`
(serveur en minuscules, `\` converti en `/`), puis comparé avec `re.fullmatch`
sans tenir compte de la casse : la regex doit couvrir le chemin entier. Pour
autoriser une arborescence, terminez la regex par `(/.*)?`.

Sont refusés avant tout test : `.` et `..`, les jokers `*` et `?`, les flux
NTFS (`:`), les caractères de contrôle, les segments terminés par un point ou
un espace, les noms courts 8.3 (`PRIVAT~1`), les adresses IP et les noms de
serveur non qualifiés. Le listage masque les entrées hors liste blanche, et
`move` vérifie la source et la destination.
