# mcp-smb

Serveur MCP de type filesystem vers des partages SMB. Chaque appel arrive de la
gateway (Portkey) avec le JWT de l'utilisateur ; le serveur obtient de l'AD un
ticket `cifs/<serveur>` au nom de cet utilisateur (S4U2Self + S4U2Proxy) et
agit avec ses droits NTFS. Une liste blanche de regex limite les chemins accessibles.

```
Portkey ──Bearer JWT──▶ mcp-smb ──S4U2Self/S4U2Proxy──▶ KDC (AD)
                          │
                          └──SMB (Kerberos, ticket de l'utilisateur)──▶ fs01, fs02…
```

## Modules

| Fichier | Rôle |
|---|---|
| `src/mcp_smb/server.py` | Outils MCP, transport HTTP streamable (stateless), journal d'audit |
| `src/mcp_smb/auth.py` | Vérification du JWT (JWKS, iss, aud, exp), extraction UPN / sAMAccountName |
| `src/mcp_smb/kerberos.py` | TGT du compte de service depuis le keytab, S4U2Self + S4U2Proxy, cache des tickets |
| `src/mcp_smb/smb.py` | Session SMB impacket avec le ticket délégué, opérations fichiers |
| `src/mcp_smb/paths.py` | Normalisation UNC et liste blanche `allowed_paths` |
| `src/mcp_smb/config.py` | Chargement et validation de `config.yaml` |

## Outils exposés

`allowed_paths`, `list_directory`, `stat`, `read_file`, `write_file`,
`create_directory`, `delete`, `move`. Les quatre derniers sont désactivés avec
`read_only: true`.

## Documentation

- [docs/keytab.md](docs/keytab.md) : compte de service, délégation AD (RBCD ou
  contrainte), génération et vérification du keytab, rotation, dépannage.
- [docs/configuration.md](docs/configuration.md) : toutes les variables
  d'environnement `MCP_SMB_*` et la liste blanche.

## Installation

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
export MCP_SMB_KERBEROS_REALM=CORP.LOCAL MCP_SMB_KERBEROS_SERVICE_ACCOUNT=svc-mcp \
       MCP_SMB_KERBEROS_KEYTAB=/etc/mcp/svc-mcp.keytab ...   # voir docs/configuration.md
.venv/bin/mcp-smb
```

La configuration peut aussi venir d'un fichier YAML (`config.example.yaml`) ;
les variables d'environnement ont priorité.

## Liste blanche

Chaque chemin est normalisé en `//serveur.fqdn/partage/dossier/fichier`
(serveur en minuscules, `\` → `/`) puis comparé avec `re.fullmatch`, sans
tenir compte de la casse. Sont refusés avant tout test : `.` et `..`, les
jokers, les flux NTFS (`:`), les caractères de contrôle, les segments finissant
par un point ou un espace, les noms courts 8.3 (`PRIVAT~1`), les IP et les
noms de serveur non qualifiés. Le listage masque les entrées hors liste
blanche ; `move` vérifie la source et la destination.

## Tests

```bash
.venv/bin/python -m pytest
```

Les tests couvrent la liste blanche, la validation du JWT, la chaîne S4U
contre un faux KDC en mémoire et le serveur HTTP de bout en bout (Kerberos et
SMB simulés). Aucun test ne touche un vrai AD.

## Conteneur

```bash
podman build -f Containerfile -t mcp-smb .
podman run --rm -p 8000:8000 --env-file mcp-smb.env \
  -v ./svc-mcp.keytab:/etc/mcp/svc-mcp.keytab:ro \
  mcp-smb
```

L'image fixe `MCP_SMB_SERVER_HOST=0.0.0.0` et
`MCP_SMB_KERBEROS_KEYTAB=/etc/mcp/svc-mcp.keytab`. Le keytab doit être lisible
par l'UID 10001 (voir [docs/keytab.md](docs/keytab.md#5-déploiement)).

## CI et releases

| Workflow | Déclencheur | Effet |
|---|---|---|
| `container.yml` | Push sur `main` | Tests, puis image `ghcr.io/toliger/mcp-smb-server` taguée `main` et `sha-xxxxxxx` |
| `container.yml` | Pull request | Tests et build de l'image, sans publication |
| `release.yml` | Manuel : Actions > Release > Run workflow | Tests, image taguée `X.Y.Z`, `X.Y` et `latest`, puis tag `vX.Y.Z` et release GitHub |

La première release est `v0.0.1`. Les suivantes incrémentent le dernier tag
selon le choix `patch`, `minor` ou `major`, ou prennent une version explicite.
Le tag et la release ne sont créés qu'une fois l'image publiée.

La version du paquet vient du tag git (setuptools-scm) ; dans l'image, elle
est passée par l'argument de build `VERSION` et visible dans le label
`org.opencontainers.image.version`.
