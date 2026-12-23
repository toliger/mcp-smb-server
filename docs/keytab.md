# Keytab du compte de service MCP (S4U2Proxy)

Le serveur MCP s'authentifie auprès de l'AD avec un keytab, puis obtient pour
chaque utilisateur un ticket `cifs/` par S4U2Self et S4U2Proxy. Le keytab
contient la clé AES du compte de service : quiconque le détient peut se faire
passer pour n'importe quel utilisateur délégable auprès des serveurs de
fichiers autorisés. **Il se protège comme un mot de passe d'administrateur.**

## 1. Contexte et prérequis

Valeurs utilisées dans ce guide, à adapter :

| Élément | Valeur d'exemple |
| --- | --- |
| Domaine / realm | `corp.local` / `CORP.LOCAL` |
| Compte de service | `svc-mcp` |
| SPN du compte de service | `HTTP/mcp.corp.local` |
| Serveur de fichiers cible | `fs01.corp.local` (SPN `cifs/fs01.corp.local`) |
| Chemin du keytab sur le serveur MCP | `/etc/mcp/svc-mcp.keytab` |

Prérequis :

- Droits de création de compte et de modification de la délégation dans l'AD
  (Domain Admin ou délégation équivalente ; la délégation contrainte classique
  exige `SeEnableDelegationPrivilege`).
- Module PowerShell `ActiveDirectory` sur un poste d'administration.
- Côté Linux : `krb5-user` (MIT Kerberos : `ktutil`, `kinit`, `kvno`) et
  `impacket` pour les tests.
- Horloge du serveur MCP synchronisée avec les DC (écart maximal de 5 minutes).

## 2. Compte de service et SPN

Le compte doit porter au moins un SPN : sans SPN, le KDC refuse S4U2Self
(`KDC_ERR_S_PRINCIPAL_UNKNOWN`). Il doit aussi accepter AES.

```powershell
# Mot de passe long et aléatoire, à conserver temporairement pour générer le keytab
$pwd = Read-Host -AsSecureString "Mot de passe svc-mcp"

New-ADUser -Name "svc-mcp" -SamAccountName "svc-mcp" `
  -UserPrincipalName "svc-mcp@corp.local" `
  -Path "OU=Service Accounts,DC=corp,DC=local" `
  -AccountPassword $pwd -Enabled $true `
  -PasswordNeverExpires $true -CannotChangePassword $true

# AES uniquement (pas de RC4)
Set-ADUser svc-mcp -KerberosEncryptionType AES128,AES256

# SPN du service MCP (requis pour S4U2Self)
setspn -S HTTP/mcp.corp.local svc-mcp

# Numéro de version de clé (kvno), utile pour ktutil
Get-ADUser svc-mcp -Properties msDS-KeyVersionNumber | Select msDS-KeyVersionNumber
```

Points à vérifier :

- Le compte ne doit pas être membre de *Protected Users* ni avoir l'option
  « Le compte est sensible et ne peut pas être délégué ».
- `-KerberosEncryptionType` doit être positionné **avant** la génération du
  keytab : AD ne crée les clés AES qu'au changement de mot de passe suivant.
  Si le compte existait déjà, réinitialisez son mot de passe après ce réglage.
- Un gMSA évite la gestion du mot de passe, mais l'extraction de sa clé vers un
  keytab Linux demande des outils supplémentaires. Un compte utilisateur
  classique suffit pour le POC.

## 3. Délégation vers les serveurs de fichiers

Le MCP reçoit un JWT, pas un ticket Kerberos : il faut donc la *protocol
transition* (S4U2Self) suivie de S4U2Proxy. Choisissez **une** des deux
options ; RBCD est recommandée. Le MCP envoie PA-PAC-OPTIONS (RBCD) et
fonctionne avec les deux.

| Option | Où se configure | Avantage | Contrainte |
| --- | --- | --- | --- |
| RBCD (recommandée) | Sur chaque serveur de fichiers | Pas de `SeEnableDelegationPrivilege`, gérable par serveur | Niveau fonctionnel du domaine 2012 ou plus |
| Délégation contrainte classique | Sur le compte `svc-mcp` | Liste des SPN visible sur le compte de service | Droits de Domain Admin, un SPN `cifs/` par serveur |

### Option A : RBCD

```powershell
# Autoriser svc-mcp à agir pour le compte des utilisateurs vers fs01
Set-ADComputer fs01 -PrincipalsAllowedToDelegateToAccount (Get-ADUser svc-mcp)

# Plusieurs comptes autorisés : passer la liste complète (la commande remplace la valeur)
# Set-ADComputer fs01 -PrincipalsAllowedToDelegateToAccount (Get-ADUser svc-mcp), (Get-ADComputer autre)

# Vérifier
Get-ADComputer fs01 -Properties PrincipalsAllowedToDelegateToAccount
```

Avec RBCD, le ticket S4U2Self n'a pas besoin d'être forwardable :
*TrustedToAuthForDelegation* n'est pas nécessaire sur `svc-mcp`.

### Option B : délégation contrainte avec protocol transition

```powershell
Set-ADUser svc-mcp -Add @{'msDS-AllowedToDelegateTo' = @(
  'cifs/fs01.corp.local',
  'cifs/fs01'
)}

# « Utiliser n'importe quel protocole d'authentification »
Set-ADAccountControl svc-mcp -TrustedToAuthForDelegation $true

# Vérifier
Get-ADUser svc-mcp -Properties msDS-AllowedToDelegateTo, TrustedToAuthForDelegation
```

Dans les deux cas, ne déléguez que vers les SPN `cifs/` nécessaires : jamais
vers `ldap/`, `host/` ou un DC. Les changements peuvent mettre quelques
minutes à se répliquer entre DC.

## 4. Génération du keytab

Générez le keytab pour le principal **utilisateur** `svc-mcp@CORP.LOCAL`, pas
pour le SPN. Pour un compte utilisateur, AD calcule le sel AES à partir de
`CORP.LOCAL` + `svc-mcp` ; un keytab créé au nom du SPN aurait un autre sel et
échouerait avec `KDC_ERR_PREAUTH_FAILED`. Le MCP cherche dans le keytab une clé
AES256 (à défaut AES128) pour `<MCP_SMB_KERBEROS_SERVICE_ACCOUNT>@<realm>`.

### Méthode recommandée : ktutil sous Linux

Le numéro de clé (`-k`) doit être égal à `msDS-KeyVersionNumber` (exemple : 2).

```bash
ktutil
ktutil:  addent -password -p svc-mcp@CORP.LOCAL -k 2 -e aes256-cts-hmac-sha1-96
Password for svc-mcp@CORP.LOCAL: ********
ktutil:  addent -password -p svc-mcp@CORP.LOCAL -k 2 -e aes128-cts-hmac-sha1-96
Password for svc-mcp@CORP.LOCAL: ********
ktutil:  wkt svc-mcp.keytab
ktutil:  quit

# Contrôler le contenu (principal, kvno, types de chiffrement)
klist -kte svc-mcp.keytab
```

Avec MIT Kerberos 1.19 ou plus, ajoutez `-f` à `addent` : `ktutil` demande
alors le sel au KDC au lieu de le calculer.

### Alternative : ktpass sous Windows

```powershell
ktpass /princ svc-mcp@CORP.LOCAL /mapuser CORP\svc-mcp `
  /crypto AES256-SHA1 /ptype KRB5_NT_PRINCIPAL `
  /pass * /out svc-mcp.keytab
```

Précautions :

- `/pass` **change** le mot de passe du compte dans l'AD et incrémente le
  kvno : tout keytab existant devient invalide.
- `/mapuser` peut réécrire l'UPN du compte : vérifiez-le ensuite avec
  `Get-ADUser svc-mcp`.
- Ne générez jamais le keytab sur un poste partagé ; transférez-le par un
  canal chiffré puis supprimez la copie locale.

## 5. Déploiement

### Sur un hôte Linux

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin mcp
sudo install -d -o root -g mcp -m 0750 /etc/mcp
sudo install -o mcp -g mcp -m 0400 svc-mcp.keytab /etc/mcp/svc-mcp.keytab
shred -u svc-mcp.keytab   # supprimer la copie de travail
```

### En conteneur

Le conteneur tourne sous l'UID 10001. Montez le keytab en lecture seule depuis
un secret (Kubernetes Secret, Vault Agent), jamais dans l'image. Le fichier
doit être lisible par l'UID 10001 ; avec podman rootless :

```bash
chmod 0400 svc-mcp.keytab
podman unshare chown 10001:10001 svc-mcp.keytab

podman run --rm -p 8000:8000 \
  -v ./svc-mcp.keytab:/etc/mcp/svc-mcp.keytab:ro,Z \
  -e MCP_SMB_KERBEROS_REALM=CORP.LOCAL \
  -e MCP_SMB_KERBEROS_SERVICE_ACCOUNT=svc-mcp \
  -e MCP_SMB_KERBEROS_KDC=dc01.corp.local \
  -e MCP_SMB_JWT_ISSUER=https://idp.corp.local/ \
  -e MCP_SMB_JWT_AUDIENCE=mcp-smb \
  -e MCP_SMB_JWT_JWKS_URL=https://idp.corp.local/.well-known/jwks.json \
  -e MCP_SMB_SERVER_PUBLIC_URL=https://mcp-smb.corp.local/mcp \
  -e 'MCP_SMB_ALLOWED_PATHS=//fs01\.corp\.local/partage(/.*)?' \
  ghcr.io/toliger/mcp-smb-server:latest
```

Exemple Kubernetes (extrait) :

```yaml
securityContext:
  fsGroup: 10001                      # le secret monté appartient au groupe 10001
volumes:
  - name: keytab
    secret:
      secretName: mcp-smb-keytab      # kubectl create secret generic mcp-smb-keytab --from-file=svc-mcp.keytab
      defaultMode: 0440
containers:
  - name: mcp-smb
    image: ghcr.io/toliger/mcp-smb-server:latest
    securityContext:
      runAsUser: 10001
      runAsNonRoot: true
      readOnlyRootFilesystem: true
      allowPrivilegeEscalation: false
    volumeMounts:
      - name: keytab
        mountPath: /etc/mcp/svc-mcp.keytab
        subPath: svc-mcp.keytab
        readOnly: true
    envFrom:
      - configMapRef:
          name: mcp-smb-config        # variables MCP_SMB_*, voir configuration.md
```

La liste complète des variables est dans [configuration.md](configuration.md).

## 6. Vérification

Remplacez `alice` par un utilisateur de test qui a des droits sur le partage.

### Le keytab s'authentifie

```bash
kinit -kt /etc/mcp/svc-mcp.keytab svc-mcp@CORP.LOCAL
klist
```

Un TGT `krbtgt/CORP.LOCAL@CORP.LOCAL` doit apparaître.

### S4U2Self puis S4U2Proxy avec MIT Kerberos

```bash
kvno -U alice -P cifs/fs01.corp.local
klist
```

`klist` doit afficher un ticket `cifs/fs01.corp.local` dont le client est
`alice@CORP.LOCAL`.

### Accès SMB complet avec impacket

```bash
# Clé AES256 du keytab (valeur hexadécimale entre parenthèses)
klist -kteK /etc/mcp/svc-mcp.keytab

# Ticket cifs/ pour alice, écrit dans un .ccache du répertoire courant
impacket-getST -spn cifs/fs01.corp.local -impersonate alice \
  -aesKey <cle_aes256_hex> corp.local/svc-mcp

# Lister le partage avec ce ticket
KRB5CCNAME=<fichier .ccache produit> \
  impacket-smbclient -k -no-pass corp.local/alice@fs01.corp.local
# smb> use partage
# smb> ls
```

Supprimez les fichiers `.ccache` de test une fois la vérification terminée.

## 7. Rotation et dépannage

### Rotation du mot de passe

Chaque changement de mot de passe incrémente le kvno et invalide l'ancien
keytab. Pour une rotation sans coupure :

1. Choisir le nouveau mot de passe et calculer le futur kvno (actuel + 1).
2. Ajouter au keytab existant les entrées AES256 et AES128 avec ce kvno
   (`ktutil` : `rkt` de l'ancien keytab, `addent`, puis `wkt`).
3. Déployer le keytab à deux versions.
4. Changer le mot de passe dans l'AD (`Set-ADAccountPassword svc-mcp -Reset`).
5. Après réplication et expiration des tickets en cours (10 h par défaut),
   retirer l'ancienne version du keytab et redémarrer le MCP.

> Le MCP charge la clé au démarrage et utilise la première clé AES trouvée
> pour le principal : redémarrez-le après l'étape 4 si le keytab contient
> l'ancienne clé en premier.

Rythme suggéré : tous les 6 mois, et immédiatement en cas de fuite suspectée.

### Erreurs courantes

| Erreur | Cause probable | Correction |
| --- | --- | --- |
| `KDC_ERR_PREAUTH_FAILED` | Mauvais sel ou kvno dans le keytab | Régénérer pour `svc-mcp@CORP.LOCAL` avec le bon kvno, ou `ktutil addent -f` |
| `KDC_ERR_ETYPE_NOSUPP` | Clés AES absentes sur le compte | `Set-ADUser -KerberosEncryptionType AES128,AES256` puis réinitialiser le mot de passe |
| `KDC_ERR_S_PRINCIPAL_UNKNOWN` sur S4U2Self | Pas de SPN sur `svc-mcp` | `setspn -S HTTP/mcp.corp.local svc-mcp` |
| `KDC_ERR_BADOPTION` sur S4U2Proxy | Délégation absente, SPN cible non listé, ou utilisateur protégé | Revoir la section 3 ; l'utilisateur ne doit pas être dans *Protected Users* ni marqué sensible |
| `KDC_ERR_C_PRINCIPAL_UNKNOWN` | Identité du JWT inconnue dans l'AD | Vérifier `MCP_SMB_JWT_USER_CLAIM`, `MCP_SMB_JWT_USER_FORMAT` et le suffixe UPN |
| `KRB_AP_ERR_SKEW` | Horloge décalée de plus de 5 min | Synchroniser NTP sur les DC |
| `STATUS_ACCESS_DENIED` côté SMB | Ticket valide, mais ACL NTFS ou de partage refusent l'utilisateur | Comportement attendu ; vérifier les droits de l'utilisateur |
| Échec de session SMB malgré un ticket | Nom de serveur différent du SPN (IP, nom court) | Utiliser le FQDN exact du SPN `cifs/` dans les chemins |
