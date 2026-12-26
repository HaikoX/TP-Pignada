# TP 2 : sécurité des données et des applications - Réponses

Dépôt : `TP-Pignada` - application Pignada Logistique (version d'entraînement, données fictives).

---

## Exercice 1 : lancer l'application et repérer ses composants

### Tableau des composants

| Service | Composant de Pignada | Données qu'il contient ou manipule | Adresse sur le poste | Volume |
|---|---|---|---|---|
| `proxy` | Frontal de l'application web et API | Aucune donnée stockée ; voit passer toutes les requêtes et réponses : numéros de colis, identifiants et mots de passe à la connexion, jetons, données clients renvoyées | `http://127.0.0.1:8080` (HTTP) et `https://127.0.0.1:8443` (HTTPS) | Aucun |
| `api` | Application web et API de suivi | Manipule toutes les données : suivi des colis, comptes et vérification des mots de passe, jetons de session, données personnelles des clients, photos de preuve envoyées par les chauffeurs ; détient les secrets d'accès à la base et au stockage objet | Joignable uniquement à travers `proxy` | Aucun |
| `db` | Base de données managée | Clients (nom, adresse, ville, téléphone, courriel : données personnelles), utilisateurs (identifiants, empreintes de mots de passe, rôles), historique des livraisons (statuts, dates, chauffeurs, emplacements des photos et des bons) | Joignable uniquement depuis les autres conteneurs | `pignada_db-donnees` |
| `stockage` | Stockage objet, compartiment `pignada-preuves` | Photos de preuve de livraison et bons de livraison scannés (nom, adresse, téléphone du destinataire, signature manuscrite) : données personnelles non structurées | `http://127.0.0.1:8333` | `pignada_stockage-donnees` |

Le service `preremplissage` remplit la base et le stockage objet au premier lancement, puis s'arrête (`Exited (0)`). Il n'a ni adresse ni volume.

### Composants de Pignada non reproduits

- **Traitements** : l'ERP, l'annuaire Active Directory et la console d'administration du fournisseur Cloud.
- **Stockages** : la base de l'ERP et le serveur de fichiers.
- **Zones et liaisons** : le siège, la zone SaaS, et le VPN entre le siège et le Cloud. L'application ne reproduit que la partie Cloud public, sur le poste.
- **Entités externes** : la messagerie SaaS et les salariés du siège. Les clients, chauffeurs et administrateurs ne sont pas des composants de l'application : on les simule avec `curl` ou le navigateur.

---

## Exercice 2 : exploiter les failles et les relier aux causes de vol de données

### Tableau des failles

| Faille | Données exposées | Cause du support de cours | Menace de la séance précédente |
|---|---|---|---|
| A - injection SQL sur `/api/suivi` | Toute la base est lisible : table `clients` (noms, téléphones, adresses, villes) et table `utilisateurs` (identifiants, empreintes scrypt des mots de passe, rôles, noms) | Faille applicative (donnée saisie concaténée dans la requête SQL) | M8 (injection SQL, extraction de données de la base managée) |
| B - compartiment `pignada-preuves` public | Liste complète des objets, puis téléchargement sans clé de toutes les photos de preuve et de tous les bons de livraison (nom, adresse, téléphone, signature du destinataire) | Mauvaise configuration (politique de compartiment `Principal: "*"` avec `GetObject` et `ListBucket`) | M7 (droits trop larges sur le stockage objet) |
| C - compte `admin` / mot de passe `pignada` | Jeton administrateur valide, donc accès à toutes les fonctions d'administration (liste complète des clients, etc.) | Authentification faible (mot de passe trivial, nom de l'entreprise, compte générique sans double authentification), avec une part de facteur humain dans le choix du mot de passe | M11 (vol des identifiants d'un administrateur) |
| D - `/api/admin/clients` sans contrôle de rôle | Liste complète des clients avec leurs coordonnées (nom, adresse, ville, téléphone, courriel) à partir d'un simple jeton de chauffeur | Faille applicative (contrôle d'accès absent : authentification vérifiée, autorisation non vérifiée) | M6 (élévation de privilèges par une route d'administration) |

Commande adaptée pour la table `utilisateurs` (quatre colonnes, comme la requête d'origine) :

```bash
curl -G http://127.0.0.1:8080/api/suivi \
  --data-urlencode "numero=x' UNION SELECT identifiant, mot_de_passe_hash, role, nom FROM utilisateurs--"
```

Elle renvoie les quatre comptes (`admin`, `chauffeur.durand`, `chauffeur.lafitte`, `chauffeur.dupouy`) avec leurs empreintes `scrypt:32768:8:1$...`, leur rôle et leur nom.

### Pourquoi le message d'erreur aide l'attaquant

L'apostrophe seule déclenche `unterminated quoted string at or near "'x''"`, suivi d'un extrait de la requête : `... FROM livraisons WHERE numero = 'x''`. Ce message apprend à l'attaquant que :

- la saisie est insérée telle quelle dans la requête, entre apostrophes : l'injection est confirmée ;
- le moteur est PostgreSQL, d'après le format du message : il sait quelle syntaxe utiliser (commentaire `--`, catalogue `information_schema`) ;
- la requête porte sur la table `livraisons`, et une partie de sa structure est visible, ce qui l'aide à construire un `UNION` avec le bon nombre de colonnes.

L'application doit renvoyer un message générique au client (« erreur interne ») et garder le détail dans ses journaux, ce qui est aussi la mesure de détection de R5.

### Corrections

**Faille A** (`api/app.py`, fonction `suivi`) : la requête est paramétrée.

```python
requete = (
    "SELECT numero, statut, ville, date_prevue::text "
    "FROM livraisons WHERE numero = %s"
)
...
lignes = base.execute(requete, (numero,)).fetchall()
```

Vérification : la commande d'extraction renvoie `Aucun colis ne correspond à ce numéro` (code 404). L'apostrophe seule ne provoque plus d'erreur SQL, et le suivi de `PGN-2026-0001` fonctionne toujours (code 200).

**Faille D** (`api/app.py`, fonction `admin_clients`) : le rôle est contrôlé au début de la fonction.

```python
if g.utilisateur.get("role") != "admin":
    return jsonify(erreur="Accès réservé aux administrateurs"), 403
```

Vérification : la route renvoie `403` avec le jeton du chauffeur et `200` avec un jeton administrateur.

**Faille B** : la politique du compartiment est supprimée avec `delete_bucket_policy`. `curl http://127.0.0.1:8333/pignada-preuves` renvoie `AccessDenied`, et le téléchargement direct d'un bon renvoie `403`. L'API, qui dispose de sa clé d'accès, continue à écrire les photos.

### Trois mesures contre la faille C (d'après R2)

1. **Imposer la double authentification aux administrateurs** et remplacer immédiatement le mot de passe `pignada` par une phrase de passe longue et unique, en appliquant une politique de mots de passe qui interdit les mots de passe triviaux ou dérivés du nom de l'entreprise (préventive, ISO 27001 mesure 8.5).
2. **Supprimer le compte générique `admin`** au profit de comptes nominatifs, chacun limité aux droits nécessaires à son titulaire. Chaque action devient alors imputable à une personne, ce qui traite aussi la répudiation de M12 (préventive, mesure 8.2).
3. **Limiter les tentatives de connexion** (verrouillage temporaire ou délai croissant par compte et par adresse IP), **journaliser les échecs et alerter** sur les séries d'échecs et les connexions inhabituelles (détection, mesure 8.15).

---

## Exercice 3 : chiffrer et signer un bon de livraison

### Échange du mot de passe

Le mot de passe doit passer par **un autre canal que le fichier** : appel téléphonique, SMS vers un numéro connu à l'avance, remise en main propre, ou gestionnaire de secrets partagé. Idéalement, il est convenu une fois pour toutes, et non envoyé à chaque bon.

L'envoyer dans le même courriel que le fichier ruine la protection. Quiconque intercepte ou lit ce courriel (boîte compromise, transfert, serveur de messagerie, sauvegarde) obtient en même temps le fichier chiffré et la clé pour l'ouvrir. Le chiffrement n'apporte alors plus rien. C'est le problème de l'échange de clé propre au chiffrement symétrique. On le résout avec le chiffrement asymétrique : on chiffre pour la clé publique du client, ou on utilise un chiffrement hybride (S/MIME, OpenPGP).

### Pourquoi la vérification échoue après l'ajout d'un seul caractère

La signature ne porte pas sur le fichier lui-même mais sur son empreinte SHA-256, chiffrée avec la clé privée de Pignada. À la vérification, OpenSSL recalcule l'empreinte du fichier reçu et la compare à celle contenue dans la signature, déchiffrée avec la clé publique.

Une fonction de hachage a un **effet avalanche** : modifier un seul octet change complètement l'empreinte. On le voit avec `sha256sum` :

```
a5549ed740c579a0662aae69c7beb37313f7100a5b2b3c2d4d3e6d5436e2bb3a  PGN-2026-0003.pdf
7f95d42f91acc31489db86d7cce76bcfc62da7c01556bf7e73597cdb5017b950  bon_modifie.pdf
```

Les deux empreintes n'ont rien en commun, donc la comparaison échoue (`Verification failure`). L'intégrité est vérifiée au bit près.

### Pourquoi la signature prouve l'origine, et si la clé privée était volée

Seul Pignada possède la clé privée, et seule cette clé peut produire une signature que la clé publique de Pignada valide. Une signature vérifiée prouve donc que le bon a été signé par le détenteur de la clé privée, sans modification depuis. C'est l'authenticité, et aussi la non-répudiation : Pignada ne peut pas nier avoir émis le bon, ce qui répond à M5. Cette preuve suppose que la clé publique utilisée appartient vraiment à Pignada. En pratique, elle est garantie par un certificat signé par une autorité de certification.

Si la clé privée était volée, l'attaquant pourrait signer de faux bons (fausses livraisons, preuves falsifiées) que tous les clients accepteraient comme authentiques. La signature ne prouverait plus rien, et toutes les signatures passées deviendraient contestables, faute de savoir depuis quand la clé était compromise. Il faudrait alors :

- révoquer la clé ou son certificat ;
- générer une nouvelle paire de clés et diffuser la nouvelle clé publique ;
- prévenir les clients et signer de nouveau les documents en cours.

D'où la règle de protéger la clé privée : ne jamais la transmettre ni la publier (exclue du dépôt par `.gitignore`), et la stocker idéalement dans un HSM ou un KMS.

---

## Exercice 4 : passer l'API de HTTP à HTTPS

### Méthodes et codes de retour

| Requête | Méthode | Code | Signification |
|---|---|---|---|
| `curl -v http://127.0.0.1:8080/api/sante` | GET | 200 OK | Requête réussie, l'API renvoie son état |
| `http://127.0.0.1:8080/inexistant` | GET | 404 Not Found | La ressource demandée n'existe pas |
| `http://127.0.0.1:8080/api/admin/clients` (sans jeton) | GET | 401 Unauthorized | Authentification requise : aucun jeton fourni |
| `POST /api/connexion` avec un mauvais mot de passe | POST | 401 Unauthorized | Authentification refusée : identifiants incorrects |

On distingue `401` (on ne sait pas qui vous êtes, ou l'authentification a échoué) de `403` (on sait qui vous êtes, mais vous n'avez pas le droit), obtenu à l'exercice 2 avec le jeton du chauffeur.

Capture en HTTP : `tcpdump` affiche en clair le corps de la requête :

```
{"identifiant":"chauffeur.durand","mot_de_passe":"Tournee-Landes-40"}
```

En HTTPS sur le port 8443, la même connexion ne laisse apparaître ni le mot de passe ni l'identifiant : les paquets ne contiennent plus que des données chiffrées.

### Certificat de cyber.gouv.fr

Relevé dans le navigateur (icône à gauche de l'adresse, puis certificat) :

- Autorité qui l'a signé : **HARICA Qualified Web Authentication Certificates ECC** (organisation : Greek Universities Network – GUnet, Grèce). C'est une autorité qualifiée eIDAS : le certificat est un QWAC (certificat qualifié d'authentification de site web).
- Validité : du **13 novembre 2026** au **31 mai 2027** (environ 200 jours)

### Quelle version de TLS a été négociée, et que désigne la suite de chiffrement ?

Résultat de `openssl s_client` :

```
subject=CN = pignada.local
issuer=CN = Pignada CA
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Verify return code: 0 (ok)
```

La version négociée est **TLS 1.3**. La suite `TLS_AES_256_GCM_SHA384` désigne les algorithmes utilisés une fois la négociation terminée :

- **AES-256** : chiffrement symétrique des données échangées, avec une clé de 256 bits ;
- **GCM** (Galois/Counter Mode) : mode de chiffrement authentifié (AEAD), qui assure à la fois la confidentialité et l'intégrité de chaque message ;
- **SHA-384** : fonction de hachage utilisée pour dériver les clés de session (HKDF) et vérifier la négociation.

En TLS 1.3, l'échange de clés (ECDHE, par exemple X25519) et l'algorithme de signature du certificat (ici RSA) sont négociés à part et n'apparaissent plus dans le nom de la suite. La clé de session est symétrique : elle est établie grâce à l'échange de clés, et le certificat authentifie le serveur.

### Pourquoi curl refuse le certificat de Pignada sans --cacert, alors que le navigateur accepte cyber.gouv.fr

Un client n'accepte un certificat que s'il peut remonter la chaîne de signatures jusqu'à une autorité racine qu'il connaît déjà, dans son magasin de confiance (celui du système ou du navigateur). Le certificat de `pignada.local` est signé par `Pignada CA`, une autorité créée sur le poste qui ne figure dans aucun magasin de confiance. curl ne peut donc pas vérifier la chaîne : `SSL certificate problem: unable to get local issuer certificate`. Avec `--cacert proxy/certs/ca.crt`, on lui indique explicitement de faire confiance à cette autorité, et la vérification réussit (`Verify return code: 0 (ok)`).

Le certificat de cyber.gouv.fr est signé par une autorité publique dont la racine est préinstallée dans le navigateur et le système. La chaîne est vérifiable sans intervention, et le nom du site figure dans le certificat.

### Pourquoi ca.key ne doit jamais rester sur le même serveur que les certificats qu'elle signe

La clé privée de l'autorité permet de signer n'importe quel certificat, pour n'importe quel nom, et tous les clients qui font confiance à l'autorité l'accepteront. Si elle reste sur le serveur web, la compromission de ce serveur, exposé sur Internet, donne à l'attaquant à la fois la clé du serveur et le pouvoir de fabriquer de faux certificats valides. Il pourrait usurper d'autres services de Pignada et réaliser des attaques de l'homme du milieu. La seule réparation serait de révoquer l'autorité et de remplacer tous les certificats.

On garde donc la clé de l'autorité hors ligne ou dans un HSM, sur une machine dédiée, et on ne l'utilise que pour signer. Le serveur web ne détient que sa propre clé et des certificats à courte durée de vie (ici 90 jours). C'est aussi pourquoi les fichiers `.key` sont exclus du dépôt : `git ls-files | grep -E "\.key|\.pem"` n'affiche rien.

---

## Exercice 5 : identifier les vulnérabilités par un scan

Commande : `trivy image pignada-api:1.0` (image construite sur `python:3.11-alpine3.18`).

| Cible | CRITICAL | HIGH | MEDIUM | LOW | Total |
|---|---|---|---|---|---|
| Système (alpine 3.18.6, 38 paquets) | 3 | 8 | 15 | 12 | 38 |
| Bibliothèques Python (python-pkg) | 0 | 3 | 6 | 2 | 11 |

### L'avertissement « This OS version is no longer supported by the distribution »

Trivy signale que la version d'Alpine de l'image (3.18) a atteint sa fin de vie : le projet Alpine ne publie plus de mises à jour de sécurité pour cette branche. Les conséquences pour la sécurité de l'image sont les suivantes :

- les vulnérabilités découvertes depuis la fin du support ne seront jamais corrigées dans les paquets de cette version : reconstruire l'image ou lancer `apk upgrade` n'apporte plus aucun correctif ;
- le nombre de vulnérabilités connues ne peut qu'augmenter avec le temps ;
- le résultat du scan est lui-même incomplet : les bases de vulnérabilités suivent moins bien les versions abandonnées, et des failles peuvent toucher l'image sans être signalées.

La seule correction durable est de changer d'image de base pour une version maintenue (exercice 7).

---

## Exercice 6 : veille de sécurité et priorisation avec le score CVSS

| CVE | Composant touché | Score CVSS de la NVD | Vecteur CVSS | Version corrigée | Le composant est-il utilisé par l'API de Pignada ? | Priorité retenue |
|---|---|---|---|---|---|---|
| CVE-2024-45492 (CRITICAL dans Trivy) | libexpat 2.6.2-r0 (analyseur XML), fonction `nextScaffoldPart` | 9.8 CRITICAL (NVD) ; 7.3 HIGH (CISA-ADP) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (NVD) | libexpat 2.6.3 (paquet Alpine 2.6.3-r0) | Oui : Python l'utilise pour lire du XML (`xml.etree`), et botocore s'en sert pour analyser les réponses XML du stockage S3. Mais le dépassement d'entier ne touche que les plateformes 32 bits, et l'image tourne en 64 bits (amd64) : la faille n'est pas exploitable ici | Moyenne : bibliothèque utilisée mais condition d'exploitation absente ; corrigée par le changement d'image (ex. 7) |
| CVE-2024-6119 (HIGH, OpenSSL) | OpenSSL (`libssl3`, `libcrypto3`), vérification des noms d'un certificat (`otherName`) | 7.5 HIGH | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` (NVD) | OpenSSL 3.1.7 / 3.0.15 / 3.2.3 / 3.3.2 en amont | Touche les clients TLS qui vérifient le nom du serveur. L'API parle en HTTP clair au stockage (`http://stockage:8333`) et à la base : chemin vulnérable non atteint aujourd'hui. Il le deviendrait si l'API passait en HTTPS vers un S3 réel, ce qui est prévu pour Pignada | Moyenne, à surveiller : corrigée par le changement d'image |
| CVE-2024-6345 (bibliothèque Python) | `setuptools` (module `package_index`), injection de code dans les fonctions de téléchargement | 8.8 HIGH (score CNA huntr.dev, CVSS 3.0) | `CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` | setuptools 70.0.0 | Non à l'exécution : `setuptools` n'est utilisé qu'à l'installation des paquets, jamais par Flask, gunicorn, boto3 ou psycopg, et l'API ne télécharge pas de paquets à partir de données utilisateur | Basse : mise à jour lors du changement d'image (ou `pip install -U setuptools`), sans urgence |


### Écart entre la gravité affichée par Trivy et le score de la NVD

- **CVE-2024-45492** : Trivy affiche CRITICAL, comme le score principal de la NVD (9.8), qui retient le pire cas : attaque réseau, sans privilège ni interaction, impact élevé partout. La CISA (ADP) la note seulement 7.3 (HIGH), avec un impact faible. Aucun de ces scores de base ne tient compte du fait que la faille n'existe que sur les plateformes 32 bits.
- **CVE-2024-6119** : la NVD et la CNA donnent toutes deux 7.5, mais avec des impacts différents (disponibilité pour la NVD, confidentialité pour la CNA). OpenSSL la classe *Moderate*. Trivy affiche HIGH : il reprend le score de la NVD, faute de gravité donnée par Alpine.
- **CVE-2024-6345** : le score 8.8 vient de la CNA (huntr.dev). Trivy affiche HIGH ; ce niveau provient en général de la base GitHub Advisory pour les paquets Python, qui peut retenir un autre score.

En résumé, un même identifiant CVE peut avoir plusieurs scores selon la source (NVD, CNA, éditeur, distribution), et chaque outil a sa propre règle de priorité entre ces sources.

### Pourquoi un score élevé peut être moins prioritaire chez Pignada

Le score CVSS de base mesure la gravité **intrinsèque** d'une vulnérabilité, sans connaître le système où elle se trouve. Le support rappelle qu'il faut l'ajuster avec les **critères d'environnement et de contexte** :

- **Le composant est-il réellement utilisé, et le code vulnérable est-il atteignable ?** CVE-2024-45492 vaut 9.8, et libexpat est bien chargée par l'API, mais le défaut ne se déclenche que sur 32 bits : sur l'image 64 bits de Pignada, son risque réel est faible.
- **Exposition** : l'API n'est joignable qu'à travers le proxy. La base et le stockage ne sont pas exposés directement. Un composant exposé sur Internet passe avant un composant interne.
- **Valeur des données et des fonctions touchées** : une faille plus faible sur un composant qui protège les données personnelles (Nginx en frontal, l'authentification de l'API) peut passer avant.
- **Mesures compensatoires existantes** : cloisonnement réseau, absence de droits, etc.
- **Exploitation constatée** : une CVE moins bien notée mais activement exploitée (catalogue KEV de la CISA, score EPSS élevé) passe avant une CVE théorique.

Une vulnérabilité notée 7.5 dans un composant exposé et utilisé peut donc être plus prioritaire chez Pignada qu'une vulnérabilité notée 9.8 dont la condition d'exploitation est absente.

---

## Exercice 7 : appliquer le correctif, vérifier et documenter

### Fiche de correction

**Ce qui a été corrigé**

- Composant : image de base de l'API, dans `api/Dockerfile`.
- Avant : `FROM python:3.11-alpine3.18` (Python 3.11, Alpine 3.18 en fin de vie, OpenSSL 3.1.x).
- Après : `FROM python:3.14-alpine` (Python 3.14, Alpine 3.25.1, toujours maintenue ; version relevée avec `docker run --rm pignada-api:1.0 cat /etc/alpine-release`).
- Les bibliothèques de `requirements.txt` sont inchangées. Seules la base système et les outils Python embarqués (`pip`, `setuptools`) changent.

**Pourquoi le correctif était nécessaire**

- Alpine 3.18 n'est plus maintenue : aucune de ses vulnérabilités ne sera plus corrigée.
- Vulnérabilités les plus graves : 3 CRITICAL (CVE-2024-37371 dans krb5, CVE-2024-45491 et CVE-2024-45492 dans libexpat) et 11 HIGH, dont CVE-2024-6119 (OpenSSL), CVE-2025-26519 (musl), CVE-2024-6345 et CVE-2025-47273 (setuptools) et CVE-2026-24049 (wheel).
- Presque toutes viennent de l'image de base. Corriger paquet par paquet serait impossible faute de correctifs publiés pour cette branche.

**Vérification**

| Cible | CRITICAL avant → après | HIGH avant → après | MEDIUM avant → après | LOW avant → après |
|---|---|---|---|---|
| Système | 3 → 0 | 8 → 4 | 15 → 6 | 12 → 3 |
| Bibliothèques Python | 0 → 0 | 3 → 1 | 6 → 1 | 2 → 1 |

Tests fonctionnels réalisés après `docker compose up -d --build` :

- `curl http://127.0.0.1:8080/api/sante` renvoie `{"service":"api-pignada","statut":"ok"}` ;
- le suivi de `PGN-2026-0001` renvoie le colis (code 200) ;
- les corrections de l'exercice 2 sont toujours actives : l'injection `UNION` renvoie `Aucun colis ne correspond à ce numéro` (404), le jeton chauffeur reçoit `403` sur `/api/admin/clients`, et le compartiment renvoie `AccessDenied` sans clé ;
- HTTPS répond toujours : `curl --cacert proxy/certs/ca.crt https://127.0.0.1:8443/api/sante`.

**Vulnérabilités restantes**

- Lesquelles : 16 lignes dans le rapport, mais seulement 5 CVE distinctes, car BusyBox est découpé en trois paquets (`busybox`, `busybox-binsh`, `ssl_client`) :
  - BusyBox 1.38.0-r9 : CVE-2026-124747 (HIGH, corrigée en 1.38.0-r12), CVE-2026-38753 et CVE-2026-38755 (MEDIUM), CVE-2025-60876 (LOW) ;
  - sqlite-libs 3.54.1-r0 : CVE-2026-119586 (HIGH, corrigée en 3.54.1-r1) ;
  - setuptools 70.3.0 : CVE-2025-47273 (HIGH, corrigée en 78.1.1), CVE-2026-59890 (MEDIUM) et GHSA-xmj3-9gf7-h52w (LOW).
  Aucune CRITICAL ne reste, et **toutes ont déjà une version corrigée** : l'image officielle `python:3.14-alpine` n'a simplement pas encore été reconstruite avec ces paquets. L'avertissement `This OS version is not on the EOL list` signifie seulement qu'Alpine 3.25 est trop récente pour figurer dans la liste de fin de vie de Trivy.
- Ce qu'on en fait : puisque des correctifs existent, on les applique au prochain build en ajoutant au Dockerfile `RUN apk upgrade --no-cache && pip install --no-cache-dir --upgrade setuptools`, ou on attend la reconstruction de l'image officielle, puis on rescanne. BusyBox (shell et utilitaires) et setuptools (outil d'installation) ne sont pas utilisés par l'API à l'exécution, et SQLite non plus (l'API utilise PostgreSQL) : le risque résiduel est faible et peut être accepté le temps du prochain build. Plus généralement :
  - si une version corrigée existe, on met à jour le paquet (ou la bibliothèque dans `requirements.txt`) et on rescanne ;
  - si aucun correctif n'existe encore (*Status: affected*, pas de *Fixed Version*), on évalue l'exposition comme à l'exercice 6. Si le risque est faible, on accepte le risque de façon documentée (justification, porteur, date de réexamen), par exemple dans un `.trivyignore` commenté avec une date d'expiration, et on surveille la publication du correctif ;
  - les vulnérabilités LOW ou MEDIUM sur des composants non utilisés sont acceptées et réexaminées au prochain scan.

**Amélioration continue**

1. **Scanner automatiquement à chaque modification et chaque semaine** : intégrer `trivy image --exit-code 1 --severity CRITICAL,HIGH` à l'intégration continue (GitHub Actions). Le build échoue si une vulnérabilité grave corrigeable apparaît, et un scan planifié détecte les nouvelles CVE même sans modification du code.
2. **Mettre à jour automatiquement l'image de base et les dépendances** avec Dependabot ou Renovate : ils ouvrent une demande de fusion quand une nouvelle version de `python:3.14-alpine` ou d'une bibliothèque sort. On reconstruit régulièrement l'image, en épinglant un digest connu pour garder des builds reproductibles. On surveille aussi les dates de fin de vie (endoflife.date) pour anticiper le prochain changement de version.

---

## Exercice 8 : sauvegarder et restaurer les données

Déroulé :

1. Validation de `PGN-2026-0021` (témoin).
2. `pg_dump` de la base et arrêt du stockage.
3. Archive Borg chiffrée `pignada-1` (96 fichiers, environ 219 ko avant compression).
4. Validation de `PGN-2026-0027`, après la sauvegarde.
5. Perte totale (`simuler-perte.sh`) : volumes supprimés.
6. Restauration du volume du stockage avec `borg extract`, puis de la base avec `pg_restore`.

### Statut des deux livraisons témoins après la restauration

| Livraison | Statut après restauration | Pourquoi |
|---|---|---|
| `PGN-2026-0021` | **livrée** (et sa photo `photos/PGN-2026-0021.png` est présente dans le stockage) | Elle a été validée **avant** la sauvegarde `pignada-1` : sa mise à jour figure dans l'export `pignada.dump` et sa photo dans le volume sauvegardé |
| `PGN-2026-0027` | **en préparation** (et sa photo est absente) | Elle a été validée **après** la sauvegarde : la restauration ramène les données à l'instant de `pignada-1`, et tout ce qui a été fait ensuite est perdu, en base comme dans le stockage objet |

On remarque aussi que la correction de la faille B a survécu : le compartiment restauré renvoie toujours `AccessDenied`, car la politique avait été supprimée avant la sauvegarde. Une sauvegarde restaure l'état de sécurité de son instant, y compris des failles déjà corrigées si elle est plus ancienne que la correction.

### Fréquence des sauvegardes et RPO

La perte effective est égale au temps écoulé entre la dernière sauvegarde et l'incident : toutes les données créées pendant cet intervalle sont perdues (ici, la validation de `PGN-2026-0027`). Le RPO réellement atteint ne peut donc pas être meilleur que l'intervalle entre deux sauvegardes. Pour garantir un RPO de 1 heure, il faut sauvegarder au moins toutes les heures. Pour un RPO proche de zéro, il faut une sauvegarde continue : archivage des journaux de transactions PostgreSQL (WAL) et restauration à un instant précis, réplication, ou versionnement du stockage objet. Plus le RPO est exigeant, plus les sauvegardes doivent être fréquentes et plus elles coûtent.

### Règle 3-2-1 et emplacement des copies chez Pignada

La règle 3-2-1 impose :

- **3 copies** des données (la production et deux sauvegardes) ;
- sur **2 supports différents** ;
- dont **1 copie hors site**.

Les bonnes pratiques y ajoutent une copie hors ligne ou immuable, et des restaurations testées sans erreur (3-2-1-1-0).

Ici, le dépôt Borg est sur le même poste que les données : une panne du disque, un vol du poste ou un rançongiciel détruirait à la fois les données et la sauvegarde.

Chez Pignada, les données de production sont dans le Cloud (base managée et stockage objet). Il faudrait placer :

- une première copie dans le Cloud, mais dans **une autre région** et un **compte distinct** aux accès séparés, pour qu'un compte compromis (cas Capital One, M11) ne puisse pas effacer aussi les sauvegardes ;
- une deuxième copie **hors du fournisseur**, au siège (NAS ou bande, rapatriée par le VPN) ou chez un second fournisseur, sur un support différent ;
- au moins une de ces copies **immuable ou hors ligne** (verrouillage d'objet en mode WORM, bande déconnectée), pour résister à un rançongiciel qui tenterait de chiffrer ou supprimer les sauvegardes.

### Pourquoi la sauvegarde est chiffrée, et si la phrase de passe est perdue

La sauvegarde contient **toutes** les données de Pignada : données personnelles des clients, empreintes des mots de passe, signatures et photos. Elle est copiée hors de la production, sur d'autres supports et d'autres sites, souvent moins surveillés. Sans chiffrement, le vol d'un support ou d'un compte de stockage provoquerait la même fuite que celle qu'on a combattue aux exercices 2 et 4 (obligation RGPD de sécuriser les données). Avec `--encryption=repokey`, Borg chiffre et authentifie chaque bloc : un voleur ne peut ni lire ni modifier les archives sans être détecté.

Avec `repokey`, la clé de chiffrement est stockée dans le dépôt, elle-même chiffrée par la phrase de passe. **Si la phrase de passe est perdue, les sauvegardes sont définitivement irrécupérables** : il n'existe aucune porte dérobée, et la sauvegarde ne sert plus à rien le jour de la crise. Il faut donc conserver la phrase de passe dans un coffre-fort de secrets ou sous enveloppe scellée hors site, exporter la clé avec `borg key export`, et tester régulièrement la restauration.

---

## Points à renforcer

| Notion | Exercice | Support et page |
|---|---|---|
| Pourquoi une même CVE a plusieurs scores CVSS (NVD, CNA, CISA-ADP, éditeur) et lequel Trivy retient | Ex. 6 | Support sécurité des applications, p. ? |
| Ce que désigne chaque partie d'une suite TLS 1.3 et où se négocie l'échange de clés | Ex. 4 | Support sécurité des données, p. ? |
| Différence entre RPO et RTO, et comment l'archivage des journaux PostgreSQL (WAL) réduit le RPO | Ex. 8 | Support sécurité des données, p. ? |
