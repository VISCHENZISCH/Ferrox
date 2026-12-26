<p align="center"><img src="../assets/logo.svg" alt="Ferrox" width="96"></p>

# Ferrox : documentation technique

Version du code décrite : 0.2.0 « Rempart ». Chaque comportement décrit ici a été relu dans le code source ; les références renvoient aux fichiers de `crates/ferrox-core/src/` sauf mention contraire.

Ferrox est un proxy web et un résolveur DNS écrits en Rust. Il voit passer le trafic d'un poste ou d'un petit réseau, le journalise, bloque ce qui est interdit et signale les comportements suspects (balises C2, exfiltration, tunnels DNS, User-Agent d'outils). Il existe sous deux formes qui partagent le même moteur : `ferrox-web`, le service avec sa console web d'administration, et le service sans interface `ferroxd`.

## Sommaire

1. [Architecture](#1-architecture)
2. [Fonctionnement du proxy](#2-fonctionnement-du-proxy)
3. [Interception TLS](#3-interception-tls)
4. [Résolveur DNS](#4-résolveur-dns)
5. [Filtrage](#5-filtrage)
6. [Détection](#6-détection)
7. [Journaux et formats](#7-journaux-et-formats)
8. [Codes de retour](#8-codes-de-retour)
9. [Configuration](#9-configuration)
10. [Constantes internes](#10-constantes-internes)
11. [Ligne de commande et variables d'environnement](#11-ligne-de-commande-et-variables-denvironnement)
12. [Limites actuelles](#12-limites-actuelles)
13. [Structure du projet](#13-structure-du-projet)

## 1. Architecture

```
            navigateurs, postes, applications
               |                 |
     HTTP / CONNECT / SNI       DNS (UDP et TCP)
               v                 v
   +-----------------------------------------------+
   |  runtime tokio "ferrox-io" (multi-fils)       |
   |   proxy explicite     transparent HTTP / TLS  |
   |   serveur DNS         interception TLS        |
   |        filtrage partagé (ArcSwap, sans verrou)|
   +----------------------+------------------------+
                          | événements (file bornée 131 072, jamais bloquante)
                          v
   +-----------------------------------------------+
   |  fil "ferrox-pipeline"                        |
   |   statistiques -> détection -> journaux       |
   +----------------------+------------------------+
                          | instantané (Snapshot)
                          v
        console web (ferrox-web) ou sortie console (ferroxd)
```

- **Chemin critique** : les écouteurs réseau tournent dans un runtime tokio multi-fils nommé `ferrox-io` (`engine.rs`). Le filtrage est consulté via `ArcSwap` : aucune attente de verrou, rechargement atomique (`filter/mod.rs`).
- **Événements** : chaque requête HTTP, tunnel ou requête DNS produit un événement envoyé par `try_send` sur un canal borné à 131 072 éléments (`engine.rs`). Si la file est pleine, l'événement est compté dans `dropped_events` puis abandonné (`event.rs`) : le trafic n'est jamais ralenti par la journalisation.
- **Pipeline** : un fil dédié `ferrox-pipeline` (`engine.rs`) consomme les événements, met à jour les statistiques, exécute la détection et écrit les journaux. Il vide les tampons des journaux une fois par seconde et purge l'état de détection une fois par minute.
- **Interface** : la console web interroge l'API (`/api/v1/snapshot`) chaque seconde ; `ferroxd` fait de même et écrit les nouvelles alertes sur la sortie standard.

## 2. Fonctionnement du proxy

Trois écouteurs TCP sont possibles. Tous traitent HTTP/1.1 avec hyper ; le délai de lecture des en-têtes est de 30 s (`proxy/mod.rs`).

### 2.0 Contrôle d'accès (`access.rs`)

Appliqué à tous les écouteurs du proxy, juste après l'acceptation de la connexion :

- **Réseaux autorisés** (`[proxy] allow`) : une connexion venant d'une adresse hors de ces réseaux est fermée aussitôt, sans réponse ni événement. Par défaut : `127.0.0.0/8` et `::1/128`. Une liste vide revient à ce défaut ; `0.0.0.0/0` ou `::/0` ouvrent à tous et, si l'écoute est sur `0.0.0.0`, un avertissement est écrit au démarrage. Les adresses IPv4 vues sous forme IPv6 (`::ffff:a.b.c.d`) sont comparées comme IPv4.
- **Plafond de connexions** (`max_connections`, 4 096) : au-delà, les nouvelles connexions sont fermées.
- **Authentification Basic** (`[proxy.auth]`, facultative, proxy explicite seulement) : sans en-tête `Proxy-Authorization` valide, réponse `407` avec `Proxy-Authenticate: Basic realm="Ferrox"`. La comparaison se fait en temps constant. Les requêtes déchiffrées par interception ne la redemandent pas : elle a été vérifiée sur le CONNECT.

- **Destinations internes** (`block_internal`, actif par défaut, `destination.rs`) : la boucle locale, les réseaux privés, le lien local, le CGNAT et les plages réservées sont refusés, en IPv4 comme en IPv6. Le contrôle porte sur l'adresse obtenue après la résolution du nom, et la connexion se fait vers cette même adresse. Réponse `403`, motif `adresse interne non autorisée`, catégorie `policy`. `allow_internal` liste les réseaux internes tout de même joignables.
- **Ports en HTTP simple** (`http_ports`) : 80, 8000, 8080 et 8888 par défaut ; sinon `403`, motif `port <n> non autorisé`.

### 2.1 Proxy explicite (`[proxy] listen`, 127.0.0.1:3128 par défaut)

- **Requête HTTP en forme absolue** (`GET http://hôte/chemin`) : l'hôte et le port sont extraits de l'URI, la requête est filtrée puis relayée.
- **Requête en forme d'origine** (`GET /`, sans hôte) : Ferrox répond `200` avec le texte « Ferrox : proxy actif… ». C'est ce qui s'affiche si l'on ouvre l'adresse du proxy dans un navigateur.
- **CONNECT hôte:port** : le port doit figurer dans `connect_ports` (443 et 8443 par défaut), sinon réponse `403` (motif `port CONNECT <n> non autorisé`, catégorie `policy`). Le domaine est ensuite filtré. S'il est bloqué, réponse `403` avec la page de blocage. Sinon :
  - si l'interception TLS est active et que le port est 443 ou 8443, la connexion est déchiffrée (section 3) ;
  - sinon Ferrox ouvre d'abord la connexion TCP amont (délai `connect_timeout_ms`), puis répond `200` et relaie les octets dans les deux sens. Chaque sens se ferme après `idle_timeout_s` sans aucun octet reçu (300 s par défaut). Un événement unique de type `tunnel` est émis à la fermeture, avec les volumes montant et descendant.

### 2.2 Proxy transparent HTTP (`[proxy] transparent_http`)

Destiné au trafic du port 80 redirigé par le pare-feu (voir `iptables` dans le README). La cible est lue dans l'en-tête `Host` ; s'il manque, réponse `400`. Une requête CONNECT reçue sur cet écouteur reçoit `405`.

### 2.3 Proxy transparent HTTPS (`[proxy] transparent_https`)

Destiné au trafic du port 443 redirigé. Ferrox lit le ClientHello TLS sans le déchiffrer et en extrait le nom SNI (`proxy/sni.rs`).

- Lecture par blocs de 4 096 octets, 5 s maximum par lecture, 16 Kio au plus avant d'abandonner.
- Pas de SNI ou flux non TLS : la connexion est fermée sans événement.
- Domaine bloqué : la connexion est fermée et un événement `403` est journalisé.
- Sinon : interception (si active) ou tunnel vers `SNI:443`. Les octets du ClientHello déjà lus sont rejoués vers l'amont.

### 2.4 Traitement d'une requête HTTP relayée

Ordre exact (`proxy/mod.rs`) :

1. Filtrage du domaine, puis de l'extension du chemin. Blocage : `403` et page HTML « Accès bloqué ».
2. Suppression des en-têtes propres au saut : `Connection` et ceux qu'il cite, `Proxy-Connection`, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`. La requête amont est toujours envoyée en HTTP/1.1.
3. Envoi vers l'amont par un client hyper partagé (pool de 32 connexions inactives par hôte, gardées 60 s). Les certificats amont sont vérifiés avec les racines Mozilla de `webpki-roots`. L'attente des en-têtes de réponse est limitée par `response_timeout_s` (60 s par défaut).
4. Filtrage du `Content-Type` de la réponse (préfixes `blocked_mime`).
5. Si des signatures de fichiers sont à surveiller et que le statut est 2xx : lecture des premières trames du corps, jusqu'à 36 Kio ou 3 s, et comparaison avec les signatures connues (section 5.4). Un corps `gzip` ou `deflate` est d'abord décompressé partiellement. Les trames lues sont ensuite réinjectées telles quelles.
6. Le corps de réponse est relayé en flux ; les octets sont comptés au passage. L'événement est émis quand le corps est entièrement consommé ou abandonné.

Les champs journalisés sont tronqués : chemin à 1 024 caractères, `User-Agent` et `Content-Type` à 512.

## 3. Interception TLS

Désactivée par défaut (`[tls] mitm = false`). Une fois activée :

- **Autorité de certification** : générée au premier besoin dans `<données>/ca/` : `ferrox-ca.pem` (à installer sur les postes) et `ferrox-ca.key` (droits 0600 sous Unix). Clé ECDSA P-256, nom « Ferrox Local Interception CA », contrainte `pathLen = 0`, validité fixe du 1er janvier 2025 au 1er janvier 2035 (`tls.rs`).
- **Certificats feuilles** : signés à la volée pour chaque nom demandé, valables de J-1 à J+365, avec une **seule clé feuille** générée au démarrage et partagée par tous les sites. Cache de 8 192 certificats, vidé entièrement quand il est plein.
- **Ports interceptés** : 443 et 8443 uniquement. Les autres ports passent en tunnel.
- **Exclusions** : les domaines de `[tls] bypass` (et leurs sous-domaines) ne sont jamais déchiffrés. Par défaut : `apple.com`, `icloud.com`, `windowsupdate.com`, `update.microsoft.com`.
- **Exclusion automatique temporaire** : chaque échec de poignée de main avec le client (certificat refusé, épinglage, CA absente, plus de 10 s) est compté par hôte et journalisé avec le statut interne `525`. Après `auto_bypass_failures` échecs (3), l'hôte passe en tunnel direct pendant `auto_bypass_ttl_s` (1 h), puis l'interception reprend. La table est bornée à 10 000 hôtes.
- **Protocole** : ALPN annonce uniquement `http/1.1` ; HTTP/2 n'est pas proposé au client.

Une fois déchiffrées, les requêtes suivent le traitement de la section 2.4 avec le schéma `https`.

## 4. Résolveur DNS

Écoute en UDP et en TCP sur la même adresse (`[dns] listen`, 127.0.0.1:5335 par défaut).

- **Clients autorisés** (`[dns] allow`, boucle locale par défaut) : une requête UDP d'une autre adresse est ignorée sans réponse (un refus servirait encore à l'amplification) ; une connexion TCP est fermée.
- **UDP** : tampon de réception de 4 096 octets ; chaque requête est traitée dans sa propre tâche.
- **TCP** : messages préfixés par leur longueur sur 2 octets (RFC 7766), plusieurs requêtes par connexion. La lecture complète d'un message (longueur et contenu) doit tenir en 10 s, sinon la connexion est fermée. Au plus `max_tcp_clients` connexions simultanées (256).
- **Requête illisible** : aucune réponse n'est envoyée.
- **Seule la première question** du message est examinée.

Traitement d'une question (`dns/mod.rs`) :

1. **Filtrage** du nom. Domaine bloqué :
   - mode `nxdomain` (défaut) : réponse `NXDOMAIN` ;
   - mode `sinkhole` : réponse `NOERROR` avec `0.0.0.0` (type A) ou `::` (type AAAA), TTL 60 s ; pour les autres types, `NOERROR` sans réponse.
2. **Cache** par couple (nom, type). Une entrée valide est renvoyée avec l'identifiant de la requête recopié. En UDP, si l'entrée dépasse la taille acceptée par le client (512 octets, ou la taille EDNS annoncée), Ferrox répond avec le bit TC pour que le client réessaie en TCP.
3. **Relais** vers les résolveurs amont, essayés dans l'ordre, avec le même transport que le client (UDP ou TCP) et un délai de `timeout_ms` (au moins 200 ms) par résolveur. En UDP, la réponse est acceptée si son identifiant **et** sa question correspondent à la requête.
4. **Aucun amont joignable** : réponse `SERVFAIL`.
5. **Mise en cache** des réponses `NOERROR` et `NXDOMAIN` non tronquées. Durée : plus petit TTL des réponses, borné entre 5 et 3 600 s ; 60 s pour `NXDOMAIN` et les réponses vides. Quand le cache atteint `cache_entries` (au moins 100), les entrées expirées sont retirées ; s'il reste plein, il est vidé.

## 5. Filtrage

### 5.1 Domaines

Le jeu de domaines est construit à partir de trois sources, dans cet ordre : listes téléchargées, catégories UT1, blocage manuel. Si plusieurs sources déclarent le même domaine, la première le garde (c'est elle qui apparaît dans le motif du blocage).

La recherche parcourt le nom puis ses suffixes : `a.b.exemple.com`, `b.exemple.com`, `exemple.com`, `com`. Un domaine bloqué bloque donc tous ses sous-domaines. La liste `allow` est consultée d'abord avec la même règle et l'emporte sur tout le reste.

Normalisation des noms : minuscules, point final retiré, port retiré, crochets IPv6 retirés.

### 5.2 Formats de listes acceptés (`filter/lists.rs`)

| Ligne | Domaine retenu |
|---|---|
| `0.0.0.0 bad.com` (format hosts) | `bad.com` |
| `plain.org` | `plain.org` |
| `\|\|ads.net^` (Adblock) | `ads.net` |
| `\|\|x.com/path` (règle Adblock avec chemin) | ignorée |
| `*.wild.io` | `wild.io` |
| `http://Evil.example:8080/a/b.exe` | `evil.example` |
| lignes commençant par `#`, `!`, `[` ; adresses IP seules ; `localhost` | ignorées |

Un domaine valide fait 3 à 253 caractères, contient un point, ne commence pas par un point et n'utilise que des lettres, chiffres, `-`, `.` et `_`.

Les listes sont téléchargées par l'interface (bouton « Mettre à jour », et automatiquement au premier lancement s'il n'y a aucune liste) ou par `ferroxd update-lists`. Limites du téléchargement : 64 Mio, 60 s, 5 redirections. Fichiers : `<données>/lists/<nom>.txt`.

### 5.3 Catégories UT1

Pour chaque nom de `blocked_categories`, Ferrox lit `<categories_dir>/<catégorie>/domains`. Le dossier par défaut est `<données>/categories`. Le contenu doit être extrait à la main depuis la base de l'Université Toulouse Capitole.

### 5.4 Types de fichiers

- **Extension** : dernière extension du dernier segment du chemin, sans la query string. `setup.EXE?x=1` est bloqué si `exe` est listé ; `setup.exe.html` ne l'est pas.
- **Content-Type** : bloqué si la valeur commence par un préfixe de `blocked_mime` (comparaison sans casse).
- **Signature** (`sniff_magic = true`) : active seulement pour les extensions bloquées qui ont une signature connue.

| Extensions bloquées | Signature recherchée |
|---|---|
| exe, dll, scr, sys, com, cpl | `MZ` |
| elf, so, bin | `7F 45 4C 46` |
| dylib, macho | en-têtes Mach-O (`CF FA ED FE`, `FE ED FA CF`, `CA FE BA BE`) |
| zip, jar, apk, docm, xlsm, appx, msix | `PK 03 04` |
| rar | `Rar! 1A 07` |
| 7z | `37 7A BC AF 27 1C` |
| pdf | `%PDF-` |
| doc, xls, ppt, msi | `D0 CF 11 E0 A1 B1 1A E1` (OLE) |
| sh, ps1, py, pl | `#!` |
| iso, img | `CD001` à l'octet 0x8001 |

Sans interception TLS, seul le HTTP en clair peut être inspecté sur son chemin, son type et son contenu ; en HTTPS non déchiffré, seul le domaine est visible.

### 5.5 Rechargement à chaud

« Appliquer à chaud » dans l'interface reconstruit le jeu de filtrage à partir du disque et le remplace atomiquement, sans couper les connexions en cours.

## 6. Détection

La détection tourne sur le fil du pipeline. Chaque alerte a un délai de répétition (*cooldown*) par triplet (type, client, cible) ; pour les alertes User-Agent, la chaîne du User-Agent fait partie de la cible.

| Type (`kind`) | Déclencheur | Gravité | Répétition |
|---|---|---|---|
| `threat_blocked` | blocage d'un domaine de catégorie `malware`, `c2`, `botnet`, `ransomware` | Haute | 10 min |
| `threat_blocked` | blocage d'un domaine de catégorie `phishing`, `cryptojacking` | Moyenne | 10 min |
| `beacon` | contacts réguliers vers un même hôte (détail ci-dessous) | Haute si gigue < 5 % ou tailles très régulières, sinon Moyenne | 30 min |
| `exfiltration` | un seul envoi ≥ `single_upload_mb` | Haute | 5 min |
| `exfiltration` | envois d'un client ≥ `window_upload_mb` sur `window_s` | Haute | `window_s` |
| `exfiltration` | vers un même domaine sur 10 min : envoyé ≥ `ratio_min_mb` et envoyé > `ratio` × reçu | Moyenne | 30 min |
| `suspicious_user_agent` | User-Agent contenant un fragment de `suspicious` | Haute pour nikto, sqlmap, nmap, masscan, zgrab ; sinon Moyenne | 60 min |
| `suspicious_user_agent` | requête sans User-Agent (hors tunnels), si `alert_empty` | Faible | 60 min |
| `suspicious_user_agent` | plus de `max_distinct` User-Agents pour un client en 10 min | Moyenne | 30 min |
| `dns_tunnel` | nom de plus de `max_qname_len` caractères ou label de plus de `max_label_len` | Haute | 10 min |
| `dns_tunnel` | plus de `txt_per_min` requêtes TXT, NULL, CNAME ou MX avec sous-domaine, par minute et par domaine | Haute | 10 min |
| `dns_tunnel` | plus de `unique_sub_per_min` sous-domaines distincts par minute et par domaine | Haute | 10 min |
| `dns_dga` | label principal ≥ `min_label_len` caractères, entropie ≥ `entropy_threshold` et (plus de 15 % de chiffres ou moins de 25 % de voyelles) | Moyenne | 30 min |
| `dns_nx_storm` | au moins `nx_min` réponses NXDOMAIN (hors blocages) représentant au moins `nx_ratio` des requêtes d'un client sur une minute | Haute | 10 min |

**Balises C2** : pour chaque couple (client, hôte), Ferrox garde les 24 derniers contacts ; des requêtes séparées de moins d'une seconde comptent pour un seul contact. Dès `min_events` contacts (au moins 4), il calcule les intervalles, retire le plus long (absence ponctuelle tolérée), puis le coefficient de variation. Alerte si l'intervalle moyen est entre `min_interval_s` et `max_interval_s` et si le coefficient de variation ne dépasse pas `max_cv`. Les domaines de `ignore` sont exclus.

**Domaine enregistrable** : approximé sans liste des suffixes publics. On garde les deux derniers labels, ou trois si le TLD fait deux lettres et que l'avant-dernier label est `co`, `com`, `net`, `org`, `gov`, `ac`, `edu`, `gouv`, `ne` ou `or` (`x.bbc.co.uk` donne `bbc.co.uk`).

La gravité `Critique` existe dans le modèle mais aucune règle ne l'attribue aujourd'hui.

## 7. Journaux et formats

### 7.1 Fichiers

Dossier : `[log] dir`, ou `<données>/logs` par défaut. Un fichier par jour et par type, nommé d'après la date **UTC** :

- `traffic-AAAA-MM-JJ.jsonl` : un événement HTTP ou DNS par ligne ;
- `alerts-AAAA-MM-JJ.jsonl` : une alerte par ligne.

Écriture en ajout, tampon de 256 Kio vidé chaque seconde. Aucun fichier n'est supprimé automatiquement (rétention prévue en 0.3).

### 7.2 Format ECS

Chaque ligne est un objet JSON au format Elastic Common Schema avec un champ `@timestamp` RFC 3339 en UTC. Exemple réel (requête bloquée) :

```json
{"@timestamp":"2026-11-09T19:43:13.532Z",
 "event":{"kind":"event","category":["network","web"],"type":["denied","connection"],
          "action":"block","reason":"liste:manuel (blocked.test)","duration":0,"dataset":"ferrox.proxy"},
 "source":{"ip":"127.0.0.1","bytes":0},
 "destination":{"domain":"blocked.test","port":80,"bytes":0},
 "network":{"protocol":"http","bytes":0},
 "url":{"domain":"blocked.test","path":"/","scheme":"http"},
 "http":{"request":{"method":"GET"},"response":{"status_code":403,"mime_type":null}},
 "user_agent":{"original":"curl/8.14.1"},
 "ferrox":{"category":"custom"}}
```

| Jeu de données | Champs principaux |
|---|---|
| `ferrox.proxy` | `event.action` (`allow` ou `block`), `event.reason`, `event.duration` (ns), `source.ip`, `source.bytes`, `destination.domain`, `destination.port`, `destination.bytes`, `network.protocol` (`http`, `https`, `tunnel`), `url.path`, `http.request.method`, `http.response.status_code`, `http.response.mime_type`, `user_agent.original`, `ferrox.category` |
| `ferrox.dns` | `dns.question.name`, `dns.question.type`, `dns.response_code`, `dns.answers_count`, `event.duration` (ns), `ferrox.cached`, `ferrox.category` |
| `ferrox.alert` | `event.kind = alert`, `event.severity` (25, 50, 75, 99), `event.id`, `rule.name` (type), `rule.description` (libellé), `source.ip`, `destination.domain` (hôte visé, absent quand la cible est « plusieurs destinations »), `user_agent.original` (alertes User-Agent), `message`, `ferrox.score` (arrondi à 2 décimales), `ferrox.severity` |

Motifs de blocage (`event.reason`) : `liste:<source> (<domaine>)`, `extension:.<ext>`, `mime:<préfixe>`, `signature:<type>`, `port CONNECT <n> non autorisé`, `authentification proxy refusée`. Catégorie (`ferrox.category`) : celle de la liste, `custom` pour le blocage manuel, `filetype` pour les types de fichiers, `policy` pour les ports CONNECT.

### 7.3 Syslog

Si `[log] syslog = "hôte:port"`, chaque ligne est aussi envoyée en UDP au format RFC 5424, facilité `local0` : `<134>` (information) pour le trafic, `<132>` (avertissement) pour les alertes. Le message est la ligne JSON complète :

```
<132>1 2026-11-09T19:43:13.544Z monposte ferrox - - - {"@timestamp":...}
```

### 7.4 Sortie de `ferroxd`

- Sortie standard : chaque nouvelle alerte, en JSON (format interne : `id`, `ts` en ms, `severity`, `kind`, `client`, `target`, `user_agent` s'il y a lieu, `detail`, `score`). Toutes les alertes produites depuis le passage précédent sont écrites, sans plafond (dans la limite des 2 000 gardées en mémoire).
- Sortie d'erreur : écouteurs ouverts au démarrage, puis toutes les 10 s une ligne de compteurs (requêtes, blocages, DNS, volumes, alertes, connexions actives).

## 8. Codes de retour

### 8.1 Réponses HTTP produites par Ferrox

| Code | Situation | Corps |
|---|---|---|
| 200 | requête sans hôte sur le proxy explicite | texte « Ferrox : proxy actif… » |
| 200 | CONNECT accepté | vide, puis tunnel |
| 400 | `Host` absent (transparent HTTP), URL reconstruite invalide, CONNECT sans autorité | texte |
| 403 | domaine, extension, type MIME ou signature bloqué | page HTML « Accès bloqué » avec motif et catégorie |
| 403 | CONNECT vers un port absent de `connect_ports` | texte |
| 403 | destination interne, ou port absent de `http_ports` | page HTML « Accès bloqué » |
| 407 | authentification Basic absente ou incorrecte (si `[proxy.auth]` est défini) | texte, en-tête `Proxy-Authenticate` |
| 405 | CONNECT reçu sur l'écouteur transparent ou dans une session interceptée | texte |
| 502 | amont injoignable, connexion CONNECT refusée, erreur de lecture du début du corps | texte |
| 504 | délai dépassé vers l'amont (réponse ou connexion CONNECT) | texte |

Les autres statuts sont ceux du serveur amont, relayés tels quels.

### 8.2 Statuts journalisés seulement

| Statut | Signification |
|---|---|
| 0 | valeur initiale, normalement remplacée |
| 200 | fin d'un tunnel (CONNECT ou SNI) |
| 403 | connexion transparente HTTPS fermée pour domaine bloqué |
| 502 | transparent HTTPS : connexion amont impossible |
| 525 | interception refusée par le client ou délai de 10 s dépassé ; compté pour l'exclusion automatique temporaire |

### 8.3 Codes DNS

| Code | Situation |
|---|---|
| `NOERROR` | réponse amont, ou blocage en mode `sinkhole` |
| `NXDOMAIN` | réponse amont, ou blocage en mode `nxdomain` |
| `SERVFAIL` | aucun résolveur amont n'a répondu à temps |
| autres (`REFUSED`, `RCODE<n>`…) | relayés depuis l'amont |
| `FORMERR` | journalisé quand la réponse amont n'est pas décodable (elle est tout de même relayée) |

### 8.4 Codes de sortie de `ferroxd`

| Code | Situation |
|---|---|
| 0 | arrêt normal (Ctrl+C) ou commande terminée |
| 1 | erreur : configuration illisible, port déjà utilisé, résolveur amont ou réseau autorisé invalide, CA impossible à créer |
| 2 | arguments invalides ou `-h` (le message d'usage est affiché) |

## 9. Configuration

Fichier TOML, créé avec les valeurs par défaut au premier lancement. Toute clé absente prend sa valeur par défaut. Emplacements (bibliothèque `directories`, identifiant `org.ferrox.Ferrox`) :

| Système | Configuration | Données (CA, listes, journaux, catégories) |
|---|---|---|
| Linux | `$XDG_CONFIG_HOME/ferrox/config.toml` (souvent `~/.config/ferrox/`) | `$XDG_DATA_HOME/ferrox` (souvent `~/.local/share/ferrox`) |
| macOS | `~/Library/Application Support/org.ferrox.Ferrox/config.toml` | `~/Library/Application Support/org.ferrox.Ferrox` |
| Windows | `%APPDATA%\ferrox\Ferrox\config\config.toml` | `%APPDATA%\ferrox\Ferrox\data` |

L'enregistrement passe par un fichier `config.toml.tmp` renommé ensuite, lisible par son seul propriétaire (0600 sous Unix, droits restreints sous Windows). Sous Unix, un fichier existant qui contient un secret et reste ouvert à d'autres comptes est refermé au chargement. L'API de la console remplace le mot de passe du proxy et le jeton par `********` ; renvoyée telle quelle, cette valeur ne modifie pas le secret. Au chargement, l'ancienne adresse de la liste URLhaus (`urlhaus.abuse.ch/downloads/hostfile`) est remplacée automatiquement par son miroir.

### `[proxy]`

| Clé | Défaut | Rôle |
|---|---|---|
| `enabled` | `true` | active les écouteurs du proxy |
| `listen` | `"127.0.0.1:3128"` | proxy explicite |
| `transparent_http` | absent | écouteur transparent HTTP, par exemple `"0.0.0.0:8081"` |
| `transparent_https` | absent | écouteur transparent HTTPS par SNI, par exemple `"0.0.0.0:8443"` |
| `allow` | `["127.0.0.0/8", "::1/128"]` | réseaux clients autorisés (CIDR ou adresse seule) ; vide = boucle locale |
| `connect_ports` | `[443, 8443]` | ports de destination acceptés pour CONNECT |
| `http_ports` | `[80, 8000, 8080, 8888]` | ports de destination acceptés en HTTP simple |
| `block_internal` | `true` | refuse les destinations internes, après résolution du nom |
| `allow_internal` | `[]` | réseaux internes joignables malgré `block_internal` (CIDR) |
| `max_connections` | `4096` | connexions clientes simultanées, tous écouteurs du proxy |
| `auth` | absent | table `[proxy.auth]` avec `user` et `password` : authentification Basic du proxy explicite |
| `connect_timeout_ms` | `8000` | délai de connexion TCP vers l'amont |
| `response_timeout_s` | `60` | attente des en-têtes de réponse amont (au moins 1 s) |
| `idle_timeout_s` | `300` | inactivité maximale d'un tunnel, par sens (au moins 5 s) |

### `[dns]`

| Clé | Défaut | Rôle |
|---|---|---|
| `enabled` | `true` | active le résolveur |
| `listen` | `"127.0.0.1:5335"` | écoute UDP et TCP |
| `upstreams` | `["1.1.1.1:53", "9.9.9.9:53"]` | résolveurs amont, essayés dans l'ordre ; `:53` est ajouté si le port manque (`2606:4700::1111` est accepté) ; une valeur invalide arrête le démarrage |
| `block_mode` | `"nxdomain"` | `"nxdomain"` ou `"sinkhole"` |
| `cache_entries` | `20000` | taille du cache (au moins 100) |
| `timeout_ms` | `2000` | délai par résolveur amont (au moins 200) |
| `allow` | `["127.0.0.0/8", "::1/128"]` | réseaux clients autorisés ; vide = boucle locale |
| `max_tcp_clients` | `256` | connexions TCP simultanées |

### `[tls]`

| Clé | Défaut | Rôle |
|---|---|---|
| `mitm` | `false` | interception TLS |
| `ca_dir` | absent | dossier de la CA, `<données>/ca` par défaut |
| `bypass` | 4 domaines Apple et Microsoft | domaines jamais interceptés |
| `auto_bypass_failures` | `3` | échecs de poignée de main avant le tunnel direct automatique |
| `auto_bypass_ttl_s` | `3600` | durée de ce tunnel direct |

### `[filter]`

| Clé | Défaut | Rôle |
|---|---|---|
| `lists` | urlhaus (malware), phishing-army (phishing), stevenblack (ads, désactivée) | sources : `name`, `url`, `category`, `enabled` |
| `custom_block` | `[]` | domaines bloqués à la main (catégorie `custom`) |
| `allow` | `[]` | domaines toujours autorisés |
| `categories_dir` | absent | dossier UT1, `<données>/categories` par défaut |
| `blocked_categories` | `[]` | catégories UT1 bloquées |
| `blocked_extensions` | `[]` | extensions bloquées, sans le point |
| `blocked_mime` | `[]` | préfixes de `Content-Type` bloqués |
| `sniff_magic` | `true` | inspection des signatures de fichiers |

### `[detect.beacon]`

| Clé | Défaut | Rôle |
|---|---|---|
| `enabled` | `true` | |
| `min_events` | `8` | contacts avant évaluation (au moins 4) |
| `max_cv` | `0.15` | coefficient de variation maximal des intervalles |
| `min_interval_s` | `4.0` | intervalle moyen minimal |
| `max_interval_s` | `3600.0` | intervalle moyen maximal |
| `ignore` | `[]` | domaines exclus |

### `[detect.exfil]`

| Clé | Défaut | Rôle |
|---|---|---|
| `enabled` | `true` | |
| `single_upload_mb` | `20.0` | seuil d'un envoi unique (Mio) |
| `window_s` | `300` | fenêtre glissante par client |
| `window_upload_mb` | `100.0` | seuil cumulé sur la fenêtre (Mio) |
| `ratio` | `10.0` | rapport envoyé / reçu vers un domaine |
| `ratio_min_mb` | `5.0` | volume envoyé minimal pour évaluer le rapport (Mio) |

### `[detect.user_agent]`

| Clé | Défaut | Rôle |
|---|---|---|
| `enabled` | `true` | |
| `suspicious` | 18 fragments (`curl/`, `wget/`, `python-requests`, `powershell`, `sqlmap`, `nmap`…) | comparaison sans casse |
| `max_distinct` | `6` | User-Agents distincts par client sur 10 min |
| `alert_empty` | `true` | alerte si le User-Agent est absent |

### `[detect.dns]`

| Clé | Défaut | Rôle |
|---|---|---|
| `enabled` | `true` | |
| `entropy_threshold` | `3.5` | entropie de Shannon (bits par caractère) |
| `min_label_len` | `12` | longueur minimale du label analysé |
| `max_qname_len` | `100` | longueur maximale d'un nom |
| `max_label_len` | `50` | longueur maximale d'un label |
| `txt_per_min` | `30` | requêtes TXT, NULL, CNAME, MX par minute et par domaine |
| `unique_sub_per_min` | `60` | sous-domaines distincts par minute et par domaine |
| `nx_ratio` | `0.5` | part de NXDOMAIN |
| `nx_min` | `20` | nombre minimal de NXDOMAIN |

### `[log]` et `[ui]`

| Clé | Défaut | Rôle |
|---|---|---|
| `log.dir` | absent | dossier des journaux, `<données>/logs` par défaut |
| `log.jsonl` | `true` | fichiers JSON Lines |
| `log.syslog` | absent | `"hôte:port"` pour l'envoi syslog UDP |
| `ui.theme` | `"dark"` | `"dark"` ou `"light"` |

Dans l'interface, la page Paramètres valide les adresses d'écoute (`ip:port`) et borne certains seuils : gigue de 1 à 100 %, contacts de 4 à 24, envoi unique de 0,1 à 100 000 Mio, volume de 0,1 à 1 000 000 Mio, entropie de 2 à 5. Elle valide aussi les réseaux autorisés, les ports CONNECT et les résolveurs amont. Si seuls les seuils de détection changent, ils sont appliqués à chaud ; sinon, enregistrer redémarre le moteur (les compteurs repartent de zéro).

## 10. Constantes internes

| Constante | Valeur | Emplacement | Effet |
|---|---|---|---|
| `QUEUE` | 131 072 | `engine.rs` | capacité de la file d'événements |
| `SERIES_LEN` | 300 | `stats.rs` | secondes gardées pour la série temporelle |
| `RECENT_LEN` | 1 500 | `stats.rs` | derniers événements HTTP et DNS gardés |
| `ALERTS_LEN` | 2 000 | `stats.rs` | dernières alertes gardées en mémoire |
| `MAP_MAX` | 50 000 | `stats.rs` | domaines et clients suivis ; au-delà, le dixième le plus ancien est retiré |
| `SNIFF_LEN` | 36 Kio | `proxy/mod.rs` | octets de réponse inspectés pour les signatures (attente 3 s au plus) |
| `TCP_READ_TIMEOUT` | 10 s | `dns/mod.rs` | lecture d'un message DNS sur TCP |
| `CACHE_MAX` | 8 192 | `tls.rs` | certificats feuilles en cache |
| `MAX_LIST_BYTES` | 64 Mio | `filter/lists.rs` | taille maximale d'une liste téléchargée |
| `BEACON_HISTORY` | 24 | `detect/mod.rs` | contacts gardés par couple client, hôte |
| délai lecture en-têtes HTTP | 30 s | `proxy/mod.rs` | |
| délai poignée TLS interceptée | 10 s | `proxy/mod.rs` | |
| délai lecture ClientHello | 5 s, 16 Kio | `proxy/mod.rs` | |
| pool HTTP amont | 32 par hôte, 60 s | `http_client.rs` | |
| téléchargement des listes | 60 s, 5 redirections | `http_client.rs` | |
| tampon des journaux | 256 Kio, vidé toutes les secondes | `logger.rs`, `engine.rs` | |
| rafraîchissement interface et `ferroxd` | 500 ms | `app.rs`, `ferrox-cli/src/main.rs` | |

## 11. Ligne de commande et variables d'environnement

```
ferroxd [run | init | check | update-lists | ca | version] [-c fichier.toml]
```

| Commande | Effet |
|---|---|
| `run` (défaut) | démarre le proxy et le DNS ; Ctrl+C pour arrêter |
| `init` | crée la configuration si elle manque, affiche les chemins |
| `update-lists` | télécharge les listes activées et affiche `ok` ou `ERR` pour chacune |
| `check` | vérifie la configuration (adresses, réseaux autorisés, résolveurs) sans rien ouvrir |
| `ca` | crée la CA si besoin et affiche le chemin du certificat (n'active pas `mitm`) |
| `version` | affiche la version (`-V` et `--version` aussi) |

| Variable | Utilisée par | Effet |
|---|---|---|
| `RUST_LOG` | les deux | niveau de traces (`warn` par défaut), par exemple `RUST_LOG=ferrox_core=debug` |
| `FERROX_CONFIG` | `ferrox` | autre fichier de configuration |
| `FERROX_DATA` | `ferrox` | autre dossier de données |
| `FERROX_PAGE` | `ferrox` | page d'ouverture : `traffic`, `dns`, `alerts`, `filter`, `settings` |
| `FERROX_THEME` | `ferrox` | `dark` ou `light`, prioritaire sur la configuration |

Raccourcis de l'application : `Ctrl+1` à `Ctrl+6` (pages ; les touches de la rangée AZERTY sans Maj fonctionnent aussi), `Ctrl+T` (thème), `Ctrl+P` (pause du direct).

## 12. Limites actuelles

**Sécurité et exposition**

- Le mot de passe du proxy et le jeton sont en clair dans `config.toml`, protégés par les droits du fichier.
- L'authentification Basic transite en clair entre le client et le proxy : à réserver à un réseau de confiance.

**Couverture protocolaire**

- HTTP/1.1 uniquement vers le client intercepté (pas de HTTP/2) ; QUIC (HTTP/3 sur UDP 443) n'est pas vu par le proxy et doit être bloqué au pare-feu pour forcer le repli sur TCP.
- Le mode transparent HTTPS relaie toujours vers le port 443 ; il ne gère pas Encrypted Client Hello.
- Le DNS ne connaît ni DoH ni DoT, ni côté client ni vers l'amont ; seule la première question d'un message est filtrée.

**Filtrage et détection**

- L'inspection des signatures porte sur les 36 premiers Kio ; Brotli et zstd ne sont pas décompressés.
- Le domaine enregistrable est approximé sans liste des suffixes publics : faux positifs possibles sur les hébergements mutualisés (`*.github.io`, `*.cloudfront.net`).
- L'état de détection et les statistiques vivent en mémoire et sont perdus au redémarrage du moteur (un changement d'écoute, de DNS ou de TLS redémarre le moteur ; les seuils de détection, non).

**Exploitation**

- Les journaux ne sont jamais purgés et contiennent les chemins d'URL complets (paramètres compris) : prévoir une rotation externe et tenir compte des données personnelles.
- Sous Windows, la clé de la CA est écrite avec les droits par défaut du dossier.
- La CA expire le 1er janvier 2035.
- Tests : 25 tests unitaires et 8 tests d'intégration (proxy, CONNECT, authentification, DNS UDP et TCP, refus hors liste) dans `ferrox-core` ; aucun test de l'interface.

## 13. Structure du projet

```
Ferrox/
├── Cargo.toml                 espace de travail, dépendances communes, profils
├── Cargo.lock, rustfmt.toml, .editorconfig, Makefile
├── README.md, CHANGELOG.md, LICENSE
├── .github/workflows/         ci.yml (fmt, clippy, tests), release.yml (exécutables)
├── packaging/ferroxd.service  unité systemd
├── assets/logo.svg            logo 512 x 512
├── config/ferrox.example.toml configuration commentée par défaut
├── docs/
│   ├── DOCUMENTATION.md       ce document
│   ├── Ferrox-CDCF.pdf        cahier des charges fonctionnel
│   ├── logo-dark.svg, logo-light.svg, badges/, icons/
└── crates/
    ├── ferrox-core/           moteur (bibliothèque)
    │   └── src/
    │       ├── lib.rs         exports, fournisseur crypto, ensure_ca
    │       ├── access.rs      réseaux autorisés, ports CONNECT, auth Basic, exclusion TLS
    │       ├── config.rs      structures TOML, chemins
    │       ├── engine.rs      démarrage des écouteurs et du pipeline
    │       ├── event.rs       événements, alertes, file non bloquante
    │       ├── proxy/mod.rs   proxy explicite, transparent, CONNECT, MITM
    │       ├── proxy/body.rs  comptage des octets, émission en fin d'échange
    │       ├── proxy/sni.rs   lecture du SNI, flux préfixé
    │       ├── tls.rs         CA locale, certificats feuilles
    │       ├── dns/mod.rs     serveur DNS, cache, relais
    │       ├── filter/mod.rs  jeu de filtrage, recherche par suffixes
    │       ├── filter/lists.rs formats et téléchargement des listes
    │       ├── filter/magic.rs signatures de fichiers
    │       ├── detect/mod.rs  règles de détection
    │       ├── stats.rs       agrégats temps réel, instantané
    │       ├── logger.rs      JSON Lines ECS, syslog
    │       └── http_client.rs client HTTPS amont
    │   └── tests/integration.rs proxy et DNS de bout en bout
    ├── ferrox-cli/            binaire ferroxd
    │   └── src/main.rs
    └── ferrox-web/            binaire ferrox-web (console web et API)
        ├── assets/            index.html, app.css, app.js, polices, icônes SVG
        └── src/               main.rs, lib.rs, server.rs (routes HTTP, API v1)
```

Compilation : `cargo build --release` produit `target/release/ferrox-web` et `target/release/ferroxd`. Tests : `cargo test -p ferrox-core`.
