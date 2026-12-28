# Capteur réseau Zeek (responsabilité C)

Le capteur suit les journaux JSON de Zeek, agrège les événements par fenêtre UTC de
10 secondes (`common/timeutil.py`), puis envoie un objet `NetFeatures` à l’API du moteur.
Il ne lance aucune action de réponse. La configuration IP/hôte est celle de `config.yaml`.

```text
machine de test -- SMB non chiffré --> partage Samba
       |                                  |
       +---- interface surveillée par Zeek ----> netsensor/logs/*.log
                                                     |
                                      netsensor.main -> /v1/net-features
```

> **Mise à jour du 28 décembre 2026.** Le laboratoire actuel démarre avec `deploy/lab` (voir son README) : Zeek y
> capture le trafic SMB réel entre la VM et le partage depuis le 22 décembre. L’état ci-dessous date du 16 décembre,
> avant cette mise en service, et décrit la première machine de C.

## État de validation au 16 décembre 2026

- Kali GNU/Linux Rolling 2026.4, noyau 7.2.15, Python 3.14.10, environnement `.venv`, Make,
  Git et SQLite sont présents. Samba et `smbclient` sont en version 4.25.2; Docker Compose est
  en version 2.40.3.
- Zeek 9.0.2 est déjà installé dans `/opt/zeek` (paquets APT depuis le dépôt OBS
  `security:/zeek/xUbuntu_24.04`). Le binaire n’est pas sur le `PATH`; utiliser
  `/opt/zeek/bin/zeek` ou ajouter `/opt/zeek/bin` au `PATH` du terminal courant. Aucune
  installation ni mise à niveau n’a été faite pendant cette phase.
- La vérification de syntaxe `zeek -a netsensor/zeek/local.zeek` a réussi avec Zeek 9.0.2.
  Une sortie `smb_files.log` JSON a aussi été générée par Zeek depuis des appels synthétiques
  à `Log::write`, puis lue par le tailer et postée à l’API en mémoire. Elle est conservée dans
  `report/evidence/member-c/zeek-json-synthetic-output.jsonl`; ce n’est pas une capture SMB.
- Cette sortie synthétique contient les champs Zeek `ts`, `id.orig_h`, `id.resp_h`, `action`,
  `path`, `name`, `prev_name` et `size`. Le capteur a extrait une écriture, un renommage, une
  suppression, deux noms distincts et 12 octets (`size` Zeek), puis l’API ASGI a répondu 200 et
  le stockage de test contenait une caractéristique réseau. Le script de génération est
  `report/evidence/member-c/emit-synthetic-smb.zeek`; il écrit directement les événements et
  ne capture aucun paquet.
- La capture en direct est bloquée par les permissions de cette session : Zeek sur `lo` échoue
  avec `CAP_NET_RAW may be required`, les capacités effectives sont nulles, l’accès au daemon
  Docker retourne `permission denied`, et la lecture netlink des interfaces est refusée. Aucun
  trafic HTB ou autre interface extérieure n’a été capturé. Aucun SMB réel n’a été observé.

## Prérequis pour le laboratoire réel

Sur le serveur de laboratoire, vérifier avant de démarrer :

```bash
python3 --version
PATH="/opt/zeek/bin:$PATH" zeek --version
docker compose version
smbd --version
smbclient --version
ip -br addr
```

Il faut une interface accessible qui voit le trafic entre la VM contrôlée et Samba, Zeek avec
les scripts SMB/DNS de base, Docker Compose si le conteneur est utilisé, et un partage Samba
jetable. Les versions présentes sur la machine d’exécution C sont indiquées plus haut; Zeek
n’est pas sur son `PATH` par défaut. Ne copiez pas un nom d’interface ou une adresse IP d’un
autre poste.

Pour vérifier le script sans démarrer une capture :

```bash
/opt/zeek/bin/zeek -a netsensor/zeek/local.zeek
```

Cette commande valide seulement le chargement et la syntaxe des scripts; elle ne démontre ni
une capture, ni une ligne issue d’un échange SMB réel.

## Préparer Samba et choisir l’interface

1. Sur la machine de laboratoire, repérer l’adresse/interface dédiée au réseau VM avec
   `ip -br addr`. Confirmer le routage avec l’administrateur du lab. Ne pas modifier les règles
   réseau ou le pare-feu de la machine personnelle pour suivre ce guide.
2. Créer un compte et un dossier de partage dédiés, vides et jetables. Fusionner
   `netsensor/samba/smb.conf.example` dans la configuration Samba en remplaçant son exemple
   d’interface uniquement par l’interface vérifiée.
3. Le partage doit rester limité au réseau isolé du laboratoire. Ne pas activer SMB encryption
   (`smb encrypt = off` dans l’exemple), sinon Zeek ne pourra pas lire les noms/actions utiles.
4. Vérifier la configuration Samba avec `testparm -s`, puis démarrer/recharger Samba selon la
   distribution. N’utilisez pas un partage contenant des données personnelles.

## Démarrer Zeek avec Compose

Depuis la racine du dépôt, créer le répertoire de logs, puis passer l’interface vérifiée au
service. Les commandes ci-dessous sont des étapes manuelles de laboratoire; elles n’ont pas pu
être exécutées dans la session actuelle :

```bash
mkdir -p netsensor/logs
cd netsensor
ZEEK_IFACE='<interface vérifiée>' docker compose up -d
docker compose logs --tail=50 zeek
```

Le conteneur utilise le réseau de l’hôte et capture sur `ZEEK_IFACE`. Les journaux JSON sont
montés dans `netsensor/logs/` depuis `./logs` du répertoire Compose. Si les fichiers appartiennent
à root et sont illisibles par le capteur, ajuster leurs permissions au minimum nécessaire sur le
serveur de lab; ne pas appliquer de permissions larges au système de fichiers entier.

## Vérifier les champs réels

Après avoir produit du trafic SMB non chiffré, vérifier les valeurs directement. Zeek utilise
notamment `ts`, `id.orig_h`, `id.resp_h`, `action`, `name`, `prev_name` et `size` dans
`smb_files.log`; `conn.log` expose les adresses `id.orig_h` et `id.resp_h`. Les noms d’action
utilisés sont `SMB::FILE_WRITE`, `SMB::FILE_RENAME` et `SMB::FILE_DELETE`.

```bash
jq -c '{ts, "id.orig_h", "id.resp_h", action, name, prev_name, size}' \
  netsensor/logs/smb_files.log | head -20
jq -r '.action // empty' netsensor/logs/smb_files.log | sort -u
jq -c '{ts, "id.orig_h", "id.resp_h", proto, orig_bytes, resp_bytes}' \
  netsensor/logs/conn.log | head -10
```

`netsensor/zeek/local.zeek` ajoute explicitement `SMB::FILE_WRITE` à
`SMB::logged_file_actions`: dans la configuration de base de Zeek, cet événement n’est pas dans
la liste par défaut, alors que rename/delete y figurent. Vérifier que `FILE_WRITE` apparaît
réellement après le redémarrage du capteur.

## Générer un fichier SMB inoffensif

Depuis la VM contrôlée, créer un petit fichier temporaire, utiliser l’adresse du serveur Samba
déjà vérifiée, puis le supprimer du partage. `smbclient` demandera le mot de passe sans l’afficher
dans l’historique de la commande :

```bash
printf 'RansomGuard disposable SMB test\n' > /tmp/rg-smb-test.txt
smbclient //<IP_SAMBA_VERIFIEE>/share -U rgshare \
  -c 'put /tmp/rg-smb-test.txt rg-smb-test.txt; rename rg-smb-test.txt rg-smb-renamed.txt; del rg-smb-renamed.txt'
rm /tmp/rg-smb-test.txt
```

Ce fichier est un test bénin. N’exécutez pas de chiffrement simulé sur un partage réel ni sur
des fichiers qui ne sont pas jetables.

## Démarrer le moteur et le capteur

Dans deux terminaux à la racine du dépôt, après activation de l’environnement virtuel et
configuration d’un jeton de laboratoire :

```bash
source .venv/bin/activate
export RG_TOKEN='<secret local du laboratoire>'
make engine
```

Puis, dans le second terminal, avec la même variable `RG_TOKEN` et après vérification de
`engine.url`, `netsensor.zeek_log_dir` et `hosts.*.ips` dans la configuration locale :

```bash
source .venv/bin/activate
export RG_TOKEN='<secret local du laboratoire>'
python -m netsensor.main
```

Ne copiez jamais le jeton dans un rapport, une capture ou une ligne de commande persistée.
Le capteur envoie `X-RG-Token` et fixe un délai HTTP de trois secondes.

Après l’envoi, l’API authentifiée permet de contrôler les fenêtres :

```bash
curl -sS -H "X-RG-Token: $RG_TOKEN" \
  'http://127.0.0.1:8000/v1/scores?host_id=victim-ubuntu' | jq .
```

L’API n’expose pas de lecture de `NetFeatures` bruts; les scores `net_rule`, les alertes et la
page Evidence permettent de confirmer leur intégration. Consulter les logs capteur et moteur
pour les erreurs. Les fenêtres sans événements pertinents ne sont pas postées.

## Règles d’agrégation et limites

- Les fenêtres sont `[window_start, window_start + 10)` et attendent par défaut 5 secondes de
  grâce pour laisser Zeek écrire ses lignes (`netsensor.grace_seconds`). Les retards après
  soumission sont signalés et ignorés par le capteur; augmenter la grâce si cela se produit.
- Le suiveur gère lignes partielles, rotation par inode et troncature. Au démarrage, il commence
  à la fin des journaux existants pour ne pas rejouer l’historique. Les offsets ne sont pas
  persistés : un redémarrage reprend à la fin du fichier courant; les anciens fichiers déjà
  renommés/rotatés ne sont pas rejoués.
- La file mémoire de retry conserve au plus 500 fenêtres. Si elle est pleine, la nouvelle fenêtre
  est abandonnée avec un log d’erreur; résoudre la panne moteur et surveiller la file.
- `smb_bytes` somme le champ Zeek `size` des lignes WRITE. Zeek décrit une taille de fichier,
  pas nécessairement le nombre d’octets SMB de cette opération; les lignes répétées peuvent
  donc surestimer ce total. `new_dst_ips` compte les destinations `conn.log` nouvelles pour
  l’hôte, tous protocoles confondus.
- Les champs optionnels/mal formés sont ignorés ou traités comme valeurs nulles; les lignes JSON
  incomplètes ou invalides ne font pas tomber le capteur.

## Tests et rejeu

Depuis la racine du dépôt :

```bash
make test
python -m pytest tests/e2e -q
```

Le test end-to-end lit les fixtures de `tests/fixtures/zeek/`, calcule les valeurs réseau,
envoie-les à l’API FastAPI en mémoire, vérifie l’alerte et l’API du tableau de bord, puis utilise
des résultats d’exécuteur simulés. Il ne démarre ni Zeek ni Samba et n’exécute aucune action sur
la machine.
