# Contribution au rapport — membre C

## 1. Périmètre et architecture

Le travail du membre C couvre le capteur réseau, le moteur de détection, l’API HTTP et le tableau de bord. Le capteur lit les journaux JSON de Zeek (`smb_files.log`, `conn.log` et `dns.log`). Il regroupe les observations par adresse IP surveillée et fenêtre UTC de dix secondes (`common/timeutil.py`), puis construit un `NetFeatures` conforme au contrat partagé. Le moteur associe l’adresse IP à un `host_id` défini dans `config.yaml`, met les données en SQLite, calcule les règles, fusionne les sources et conserve scores, alertes, preuves et états des actions.

- **Zeek → capteur :** les fichiers JSON sont suivis et agrégés en fenêtres `NetFeatures`.
- **Agent B → moteur :** `HostFeatures` arrive à l’API FastAPI et est conservé dans SQLite.
- **Moteur → réponse :** règles et fusion alimentent alerte puis politique séquentielle.
- **Moteur → analyste :** API de lecture alimente le tableau de bord Streamlit.

Le contrat partagé fixe des timestamps epoch UTC et des fenêtres alignées sur des multiples de dix secondes. Les routes principales sont `POST /v1/host-features`, `POST /v1/net-features`, `GET /v1/actions`, `POST /v1/actions/{id}/result`, `GET /v1/alerts`, les routes de verdict et de libération, ainsi que les lectures additionnelles des hôtes, scores, chronologies et actions. Toutes les routes opérationnelles sont protégées par `X-RG-Token`.

## 2. Capteur Zeek

Le script `netsensor/zeek/local.zeek` charge les analyseurs SMB et DNS et ajoute explicitement `SMB::FILE_WRITE` aux actions SMB journalisées. Ce réglage est nécessaire : la liste de base de Zeek journalise notamment rename/delete, mais n’inclut pas write par défaut. Le format et les valeurs d’action attendus correspondent à la [documentation officielle du script SMB Zeek](https://docs.zeek.org/en/current/scripts/base/protocols/smb/main.zeek.html).

Le tailer suit les nouveaux octets, attend les lignes complètes et détecte rotation/troncature. Le capteur calcule write, rename, delete, noms distincts, DNS NXDOMAIN, et destinations réseau nouvelles. Il attend la fin de fenêtre plus une grâce de cinq secondes avant de poster. Les adresses hors de `config.yaml` ne sont pas agrégées. La requête utilise le jeton `X-RG-Token` et un délai de trois secondes. Les erreurs de transmission sont gardées dans une file mémoire de retry (maximum 500 fenêtres).

## 3. Moteur et politique

FastAPI valide les structures Pydantic et complète les contrôles de frontière : adresse IP, fenêtre de dix secondes alignée, timestamps finis, compteurs positifs ou nuls, ratio NXDOMAIN entre zéro et un, entropie entre zéro et huit, et références de processus cohérentes. Les handlers sont asynchrones pour éviter le pont vers les threads synchrones défaillant dans l’environnement Python 3.14 utilisé pour cette vérification. Le stockage SQLite utilise des transactions protégées par verrou; l’initialisation est idempotente et un test vérifie la réouverture de la base.

Les règles par champ se combinent selon `1 - produit(1 - score_i)`. La fusion suit les poids de `config.yaml`: `0,5 × score_hôte + 0,2 × score réseau + 0,3 × score ML`, puis un bonus de `0,2` si les deux signaux de règles dépassent `0,5`; le risque est plafonné à un. Un canari force un risque critique. Les données réseau tardives réévaluent la fenêtre correspondante et ses voisines sans créer une seconde alerte active.

Le scorer reste optionnel : une exception le fait retomber sur le score de règles et un avertissement est écrit. L’escalade est séquentielle : une action suivante attend le résultat de la précédente. Une action livrée sans résultat peut être renvoyée après 15 secondes; les réponses répétées sont traitées de façon idempotente et le premier résultat reçu reste autoritaire. Le moteur n’exécute pas les actions lui-même.

## 4. Tableau de bord

Le tableau de bord Streamlit comprend quatre vues : Overview (état des hôtes et risque par fenêtre), Alerts (niveau, score, hôte, processus et motifs), Attack timeline (chronologie et temps de détection/confinement) et Evidence (actions, résultats et chemins de preuve). Les pages se rafraîchissent toutes les deux secondes. Les erreurs API sont affichées au lieu de faire échouer l’interface. Confirmer un faux positif et libérer l’isolation demandent une confirmation explicite; le succès n’est présenté qu’après une réponse positive du moteur. Les fichiers de preuve locaux ne sont ouverts que sous le répertoire de quarantaine configuré. `make dashboard` écoute sur `0.0.0.0:8501` pour permettre l’accès depuis un réseau local de confiance; le moteur reste lié à `127.0.0.1:8000` et est appelé localement par Streamlit.

## 5. Expériences et résultats observés

### Expérience A — suite automatisée

- **Objectif :** vérifier les règles, le stockage, les actions, les pages Streamlit, les contrats et l’authentification.
- **Environnement :** Python 3.14.10 et environnement virtuel `.venv` du dépôt.
- **Commande :** `make test`.
- **Résultat :** 123 tests réussis, aucun ignoré (exécution avec `.venv` activé).
- **Interprétation :** le comportement couvert par les tests unitaires et contractuels passe. Les vues ont été exécutées avec Streamlit AppTest; cela ne vaut pas capture navigateur ni vérification d’un serveur Streamlit exposé.

### Expérience B — rejeu Zeek synthétique vers moteur

- **Objectif :** suivre le parcours capteur → validation API → corrélation → alerte → données lues par le client du tableau de bord.
- **Mise en place :** `tests/fixtures/zeek/` contient des lignes JSON synthétiques au format Zeek. Le test ajoute des renommages de test pour dépasser le seuil configuré, poste les caractéristiques d’hôte et réseau vers l’application FastAPI en mémoire et utilise un exécuteur simulé qui ne touche aucun processus du poste.
- **Commande :** `python -m pytest tests/e2e -q`.
- **Résultat :** un test end-to-end réussi. Le score hôte vaut `0,8`, le score réseau `0,6`, et la fusion donne `0,72` (`0,4 + 0,12 + 0,2`), donc une alerte `CRITICAL`. Le même identifiant d’alerte est conservé lors de l’arrivée tardive du réseau. La file renvoie dans l’ordre suspend, kill, quarantine, isolate; les résultats sont explicitement simulés. Le client API réel du tableau de bord et ses vues Overview et Alerts affichent ces données dans Streamlit AppTest.
- **Interprétation :** les formats, routes, scores, chronologie, données d’actions et leur affichage dans les vues du tableau de bord sont intégrés dans ce rejeu. Ces observations ne démontrent pas une capture réseau réelle ni un navigateur connecté à un serveur exposé.

### Expérience C — Zeek, Samba et interface graphique en direct

- **Objectif :** observer une création/écriture/renommage/suppression bénigne sur le partage et inspecter les vrais journaux Zeek.
- **Zeek présent :** la machine Kali GNU/Linux Rolling 2026.4 contient Zeek 9.0.2 sous `/opt/zeek`; le paquet APT est fourni par OBS `security:/zeek/xUbuntu_24.04`. Le binaire n’est pas sur le `PATH` par défaut. Aucun paquet n’a été installé ou mis à niveau pendant cette phase. La commande `/opt/zeek/bin/zeek -a netsensor/zeek/local.zeek` a réussi (code retour 0).
- **Rejeu produit par Zeek :** [`emit-synthetic-smb.zeek`](evidence/member-c/emit-synthetic-smb.zeek) appelle directement `Log::write`; il ne lit pas de paquets et ne simule pas un client Samba. Zeek 9.0.2 a produit [`zeek-json-synthetic-output.jsonl`](evidence/member-c/zeek-json-synthetic-output.jsonl) avec les champs `ts`, `id.orig_h`, `id.resp_h`, `action`, `path`, `name`, `prev_name`, `size` et les actions WRITE/RENAME/DELETE. Le tailer et `build_window` ont extrait `(writes, renames, deletes, distinct_files, bytes) = (1, 1, 1, 2, 12)` dans la fenêtre de dix secondes attendue. Un POST vers l’API ASGI en mémoire a répondu 200 et une ligne `NetFeatures` a été lue dans SQLite.
- **Limite live :** la tentative Zeek `-i lo -f 'tcp port 445'` a échoué avec `CAP_NET_RAW may be required`; le processus n’a aucune capacité effective. Le démon Docker refuse le socket malgré Compose installé. La lecture netlink est bloquée. Lors de l’essai précédent, `make engine` a échoué à binder `127.0.0.1:8000` et `make dashboard` a levé `PermissionError: [Errno 1] Operation not permitted`; les ports ne montraient aucun listener, donc ce n’était pas un conflit de port. Le Makefile configure maintenant le dashboard sur `0.0.0.0:8501` pour l’accès LAN, mais son démarrage réel reste à vérifier hors sandbox. Aucun échange SMB réel n’a été capturé ni observé.
- **Captures :** les premières tentatives étaient bloquées par l’accès X; dans une session locale ultérieure, XFCE est devenu accessible. Une capture authentique du dashboard Overview est dans [`dashboard-overview-existing-db-state.png`](evidence/member-c/dashboard-overview-existing-db-state.png). Elle montre l’état SQLite préexistant (un hôte et une alerte CRITICAL sur une fenêtre de 2025), pas les résultats de la validation SMB en cours. Les captures réelles du trafic SMB, du capteur et des données courantes restent à faire dans le lab. Les étapes sont dans `report/evidence/member-c/README.md`.
- **Interprétation :** la syntaxe Zeek, son sérialiseur JSON, le parseur du capteur et la réception API sont vérifiés avec Zeek 9.0.2 et un événement synthétique écrit par script. Cela ne remplace pas l’essai SMB réel via Samba, le serveur HTTP lancé ni le tableau de bord dans un navigateur.

## 6. Précautions et intégration avec A et B

Le jeton doit être fourni localement via `RG_TOKEN` ou une configuration locale non suivie par Git. Les logs et captures doivent masquer les secrets. Le capteur n’effectue pas de réponse. Le test d’intégration remplace l’exécuteur A par des réponses simulées; il ne suspend, tue, ne met en quarantaine ni n’isole aucun processus réel.

Les contrats restent inchangés : `HostFeatures`, `NetFeatures`, `Action`, `ActionResult` et la fenêtre de dix secondes n’ont pas été redéfinis. L’intégration réelle attend le travail de B pour l’agent/client HTTP (actuellement `agent/client.py` et `agent/main.py` contiennent encore des `NotImplementedError`) et le travail de A pour l’exécuteur (actuellement `response/executor.py` et les actions Linux sont des points d’extension). Les deux coéquipiers doivent revoir les handlers API asynchrones et la politique de premier résultat idempotent lors de l’intégration de leurs clients/exécuteurs.

## 7. Captures d’écran

Une capture réelle de l’interface Overview est jointe. Elle montre l’état SQLite préexistant (fenêtre de 2025), pas le résultat de cette session. Aucun résultat n’a été dessiné ou maquillé.

![Capture réelle du dashboard Overview; les données visibles sont préexistantes et leur origine n’a pas été vérifiée.](evidence/member-c/dashboard-overview-existing-db-state.png)

*Figure 1 — Interface Overview observée dans le navigateur local, avec des données antérieures aux tests de cette session.*

Les autres captures sont consignées dans [`report/evidence/member-c/README.md`](evidence/member-c/README.md). Les captures de vrais journaux SMB ne pourront être ajoutées qu’après une validation Zeek en direct; les captures de rejeu devront rester étiquetées « données de test synthétiques ».

## 8. Limitations

La capture SMB en direct reste bloquée par l’absence de VM/Samba actif et de `CAP_NET_RAW`. Le serveur HTTP et le navigateur du dashboard sont accessibles localement; la capture Overview confirme seulement l’affichage des données déjà stockées. L’intégration avec les collecteurs et l’exécuteur de A/B attend leurs modules terminés. Le client du capteur est testé sur le chemin API en mémoire dans le rejeu; les appels HTTP du scénario live nécessitent le lab isolé.
