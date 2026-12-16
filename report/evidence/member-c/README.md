# État des preuves — membre C

Les seuls artefacts présents ici sont des preuves synthétiques produites par Zeek lui-même :

- `emit-synthetic-smb.zeek` appelle `Log::write` avec des champs SMB de test.
- `zeek-json-synthetic-output.jsonl` contient la sortie JSON réellement sérialisée par Zeek 9.0.2.

Ces données ne proviennent pas de paquets ni d'un partage Samba. Elles vérifient le sérialiseur
Zeek, le parseur du capteur, l'agrégation et le chemin API en mémoire. Ne les présentez pas comme
une capture SMB réelle.

## Capture live et interface graphique

La session de test actuelle ne possède pas `CAP_NET_RAW`; Zeek échoue à ouvrir même `lo` avec
`CAP_NET_RAW may be required`. Le service Samba est inactif et il n'y a pas de VM de test. Lors
de cette session, le dashboard local est accessible et une capture réelle de son écran Overview
a été prise : `dashboard-overview-existing-db-state.png`. Elle montre un état déjà présent dans
SQLite avant ces tests (un hôte et une alerte CRITICAL avec une fenêtre datée de 2025); elle ne
provient pas de l'essai SMB de cette session. Les autres captures live restent à faire après la
mise en place du lab. L'accès au daemon Docker demeure refusé.

Dans une session Kali XFCE normale, après avoir lancé le scénario isolé et vérifié les données
à l'écran, enregistrer les captures réelles ici avec l'utilitaire XFCE :

```bash
xfce4-screenshooter --fullscreen --save report/evidence/member-c/<nom-descriptif>.png
```

Captures à fournir : version Zeek, chargement de `local.zeek`, vrais journaux SMB, capteur,
ingestion moteur, alerte, Overview, Alerts, Evidence et résultats des tests. Masquer tout jeton.
N'utiliser les noms « réel/live » qu'après observation effective d'un échange SMB bénin.

## Reproduction manuelle des validations live

Dans un terminal normal sur l'hôte de laboratoire, depuis la racine du dépôt :

```bash
source .venv/bin/activate
export PATH="/opt/zeek/bin:$PATH"
export RG_TOKEN='<secret local>'
ip -br addr                 # vérifier l'interface réservée au réseau isolé
make engine                 # écoute uniquement sur 127.0.0.1:8000
```

Dans un second terminal, lancer `make dashboard` (écoute sur `0.0.0.0:8501`; ouvrir
`http://127.0.0.1:8501` sur l'hôte ou l'adresse LAN depuis un appareil autorisé), puis le
capteur après vérification de `engine.url`, `netsensor.zeek_log_dir` et `hosts.*.ips`.
Pour Zeek natif, avec Samba et une VM de test isolés et l'interface vérifiée :

```bash
export ZEEK_IFACE='<interface vérifiée du lab isolé>'
mkdir -p netsensor/logs
sudo /opt/zeek/bin/zeek -i "$ZEEK_IFACE" -f 'tcp port 445' \
  netsensor/zeek/local.zeek Log::default_logdir=netsensor/logs
```

Cette commande requiert les droits de capture. Ne pas choisir une interface VPN/HTB ou une
interface externe. Si Docker est utilisé, l'accès au socket doit être résolu par l'administrateur
du poste; ne pas rendre le socket accessible à tous et ne pas modifier les règles réseau pour ce
rapport.
