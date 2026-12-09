# Network sensor (owner: C)

Zeek watches the SMB traffic between the victim VM and the Samba share on the server.
`net_features.py` turns the Zeek JSON logs into one `NetFeatures` per host per 10 s window,
and `main.py` posts them to the engine.

```
VM  --SMB-->  Samba (/srv/share)  ...Zeek (host network, vboxnet0)...  logs/*.log
                                                                          |
                              python -m netsensor.main  -> POST /v1/net-features -> engine
```

## Day-1 setup on the server (your host machine)

**1. Samba**

```bash
sudo apt install samba
sudo useradd -M -s /usr/sbin/nologin rgshare
sudo smbpasswd -a rgshare                      # choose a password for the lab share
sudo mkdir -p /srv/share && sudo chown rgshare /srv/share && sudo chmod 2775 /srv/share
sudoedit /etc/samba/smb.conf                   # merge netsensor/samba/smb.conf.example
sudo systemctl restart smbd
```

Check the VirtualBox host-only interface name and address (usually `vboxnet0`, `192.168.56.1`):

```bash
ip -br addr | grep vboxnet
```

**2. Zeek in Docker**

```bash
sudo apt install docker.io docker-compose      # or the docker compose plugin
cd netsensor
mkdir -p logs && sudo chown $USER logs
ZEEK_IFACE=vboxnet0 sudo -E docker compose up -d
docker compose logs -f zeek                    # should show Zeek listening on the interface
```

Zeek's log files appear in `netsensor/logs/` once there is traffic. They are written by root
inside the container: if the sensor cannot read them, run `sudo chmod -R a+r netsensor/logs`.

**3. Generate test traffic from the VM** (B does the real mount; this is only a check)

```bash
smbclient //192.168.56.1/share -U rgshare -c 'put /etc/hostname test.txt; rename test.txt test.locked; del test.locked'
```

**4. Verify Zeek's field names (important, do this once)**

`net_features.py` assumes these JSON fields. Confirm them on real logs:

```bash
head -n 3 netsensor/logs/smb_files.log | python3 -m json.tool
grep -h '"action"' netsensor/logs/smb_files.log | python3 -c "import sys,json; print({json.loads(l)['action'] for l in sys.stdin})"
```

| Log | Fields used |
|---|---|
| `smb_files.log` | `ts`, `id.orig_h` (client), `action` (`SMB::FILE_WRITE`, `SMB::FILE_RENAME`, `SMB::FILE_DELETE`), `name`, `size` |
| `dns.log` | `ts`, `id.orig_h`, `rcode_name` |
| `conn.log` | `ts`, `id.orig_h`, `id.resp_h` |

If an action name or field differs (or writes are not logged at all), fix the constants at the top of
`net_features.py` and the fixtures in `tests/fixtures/zeek/`, and tell the team: the rules on
`smb_write_ops`, `smb_rename_ops` and `smb_distinct_files` depend on them.

**5. Run the sensor**

```bash
python -m netsensor.main
```

It sends a window about 15 s after it ends (10 s window + 5 s grace for Zeek's write delay,
`netsensor.grace_seconds`). Windows without activity are not sent.

## Replaying a recorded run

`LogTailer(directory, from_start=True)` reads existing logs from the beginning. The unit tests in
`tests/unit/test_net_features.py` use small hand-written logs in `tests/fixtures/zeek/`.
