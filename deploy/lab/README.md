# Server side of the lab in one command

Runs on one PC: the Samba share, Zeek, the network sensor, the engine and the dashboard. The victim VM only
runs the agent and the simulator. The agent is not in a container on purpose: it has to see and stop the
VM's own processes.

PC and VM talk over VirtualBox's host-only network. Its addresses belong to VirtualBox, not to the Wi-Fi, so
they stay the same wherever you are.

## Once, on the PC

1. Install Docker Desktop and start it.
2. VirtualBox: VM settings, Network. Adapter 1 = NAT (internet), Adapter 2 = Host-only Adapter.
3. Run `ipconfig` and note the IPv4 address of "VirtualBox Host-Only Network". This is `LAB_IP`.
4. In PowerShell, from the repo:

```powershell
cd deploy\lab
copy .env.example .env
notepad .env          # LAB_IP, RG_TOKEN, SMB_PASSWORD
```

## Once, on the VM

```bash
sudo apt install -y cifs-utils
sudo mkdir -p /mnt/share /etc/ransomguard
printf 'username=rgshare\npassword=SMB_PASSWORD\n' | sudo tee /etc/ransomguard/smb.cred >/dev/null
sudo chmod 600 /etc/ransomguard/smb.cred
echo "//LAB_IP/share /mnt/share cifs port=4450,vers=3.1.1,credentials=/etc/ransomguard/smb.cred,uid=$(id -u),gid=$(id -g),_netdev,nofail 0 0" | sudo tee -a /etc/fstab
```

Replace `LAB_IP` and `SMB_PASSWORD`, and remove any older `/mnt/share` line from `/etc/fstab`. The port is 4450
because Windows uses 445 itself. In `/etc/ransomguard/config.yaml`:

```yaml
engine:
  url: "http://LAB_IP:8000"
response:
  isolation_admin_allow: ["LAB_IP:22"]
  isolation_allow_out: ["LAB_IP:4450"]
```

`RG_TOKEN` in `/etc/ransomguard/agent.env` must be the one in `.env`.

## Every time

PC, in `deploy\lab` (stop any uvicorn or Streamlit started by hand first):

```powershell
docker compose up -d --build
```

VM:

```bash
sudo mount /mnt/share                          # already mounted after a reboot if the PC was up
sudo systemctl restart ransomguard-agent       # after the mount
```

Dashboard: http://127.0.0.1:8501

## Check

```powershell
docker compose ps                              # 5 services "Up"
docker compose logs -f engine                  # host-features every 10 s, net-features during SMB activity
docker compose exec zeek ls /logs              # smb_files.log appears after the first access to the share
```

If the VM cannot connect, allow TCP 8000 and 4450 on `LAB_IP` in the Windows firewall.

## Stop, update, reset

```powershell
docker compose down                            # keeps the share and the alerts
git pull; docker compose restart               # new code (add up -d --build if requirements.txt changed)
docker compose down -v                         # also deletes the share, the alerts and Zeek's logs
```

## Good to know

- `lab_config.py` replaces only the addresses and paths in `config.yaml`. Rules and weights stay the repo's.
- Every SMB client counts as the victim (`netsensor.smb_clients_are`), because Docker Desktop may hide the VM's
  address from Zeek. Use this share from the VM only, or other machines' writes are counted too.
- Zeek sees the share's traffic only, not the VM's DNS or web traffic, so `dns_*` and `new_dst_ips` stay near 0.
