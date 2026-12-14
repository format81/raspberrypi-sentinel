# Raspberry Pi on Microsoft Sentinel, 2026 edition

Ship a Raspberry Pi's **Pi-hole DNS**, **SSH and sudo** and **OpenVPN** logs into Microsoft Sentinel's **ASIM tables**
through the **Logs Ingestion API**, authenticated with a **certificate instead of a secret**, on a Pi that can't be upgraded.

📖 **Full write-up on Medium:** [Raspberry Pi on Microsoft Sentinel, 2026 edition](https://medium.com/@antonio.formato/raspberry-pi-on-microsoft-sentinel-2026-edition-84a0e2d889bc)
🕰️ The 2019 setup this replaces: [How to onboard Raspberry PI on Azure Sentinel](https://medium.com/@antonio.formato/how-to-onboard-raspberry-pi-on-azure-sentinel-57da570f1151)

![Architecture](docs/architecture.png)

## What you get

- **`ASimDnsActivityLogs`**: one record per DNS query answered by Pi-hole (client, type, answers, CNAME chain, response code, upstream, blocked or allowed).
- **`ASimAuthenticationEventLogs`**: SSH logons and logoffs, sudo elevations, OpenVPN sessions, with geolocation for public addresses.
- **`ASimNetworkSessionLogs`**: packets OpenVPN dropped because the tls-auth HMAC was missing (internet scanners).
- **`PiShipperHealth_CL`**: a heartbeat every 5 minutes, plus an analytics rule that opens an incident when it stops.
- **A Sentinel workbook** with four tabs: Pi-hole DNS; SSH, sudo and VPN; Hunting; Pipeline and cost.

Because the data lands in ASIM tables, Sentinel's standard parsers (`_Im_Dns`, `_Im_Authentication`) and the
ASIM-based content in the Content hub work on it without custom parsers.

## Repository layout

```text
shipper/
  pi_sentinel_shipper.py     the shipper: Python 3.5+, standard library only
  config.example.json        configuration template (no secrets)
  sentinel-shipper.service   hardened systemd unit
  install.sh                 creates the user, folders and certificate on the Pi
azure/
  deploy.sh                  app registration, heartbeat table, DCR, role, analytics rule, workbook
  dcr.template.json          Direct DCR with the four streams and their KQL transformations
  health-rule.json           scheduled analytics rule: shipper silent or Pi-hole rotation broken
  kql/                       the transformations, one file per stream, for reading
workbook/
  raspberrypi-workbook.json      paste into Workbooks > Advanced editor
  raspberrypi-workbook.arm.json  or deploy as an ARM template
  build_workbook.py              generator of both files
hunting/
  hunting-queries.kql        hunting, statistics and cost queries
docs/                        images used in the post
```

## Prerequisites

- **Raspberry Pi** with Pi-hole writing `/var/log/pihole.log` with query IDs (Pi-hole v5 default), OpenSSH,
  optionally OpenVPN logging to syslog; Python 3.5 or later, `openssl`, systemd. Tested on a Pi 3 B+ running
  Raspbian 9 Stretch with Pi-hole 5.13.
- **Azure**: a Log Analytics workspace with Microsoft Sentinel enabled (it provides the ASIM tables); rights to create an
  app registration, Contributor on the resource group and permission to assign roles on it.
- **Workstation**: Azure CLI. If your tenant enforces MFA for Azure Resource Manager, log in with an MFA claims challenge:

  ```bash
  az login --use-device-code --claims-challenge \
    $(printf '%s' '{"access_token":{"amr":{"essential":true,"values":["mfa"]}}}' | base64 -w0)
  ```

## Quick start

**1. On the Pi**: install the shipper and generate the certificate.

```bash
git clone https://github.com/format81/raspberrypi-sentinel.git && cd raspberrypi-sentinel/shipper
sudo ./install.sh
sudo cat /etc/sentinel-shipper/cert.pem     # copy this public certificate to your workstation
```

**2. On your workstation**: create the Azure resources.

```bash
cd azure
RESOURCE_GROUP=<rg> WORKSPACE_NAME=<workspace> CERT_FILE=./cert.pem ./deploy.sh
```

The script prints `tenant_id`, `client_id`, `endpoint` and `dcr_immutable_id`.

**3. On the Pi**: configure, test and start.

```bash
sudo nano /etc/sentinel-shipper/config.json     # paste the four values, set hostname, dvc_ip, ssh_port, vpn_port
sudo -u sentinel-shipper python3 /opt/sentinel-shipper/pi_sentinel_shipper.py -c /etc/sentinel-shipper/config.json --test-token
sudo systemctl enable --now sentinel-shipper
```

**4. In Sentinel**: after a minute, query `ASimDnsActivityLogs | where EventProduct == "Pi-hole"` and open the workbook.

## How ingestion works

1. Every second the shipper reads the new bytes of `pihole.log`, `auth.log` and `syslog`, tracking offset and inode.
2. It joins dnsmasq's lines per query ID into one DNS record, and turns SSH, sudo and OpenVPN lines into one record each.
3. Every 10 seconds (or at 1,000 records) it sends each stream as a gzip-compressed JSON array of at most ~800 KB.
4. It gets an Entra ID token with a JWT client assertion signed by `openssl` with the Pi's private key.
5. It posts to `https://<endpoint>/dataCollectionRules/<immutable-id>/streams/<stream>?api-version=2023-01-01`.
6. Azure Monitor checks the *Monitoring Metrics Publisher* role on the DCR, validates the columns, runs the stream's KQL
   transformation (ASIM mapping, geolocation) and writes to the output table.
7. Only after every buffered record is accepted does the shipper checkpoint its offsets. Errors back off from 10 seconds
   to 5 minutes; the log files act as the buffer. Delivery is at least once.

## Configuration

| Key | Meaning |
| --- | --- |
| `tenant_id`, `client_id` | Entra ID tenant and app registration (from `deploy.sh`) |
| `cert_path`, `key_path` | certificate and private key created by `install.sh` |
| `endpoint`, `dcr_immutable_id` | the DCR's logs ingestion endpoint and immutable ID (from `deploy.sh`) |
| `hostname`, `dvc_ip` | how the Pi appears in the ASIM `Dvc*` fields |
| `ssh_port`, `vpn_port` | written to `TargetPortNumber` / `DstPortNumber` |
| `exclude_domains` | names dropped when the Pi itself is the DNS client (see below) |
| `send_interval_sec`, `health_interval_sec` | batching and heartbeat intervals (10 and 300 by default) |
| `pihole_log`, `auth_log`, `syslog`, `state_path`, `start_at_end` | optional overrides |

**Why `exclude_domains`.** Each send resolves the Entra ID login endpoint and the DCR ingestion endpoint. If the Pi uses
Pi-hole for its own lookups (`nameserver 127.0.0.1`), those lookups would be logged, shipped and repeated at every send.
The filter drops only those names and only when the client is `127.0.0.1` or `::1`, so the same names queried by other
devices are still recorded.

Options: `--dry-run` prints records instead of sending them; `--test-token` gets a token and exits.

## Moving from the 2019 fluentd setup

```bash
sudo systemctl disable --now fluentd     # stop the old shipper
sudo chmod 600 /etc/fluentd.conf         # it contains the workspace shared key
```

If `pihole.log` keeps growing, check that logrotate accepts Pi-hole's configuration:

```bash
sudo logrotate -d /etc/pihole/logrotate                 # "file owner is wrong" means it is ignored
sudo chown root:root /etc/pihole/logrotate
```

Then consider regenerating the workspace shared keys, once nothing else depends on them.

## Cost

Measured over one week on a house with about a dozen devices: about **17 MB/day** of DNS and **3 MB/day** of SSH,
sudo and VPN events (mostly brute force), roughly **0.6 GB/month** in the analytics tier. The last query in
`hunting/hunting-queries.kql` measures yours. To reduce it, drop `cached` answers in the DNS transformation or keep DNS
in a cheaper tier.

## Security notes

- The private key never leaves the Pi; the app has no client secret and can only write to this DCR.
- The service runs as an unprivileged user in a systemd sandbox (`ProtectSystem=strict`, `NoNewPrivileges`, ...).
- Align the Entra ID credential expiry with the certificate (`deploy.sh` does it) and renew both before they expire.
- DNS logs describe everyone's activity at home: keep retention short.
- Shipping logs from an end-of-life OS makes its exposure visible; it does not fix it.

## Uninstall

```bash
sudo systemctl disable --now sentinel-shipper
sudo rm -rf /opt/sentinel-shipper /etc/sentinel-shipper /var/lib/sentinel-shipper /etc/systemd/system/sentinel-shipper.service
sudo userdel sentinel-shipper
```

In Azure, delete the DCR, the app registration, the analytics rule, the workbook and the `PiShipperHealth_CL` table.

## License

[MIT](LICENSE). Opinions are my own and do not reflect those of my employer.
