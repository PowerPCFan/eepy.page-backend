# VPS stack (Primary)

(VPS Info: Located in Manassas, Virginia)

## systemd

| Service                                 | Listening Port(s)                    | Purpose                                                             |
| :-------------------------------------- | :----------------------------------- | :------------------------------------------------------------------ |
| `eepy-page-backend.service`             | `127.0.0.1:8000` (`uvicorn`)         | eepy.page backend                                                   |
| `postgresql.service`                    | `127.0.0.1:5432` + Unix socket       | Primary database for eepy.page backend (migrated from MongoDB)      |
| `caddy.service`                         | `*:80`, `*:443` (TCP + UDP)          | Publicly exposing services (backend, admin panel, weblate)          |
| `pdns.service`                          | `*:53` (TCP + UDP), `127.0.0.1:8081` | PowerDNS authoritative nameserver                                   |
| `fail2ban.service`                      | -                                    | Stops suspicious login attempts and reports to AbuseIPDB            |
| `ssh.service`                           | `*:22` (TCP)                         | OpenSSH server                                                      |
| `wg-quick@wg0.service`                  | `*:51820` (UDP), `10.100.0.1/24`     | WireGuard tunnel to `secondary` NixOS VPS (`10.100.0.2/24`)         |
| `prometheus-node-exporter.service`      | `*:9100` (TCP, `wg0` only via UFW)   | Host & systemd metrics for Prometheus (`--collector.systemd`)       |
| `prometheus-postgres-exporter.service`  | `*:9187` (TCP, `wg0` only via UFW)   | Read-only Postgres metrics (`prometheus` user w/ `pg_monitor` role) |
| `alloy.service`                         | `127.0.0.1:12345`                    | Grafana Alloy shipping systemd journal logs to Loki over `wg0`      |
| `docker.service` + `containerd.service` | -                                    | Docker runtime                                                      |
| `php8.4-fpm.service`                    | -                                    | PHP runtime for admin panel (running via Caddy)                     |

## Docker Compose

| Name                          | Containers                                                                                | Host Port(s)                                                 | Volumes                                                                                                                    |
| :---------------------------- | :---------------------------------------------------------------------------------------- | :----------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------- |
| Redis (backend rate limiting) | `redis` (`redis:8.10-alpine`)                                                             | `127.0.0.1:6379`                                             | `redis_redis-data`                                                                                                         |
| Weblate                       | `weblate` (`weblate:latest`), `database` (`postgres:18-alpine`), `cache` (`valkey:9.1.3`) | `127.0.0.1:8010 -> 8080`                                     | `weblate-docker_postgres-data`, `weblate-docker_redis-data`, `weblate-docker_weblate-cache`, `weblate-docker_weblate-data` |
| PowerDNS-Admin                | `powerdns_admin` (`pda-legacy:latest`), `powerdns_admin_db` (`mariadb:11`)                | `127.0.0.1:9191` (`gunicorn`), `127.0.0.1:3307` (`mariadbd`) | `powerdns-admin_pda_db`                                                                                                    |

## Caddy

| Domain                 | Target info                |
| :--------------------- | :------------------------- |
| `CADDY_DOMAIN`         | Reverse proxy for backend  |
| `CADDY_PANEL_DOMAIN`   | PHP server for admin panel |
| `CADDY_WEBLATE_DOMAIN` | Reverse proxy for Weblate  |

## Cron Jobs

```
# /var/spool/cron/crontabs/eepy

*/15 * * * * /usr/bin/python3 /home/eepy/eepy.page-backend/scripts/ipchecker.py
0 1 * * * /home/eepy/eepy.page-backend/scripts/backup-postgres.sh >> /home/eepy/db-backups/backup.log 2>&1 # auto-generated - do not remove this or the following line
```

## Networking

**Public:** `22/tcp` (SSH), `53/tcp+udp` (PowerDNS), `80/tcp` + `443/tcp+udp` (Caddy), `51820/udp` (WireGuard)

**WireGuard-only:**

- `9100/tcp`: `prometheus-node-exporter`
- `9187/tcp`: `prometheus-postgres-exporter`
- `9199/tcp`: `caddy` internal metrics listener (`/metrics/caddy` + read-only `/metrics/pdns` proxy to `127.0.0.1:8081/metrics`)

**Localhost-only:**

- `3307/tcp`: `powerdns_admin_db` (MariaDB)
- `5432/tcp`: `postgresql`
- `6379/tcp`: `redis`
- `8000/tcp`: `eepy-page-backend` (`uvicorn`)
- `8010/tcp`: `weblate`
- `8081/tcp`: `pdns_server` HTTP API
- `9191/tcp`: `powerdns_admin` (`gunicorn`)

## ufw

| Rule                 | Interface | Purpose                                  |
| :------------------- | :-------- | :--------------------------------------- |
| `OpenSSH` (`22/tcp`) | any       | SSH                                      |
| `53/tcp`, `53/udp`   | any       | PowerDNS                                 |
| `80/tcp`, `443/tcp`  | any       | Caddy HTTP/HTTPS                         |
| `51820/udp`          | any       | WireGuard                                |
| `9100/tcp`           | `wg0`     | `prometheus-node-exporter`               |
| `9187/tcp`           | `wg0`     | `prometheus-postgres-exporter`           |
| `9199/tcp`           | `wg0`     | Caddy `/metrics/caddy` + `/metrics/pdns` |

---

# VPS stack (Secondary | NixOS 26.05)

Config located in `eepy.page-nix/hosts/secondary` (VPS Info: Located in Nuremberg, Germany, 2 cores + 2GB RAM + 60 GiB SSD)

## systemd

| Service                            | Listening Port(s)                            | Purpose                                                                              |
| :--------------------------------- | :------------------------------------------- | :----------------------------------------------------------------------------------- |
| `caddy.service`                    | `*:80` (TCP), `*:443` (TCP + UDP)            | Automatic HTTPS reverse proxy (`grafana.eepy.page`)                                  |
| `grafana.service`                  | `127.0.0.1:3000`                             | Observability UI (`https://grafana.eepy.page`); declarative datasources & dashboards |
| `gatus.service`                    | `127.0.0.1:3001`                             | Declarative uptime monitoring & status page (`https://status.eepy.page`)             |
| `pdns.service`                     | `*:53` (TCP + UDP), `127.0.0.1:8081`         | Authoritative secondary DNS (`ns2`), auto-synced via AXFR/NOTIFY over `wg0`          |
| `prometheus.service`               | `127.0.0.1:9090`                             | Metrics TSDB (30d / 5 GB retention); scrapes `secondary` + `primary` over `wg0`      |
| `loki.service`                     | `*:3100` (TCP, `wg0` only), `127.0.0.1:9096` | Log aggregation (TSDB + schema v13, 30d retention, compactor cleanup)                |
| `alloy.service`                    | `127.0.0.1:12345`                            | Grafana Alloy shipping `secondary` systemd journal logs to local Loki                |
| `prometheus-node-exporter.service` | `127.0.0.1:9100`                             | Host & systemd metrics for `secondary`                                               |
| `fail2ban.service`                 | -                                            | Bans SSH brute-forcers (`sshd` 12h, `recidive` 2w) and reports to AbuseIPDB          |
| `sshd.service`                     | `*:22` (TCP)                                 | OpenSSH server (key-only auth, `PermitRootLogin = no`)                               |
| `wireguard-wg0.service`            | `*:51820` (UDP), `10.100.0.2/24`             | WireGuard tunnel to `primary` (`10.100.0.1/24` at `159.195.16.172:51820`)            |
| `qemu-guest-agent.service`         | -                                            | QEMU guest agent for Netcup hypervisor integration                                   |

## System & Maintenance

- **Static networking (`eth0`):** IPv4 `62.83.150.160/22` (gw `62.83.148.1`), IPv6 `2a03:4000:1c:18c7:432:c5ff:fef8:eb13/64` (gw `fe80::1`), DNS `1.1.1.1` / `1.0.0.1`
- **Disk layout (`/dev/vda`, GPT via `disko`):** `1M` BIOS (`EF02`) + `1G` ESP (`/boot`) + `2G` swap (`vm.swappiness = 10`) + remaining `ext4` (`/`)
- **Users:** `mutableUsers = false`; `eepy` in `wheel` (sudo requires password from `sops`); `root` password locked
- **Nix maintenance:** Flakes enabled, `auto-optimise-store = true`, weekly GC (`--delete-older-than 30d`)
- **Grafana provisioning:** Auto-provisioned Prometheus & Loki datasources + file-provisioned dashboards (`node-exporter-full.json`, `postgresql-database.json`); sign-ups & analytics disabled

## Caddy

| Domain              | Target info               |
| :------------------ | :------------------------ |
| `grafana.eepy.page` | Reverse proxy for Grafana |
| `status.eepy.page`  | Reverse proxy for Gatus   |

## Secrets (`sops-nix` + `age`)

Decrypted at boot to RAM-only `/run/secrets/` using `/etc/ssh/ssh_host_ed25519_key`:

- `secrets/common.yaml`: `eepy_password_hash`, `abuseipdb_api_key`
- `secrets/secondary.yaml`: `wireguard_private_key`, `grafana_admin_password`, `grafana_secret_key`

## Networking

**Public:** `22/tcp` (SSH), `80/tcp` + `443/tcp+udp` (Caddy), `51820/udp` (WireGuard)

**WireGuard-only (`wg0`, `10.100.0.2/24`):**

- `3100/tcp`: `loki` HTTP ingestion

**Localhost-only:**

- `3000/tcp`: `grafana`
- `3001/tcp`: `gatus`
- `9090/tcp`: `prometheus`
- `9096/tcp`: `loki` gRPC
- `9100/tcp`: `prometheus-node-exporter`
- `12345/tcp`: `alloy` debug UI
