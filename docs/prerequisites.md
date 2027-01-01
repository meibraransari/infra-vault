---
layout: default
title: Prerequisites & System Requirements
section: Getting Started
description: Hardware, software, OS, network ports, firewall, and NTP prerequisites before deploying Infra Vault.
---

# 📋 Prerequisites & System Requirements

Before installing Infra Vault for local evaluation or production operations, verify that your server, workstation, and network meet these requirements.

---

## 💻 1. Server Hardware Sizing

Building the Docker images compiles Next.js 16 and TypeScript — most peak memory occurs during `docker compose build`.

| Deployment Tier | CPU | Memory (RAM) | Disk Space | Recommended Use |
| :--- | :---: | :---: | :---: | :--- |
| **Testing / Local Dev** | 2 vCPU | 4 GB | 15 GB SSD | Evaluation on laptop, LAN test (`start-lan.sh`), < 500 secrets |
| **Small / Medium Production** | 2–4 vCPU | 4–8 GB | 30 GB+ SSD | Teams of 5–100 engineers, CI/CD Machine Passports, daily `pg_dump` backups |
| **Enterprise / High Traffic** | 4–8 vCPU | 8–16 GB | 60 GB+ SSD | Heavy runtime CI bundles, multiple orgs, high audit log retention (`API_MEMORY_LIMIT=2g`) |

### Per-Container Memory & PID Ceilings (Default)

Infra Vault configures strict Docker memory (`mem_limit`), swap-disabled (`memswap_limit == mem_limit` so secrets never swap to disk), and `pids_limit` quotas:

| Container | Default RAM Limit | PIDs Limit | Override Variable(s) in `.env` |
| :--- | :---: | :---: | :--- |
| `infra_vault_traefik` | 256 MB | 256 | `TRAEFIK_MEMORY_LIMIT`, `TRAEFIK_PIDS_LIMIT` |
| `infra_vault_web` | 512 MB | 128 | `WEB_MEMORY_LIMIT` |
| `infra_vault_api` | 1 GB | 256 | `API_MEMORY_LIMIT` |
| `infra_vault_db` (PostgreSQL 18) | 1 GB | 256 | `DB_MEMORY_LIMIT` |
| `infra_vault_redis` (Redis 8.12) | 256 MB | 64 | `REDIS_MEMORY_LIMIT`, `REDIS_PIDS_LIMIT` |

---

## 🐧 2. Operating System Requirements

| Environment | OS Support | Important Notes |
| :--- | :--- | :--- |
| **Production Server** | **Linux** (Ubuntu 22.04/24.04, Debian 12+, RHEL 9+, Rocky/Alma 9+) | **Required for production.** Linux preserves real client source IPs for Global IP Allowlists, Machine Passport CIDR binding, Rate Limits, and Forensic Audit Logs. |
| **Testing / LAN / Local Dev** | **Linux**, **macOS** (Docker Desktop), **Windows 10/11** (Docker Desktop + Git Bash) | ⚠️ **Docker Desktop Notice:** Windows & macOS Docker Desktop translate external traffic through VM NAT (`192.168.x.x` / `172.x.x.x`), masking individual client IPs. Ideal for testing; use native Linux Engine in production. |

---

## 🧰 3. Required Software

| Tool | Required Version | Notes |
| :--- | :--- | :--- |
| **Docker Engine** | `24.0+` | With Compose v2 plugin (`docker compose version`) |
| **Git** | Any modern (`2.30+`) | To clone the repository and pull updates |
| **Bash & OpenSSL** | Bash 4+, OpenSSL 1.1+ / 3+ | Required by `scripts/start-lan.sh`, `scripts/generate-secrets.sh`, `scripts/iv-run.sh`, and `scripts/backup.sh` *(Git Bash on Windows)* |
| **Node.js (Dev only)** | **24 LTS** (`.nvmrc`) | **Not required** when running via Docker Compose. Required only for running API/frontend tests directly on host. |

Verify versions on Linux:
```bash
docker --version
docker compose version
openssl version
timedatectl
```

---

## 🌐 4. Network Ports, DNS & Time Synchronization

| Port | Protocol | Direction | Purpose | Who Should Access It |
| :---: | :---: | :--- | :--- | :--- |
| **`8443`** *(or `443`)* | **TCP / HTTPS** | Inbound | **Traefik HTTPS Gateway** (Web Console, API, Swagger, Health) | Authorized users, CI/CD runners (`SITE_ORIGINS` hosts only) |
| **`8088`** | **TCP / HTTP** | Loopback / Local LAN | **Traefik Dashboard** (`/dashboard/`). Bound to `127.0.0.1` by default + `ipAllowList` local CIDR protection. From the LAN over HTTPS and only with `TRAEFIK_DASHBOARD_PASSWORD` | Server admins on loopback / SSH tunnel / trusted LAN IP only |
| **`80`** *(optional)* | **TCP / HTTP** | Inbound *(only LE HTTP-01)* | Let's Encrypt ACME HTTP-01 challenge + HTTP→HTTPS redirect overlay (`deploy/traefik/docker-compose.letsencrypt.yml`) | Public ACME Let's Encrypt validators (not needed for `self-signed`, `custom`, or `DNS-01`) |
| **`8081`, `8082`, `5432`, `6379`** | **Internal only** | Not published | API, Next.js Web, PostgreSQL, Redis stay on private bridge networks (`edge` & `data`) | Never exposed to outside hosts in production |
| **Outbound TCP `443` / `587` / `465` / `636`** | Outbound | Egress | SMTP email relay, Slack/Teams/SIEM webhooks, optional OIDC/LDAPS servers | Optional (not needed for strictly air-gapped vault usage) |

### ⏰ Clock Synchronization (NTP)
RFC 6238 **Authenticator App TOTP 2FA** codes fail if the server clock drifts by more than 30 seconds. Ensure NTP is synchronized:
```bash
timedatectl status   # Confirm "System clock synchronized: yes"
```

### 🛡️ Docker Firewall Warning
Ports published by Docker **bypass `ufw` and `firewalld`** rules because Docker writes directly to `iptables` / `nftables`. Protect external exposure using:
- Your cloud Security Group / perimeter firewall,
- `DOCKER-USER` iptables rules, or
- Binding `GATEWAY_BIND` in `.env` to a private management/VPN interface IP.
