---
layout: default
title: Quick Start (Local & LAN)
section: Getting Started
description: Step-by-step beginner guide to install Infra Vault, generate your setup token, register the first Owner, and verify access over HTTPS.
---

# ⚡ Quick Start (Local & LAN)

Follow these steps to get Infra Vault running in under **3 minutes** on your local computer or LAN network.

> ⚠️ **For Production Servers:** Use the dedicated [**Production Deployment Guide**](./deployment-production.html) instead of `start-lan.sh`, because `start-lan.sh` overwrites `SITE_ORIGINS` with localhost + your LAN IP when `TLS_CONFIG=self-signed`.

---

## Option A: Automated LAN + Local Launch (Recommended for Testing)

`scripts/start-lan.sh` automatically detects your LAN IPv4 address (e.g., `192.168.1.11`), generates random cryptographic keys in `.env`, configures Traefik v3 for both `localhost` and your LAN IP, builds & starts all 7 containers, applies all 17 database migrations, enables the local-IP Traefik Dashboard, and exports `deploy/certs/infra-vault-ca.crt`.

```bash
git clone https://github.com/meibraransari/infra-vault.git
cd infra-vault
bash scripts/start-lan.sh
```

*(Pass `--ip 192.168.1.11` to specify a specific interface IP, or `--no-build` for subsequent restarts.)*

---

## Option B: Standard Docker Compose (Manual `.env`)

If you prefer setting `.env` manually:

```bash
git clone https://github.com/meibraransari/infra-vault.git
cd infra-vault

# 1. Create .env from .env.example with cryptographically random secrets
bash -c 'source scripts/lib.sh && ensure_env_file'

# 2. (Optional) Edit .env to add your LAN IP to SITE_ORIGINS / PUBLIC_URL
# Example:
#   PUBLIC_URL=https://192.168.1.11:8443
#   SITE_ORIGINS=https://localhost:8443,https://192.168.1.11:8443
#   TLS_CONFIG=self-signed
#   TRAEFIK_DASHBOARD_BIND=0.0.0.0        # dashboard from the LAN, needs the next line
#   TRAEFIK_DASHBOARD_PASSWORD=<a long random password>

# 3. Build, migrate, and wait until all services report healthy
docker compose up -d --build --wait

# 4. Export the Self-Signed Root CA certificate
docker compose cp traefik:/tls/ca.crt deploy/certs/infra-vault-ca.crt
```

---

## 🔑 First-Run Setup: Create the Initial Owner

Public self-registration is locked by default. To register the first **Owner & Platform Administrator**:

1. Generate a one-time setup token on the host (valid for 30 minutes):
   ```bash
   docker compose exec api npm run setup:token
   ```
2. Open **`https://localhost:8443`** (or **`https://<YOUR_LAN_IP>:8443`**) in your browser.
3. On the **First-Run Setup** card:
   - Enter your **Email**, the **Setup Token**, and a strong **Password**.
   - Click **Register Admin Account**.
4. Save your **8 emergency recovery codes** via **💾 Save Code** (or copy them safely offline).
5. On first sign-in, scan the **QR code** with any offline authenticator app (**Google Authenticator**, **Aegis**, **2FAS**, **Bitwarden**, **1Password**) — `REQUIRE_TOTP_2FA` is enabled by default for zero-trust security.

Once created, Infra Vault automatically initializes **Organization A**, **Project A**, and four default environments (**Development**, **Quality**, **Staging**, **Production**), and permanently locks public registration.

---

## 🔒 Trust the Self-Signed Root Certificate (Removes Browser Warning)

Import `deploy/certs/infra-vault-ca.crt` (public CA certificate only — contains zero private keys) on each workstation:

- **Windows (PowerShell as Administrator):**
  ```powershell
  Import-Certificate -FilePath deploy\certs\infra-vault-ca.crt -CertStoreLocation Cert:\LocalMachine\Root
  ```
- **macOS:**
  ```bash
  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain deploy/certs/infra-vault-ca.crt
  ```
- **Ubuntu / Debian:**
  ```bash
  sudo cp deploy/certs/infra-vault-ca.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates
  ```

---

## 🌍 Default Endpoints

| Service | Local URL | LAN URL (Example) |
| :--- | :--- | :--- |
| **Web Console** | `https://localhost:8443` | `https://192.168.1.11:8443` |
| **REST API** | `https://localhost:8443/api/v1` | `https://192.168.1.11:8443/api/v1` |
| **Health Endpoint** | `https://localhost:8443/health` | `https://192.168.1.11:8443/health` |
| **Traefik Dashboard (Local IP Only)** | `http://127.0.0.1:8088/dashboard/` | `https://192.168.1.11:8088/dashboard/` *(user `admin`, password `TRAEFIK_DASHBOARD_PASSWORD` in `.env`; then on this computer `https://localhost:8088/dashboard/` as well)* |
| **Swagger OpenAPI UI** | `https://localhost:8443/api-docs/` *(auth-protected; open from Settings)* | `https://192.168.1.11:8443/api-docs/` |

---

## 🛠️ Local Development Mode (Hot Reload Outside Docker)

For active feature development with PostgreSQL & Redis in Docker and Node.js running locally:

```bash
bash scripts/setup-dev.sh
# Terminal 1: cd apps/api && npm run dev
# Terminal 2: cd apps/frontend && npm run dev -- -H 127.0.0.1 -p 8082
```
