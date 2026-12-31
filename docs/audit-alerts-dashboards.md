---
layout: default
title: Audit Logs, Dashboards & Alerts
section: Operations, Reference & Support
description: Explore Executive & 10 In-Page Analytics Dashboards, tamper-evident HMAC-SHA256 audit chains, 9 multi-channel alert webhooks with SSRF protection, and System Info.
---

# 📜 Forensic Audit Logs, Dashboards & 9-Provider Alerts

---

## 📊 1. Executive & Per-Page Analytics Dashboards (`/dashboard`, `?tab=dashboard`)

- **Executive Control-Plane Dashboard (`/dashboard`):** Aggregates live metrics across all accessible organizations:
  - Live **Readiness Score (%)** & **⚡ Action Needed** alert badges (overdue rotations, failing webhooks, pending JIT requests, expiring `<48h` shares, expiring `<7d` passports).
  - **14-Day Activity Trend**, **Category & Auth Method Donut Charts**, **Environment & Top Source IP Bar Charts**, and Vault Transfer / Freeze / TOTP guardrails.
- **10 Dedicated In-Page Dashboards (`?tab=dashboard`):** Every core page (**Org & Project**, **Vault Explorer**, **Shared With Me**, **Recycle Bin**, **Manage Orgs**, **Access & Roles**, **Audit Logs**, **Alerts**, **Runtime CLI**, **Profile**) includes an interactive Analytics Dashboard tab tailored to that module.

---

## 📜 2. Forensic Audit Logs & HMAC Chain Verification (`/audit`)

Every action across the entire control plane records an immutable, HMAC-SHA256 chained audit row (`previousHash` + `entryHash`) stamped with **`AuditLog.ip_address` (`🌐 Source IP`)**:

- **Global vs Organization Scope:** Switch between **`🌐 All Orgs & Global System`** and **`🏢 Active Org Chain`**. Cross-org **Shared With Me** decryptions/writes mirror into **both** the owning org's HMAC chain and the accessor's org.
- **Verify Integrity Anytime:** Click **Verify HMAC Chain** (`POST /api/v1/audit/verify`) to cryptographically detect any database row modification or truncation.
- **Auto-Fit & Resizable Forensic Table:** Drag column headers freely (persisted in `localStorage`), double-click or click `↺ Auto-Fit Columns`, expand inline JSON details per row or globally, filter by action/actor/target/date, and **Export CSV/JSON** (exports up to 100,000 filtered rows; `All Orgs` export requires `verify_audit` across every accessible org).

---

## 🔔 3. Multi-Channel Real-Time Alerts (`/alerts`)

Send real-time security & change notifications across **9 native alert providers**:

| Provider | Payload Formatting / Auth Mapping |
| :--- | :--- |
| **💬 Slack Incoming Webhook** | Rich Slack Block Kit notification cards |
| **🗨️ Google Chat Webhook** | Structured Google Chat cards |
| **🎮 Discord Webhook** | Severity-colored Discord rich Embeds |
| **🟦 Microsoft Teams Webhook** | Adaptive Card v1.4 notifications |
| **📟 PagerDuty Events v2** | Maps `?routing_key=` query param cleanly to PagerDuty v2 body |
| **📊 Datadog Logs / Events** | Maps `?dd-api-key=` to `DD-API-KEY` header |
| **📣 Mattermost Webhook** | Formatted Mattermost Markdown attachments |
| **✈️ Telegram Bot API** | Sends HTML-formatted alerts (`?chat_id=`) |
| **🔌 Custom Webhook / SIEM** | Signed JSON with `X-InfraVault-Signature` (`HMAC-SHA256`) |

### Alert Security & Diagnostics
- **DNS-Pinned SSRF Protection:** Outbound webhook deliveries resolve DNS on every attempt, block private/link-local/loopback CIDRs unless explicitly permitted (`PRIVATE_CIDR_TARGETS` / `WEBHOOK_ALLOW_LOCALHOST`), pin the TCP socket directly to the verified IP, and disable HTTP redirects.
- **Live Payload Preview, Delivery Health & Security Digest:** Preview live JSON payloads before saving, monitor `Active / Paused / Failing` channel filters, run **Test Alert**, or trigger **`🔄 Send Security Digest Now`** (`SECURITY_DIGEST`) & automated daily digests (`ENABLE_SCHEDULED_SECURITY_DIGEST`).

---

## 🖥️ 4. Live System Info (`/system-info`)

Platform Administrators can inspect real-time runtime telemetry under **System Info (`/system-info`)**: API uptime/heap, **Web Frontend (`infra_vault_web`) container probe & log sync status**, PostgreSQL 18 latency + 8 entity counts (including Active Sessions & TOTP Users), Redis 8 latency, KMS bound-ciphertext status, HMAC audit signer mode, and active security posture flags.
