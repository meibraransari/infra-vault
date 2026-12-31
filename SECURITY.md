# 🔒 Security Policy

Infra Vault stores credentials, so reports about security problems are very welcome. Thank you for taking the time.

## Reporting a vulnerability

**Please do not describe a vulnerability in a public issue, pull request or discussion.**

1. Open the [**Security** tab](https://github.com/meibraransari/infra-vault/security) of the repository and choose **Report a vulnerability**. Only the maintainer can read the report.
2. If that button is not there, open a normal issue with the title "Security contact needed" and **no details**. The maintainer will arrange a private way to talk.

Please include:

- The version or commit, and how you run it (Docker Compose, own proxy, changed settings)
- The steps to reproduce it, and the affected address or file
- What an attacker could do with it, and which access they need first

**Never send real passwords, tokens, `.env` files, private keys or data of other people.** Use made-up values.

## What happens next

This project is maintained by one person, so these are goals and not guarantees:

| Step | Goal |
| :--- | :--- |
| Confirm that the report arrived | 7 days |
| First assessment | 14 days |
| Fix or workaround | Depends on the severity; critical problems come first |

Please keep the details private until a fix is available. If you want to be named, you will be credited in the advisory. There is no bug bounty.

## Supported versions

Security fixes are made for the newest version only. There are no fixes for older versions, so [update](./docs/troubleshooting-upgrades.md) regularly.

## Scope

**Examples of what to report**

- Reading or changing secrets, projects or organizations without permission
- Getting around sign-in, the authenticator, roles, IP allowlists or share link limits
- Exporting credentials without the right to do so, or opening an encrypted export without its passphrase
- Secrets, tokens or PINs in logs, error messages or addresses
- Weaknesses in the encryption or the audit log
- Requests from the server to internal systems (SSRF), script or SQL injection

**Usually not a vulnerability**

- Access by somebody who already controls the server, Docker or `.env`. They can read the master key.
- Settings changed against the advice in the [Production Deployment Guide](./docs/deployment-production.md), or `NODE_ENV=development`
- The browser warning for the built-in certificate authority before its root certificate is imported
- Results of a scanner without a way to use them in Infra Vault

## Testing rules

Test only an installation that belongs to you, with made-up data. Do not test other people's installations, and do not run denial-of-service tests against them.
