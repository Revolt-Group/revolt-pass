<p align="right">
  <a href="./README.md">Español</a> | <strong>English</strong>
</p>

# Revolt Pass — Zero-Knowledge Password, 2FA & Secrets Vault

[![License: AGPLv3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](./LICENSE)
[![Version: v2.6.1](https://img.shields.io/badge/Version-v2.6.1-0ea5e9.svg)](./CHANGELOG.md)
[![GitHub Releases](https://img.shields.io/badge/GitHub-Releases-181717.svg?logo=github)](https://github.com/Revolt-Group/revolt-pass/releases)
[![CI](https://github.com/Revolt-Group/revolt-pass/actions/workflows/ci.yml/badge.svg)](https://github.com/Revolt-Group/revolt-pass/actions/workflows/ci.yml)
[![TypeScript: Strict](https://img.shields.io/badge/TypeScript-Strict_6.0-3178C6.svg)](./tsconfig.app.json)
[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers_%2B_D1-F38020.svg)](./docs/en/02-ARCHITECTURE.md)
[![Tests: 233/233 Passing](https://img.shields.io/badge/Tests-233%2F233_Passing-brightgreen.svg)](./CHANGELOG.md)
[![Security Audit: 0 Vulns](https://img.shields.io/badge/pnpm_audit-0_Vulnerabilities-brightgreen.svg)](./SECURITY.md)

> Enterprise-grade cybersecurity Progressive Web App (PWA), Manifest V3 browser extension, and CLI tool (`rpctl`) with SSH Agent designed under a **Zero-Knowledge** cryptographic architecture for sovereign management of passwords, two-factor authentication (TOTP - RFC 6238), payment cards, secure notes, SSH/server keys, and personal identities. Features the **`rpctl` CLI & Zero-Knowledge SSH Agent (`ADR-021`)**, Zero-Knowledge authentication verifier (`ADR-020` HKDF-SHA256), multi-device **ECDH P-384** asymmetric sharing, plausible-deniability Duress Vault (`16,400B` Chaff in D1), installable **Manifest V3** browser extension with PIN unlock and remote sync, end-to-end encrypted folders, per-item envelope encryption (`item_key`), automatic rolling snapshots on Cloudflare D1 with optimistic rollback, 30-day soft-delete trash bin with cryptographic auto-purge, 100% client-side printable physical Emergency Kit, **Argon2id WASM (64 MB)** memory-hard key derivation, proactive **Web Push RFC 8291/8292** and **BYOK Email (Resend / Cloudflare)** security alerts, universal cross-platform importers/exporters, YubiKey/FIDO2 hardware key support, and native biometric hardware unlock (Windows Hello / Passkeys).

---

## 🌟 Key Features

* **CLI Tool (`rpctl`) & Zero-Knowledge SSH Agent (v2.6.0 / v2.6.1 — `ADR-021`):**
  - **Zero External Runtime Dependencies:** Directly reuses the TypeScript/WebCrypto core (`ADR-014`, `ADR-016`, `ADR-020`) and native Node.js 20+ APIs while preserving `0` `pnpm audit` vulnerabilities. Bundles into a standalone CLI (`dist-cli/rpctl.mjs`, `200.30 kB`) 100% compatible with the existing Cloudflare Worker backend without duplicating infrastructure.
  - **Ephemeral OS Keychain Custody & Encrypted Local Cache:** Strict TTL-bounded sessions stored via `stdin` (never exposing secrets in `argv`) in **Windows Credential Manager** (UTF-16LE `-EncodedCommand`), **macOS Keychain**, and **Linux Secret Service**, plus hidden raw-TTY prompts and headless CI fallback (`REVOLT_PASS_MASTER_PASSWORD`). Encrypted local cache at `~/.revolt-pass/cli-vault.json` (`0o700`/`0o600`); master keys, session tokens, and plaintext never touch disk.
  - **In-Memory Secret Injection (`rpctl run`), Generator (`rpctl gen`) & Guarded Clipboard:** `rpctl run -- <command>` resolves `rp://<item>/<field>` references strictly in child process memory (`shell: false`, zero `.env` files on disk, `.cmd`/`.bat` Windows resolution), scrubs internal `REVOLT_PASS_*` variables, and supports sliding-buffer `--mask` to redact accidental leaks on `stdout`/`stderr` (`[REDACTED:rpctl]`). Includes `rpctl gen`, `--fingerprint` verification in `rpctl share`, and a detached 45s SHA-256 conditional clipboard wipe.
  - **Zero-Knowledge SSH Agent (`rpctl ssh-agent`):** Serves `server_key` items in OpenSSH (`BEGIN OPENSSH PRIVATE KEY`, with pure-TS `bcrypt_pbkdf` + AES-CTR/CBC/GCM passphrase decryption) and PKCS#8/PEM formats for `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, and `ssh-rsa` (`rsa-sha2-256/512`) over a user-scoped Unix socket (`0o600` on Linux/macOS) or Windows Named Pipe, featuring sequential IPC frame queuing, `SSH_AGENTC_LOCK`/`UNLOCK` preserving `--ttl`, interactive `--confirm`, configurable auto-lock, and RAM buffer zeroization.
* **Zero-Knowledge Auth Hardening (`ADR-020`), Encrypted Folders & Supply-Chain Hygiene (v2.5.1 / v2.5.2):**
  - **HKDF-SHA256 Authentication Verifier (`ADR-020`):** Domain-separated client `auth_key` derivation (`deriveAuthKey`) isolated from the vault AES-GCM encryption key; Cloudflare D1 verifies only its SHA-256 digest (`auth_verifier_hash`) in constant time, enforces mandatory `X-Session-Token` on all protected endpoints (`401 MISSING_SESSION_TOKEN`), applies edge rate limiting (`session:${ip}`), and eliminates `User-Agent` session reuse, with a safe 5-minute bootstrap + post-decryption auto-enrollment flow for legacy (`v1.0`–`v2.5.0`) accounts.
  - **End-to-End Encrypted Folders, Zero Vulnerabilities & Zero Build Warnings (`v2.5.2`):** Full creation, assignment, filtering, and deletion of organizational folders (`GET/POST/DELETE /api/folders`) with client-side AES-256-GCM folder name encryption (`folders.ts`). `React.lazy` code-splitting for heavy modals (including `AccountQrModal` in its own chunk), `0` `pnpm audit` vulnerabilities enforced in CI (`pnpm audit --audit-level=moderate`), `0` warnings across `pnpm build`, `pnpm build:extension`, and `oxlint`, and `212/212` passing tests across `28` suites.
* **Cross-Account Zero-Knowledge Secret Sharing (ECDH P-384 + ECIES — v2.5.0 / v2.5.1):**
  - **Asymmetric Zero-Knowledge Key Agreement (`ADR-014`):** Client-side `NIST P-384` keypair generation (`Web Crypto API`), ECDH shared secret agreement, and `HKDF-SHA256` derivation to wrap each item's symmetric `item_key` under `AES-256-GCM`. As of `v2.5.1`, the MasterKey-wrapped private key (`wrapped_ecdh_private_key`) syncs encrypted in D1 (`GET/POST /api/users/me/ecdh-key`) for seamless multi-device recovery and atomic re-wrapping during `upgrade-kdf`.
  - **Cryptographic Fingerprint Verification & Granular Permissions:** Visual `SHA-256` public key fingerprint verification (mitigating `VEC-NEW-01`), `read` / `write` permissions, instant owner revocation or recipient rejection audited in `audit_logs`, and strict volatile-RAM-only decryption for received items.
* **Duress Password & Plausible Deniability Decoy Vault (delivered in v2.5.0 / consolidated in v2.5.1):**
  - **Constant-Size Chaff Indistinguishability (`ADR-019`):** Fixed `16,400-byte` `AES-256-GCM` envelope (`16 KiB` CSPRNG-padded plaintext + 16B GCM tag) with `argon2id` default KDF and remote D1 persistence (`GET/PUT /api/vault/duress`). Every installation initializes a default uniform-entropy (>7.95 bits/byte) chaff envelope, making it mathematically impossible to detect whether a secondary duress vault exists.
  - **Decoy Session Isolation & Real Silent Coercion Alert:** Entering the duress password unlocks a believable decoy vault in volatile RAM (shielding the real vault from overwrites) and optionally dispatches a silent background alert to `POST /api/security/duress-alert`, recording `SESSION_VERIFICATION` in `audit_logs` and triggering `DURESS_ALERT` notifications.
* **Installable Browser Extension Manifest V3 (delivered in v2.5.0 / consolidated in v2.5.1):**
  - **Strict Registrable Domain (`eTLD+1`) & Cross-Origin Isolation (`ADR-018`):** Context-aware DOM login and 2FA field detection (`autofillEngine.ts`), HTTPS/localhost enforcement, multi-part ccSLD support (`.gob.ar`, `.co.uk`), and cross-origin iframe blocking.
  - **Packaged Build, Remote ZK Sync & Quick PIN Unlock:** Dedicated build pipeline via `pnpm build:extension` outputting `dist-extension/` (validated by `tsconfig.extension.json` with `'wasm-unsafe-eval'` CSP), Zero-Knowledge remote vault sync (`syncRemoteVaultSnapshot`), local quick PIN unlock (`wrapActiveMasterKeyWithPin` / `unlockWithPin`), deterministic 2-minute `chrome.alarms` auto-lock, and explicit non-silent reauthentication (`LOCKED_REAUTH_REQUIRED`).
* **Polymorphic Secrets Suite (v2.0.0):**
  - **6 Canonical Secret Types:** Full lifecycle management for Passwords/Logins (with CSPRNG generator, website URLs, integrated 2FA token, and password history), 2FA/TOTP Factors, Credit/Debit Cards (with auto brand detection and CVV/PIN reveal), Encrypted Markdown Secure Notes, Server/SSH Keys (host, port, username, public/private keys, and passphrase), and Personal Identity Profiles.
  - **Per-Item Envelope Encryption (`item_key`):** Every individual item possesses a unique 256-bit symmetric key wrapped under the master key, laying the cryptographic foundation for ECDH asymmetric sharing (v2.5).
  - **30-Day Trash Bin with Cryptographic Auto-Purge:** Soft deletion with 1-click restore and automated permanent shredding after 30 days leaving zero residual leakage in the ciphertext.
  - **Cloudflare D1 Rolling Snapshots & Optimistic Rollback:** Automated history of the last 5 vault versions stored in D1 with 1-click restoration and optimistic version assignment (`current.version + 1`).
  - **100% Client-Side Printable Physical Emergency Kit:** Offline vector SVG recovery sheet generator featuring a quick-recovery instance URL QR code (`instanceUrl`) and handwritten master password field.

* **Argon2id KDF & Proactive Zero-Knowledge Alerts (v1.5.0):**
  - **Argon2id WASM:** Memory-hard master key derivation (64 MB, 3 rounds) compiled to WebAssembly via `hash-wasm`, impervious to GPU/ASIC cluster cracking. Features seamless, silent background auto-upgrade of legacy PBKDF2 vaults on next login or unlock, re-encrypting the vault and re-wrapping biometric Passkeys.
  - **Native Web Push ($0 Operating Cost):** Real-time push security notifications direct from Cloudflare Workers to browser push services via native Push API, Service Worker, and RFC 8291/8292 (VAPID + AES-128-GCM). Alerts on logins from unrecognized countries, new active sessions, remote revocations, and added passkeys.
  - **BYOK Email Alerts (Bring Your Own Key):** Zero-cost email security notifications utilizing user's personal free-tier Resend API key (3,000 emails/month free) or Cloudflare Email (`send_email`). Dedicated Notifications tab in the Security Modal with instant test buttons.
* **Multi-Account QR Carousel Exporter & Individual QR Viewer (v1.4.1):** Pure TypeScript Protocol Buffers encoder generating official `otpauth-migration://offline?data=...` migration URIs divided into optimal batches of 7 accounts per QR code with an interactive carousel to absorb your entire vault using Google Authenticator, Aegis, or 2FAS cameras. High-definition vector SVG QR viewer to transfer individual accounts with any mobile authenticator (`otpauth://`).
* **Universal Importers & Open Vault Exporters (v1.4.0):** Frictionless zero-knowledge migration from Google Authenticator (pure TypeScript Protobuf decoder), Authy, Aegis, 2FAS, Bitwarden, 1Password, Proton Pass, Ente Auth, LastPass, and `otpauth://` URI lists. Interactive smart reconciliation engine with diff preview (*new, duplicate, conflict*) and selectable resolution strategies (*keep existing, overwrite, keep both*). Open export to Aegis JSON, Bitwarden CSV, and `otpauth://` list formats. WebAuthn support for physical hardware security keys (**YubiKey / FIDO2 Roaming**) and CSV/JSON security audit log export.
* **Client-Side Zero-Knowledge Encryption:** Authenticated symmetric **256-bit AES-GCM** encryption with a fresh initialization vector (`IV`) per save operation, alongside master key derivation via **Argon2id / PBKDF2 (600,000 rounds)** running in a dedicated Web Worker.
* **Edge Security Hardening & Defense-in-Depth (v1.3.1):** Strict Content-Security-Policy (CSP) headers mitigating XSS attacks (VEC-06), Cloudflare Workers native rate limiting preventing user enumeration and registration spam, domain-scoped CORS matching `APP_DOMAIN`, and automatic sliding session token rotation on every vault sync.
* **Vault Health, Cryptographic Hygiene & k-Anonymity Leak Checker (v1.3):** Real-time client-side security diagnostic with an interactive Scorecard (0-100%), detection of weak Base32 secrets (<80 bits), duplicate secrets reused across services, backup freshness monitoring (>30 days), and HaveIBeenPwned data breach detection backed by mathematical Zero-Knowledge k-Anonymity (only 5 hex chars of SHA-1 sent to the proxy with padding).
* **Serverless Edge Infrastructure (\$0 Operating Cost):** Lightning-fast bidirectional synchronization powered by **Cloudflare Workers** and the distributed database **Cloudflare D1 (Serverless SQLite)**, operating 100% within Cloudflare's free tier.
* **Bilingual Internationalization (i18n ES / EN):** Complete English and Spanish support without third-party cloud translation APIs or privacy leaks, featuring typed client-side compiled dictionaries and instant dynamic switching.
* **Security & Sessions Panel:** Real-time monitoring of active devices and sessions, persistent custom device naming, and individual remote session termination.
* **Fast Hardware Unlock & Passkeys Management (WebAuthn Level 3):** Native support for **Windows Hello (PIN or biometrics)** on desktop PCs/laptops, and **Touch ID / Face ID** on mobile devices. Management panel for viewing, naming, and remotely revoking Passkeys to prevent unauthorized re-entry on shared workstations.
* **100% Offline-First:** The entire vault is stored locally encrypted in **IndexedDB** (`idb`). You can view accounts, generate TOTP codes, and manage backups completely offline. Upon reconnecting, the sync engine automatically reconciles pending changes (*Last-Write-Wins* per item).
* **Atomic Time Drift Compensation:** Continuous clock synchronization against Cloudflare's atomic UTC time, eliminating token rejections caused by device clock desynchronization.
* **Structured Recovery Codes Management:** Bulk pasting of backup codes (e.g. 8 or 10 codes at once), status tracking (used / available), secure one-click copying, and 45-second automatic clipboard clearing.
* **Custom Account Logos & Photos:** Upload local images, paste direct HTTPS URLs, or paste screenshots directly from the clipboard (`Ctrl + V`), with automatic client-side canvas compression to 96x96 px WebP (~2 KB) encrypted inside the vault.
* **Installable PWA:** Service Worker with Workbox for aggressive static asset caching, fully installable as a standalone desktop app on Windows/macOS and mobile app on Android/iOS.

---

## 🚀 Quickstart & Self-Hosting

Deploying your own sovereign, private instance of Revolt Pass on Cloudflare takes less than 3 minutes:

### 1. Clone the repository and install dependencies
```bash
git clone https://github.com/Revolt-Group/revolt-pass.git
cd revolt-pass
pnpm install
```

### 2. Log in to Cloudflare CLI
```bash
pnpm wrangler login
```

### 3. Create the Cloudflare D1 Database
```bash
pnpm wrangler d1 create revolt-pass-db
```
The command outputs a unique `database_id` (UUID).

### 4. Configure `wrangler.toml`
Copy the configuration template:
```bash
cp wrangler.toml.example wrangler.toml
```
Edit `wrangler.toml` and paste your `database_id` into the corresponding section:
```toml
[[d1_databases]]
binding = "DB"
database_name = "revolt-pass-db"
database_id = "<PASTE_YOUR_DATABASE_ID_HERE>"
```

### 5. Configure Frontend Environment Variables (`.env.local`)
Copy the environment variables template:
```bash
cp .env.example .env.local
```
By default, `VITE_PRIVATE_INSTANCE=false` (open mode, ideal for self-hosters or families where anyone on your server can register an isolated vault). If you want to disable public registration and lock the instance exclusively to your personal vault, set `VITE_PRIVATE_INSTANCE=true`.

### 6. Apply database migrations
```bash
pnpm wrangler d1 execute revolt-pass-db --file=schema.sql --remote
```

### 7. Build and Deploy
```bash
pnpm build
pnpm wrangler deploy
```
That's it! Cloudflare will grant you an active URL (e.g. `https://revolt-pass.<your-cloudflare-subdomain>.workers.dev`), or you can attach your custom domain in the Worker settings.

---

## 🏛️ Engineering Documentation Suite

The complete and canonical technical specification is available in Spanish and English:

| Document (English) | Documento (Español) | Description / Descripción |
| :--- | :--- | :--- |
| **[01-PRD.md](./docs/en/01-PRD.md)** | **[01-PRD.md](./docs/es/01-PRD.md)** | Product Requirements, Scope & Engineering KPIs |
| **[02-ARCHITECTURE.md](./docs/en/02-ARCHITECTURE.md)** | **[02-ARCHITECTURE.md](./docs/es/02-ARCHITECTURE.md)** | C4 Architecture, End-to-End Data Flows & D1 Schema |
| **[03-SECURITY-AND-THREAT-MODEL.md](./docs/en/03-SECURITY-AND-THREAT-MODEL.md)** | **[03-SECURITY-AND-THREAT-MODEL.md](./docs/es/03-SECURITY-AND-THREAT-MODEL.md)** | Cryptography, STRIDE Threat Model & Memory Hygiene |
| **[04-ADRS.md](./docs/en/04-ADRS.md)** | **[04-ADRS.md](./docs/es/04-ADRS.md)** | Architecture Decision Records (ADR-001 to ADR-021) |
| **[05-ROADMAP.md](./docs/en/05-ROADMAP.md)** | **[05-ROADMAP.md](./docs/es/05-ROADMAP.md)** | Sequential Phases Execution Plan & Definition of Done |

---

## 💻 Quickstart for `rpctl` CLI & SSH Agent (`v2.6.0` / `v2.6.1`)

Revolt Pass ships the **`rpctl`** Zero-Knowledge terminal CLI (`dist-cli/rpctl.mjs`) compiled with zero external runtime dependencies:

```bash
# Build the CLI executable and verify version
pnpm build:cli
node dist-cli/rpctl.mjs --version

# Unlock a session against your instance (ephemeral TTL custody in OS keychain)
rpctl unlock --url https://your-instance.workers.dev --username your_user --ttl 30

# Sync vault, list items, generate CSPRNG passwords, and retrieve/copy TOTP codes or fields
rpctl sync
rpctl list --type login
rpctl gen --length 24
rpctl get github --totp              # Copies to clipboard (45s SHA-256 guarded auto-clear)
rpctl get aws --field api_token --raw

# Share an item via ECDH P-384 with SHA-256 fingerprint verification
rpctl share prod-db --to @teammate --permissions read --fingerprint <SHA256>

# Inject rp:// secrets strictly into child process memory (zero .env files on disk)
rpctl run --env DB_PASS=rp://prod-db/password --mask -- ./deploy.sh

# Start the Zero-Knowledge SSH Agent (Unix socket 0o600 / Windows Named Pipe)
rpctl ssh-agent start --ttl 15 --confirm
rpctl ssh-agent list-keys
```

> 📦 **Official Artifacts & Release Notes:** Download prebuilt packages (`revolt-pass-extension-mv3-v2.6.1.zip`, `rpctl-v2.6.1.mjs`, and `SHA256SUMS.txt`) along with full English changelogs on **[GitHub Releases](https://github.com/Revolt-Group/revolt-pass/releases)** (*with a direct footer link to [CHANGELOG.es.md](./CHANGELOG.es.md)*).

---

## 🗺️ Upcoming Roadmap Horizons (Strictly Increasing SemVer)

Following the consolidation of **`v2.6.1`** (comprehensive UX, security, MV3 extension & CLI hardening), future milestones progress in logical, strictly increasing SemVer order (full specifications in **[05-ROADMAP.md](./docs/en/05-ROADMAP.md)**):

1. **`v2.7.0` — Native Desktop Application (`Tauri v2 + Rust`):** Ultralight binary (`<10 MB`) with system tray, global floating quick-search palette, auto-type, native OS Windows Hello / Touch ID integration, and cryptographically signed auto-updater.
2. **`v3.0.0` — Decoupled Self-Hosted Backend (`Docker Compose / VPS`):** Standalone server outside Cloudflare Workers/D1 backed by SQLite/PostgreSQL with full compatibility across the PWA, MV3 extension, and `rpctl` CLI.

---

## 🛠️ Development Commands

```bash
# Start frontend development server (Vite)
pnpm dev

# Audit dependency vulnerabilities (mandatory CI gate — 0 vulns)
pnpm audit --audit-level=moderate

# Run complete test suite (233/233 passing in Vitest 5)
pnpm test

# Strict TypeScript typechecking (app, node, extension, cli, test) & Oxlint
pnpm typecheck && pnpm lint

# Build production PWA (Vite + Workbox — 0 warnings)
pnpm build

# Build and package the Manifest V3 browser extension (dist-extension/ — 0 warnings)
pnpm build:extension

# Build the rpctl CLI executable (dist-cli/rpctl.mjs — 0 warnings)
pnpm build:cli

# Validate CHANGELOG.md parser and simulate GitHub Releases sync (16 releases)
pnpm release:dry-run

# Run Worker and D1 database locally
pnpm wrangler dev
```

---

## 🤝 Contributing & Security

We welcome community contributions. Please review our **[English Contributing Guide](./CONTRIBUTING.md)** (*o la [Guía de Contribución en Español](./CONTRIBUTING.es.md)*) before opening a Pull Request.

### 🔒 Security Policy & Responsible Disclosure
To report security vulnerabilities, please **DO NOT open a public issue**. Use GitHub's **Private Vulnerability Reporting** feature or review our complete security policy in **[SECURITY.md](./SECURITY.md)** (*or [Versión en Español](./SECURITY.es.md)*).

---

## 📄 License & Trademark Policy
 
This project is free software licensed under the **[GNU Affero General Public License v3.0 (AGPLv3)](./LICENSE)**. See the [`LICENSE`](./LICENSE) file for the full legal text.

### 🛡️ Trademark & Brand Assets Policy
While the underlying source code is open, the names **"Revolt"**, **"Revolt Group"**, **"Revolt Pass"**, the official logos, icons, graphics, and associated domain names are protected trademarks and assets of **Revolt Group**:
* **Disallowed Usage:** No trademark license is granted to use these names or logos in forks, modified versions, or commercial offerings without explicit prior written authorization.
* **Forks & Derivatives:** If you build or distribute a modified version or hosted service based on this code, Section 7(e) of the AGPLv3 requires that you rebrand the software with a distinct name and replace all official logos and graphic branding.
* **Attribution:** You must preserve all original copyright notices, contributor credits, and author attributions in accordance with Sections 7(b) and 7(c) of the AGPLv3.
