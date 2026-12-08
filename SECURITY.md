# Security Policy

> **Language Notice:** This is the primary security policy in English. You can also read the Spanish version: **[Versión en Español (SECURITY.es.md)](./SECURITY.es.md)**.

The security of your cryptographic secrets and 2FA tokens is the foundational priority of **Revolt Pass**. We take all security vulnerabilities seriously and appreciate the assistance of security researchers and the open-source community in responsibly disclosing potential weaknesses.

---

## 🛡️ Supported Versions

Only the latest active minor release receives security patches and proactive vulnerability triage:

| Version | Supported          | Status |
| :------ | :----------------- | :----- |
| `2.6.x` (`v2.6.1`) | :white_check_mark: | Currently Supported & Maintained (Comprehensive UX/Security/MV3/CLI Hardening `v2.6.1`, `rpctl` CLI & ZK SSH Agent `ADR-021`, `0` `pnpm audit` vulns + CI gate, ZK Auth Verifier `ADR-020` + anti-SSRF/XSS, ECDH P-384, PaaS-safe MV3 Extension, Duress D1 & E2EE Folders) |
| `2.5.x` | :white_check_mark: | Maintained (ZK Hardening `ADR-020`, ECDH P-384 Sharing, MV3 Extension, Duress D1, `0` vulns `v2.5.2`) |
| `2.0.x` | :white_check_mark: | Maintained (Polymorphic Suite, Envelope Wrapping, D1 Snapshots, Emergency Kit) |
| `1.5.x` | :white_check_mark: | Maintained (Argon2id + Web Push) |
| `< 1.5` | :x:                | End of Life (Upgrade Recommended) |

---

## 🔐 Reporting a Vulnerability

If you discover a security vulnerability or cryptographic flaw in Revolt Pass, **please do NOT report it via public GitHub issues, discussions, or pull requests.**

Instead, please use one of our confidential reporting channels:

### 1. GitHub Private Vulnerability Reporting (Recommended)
You can report vulnerabilities directly and securely through our repository:
1. Navigate to the **Security** tab of this repository.
2. Under **Reporting**, click on **Report a vulnerability**.
3. Fill out the advisory form with detailed reproduction steps, technical analysis, and impact assessment.

### 2. Direct Security Email
If you prefer email or do not have a GitHub account, you can send an encrypted or plain report to:
* **Email:** `dev@revoltgroup.com.ar`
* **Subject Line:** `[SECURITY] Vulnerability Report: Revolt Pass`

---

## ⏱️ Response & Disclosure Timelines

We adhere to coordinated responsible disclosure standards:
* **Initial Acknowledgment:** Within **48 hours** of report receipt.
* **Triage & Validation:** Within **5 business days**, confirming reproduction and risk severity (CVSS v3.1).
* **Fix & Release:** We prioritize high/critical vulnerabilities and aim to deliver a patched release within **30 days**.
* **Public Advisory:** A coordinated security advisory will be published upon release of the fix, crediting the researcher (unless anonymity is requested).

Please allow us reasonable time to investigate and remediate before publicly disclosing any details.

---

## 🎯 Scope

### In-Scope
* **Client-Side Cryptography:** Implementation flaws in WebCrypto / WASM primitives, AES-256-GCM mode (IV/nonce reuse), Argon2id (64 MB RAM, 3 iterations) / PBKDF2-HMAC-SHA256 (600,000 iterations), Zero-Knowledge `HKDF-SHA256` authentication verifier (`ADR-020` / `deriveAuthKey`), per-item envelope encryption (`item_key`), client-side folder name encryption (`folders.ts`), WebAuthn key wrapping (`['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']`), RFC 8291/8292 Web Push encryption (AES-128-GCM + ECDH P-256 + VAPID), or entropy generation.
* **Authentication, Authorization & Snapshots (`ADR-020`):** Bypass or forgery of `auth_verifier_hash` and mandatory `X-Session-Token` enforcement (`401 MISSING_SESSION_TOKEN`), `User-Agent` session hijacking, PWA/MV3 `device_name` session isolation, rate-limiter bypass (`session:${ip}`), revoked passkey resurrection (`403 PASSKEY_REVOKED`), flaws in the 5-minute legacy bootstrap flow, anti-SSRF validation in `push-subscribe` and server-side `webhook_url` proxy in `duress-alert`, replay attacks, privilege escalation, or version tampering on `/api/*` Cloudflare Worker endpoints (including `/api/auth/session`, `/api/auth/upgrade-kdf`, `/api/vault/snapshots`, `/api/vault/restore/:vault_version`, and `/api/folders`).
* **Asymmetric Sharing (`ECDH P-384` + `ECIES` — `ADR-014`):** Weaknesses in ECDH/HKDF derivation, `item_key` wrapping/unwrapping in `shared_items`, encrypted multi-device sync of `wrapped_ecdh_private_key` (`GET/POST /api/users/me/ecdh-key`), `SHA-256` fingerprint verification (`VEC-NEW-01`), or disk persistence leaks of decrypted received shared items (must remain strictly in volatile RAM).
* **Duress Decoy Vault (`ADR-019`):** Statistical or size distinguishability between active Duress envelopes and Chaff envelopes (exact `16,400 bytes`, `12B` IV, `16B` salt, default `argon2id` in `GET/PUT /api/vault/duress`), accidental real-vault overwrites during decoy sessions, or failures in silent coercion alert dispatch (`POST /api/security/duress-alert`).
* **Manifest V3 Browser Extension (`ADR-018`):** Bypass of strict registrable domain (`eTLD+1`) and multi-tenant PaaS public suffix isolation (`workers.dev`, `pages.dev`, `github.io`, `vercel.app`, `netlify.app`), credential leakage to cross-origin iframes (`CROSS_ORIGIN_MISMATCH`), 2-minute auto-lock (`chrome.alarms`) bypass, local PIN wrapping flaws or 5-attempt lockout bypass (`PIN_LOCKED_OUT`), or CSP regressions in `dist-extension/`.
* **CLI Tool (`rpctl`) & Zero-Knowledge SSH Agent (`ADR-021`):** Plaintext, `MasterKey`, `auth_key`, or `session_token` persistence in `~/.revolt-pass/cli-vault.json` (`0o700`/`0o600`), secret exposure via `argv` during OS keychain invocation, TTL custody bypass, shell injection in `rpctl run` (`shell: false`), `REVOLT_PASS_*` leakage into child environments, weak SSH Agent IPC permissions (Unix socket `0o600` / user-scoped Windows Named Pipe), frame handling bypasses over `MAX_SSH_AGENT_FRAME_BYTES = 256 KiB`, or `SSH_AGENTC_LOCK`/`UNLOCK` (`scrypt` + `timingSafeEqual`) and `bcrypt_pbkdf` decryption weaknesses.
* **Memory, Trash & Storage Hygiene:** Plaintext secret leakage in IndexedDB, `localStorage`, application logs, un-cleared clipboard buffers, improper data retention after item deletion (cryptographic shredding after 30 days), or persistent RAM retention after vault lock.
* **Emergency Kit Generation:** Plaintext secret or unintended blob leakage during physical Emergency Kit generation and printing (the kit must be generated 100% client-side offline, free of inline `<script>` tags for strict CSP compliance, encoding exclusively `instanceUrl` in the QR code without transmitting master passwords or unencrypted payloads).
* **Cross-Site Scripting (XSS) / Injection:** Vulnerabilities allowing malicious code execution within the authenticated PWA or extension origin.

### Out-of-Scope
* Attacks requiring physical control, local root/administrator compromise, or pre-existing malware/keyloggers on the client operating system.
* Volumetric Denial of Service (DoS / DDoS) against Cloudflare's edge infrastructure.
* Social engineering or phishing targeting end-users.
* Attacks against outdated, unsupported browsers that lack standard WebCrypto or WebAuthn API implementations.

---

## 🏛️ Zero-Knowledge Threat Model

Revolt Pass is designed from the ground up as a **Zero-Knowledge Architecture**:
1. All encryption and decryption operations take place strictly within the client browser/PWA via WebCrypto API and Argon2id WASM.
2. Every item in the vault possesses its own independent symmetric key (`item_key`), wrapped under the user's master key before serialization into the overall vault payload.
3. The server (Cloudflare Worker + D1 SQLite) only stores opaque base64-encoded encrypted blobs (`vault_data`), historical snapshots encrypted under the identical zero-knowledge scheme, random salts, and authentication hashes.
4. Neither your Master Password, nor your derived Master Key, nor your Emergency Kit plaintext data is ever transmitted across the network or stored in database tables.
5. In the theoretical event of a full server database compromise or snapshot dump, attackers obtain only AES-256-GCM ciphertexts computationally infeasible to break without user master passphrases.

For complete mathematical formulations, STRIDE threat matrices, and cryptographic flow diagrams, see our comprehensive engineering guide:
* **[03-SECURITY-AND-THREAT-MODEL.md](./docs/en/03-SECURITY-AND-THREAT-MODEL.md)** (*or [Versión en Español](./docs/es/03-SECURITY-AND-THREAT-MODEL.md)*).
