# Roadmap & Technical Evolution Plan
## Project: Revolt Pass — Zero-Knowledge 2FA & Security Vault

| Metadata | Detail |
| :--- | :--- |
| **Identificador de Documento / Document Identifier** | `RP-RDM-005` |
| **Current Version** | `2.6.1-PROD` (Live & Production Ready) |
| **Status** | Approved / Quality-Driven Milestone Evolution Plan |
| **Remote Repository** | `https://github.com/Revolt-Group/revolt-pass.git` |
| **Primary Branch** | `main` |
| **Timeline Philosophy** | Quality & Security First (Quality-Driven, no arbitrary calendar day limits) |
| **License** | GNU AGPLv3 + Revolt Group Trademark Policy |

---

## 1. Engineering Philosophy and Quality Gates

At **Revolt Pass**, software engineering and architectural evolution are guided by an unyielding commitment to **security, cryptographic resilience, and world-class user experience**, prioritizing technical rigor and thorough validation over arbitrary calendar deadlines or artificial day estimates.

Every milestone or product release is structured around a rigorous **Definition of Done (DoD)**. No feature or architectural change is promoted to production or marked as complete without satisfying 100% of its automated unit tests, strict static type checks (`tsc -b`), memory hygiene audits, and Zero-Knowledge security verification.

```mermaid
flowchart TD
    subgraph COMPLETADAS ["✅ Production Foundation & Live Capabilities (v1.0 — v2.6.1)"]
        v10["Phases 1 to 8: Cryptographic Core & PWA (v1.0.0)\nAES-256-GCM, PBKDF2 600k in Web Worker, Cloudflare D1 Edge, WebAuthn, AutoLock"]
        v11["Phase 9: Multi-Device & Auditing (v1.1.0)\nD1 Sessions, Granular Remote Revocation, FIDO2 Passkeys, Audit Logs"]
        v12["Phases 10 & 11: i18n, Backups & Open Source Release (v1.2.1)\nBilingual i18n ES/EN, Encrypted Backups, Private Instance Mode, AGPLv3"]
        v13["Phase 12: Hygiene & HaveIBeenPwned (v1.3.0)\nk-Anonymity SHA-1, Base32 Entropy Alerts, Visual Scorecard"]
        v131["Phase 13: Hardening & Token Rotation (v1.3.1)\nStrict CSP, Edge Rate Limiter, Scoped CORS, Sliding Token Rotation"]
        v14["Milestone v1.4.0: Universal Importers, Exporters & YubiKey\nGoogle Auth, Aegis, 2FAS, Bitwarden + otpauth:// export & FIDO2 roaming"]
        v141["Milestone v1.4.1: Mass QR Exporter & Individual Viewer\nProtobuf carousel matching Google Authenticator"]
        v142["Milestone v1.4.2: Mobile Overhaul\nContained design, anti-zoom viewport, touch dropdowns"]
        v143["Milestone v1.4.3: Cloud Sync Fix & Key Preservation\nRecovery code retention across imports and reactive sync"]
        v144["Milestone v1.4.4: Session Revocation Fix & Auto-Deduplication\nEnd of session revocation loops & zero-data-loss deduplication"]
        v15["Milestone v1.5.0: Argon2id KDF & Proactive Alerts (Web Push + BYOK Email)\nArgon2id WASM 64MB, silent auto-upgrade, Web Push RFC 8291/8292, BYOK Resend/Cloudflare"]
        v20["Milestone v2.0.0: Full Secret Suite & Vault Evolution\n6 canonical types, envelope encryption (item_key), D1 snapshots, 30d trash bin, Emergency Kit"]
        v25["Milestone v2.5.0: ECDH P-384 Sharing (ADR-014), MV3 Extension (ADR-018) & Duress Vault (ADR-019)\nUnified delivery of capabilities originally drafted as v2.1, v2.4, and v2.5 (203/203 tests)"]
        v251["Milestone v2.5.1: ZK Auth Hardening (ADR-020), ECDH/Duress Sync, MV3 Build & E2EE Folders\nauth_verifier_hash, Mandatory X-Session-Token, MV3 Remote Sync+PIN, E2EE Folders (212/212 tests)"]
        v252["Milestone v2.5.2: Dependency Security (0 Vulns) & Build Hygiene (0 Warnings)\npnpm audit CI gate, Vite 8.4 / Vitest 5.1, lazy AccountQrModal, MV3 codeSplitting: false"]
        v26["Milestone v2.6.0: CLI (rpctl), SSH Agent (ADR-021) & Automated GitHub Releases\n0 runtime deps, OS Keychain, in-memory rpctl run, OpenSSH Agent, 15 releases (227/227 tests)"]
        v261["Milestone v2.6.1: Comprehensive UX, Security, MV3 Extension & CLI Hardening\nAnti-SSRF/XSS, PaaS MV3 + PIN lockout, bcrypt_pbkdf + rpctl gen, WCAG 1.4.4 (233/233 tests)"]
        v10 --> v11 --> v12 --> v13 --> v131 --> v14 --> v141 --> v142 --> v143 --> v144 --> v15 --> v20 --> v25 --> v251 --> v252 --> v26 --> v261
    end

    subgraph PROXIMAS ["🔵 Technical Evolution Horizons (Strictly Increasing SemVer)"]
        v27["Milestone v2.7.0: Native Desktop Application (Tauri v2 + Rust)\nLightweight Binary <10MB, System Tray, OS Windows Hello / Touch ID, Signed Auto-updater"]
        v30["Milestone v3.0.0: Decoupled Self-Hosted Backend (Docker Compose / VPS)\nMAJOR release outside Cloudflare Workers/D1, SQLite/PostgreSQL"]
        v261 -.-> v27 --> v30
    end

    style COMPLETADAS fill:#0f172a,stroke:#22c55e,stroke-width:2px,color:#f8fafc
    style PROXIMAS fill:#090d16,stroke:#6366f1,stroke-width:2px,stroke-dasharray: 5 5,color:#f8fafc
    style v10 fill:#166534,stroke:#22c55e,color:#fff
    style v11 fill:#166534,stroke:#22c55e,color:#fff
    style v12 fill:#166534,stroke:#22c55e,color:#fff
    style v13 fill:#166534,stroke:#22c55e,color:#fff
    style v131 fill:#166534,stroke:#22c55e,color:#fff
    style v14 fill:#166534,stroke:#22c55e,color:#fff
    style v141 fill:#166534,stroke:#22c55e,color:#fff
    style v142 fill:#166534,stroke:#22c55e,color:#fff
    style v143 fill:#166534,stroke:#22c55e,color:#fff
    style v144 fill:#166534,stroke:#22c55e,color:#fff
    style v15 fill:#166534,stroke:#22c55e,color:#fff
    style v20 fill:#166534,stroke:#22c55e,color:#fff
    style v25 fill:#166534,stroke:#22c55e,color:#fff
    style v251 fill:#166534,stroke:#22c55e,color:#fff
    style v252 fill:#166534,stroke:#22c55e,color:#fff
    style v26 fill:#166534,stroke:#22c55e,color:#fff
    style v261 fill:#166534,stroke:#22c55e,color:#fff
    style v27 fill:#1e1b4b,stroke:#818cf8,color:#fff
    style v30 fill:#1e1b4b,stroke:#818cf8,color:#fff
```

---

## 2. Block I: Deployed Foundation Phases (v1.0 — v1.5.0)

The following foundational phases represent the architectural baseline that is **100% implemented, audited, and live in production**:

### PHASE 1: Environment Setup and Base Scaffolding
* **Objective:** Initialize project structure with official tooling, strict TypeScript configuration, Tailwind CSS, and Wrangler support for Cloudflare D1.
* **Definition of Done (DoD) - Phase 1:**
  - [x] Command `pnpm build` compiles cleanly with 0 errors and 0 TypeScript warnings.
  - [x] Local development server (`pnpm dev`) responds in `<100ms`.
  - [x] `wrangler.toml` contains correct structural configuration for D1 and Workers.
  - [x] Clean Git repository with active `main` branch and exhaustive `.gitignore`.

---

### PHASE 2: Core Cryptographic Engine on Client
* **Objective:** Implement native TypeScript cryptographic suite adhering to RFC 6238, RFC 4648, and Web Crypto API standards, free from obsolete third-party dependencies.
* **Definition of Done (DoD) - Phase 2:**
  - [x] Unit tests validated against official vectors in RFC 6238 Appendix B.
  - [x] JSON payload encryption and decryption yields identical data (*roundtrip test*).
  - [x] Intentional 1-bit tampering in the ciphertext triggers immediate rejection by `AES-GCM` (`OperationError`).
  - [x] PBKDF2 (600,000 rounds) executes in background via dedicated Web Worker without freezing the React UI thread.

---

### PHASE 3: Edge Backend & Remote Persistence Layer
* **Objective:** Build REST API on Cloudflare Workers and provision relational schema on Cloudflare D1.
* **Definition of Done (DoD) - Phase 3:**
  - [x] D1 database provisioned with relational tables.
  - [x] `GET /api/time` returns server timestamp with <50ms latency for Time Drift compensation.
  - [x] Vault updates with stale versions deterministically return `HTTP 409 Conflict`.
  - [x] All responses packaged in canonical format `{ success, data, error, timestamp }`.

---

### PHASE 4: Local Persistence Layer & Offline Sync
* **Objective:** Guarantee data sovereignty and 100% offline availability via IndexedDB and asynchronous sync engine.
* **Definition of Done (DoD) - Phase 4:**
  - [x] Application opens and operates fully without Internet connectivity, loading encrypted local state.
  - [x] Offline modifications sync automatically to D1 upon network restoration (`window.addEventListener('online')`).
  - [x] Time drift is smoothly compensated even if client clock is intentionally skewed.

---

### PHASE 5: UI Components & Dark-Mode First UX Experience
* **Objective:** Build Fortune 500-grade Dark-Mode First interface inspired by Raycast, Linear, and Vercel design systems.
* **Definition of Done (DoD) - Phase 5:**
  - [x] Fully responsive layout on mobile screens (375px) and 4K desktop displays.
  - [x] Shortcut `Ctrl + K` opens Command Palette in <50ms with instant `Enter` key copying.
  - [x] QR code scanning functions seamlessly via webcam, file dropzone, or clipboard paste (`Ctrl + V`).
  - [x] Circular SVG countdown animation renders smoothly at 60 FPS without stutter.

---

### PHASE 6: Memory Security, Clipboard Guard & Backups
* **Objective:** Shield client application surface from memory leakages and clipboard hijacking.
* **Definition of Done (DoD) - Phase 6:**
  - [x] After mouse/keyboard inactivity or tab visibility change, session locks and RAM `MasterKey` is destroyed.
  - [x] Copying a TOTP token or secret triggers guarded clipboard wipe after 45 seconds.
  - [x] Quick unlock with Windows Hello PIN or mobile biometrics restores session instantly.
  - [x] Encrypted JSON vault export/import faithfully restores accounts, tags, and recovery codes.

---

### PHASE 7: PWA, Service Worker & Offline Hardening
* **Objective:** Deliver a Progressive Web App installable across major operating systems.
* **Definition of Done (DoD) - Phase 7:**
  - [x] PWA achieves 100/100 score on Google Lighthouse PWA audit.
  - [x] App installs as standalone desktop window on Windows 10/11 and mobile devices.
  - [x] Physical network disconnection allows continuous vault operations without interruption.

---

### PHASE 8: Security Audit, QA & Production Deployment
* **Objective:** Subject the application to rigorous verification, dependency audit, and production deployment.
* **Definition of Done (DoD) - Phase 8:**
  - [x] Production service operational globally on Cloudflare edge network with ultra-low latency.
  - [x] "A+" rating on SSL Labs / SecurityHeaders security benchmarks.
  - [x] Complete test suite of 73 unit and integration tests passing at 100% in Vitest.
  - [x] Zero financial operating overhead (sustainably contained within Cloudflare free tier).

---

### PHASE 9: Security Panel, Multi-Device Sessions & Passkey Lifecycle (v1.1.0)
* **Objective:** Provide users with granular control and visibility over all active sessions and biometric passkeys.
* **Definition of Done (DoD) - Phase 9:**
  - [x] D1 relational tables `sessions`, `passkeys`, and `audit_logs` provisioned.
  - [x] Granular individual and remote session termination operational with instant client memory wipe.
  - [x] Remote passkey deletion neutralizes biometric re-entry on external workstations.
  - [x] Custom device and passkey names permanently preserved across browser refreshes (`Ctrl + F5`).

---

### PHASE 10: Zero-Knowledge Bilingual Internationalization (i18n ES/EN) (v1.2.0)
* **Objective:** Implement comprehensive native Spanish and English support without cloud translation APIs or runtime overhead.
* **Definition of Done (DoD) - Phase 10:**
  - [x] Synchronous static TypeScript dictionaries in `src/i18n/locales/es.ts` and `en.ts` with strict typing.
  - [x] 100% key parity enforced at build time (`tsc -b`) and validated by Vitest.
  - [x] Dynamic language switching with browser language autodetection and telemetry-free local persistence.

---

### PHASE 11: Private Instance Decoupling, AGPLv3 License & Security Policy (v1.2.1)
* **Objective:** Open the codebase to the community while securing the owner's private instance and establishing responsible disclosure channels.
* **Definition of Done (DoD) - Phase 11:**
  - [x] `VITE_PRIVATE_INSTANCE` environment variable decoupled: open (`false`) in public repo, restricted (`true`) on owner's instance.
  - [x] Restricted Access Overlay with capture-phase unlock shortcuts (`Ctrl + Alt + U`, `Ctrl + Shift + U`, and triple-click on shield).
  - [x] D1 SQLite `BEFORE INSERT` trigger providing defense-in-depth against unauthorized accounts on production database.
  - [x] **GNU AGPLv3** license adopted with **Trademark & Brand Assets Policy (Section 7(e))**.
  - [x] Canonical bilingual security policies [`SECURITY.md`](../../SECURITY.md) and [`SECURITY.es.md`](../../SECURITY.es.md) integrated with GitHub Private Vulnerability Reporting.

---

### PHASE 12: Hygiene Diagnostics, Scorecard & HaveIBeenPwned k-Anonymity (v1.3.0)
* **Objective:** Equip the vault with proactive vulnerability telemetry, cryptographic hygiene diagnostics, and breach detection under a strict Zero-Knowledge k-Anonymity model.
* **Definition of Done (DoD) - Phase 12:**
  - [x] No plaintext password, full secret, or SHA-1 hash longer than 5 characters ever leaves the client device (k-Anonymity privacy guarantee with anti-analysis padding and Cloudflare proxy caching).
  - [x] Client-side hygiene engine accurately detects duplicate secrets, weak entropy Base32 (<80b), missing backup recovery codes, and stale backup exports (>30d).
  - [x] Interactive visual health scorecard with real-time percentage gauge and direct remediation actions.
  - [x] Real-time k-Anonymity HaveIBeenPwned breach tester with transparent zero-knowledge explanation.
  - [x] Full suite of 88 automated unit and integration tests passing at 100% in Vitest with 0 strict TypeScript errors (`tsc -b`).

---

### PHASE 13: Edge Security Hardening & Sliding Session Token Rotation (v1.3.1)
* **Objective:** Align runtime defenses with the documented threat model, mitigate user enumeration via edge rate limiting, enforce scoped CORS origins, and protect active sessions with continuous token rotation.
* **Definition of Done (DoD) - Phase 13:**
  - [x] Strict Content-Security-Policy (CSP) headers applied to all static asset responses from the Worker (mitigating VEC-06 / XSS).
  - [x] Native Cloudflare Workers edge rate limiter on `/api/auth/salt` and `/api/auth/register` returning `Retry-After: 60`.
  - [x] CORS allowed origin dynamically restricted to `env.APP_DOMAIN` in production, falling back to wildcard only on unconfigured development environments.
  - [x] Automatic sliding session token rotation on vault synchronization (`GET` and `PUT /api/vault`) with immediate revocation of the previous token in Cloudflare D1.
  - [x] Client PWA (`syncEngine.ts`) intercepts `X-New-Session-Token` and updates the active session in IndexedDB (`user_config`).
  - [x] Automated test suite expanded to 94 tests passing at 100% in Vitest with 0 strict TypeScript compilation errors (`tsc -b`).

---

### PHASE 14: Universal Importers, Open Vault Exporters & Physical Roaming Keys (v1.4.0)
* **Objective:** Remove switching friction by enabling smooth zero-knowledge migration from 10 industry-standard platforms, provide open-standard export formats, support physical roaming security keys (YubiKey / FIDO2), and export security audit logs.
* **Definition of Done (DoD) - Phase 14:**
  - [x] Pure TypeScript Protobuf binary decoder for Google Authenticator `otpauth-migration://offline?data=...` migration payloads.
  - [x] Multi-platform unit-tested parsers for Authy JSON, Aegis JSON, 2FAS JSON, Bitwarden JSON/CSV, 1Password CSV/1PUX, Proton Pass JSON/CSV, Ente Auth JSON, LastPass CSV, and `otpauth://` URI lists.
  - [x] Interactive smart reconciliation engine with diff preview (`new`, `duplicate`, `conflict`) and user-selectable resolution strategies (`keep existing`, `overwrite`, `keep both`).
  - [x] Open vault exporters for Aegis JSON, Bitwarden CSV, and plain `otpauth://` lists.
  - [x] WebAuthn `cross-platform` attachment support for hardware roaming security keys (YubiKey 5 Series, Feitian, SoloKeys, Nitrokey) with USB, NFC, and BLE transport handling.
  - [x] Security audit trail export to CSV and JSON directly from the Security Modal.
  - [x] Sliding session token concurrency resilience with D1 `prev_token_hash` grace window and IndexedDB client re-sync.
  - [x] Test suite expanded to 111 tests passing at 100% in Vitest with 0 TypeScript compilation errors (`tsc -b`).

---

### PHASE 15: Argon2id Memory-Hard KDF & Proactive Zero-Knowledge Alerts (v1.5.0)
* **Objective:** Migrate master key derivation to Argon2id (OWASP 2024: 64 MB RAM, 3 rounds) with transparent background auto-upgrade and incorporate proactive native alerts via Web Push (RFC 8291/8292) and BYOK Email (Resend / Cloudflare) with zero operational costs.
* **Definition of Done (DoD) - Phase 15:**
  - [x] Native WebAssembly compiled via `hash-wasm` running in a dedicated Web Worker for Argon2id key derivation (64 MB, 3 iterations, 1 lane).
  - [x] Transparent silent auto-upgrade: legacy PBKDF2 accounts re-derive, re-encrypt, and atomically upgrade to Argon2id via `POST /api/auth/upgrade-kdf` upon login or unlock.
  - [x] Transparent re-wrapping of biometric passkeys (Windows Hello / FIDO2) with the new Argon2id master key with zero user friction.
  - [x] Direct native Web Push alerts without third-party push notification services built on pure Web Crypto (VAPID RFC 8292 and RFC 8291 AES-128-GCM payload encryption).
  - [x] User-configurable BYOK email notifications using personal free-tier API keys for Resend (3,000 emails/month) or Cloudflare Email (`send_email`).
  - [x] Dedicated Notifications tab inside the Security Modal featuring interactive immediate test buttons for both push and email.
  - [x] Automated proactive alert triggers on new login country, new active session, remote session revocation, and newly registered passkey.
  - [x] Automated test suite expanded to 134 tests passing at 100% in Vitest and 0 compilation errors (`tsc -b`).

---

## 3. Block II: Deployed v2.x Production Evolution (`v2.0.0` — `v2.6.1`)

The following milestones completed Revolt Pass's evolution into a comprehensive Zero-Knowledge secrets suite and are **100% implemented, audited, and live in production**:

---

### 📍 Milestone v2.0: Full Secret Suite & Vault Evolution (Password Manager Evolution) — [COMPLETED / LIVE]
* **Objective:** Expand Revolt Pass from a dedicated 2FA authenticator into a full-scale Zero-Knowledge password and secrets management suite.
* **Key Implemented Deliverables:**
  1. **Polymorphic Vault Items:**
     - **Logins:** Username, masked password, website URLs, integrated TOTP seed, CSPRNG generator, and immutable history of previous passwords.
     - **Payment Cards:** Cardholder name, formatted card number, expiration date, brand detection, and secure CVV/PIN reveal.
     - **Secure Notes:** Structured editor in secure Markdown with no HTML injection.
     - **Server & SSH Keys:** Host, port, username, public/private key pairs, and passphrase.
     - **Identities:** Names, national ID/document numbers, passports, driver's licenses, emails, phones, and addresses.
  2. **Relational Schema Evolution in D1:**
     - `vault_snapshots` table with atomic rolling retention of the last 5 versions and `folders` table for hierarchical organization.
  3. **Password History & Trash Bin:**
     - Previous password history preserved inside encrypted payload (`password_history`).
     - Trash bin with 30-day soft-delete, purge countdown, and automated cryptographic purge during `encryptVault`.
  4. **Symmetric Key per Item (Architectural Foundation for v2.5 Sharing):**
     - Each `VaultItem` incorporates its own symmetric key `item_key` (AES-256-GCM) encapsulated in `encrypted_key` via the vault master key, enabling future asymmetric re-wrapping.
  5. **D1 Snapshots & Physical Emergency Kit:**
     - Automated historical snapshots in Cloudflare D1 with OCC optimistic rollback (`POST /api/vault/restore/:vault_version`).
     - 100% offline client-side printable Emergency Kit with vector SVG vault QR code and handwritten master password box.
* **Definition of Done (DoD) - v2.0:**
  - [x] Backwards compatibility guaranteed: existing v1.x 2FA vaults migrate seamlessly with zero data loss.
  - [x] In-memory decryption latency remains <100ms for vaults containing over 1,000 secret items.
  - [x] Database schema preserves Zero-Knowledge paradigm without revealing secret types or metadata to the server.
  - [x] Each vault item features its own `item_key` wrapped inside `encrypted_key` using the master key, guaranteeing per-item cryptographic isolation required by Milestone v2.5.
  - [x] D1 historical snapshots (5 versions) with OCC optimistic rollback and physical offline printable Emergency Kit.
  - [x] 143/143 automated unit and integration tests passing at 100% in Vitest and 0 strict compilation errors (`tsc -b`).

---

### 📍 Milestone v2.5.0: ECDH P-384 Secure Sharing (`ADR-014`), MV3 Browser Extension (`ADR-018`) & Duress Decoy Vault (`ADR-019`) — [COMPLETED / LIVE]

> [!NOTE]
> **Transparent Chronology:** Release `v2.5.0` shipped three capabilities originally drafted in early planning notes as `v2.1` (MV3 Extension), `v2.4` (Duress Vault), and `v2.5` (ECDH Sharing), subsequently hardened and consolidated in `v2.5.1`. To strictly maintain monotonically increasing Semantic Versioning (SemVer), all upcoming milestones start at `v2.6.0`.

#### 1. Cross-Account Secure Sharing (ECDH P-384 + ECIES — `ADR-014`)
* **Objective:** Enable cryptographically secure cross-account sharing of individual items (organization TOTPs, shared credentials) between Revolt Pass users under a strict Zero-Knowledge model, establishing Revolt Pass as the only free open-source ZK manager with native cross-account sharing.
* **Cryptographic Architecture:**
  - **ECDH P-384:** Client-side keypair generation (`src/lib/crypto/sharing.ts`); public key stored in D1 (`users.ecdh_public_key`), private key encrypted inside user's personal vault (and synced wrapped in D1 as of `v2.5.1`).
  - **HKDF-SHA256 & AES-256-GCM Wrapping:** Derives AES-256-GCM `wrapping_key` from ECDH shared secret to encapsulate the shared item's `item_key`. Decrypted received items reside **strictly in volatile RAM memory**.
* **Endpoints & Mitigations:** `GET /api/users/:username/public-key`, `POST /api/users/me/ecdh-key`, `POST/GET /api/shared-items`, `GET /api/shared-items/sent`, `PUT/DELETE /api/shared-items/:id`; mitigates `VEC-NEW-01` (visual SHA-256 fingerprint verification), `VEC-NEW-02` (unique D1 constraint), and `VEC-NEW-03` (mandatory auth + rate limiting).
* **Definition of Done (DoD) — ECDH Sharing:**
  - [x] Round-trip unit tests (`encryptSharedItem` → `decryptSharedItem`) and immediate `OperationError` rejection upon 1-bit tampering.
  - [x] "Share with..." modal (`ShareItemModal.tsx`), `read` / `write` permissions, "Shared Items" tab in `SecurityModal.tsx` with owner revocation / recipient rejection, and visual `@username` badges.
  - [x] All endpoints protected by strict session validation and audited in `audit_logs`.

#### 2. Browser Extension Manifest V3 (`ADR-018` — *originally drafted as `v2.1`, delivered in `v2.5.0` and consolidated in `v2.5.1`*)
* **Objective:** Provide seamless contextual autofill across Chrome, Edge, Brave, and Firefox.
* **Key Deliverables:**
  - MV3 Service Worker reusing `src/lib/` cryptographic core, strict registrable domain (`eTLD+1`) isolation supporting multi-part ccSLDs (`.gob.ar`, `.co.uk`), cross-origin iframe blocking (`CROSS_ORIGIN_MISMATCH`), DOM login detection, and post-submit 2FA continuation (`autofillEngine.ts`).
  - Deterministic **2-minute** auto-lock (`chrome.alarms`) and explicit non-silent reauthentication (`LOCKED_REAUTH_REQUIRED`) if the browser terminates the idle Service Worker.
* **Definition of Done (DoD) — MV3 Extension:**
  - [x] Compliance with Chrome Web Store and Firefox Add-ons guidelines (`extension/manifest.json` + standalone build pipeline in `v2.5.1`).
  - [x] Strict cross-origin isolation (`eTLD+1`), max 2-minute idle auto-lock (`MAX_MV3_IDLE_LOCK_MINUTES = 2`), and standalone popup unlock decoupled from PWA tabs.
  - [x] `ADR-018` formalized in `docs/es/04-ADRS.md` and `docs/en/04-ADRS.md`.

#### 3. Duress Password & Plausible Deniability (`ADR-019` — *originally drafted as `v2.4`, delivered in `v2.5.0` and consolidated in `v2.5.1`*)
* **Objective:** Provide plausible deniability in extreme physical coercion or forced inspection scenarios.
* **Key Deliverables:**
  - Constant-size `AES-256-GCM` envelope (`16,400 bytes` = `16 KiB` CSPRNG-padded plaintext + 16B tag) mathematically indistinguishable from a default *Chaff* slot (>7.95 bits/byte Shannon entropy).
  - Decoy session isolation in volatile RAM protecting the primary vault from overwrites (`isDuressSessionRef`) plus background silent coercion alert (`keepalive: true`).
* **Definition of Done (DoD) — Duress Vault:**
  - [x] `ADR-019` approved with IND-CCA2 chaff indistinguishability specification and optional configuration inside `SecurityModal.tsx`.
  - [x] Automated test suite expanded in `v2.5.0` to **203/203 passing tests across 28 test files**.

---

### 📍 Milestone v2.5.1: Zero-Knowledge Auth Hardening (`ADR-020`), Multi-Device ECDH/Duress Sync, Installable MV3 Extension & Encrypted Folders — [COMPLETED / LIVE]
* **Objective:** Resolve all security hardening, multi-device persistence, MV3 packaging, and bundle optimization gaps prior to advancing to **`v2.6.0` (`rpctl` CLI & SSH Agent)** and **`v2.7.0` (`Tauri v2` Desktop)**.
* **Key Deliverables & Definition of Done (DoD) - v2.5.1:**
  - [x] Domain-separated `HKDF-SHA256` auth verifier (`deriveAuthKey` -> `users.auth_verifier_hash`), mandatory `X-Session-Token` enforcement on all protected endpoints (`401 MISSING_SESSION_TOKEN`), edge rate limiting (`session:${ip}`), elimination of `User-Agent` session reuse, and safe 5-minute legacy bootstrap + post-decryption auto-enrollment (`ADR-020`).
  - [x] Mandatory Master Password verification on manual KDF upgrade (`SecurityModal.tsx`), atomic re-wrapping of `auth_key` and `wrapped_ecdh_private_key`, and `wrapKey`/`unwrapKey` usage parity in `unwrapMasterKey` (`webauthn.ts`).
  - [x] Cross-device ECDH P-384 wrapped private key recovery via `GET/POST /api/users/me/ecdh-key` (`sharingClient.ts`).
  - [x] Standalone MV3 extension Vite build (`pnpm build:extension` -> `dist-extension/`), isolated `tsconfig.extension.json`, `'wasm-unsafe-eval'` CSP + `host_permissions`, remote ZK vault sync (`syncRemoteVaultSnapshot`), and quick local PIN unlock (`wrapActiveMasterKeyWithPin` / `unlockWithPin`).
  - [x] D1 persistence for exact `16,400-byte` Duress/Chaff envelopes (`GET/PUT /api/vault/duress`), real silent coercion alert endpoint (`POST /api/security/duress-alert` -> `SESSION_VERIFICATION` + `DURESS_ALERT`), and `argon2id` (`3` iterations) default KDF.
  - [x] End-to-end encrypted folders (`src/lib/crypto/folders.ts`, `GET/POST/DELETE /api/folders`, UI in `VaultList.tsx` and `EditAccountModal.tsx`), Emergency Kit QR scoped exclusively to `instanceUrl`, and `React.lazy` code-splitting for heavy modals (`~118 kB` gzipped initial bundle, `@zxing` extracted).
  - [x] Full verification: **212/212 passing tests across 28 test files** (`vitest run --coverage`), `0` errors and `0` warnings in `oxlint`, and `0` errors in `tsc -b --noEmit` (including `tsconfig.extension.json`).

---

### 📍 Milestone v2.5.2: Dependency Security Remediation (`0` Vulnerabilities) & Build Hygiene (`0` Warnings) — [COMPLETED / LIVE]
* **Objective:** Remediate all transitive and toolchain dependency vulnerabilities, enforce an automated security audit gate in CI, and eliminate all remaining Vite/Rolldown and MV3 extension build warnings (zero Cloudflare D1 schema changes).
* **Key Deliverables & Definition of Done (DoD) - v2.5.2:**
  - [x] **Complete vulnerability remediation (`48` → `0` in `pnpm audit`):** Upgraded `devDependencies` (`vite ^8.4.0`, `vitest ^5.1.2`, `@vitest/coverage-v8 ^5.1.2`, `happy-dom ^21.0.4`, `wrangler ^4.169.1`, `sharp ^0.35.6`, `@cloudflare/workers-types ^5.20261129.1`) and added security `pnpm.overrides` for transitive dependencies (`brace-expansion`, `fast-uri`, `serialize-javascript`, `glob`, `minimatch`, `source-map-js`, `undici`, `sharp`).
  - [x] **Automated CI audit gate (`.github/workflows/ci.yml`):** Mandatory `Security dependency audit` step running `pnpm audit --audit-level=moderate`.
  - [x] **Zero warnings in `pnpm build`:** Converted `AccountQrModal` in `TotpCard.tsx` to conditional `React.lazy` + `<Suspense fallback={null}>`, eliminating `[INEFFECTIVE_DYNAMIC_IMPORT]` and splitting it into its own `5.70 kB` chunk (clean PWA `generateSW` with 38 precache entries, `1642.15 KiB`).
  - [x] **Zero warnings in `pnpm build:extension`:** Replaced deprecated `rollupOptions.output.inlineDynamicImports: true` with `rollupOptions.output.codeSplitting: false` for non-IIFE targets in `scripts/build-extension.mjs`.
  - [x] **Full verification:** `0` vulnerabilities (`pnpm audit`), `0` errors/warnings (`oxlint`, 112 files, 123 rules), `0` errors (`tsc -b --noEmit`), and **212/212 passing tests across 28 suites** (`vitest v5.1.2`, V8 coverage: `71.63%` Stmts / `59.09%` Branch / `82.86%` Funcs / `73.35%` Lines).

---

### 📍 Milestone v2.6.0: Command Line Interface CLI (`rpctl`) & Zero-Knowledge SSH Agent (`ADR-021`) — [COMPLETED / LIVE]
> *(Renumbered from early draft `v2.3` — delivered with zero external runtime dependencies reusing the TypeScript/WebCrypto core and `ADR-020` verifier.)*

* **Objective:** Enable developers, DevOps engineers, and system administrators to query secrets, generate TOTP tokens, share items via ECDH P-384, inject ephemeral environment variables into child processes, and serve SSH keys directly from the terminal under strict Zero-Knowledge guarantees.
* **Key Implemented Deliverables:**
  1. **Pure CLI Core (`src/lib/cli/`) & Node.js 20+ Adapters (`cli/`):** `args.ts`, `resolver.ts` (polymorphic extraction, RFC 6238 TOTP, `rp://<item>/<field>`, `.env` templates, `[REDACTED:rpctl]` masking), `remoteClient.ts` (`ADR-020`, sliding `X-Session-Token`, ETag 304, shared 3-way reconciliation in `src/lib/sync/reconcileItems.ts`, E2EE folders, `ADR-014` ECDH sharing), `sshWire.ts` (pure OpenSSH Agent wire codec with `256 KiB` anti-DoS cap), `localStore.ts` (`~/.revolt-pass/cli-vault.json`, `0o700`/`0o600`, ciphertext-only), `clipboard.ts` (detached 45s SHA-256 conditional wipe), and `app.ts`/`rpctl.ts` (`unlock`, `lock [--revoke]`, `status`, `sync`, `list`, `get`, `share`, `run`, `ssh-agent`).
  2. **Ephemeral OS Keychain Custody (`cli/keychain.ts`):** `stdin`-only integration (zero `argv` secret exposure) with Windows Credential Manager (`Advapi32.dll`), macOS Keychain (`/usr/bin/security -i`), and Linux Secret Service (`secret-tool`), strict TTL (30 min default), expired auto-purge, `fill(0)`, and headless CI fallback (`REVOLT_PASS_MASTER_PASSWORD`).
  3. **In-Memory Environment Variable Injection (`rpctl run`, `cli/processRunner.ts`):** `shell: false` execution injecting `rp://` values strictly into child process memory (zero `.env` files on disk), scrubbing `REVOLT_PASS_*`, and supporting live `--mask` redaction.
  4. **Zero-Knowledge SSH Agent (`rpctl ssh-agent`, `sshKeyCrypto.ts`, `sshAgentServer.ts`):** User-scoped Unix socket (`0o600` on Linux/macOS) or Windows Named Pipe serving `server_key` items in native OpenSSH (`BEGIN OPENSSH PRIVATE KEY`) and PKCS#8/PEM formats (including passphrases) for `ssh-ed25519`, `ecdsa-sha2-nistp256`/`384`/`521`, and `ssh-rsa` (`rsa-sha2-256`/`512`), featuring `SSH_AGENTC_LOCK`/`UNLOCK` (`scrypt` + `timingSafeEqual`), `--confirm`, configurable `--ttl` (15 min default), and RAM buffer zeroization.
  5. **Packaging, Worker, CI & Automated GitHub Releases:** `tsconfig.cli.json`, `scripts/build-cli.mjs` (`dist-cli/rpctl.mjs`, `172.39 kB` / `49.20 kB` gzipped, `0` warnings), `RevoltPass-CLI/` detection in `parseDeviceName` (`src/worker/api.ts`), CI gate `pnpm build:cli && node dist-cli/rpctl.mjs --version`, `src/lib/cli/**` V8 coverage thresholds in `vite.config.ts`, and automated English **GitHub Releases** pipeline (`.github/workflows/release.yml`, `scripts/sync-github-releases.mjs`, `src/lib/utils/releaseNotes.ts`, `pnpm release:dry-run`) syncing all 15 GPG-signed releases (`v1.0.0`–`v2.6.0`) with a footer link to `CHANGELOG.es.md` and attached artifacts (`revolt-pass-extension-mv3-v2.6.0.zip`, `rpctl-v2.6.0.mjs`, `SHA256SUMS.txt`).
* **Definition of Done (DoD) - v2.6.0:**
  - [x] Full compliance with `ADR-020` (`auth_verifier_hash` + sliding `X-Session-Token`) and existing Worker API without duplicating backend infrastructure or changing D1 schema.
  - [x] Native OS keychain integration (Windows Credential Manager, macOS Keychain, Linux Secret Service) via `stdin` for ephemeral TTL local session custody.
  - [x] `rpctl run -- <command>` injects secrets strictly in child process memory (`shell: false`), scrubs `REVOLT_PASS_*`, supports `--mask`, and clears references on exit.
  - [x] SSH Agent operational for `server_key` items (`OpenSSH` / `PKCS#8`) with `SSH_AGENTC_LOCK`/`UNLOCK`, `--confirm`, configurable auto-lock, and RAM zeroization.
  - [x] Automated English GitHub Releases publishing (15 releases `v1.0.0`–`v2.6.0`) verified via `pnpm release:dry-run` with automated MV3 ZIP, `rpctl`, and `SHA256SUMS.txt` artifact attachment.
  - [x] `ADR-021` formalized; `0` vulnerabilities (`pnpm audit --audit-level=moderate`), `0` errors/warnings (`oxlint` 131 files, `tsc -b --noEmit`, `pnpm build`, `pnpm build:extension`, `pnpm build:cli`), and **227/227 passing tests across 31 suites** (`src/lib/cli/**`: `87.00%` Stmts / `74.50%` Branch / `93.75%` Funcs / `88.74%` Lines).

---

### 📍 Milestone v2.6.1: Comprehensive UX, Security, MV3 Extension & CLI Hardening — [COMPLETED / LIVE]
* **Objective:** Consolidate edge security, accessibility, MV3 extension polish, CLI cryptography, and CI/test hygiene across the entire ecosystem prior to building the native desktop client (`v2.7.0`).
* **Key Deliverables & Definition of Done (DoD) - v2.6.1:**
  - [x] **Backend & Sync Hardening:** CSP `'wasm-unsafe-eval'` + `worker-src 'self'`, dynamic Open Graph (`APP_DOMAIN || url.origin`), `Access-Control-Expose-Headers: X-New-Session-Token, ETag`, deferred token rotation after `400`/`404`/`409` checks, `device_name` session isolation, `403 PASSKEY_REVOKED` guard, anti-SSRF in `push-subscribe` and server-side `webhook_url` proxy in `duress-alert`, HTML escaping in `email.ts`, `rewrapVaultItemKeys` + atomic folder re-encryption in `upgrade-kdf`, RFC 6238 `SHA512`, cross-salt backup restore (`BACKUP_PASSWORD_REQUIRED`), CSP-safe bilingual Emergency Kit, and `ws >= 8.23.0` / `terser >= 5.51.3` overrides.
  - [x] **Hardened & Redesigned MV3 Extension:** Fixed `CROSS_ORIGIN_MISMATCH` via `isExtensionUiSender`, Worker-free Argon2id (`kdfCore.ts`, `3` iterations), multi-tenant PaaS isolation (`workers.dev`, `pages.dev`, `github.io`, `vercel.app`, `netlify.app`), 5-attempt PIN lockout (`PIN_LOCKED_OUT`), 2-step login + SPA 2FA `MutationObserver`, monochrome ES/EN popup redesign, and exact `16/32/48/128` PNG icons + `gecko.id`.
  - [x] **CLI `rpctl` & OpenSSH Agent:** Windows Credential Manager (`-EncodedCommand` UTF-16LE), hidden raw TTY prompts, pure-TS `bcrypt_pbkdf` for passphrase-protected OpenSSH keys, `--ttl` preserved across `SSH_AGENTC_LOCK`, sequential IPC frame queuing, new `rpctl gen` command, `--fingerprint` verification in `rpctl share`, `.cmd`/`.bat` Windows resolution, and sliding-buffer `--mask`.
  - [x] **UX, Accessibility, Hygiene & Tests:** Remediated `App.tsx`, all 9 modals, and cards (zero `window.confirm`, WCAG 1.4.4 zoom, fixed Snapshots Unix timestamps, full 6 polymorphic item types), `tsconfig.test.json` + split Vitest 5 (`node`/`dom`, zero `ECONNREFUSED` noise), anti-overwrite asset guard in `sync-github-releases.mjs`, `0` vulnerabilities (`pnpm audit`), `0` warnings/errors (`oxlint` 132 files, `tsc -b --noEmit`), and **233/233 passing tests across 31 test files** (`67.03%` Stmts / `56.50%` Branch / `75.47%` Funcs / `68.81%` Lines).

---

## 4. Block III: Upcoming Milestones in Logical, Strictly Increasing SemVer Order (`v2.7.0` → `v3.0.0`)

The following milestones progress in strictly increasing SemVer and logical engineering order, maximizing reuse of the cryptographic core consolidated in `v2.6.1`:

---

### 📍 Milestone v2.7.0: Native Desktop Application (`Tauri v2 + Rust`)
> *(Renumbered from early draft `v2.2` — packages the mature vault suite into an ultralight `<10 MB` native binary with system tray, global shortcuts, OS biometrics, and signed auto-updates.)*

* **Objective:** Deliver an ultra-lightweight desktop experience with native OS hardware security integration.
* **Key Deliverables:**
  1. **Rust-Powered Tauri v2 Core:**
     - Lightweight compiled binary with minimal memory footprint (~25 MB RAM vs >150 MB in Electron) and <10 MB installer size.
     - System tray residency with automatic vault locking on OS sleep/lock.
  2. **Native OS Hardware Security Integration:**
     - Direct communication with native OS APIs: **Windows Hello** (`windows-rs`), **macOS Touch ID** (`LocalAuthentication`), and **Linux Secret Service**.
  3. **Global Floating Quick-Search Palette & Auto-Type:**
     - Operating-system-wide shortcut (`Ctrl + Shift + Space` / `Cmd + Shift + Space`) invoking a floating search overlay over any active window.
     - Direct keyboard simulation (*auto-type*) for injecting credentials into terminal windows and legacy applications.
  4. **Cryptographically Signed Auto-Updater (`tauri-plugin-updater`):**
     - Mandatory digital signature verification prior to installing any update distributed via GitHub Releases / Cloudflare R2.
* **Definition of Done (DoD) - v2.7.0:**
  - [ ] Official signed install packages compiled for Windows (MSIX/EXE), macOS (Universal DMG), and Linux (AppImage/Deb), with Linux explicitly verified in CI/CD.
  - [ ] Cold start latency under 250ms.
  - [ ] Mandatory cryptographic signature verification prior to applying automatic updates.
  - [ ] Offline vault persisted in local SQLite database encrypted with SQLCipher.

---

### 📍 Milestone v3.0.0: Decoupled Self-Hosted Backend (`Docker Compose / VPS`)
> *(Major `MAJOR` version jump decoupling synchronization from Cloudflare Workers/D1.)*

* **Objective:** Enable sovereign deployment of the synchronization backend on user-controlled infrastructure outside Cloudflare (Docker Compose / VPS), utilizing SQLite or PostgreSQL while maintaining 100% compatibility across the PWA, MV3 extension, `rpctl` CLI, and Tauri desktop app.
* **Definition of Done (DoD) - v3.0.0:**
  - [ ] Formal API parity ADR approved and implemented.
  - [ ] Official container image (`revolt-group/revolt-pass-server`) published to GHCR / Docker Hub alongside a reference `docker-compose.yml` with automated TLS (Caddy).
  - [ ] Guided zero-data-loss migration utility from Cloudflare D1 to local SQLite/PostgreSQL.
  - [ ] Client builds seamlessly against either Cloudflare Workers or the self-hosted backend via `VITE_API_URL`.
