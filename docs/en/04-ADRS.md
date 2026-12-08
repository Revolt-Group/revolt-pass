# Architecture Decision Records (ADRs)
## Project: Revolt Pass — Zero-Knowledge 2FA & Security Vault

| Metadata | Detail |
| :--- | :--- |
| **Document Identifier** | `RP-ADR-004` |
| **Version** | `2.6.1-PROD` |
| **Status** | Approved / Living Architecture Decision Record |
| **Format Standard** | Nygard / MADR (Markdown Architectural Decision Records) |
| **License** | GNU AGPLv3 + Revolt Group Trademark Policy |

---

## Architecture Decision Index

- [ADR-001: Adoption of Progressive Web App (PWA) with `vite-plugin-pwa` vs. Native Application (Electron / Tauri / Mobile)](#adr-001-adoption-of-progressive-web-app-pwa-with-vite-plugin-pwa-vs-native-application-electron--tauri--mobile)
- [ADR-002: Serverless Edge Infrastructure with Cloudflare Workers + Cloudflare D1 vs. Supabase or Traditional Backend](#adr-002-serverless-edge-infrastructure-with-cloudflare-workers--cloudflare-d1-vs-supabase-or-traditional-backend)
- [ADR-003: Native Web Crypto API (`crypto.subtle`) vs. Third-Party Cryptographic Libraries (CryptoJS / Node Crypto)](#adr-003-native-web-crypto-api-cryptosubtle-vs-third-party-cryptographic-libraries-cryptojs--node-crypto)
- [ADR-004: Client-Side Zero-Knowledge Cryptographic Architecture with AES-256-GCM and PBKDF2](#adr-004-client-side-zero-knowledge-cryptographic-architecture-with-aes-256-gcm-and-pbkdf2)
- [ADR-005: Local Quick Unlock via WebAuthn / Platform Authenticator (Windows Hello with PIN / Mobile Biometrics)](#adr-005-local-quick-unlock-via-webauthn--platform-authenticator-windows-hello-with-pin--mobile-biometrics)
- [ADR-006: Structured Local Persistence with IndexedDB (`idb`) vs. `localStorage` / `sessionStorage`](#adr-006-structured-local-persistence-with-indexeddb-idb-vs-localstorage--sessionstorage)
- [ADR-007: Zero-Knowledge Client-Side Bilingual Internationalization (i18n ES/EN) with Strict Typing](#adr-007-zero-knowledge-client-side-bilingual-internationalization-i18n-esen-with-strict-typing)
- [ADR-008: Multi-Device Lifecycle, Granular Session Revocation, and Remote FIDO2 Passkey Deletion](#adr-008-multi-device-lifecycle-granular-session-revocation-and-remote-fido2-passkey-deletion)
- [ADR-009: Adoption of GNU AGPLv3 License with Strict Trademark & Brand Assets Policy](#adr-009-adoption-of-gnu-agplv3-license-with-strict-trademark--brand-assets-policy)
- [ADR-010: Decoupled Private Instance Mode and Community Self-Hosting (`VITE_PRIVATE_INSTANCE`)](#adr-010-decoupled-private-instance-mode-and-community-self-hosting-vite_private_instance)
- [ADR-011: Preventive Hygiene Diagnostics and Breach Detection via k-Anonymity](#adr-011-preventive-hygiene-diagnostics-and-breach-detection-via-k-anonymity)
- [ADR-012: Perimeter Hardening (CSP, Rate Limiting, CORS) and Sliding Session Rotation](#adr-012-perimeter-hardening-csp-rate-limiting-cors-and-sliding-session-rotation)
- [ADR-013: Native Protobuf Mass Ingestion, Differential Reconciliation, and Open Exporters](#adr-013-native-protobuf-mass-ingestion-differential-reconciliation-and-open-exporters)
- [ADR-014: Adoption of ECDH P-384 for Item Key Sharing](#adr-014-adoption-of-ecdh-p-384-for-item-key-sharing)
- [ADR-015: Adoption of Argon2id KDF (WASM) and Proactive Alerts (Web Push / BYOK Email)](#adr-015-adoption-of-argon2id-kdf-wasm-and-proactive-alerts-web-push--byok-email)
- [ADR-016: Polymorphic Secrets Suite & Per-Item Envelope Key Wrapping (`item_key`)](#adr-016-polymorphic-secrets-suite--per-item-envelope-key-wrapping-item_key)
- [ADR-017: Cloudflare D1 Rolling Historical Snapshots with OCC Rollback and Physical Emergency Kit](#adr-017-cloudflare-d1-rolling-historical-snapshots-with-occ-rollback-and-physical-emergency-kit)
- [ADR-018: Browser Extension Manifest V3 with Cross-Origin Isolation (eTLD+1), 2-Minute Ephemeral Auto-Lock, and Non-Silent Service Worker Termination Recovery](#adr-018-browser-extension-manifest-v3-with-cross-origin-isolation-etld1-2-minute-ephemeral-auto-lock-and-non-silent-service-worker-termination-recovery)
- [ADR-019: Duress Password & Plausible Deniability Decoy Vault with Constant-Size (16 KiB) Chaff Indistinguishability](#adr-019-duress-password--plausible-deniability-decoy-vault-with-constant-size-16-kib-chaff-indistinguishability)
- [ADR-020: Zero-Knowledge Authentication Verifier (HKDF-SHA256) and Mandatory `X-Session-Token` Validation](#adr-020-zero-knowledge-authentication-verifier-hkdf-sha256-and-mandatory-x-session-token-validation)
- [ADR-021: CLI Tool (`rpctl`), Ephemeral OS Keychain Custody, In-Memory Environment Injection, and Zero-Knowledge SSH Agent](#adr-021-cli-tool-rpctl-ephemeral-os-keychain-custody-in-memory-environment-injection-and-zero-knowledge-ssh-agent)

---

## ADR-001: Adoption of Progressive Web App (PWA) with `vite-plugin-pwa` vs. Native Application (Electron / Tauri / Mobile)

### Status
**Accepted**

### Context and Problem Statement
Revolt Pass must be available and provide an experience indistinguishable from a native application across multiple desktop environments (Windows 10/11, macOS, Linux) and mobile devices (iOS and Android), enabling home screen installation, keyboard shortcuts, 100% offline execution, and instant updates free from app store friction.

### Key Decision Drivers
1. **Iteration Velocity and Single Codebase:** Maintain a shared codebase (TypeScript + React) across all target platforms.
2. **System Resource Consumption:** Avoid the massive RAM overhead typical of full Chromium-based wrappers (Electron typically consumes 150 MB - 300 MB of RAM at idle).
3. **Sovereign Distribution and Instant Deployment:** Ability to deploy emergency security fixes to the `https://<your-domain-or-subdomain>.workers.dev` subdomain within seconds, without waiting for Apple App Store or Google Play Store approval processes.
4. **Access to Cryptographic Hardware:** Availability of Web Crypto API and WebAuthn (FIDO2) within the modern web standards across all major browsers.

### Evaluated Alternatives

#### 1. Progressive Web App (PWA) with Vite and Workbox (Selected Option)
* **Advantages:**
  * Single codebase for desktop and mobile.
  * Natively installable on Windows with Start Menu and taskbar integration.
  * Zero additional disk consumption (under 2 MB in local cache).
  * 100% offline execution via Workbox Service Worker.
  * Updates apply atomically and immediately upon browser reload.
* **Disadvantages:**
  * Browser sandboxing restrictions (cannot directly write to the OS filesystem without explicit user interaction).
  * On iOS Safari, PWAs have stricter cache eviction policies if left unused for multiple weeks (mitigated via persistent IndexedDB).

#### 2. Electron
* **Advantages:** Unrestricted access to Node.js native APIs and filesystem.
* **Disadvantages:**
  * Exorbitant installer size (>80 MB for a password utility).
  * Unacceptable RAM consumption (>200 MB).
  * Does not directly cover mobile phones (would require separate React Native or Flutter development).

#### 3. Tauri (Rust + Webview)
* **Advantages:** Ultralight binaries (<10 MB) and low desktop memory usage.
* **Disadvantages:**
  * Mobile support still maturing with higher cross-compilation complexity.
  * Requires Rust toolchain installed in CI/CD environments.
  * Higher friction for direct web deployments to `<your-domain.com>`.

### Decision
Adopt **Progressive Web App (PWA)** using `@vite-pwa/vite-plugin-pwa` and Workbox. Allows transparent installation on Windows as a standalone windowed app with full **Windows Hello** support, and on mobile via "Add to Home Screen".

---

## ADR-002: Serverless Edge Infrastructure with Cloudflare Workers + Cloudflare D1 vs. Supabase or Traditional Backend

### Status
**Accepted**

### Context and Problem Statement
The system requires a reliable, globally distributed synchronization backend with millisecond-level network latency to serve requests from any geographic location. Being a sovereign personal project with a Zero-Knowledge architecture, the backend does not execute complex business logic or cryptographic calculations; its role is to act as a high-availability REST intermediary to persist and serve encrypted binary blobs.

### Key Decision Drivers
1. **Zero Operating Cost (Sustainable Free Tier):** Run indefinitely within the free tier without requiring credit cards that bill for idle compute.
2. **Edge Latency:** Immediate response (<20ms) from any global CDN edge node.
3. **Operational Simplicity:** Zero Docker container management, OS patching, or PostgreSQL database provisioning.
4. **Cloud Security & Backing:** Native integration with Cloudflare WAF, DDoS protection, and automated TLS 1.3 certificates.

### Evaluated Alternatives

#### 1. Cloudflare Workers + Cloudflare D1 (Selected Option)
* **Advantages:**
  * Distributed serverless SQLite engine running natively on Cloudflare's edge network.
  * Generous free tier: 100,000 requests/day on Workers, 5,000,000 reads/day and 100,000 writes/day on D1.
  * 0 ms cold start latency powered by V8 Isolates.
  * `<your-domain.com>` already resides on Cloudflare DNS servers, simplifying routing.
  * Simple relational SQL schema with full ACID transactions.
* **Disadvantages:**
  * 5 GB maximum database size on free tier (completely irrelevant, as the entire vault is under 1 MB).
  * Serverless ecosystem bound to Wrangler API (mitigated because prepared SQL statements are portable to standard SQLite).

#### 2. Supabase (Self-Hosted PostgreSQL or Cloud)
* **Advantages:** Comprehensive authentication and Row Level Security (RLS) ecosystem.
* **Disadvantages:**
  * Unnecessary complexity: Supabase authentication and RLS features are redundant and counterproductive in a Zero-Knowledge model where the client manages cryptography.
  * Free tier pauses inactive projects after 7 days, forcing slow manual wakes.

#### 3. Traditional VPS Backend (Node.js + Fastify + PostgreSQL)
* **Advantages:** Full control over Linux environment.
* **Disadvantages:**
  * Fixed monthly hosting cost ($5 - $10 USD/month).
  * OS maintenance, firewalls, and manual Let's Encrypt certificate renewals.
  * Geographic single point of failure compared to Cloudflare's global Anycast network.

### Decision
Select **Cloudflare Workers combined with Cloudflare D1**, managed via `wrangler`. Represents the lowest latency, highest resilience, and zero fixed cost solution.

---

## ADR-003: Native Web Crypto API (`crypto.subtle`) vs. Third-Party Cryptographic Libraries (CryptoJS / Node Crypto)

### Status
**Accepted**

### Context and Problem Statement
Historically, many web applications relied on pure JavaScript libraries such as `crypto-js`, `forge`, or `elliptic` for hashing and encryption. These libraries introduce severe vulnerability risks to timing side-channel attacks, performance bottlenecks, and bloated bundle sizes.

### Key Decision Drivers
1. **Side-Channel Immunity:** Cryptographic operations implemented in constant-time.
2. **Maximum Cryptographic Throughput:** Native hardware acceleration (CPU instructions AES-NI and SHA Extensions).
3. **Auditability and Supply Chain Security:** Eliminating supply chain attack risks from malicious npm packages.
4. **Bundle Optimization:** Zero bundle footprint for the cryptographic suite.

### Evaluated Alternatives

#### 1. Native Web Crypto API (`window.crypto.subtle`) (Selected Option)
* **Advantages:**
  * Official W3C specification implemented directly within native browser engines (C++/Rust).
  * Hardware-accelerated execution: PBKDF2 and AES-GCM run at native machine code speeds.
  * Intrinsic immunity to timing attacks in symmetric encryption and HMAC verification.
  * Zero kilobytes added to application distribution bundle.
  * Keys marked `extractable: false` reside isolated in protected browser memory.
* **Disadvantages:**
  * Requires secure context (`https://` or `localhost`), guaranteed by design on `<your-domain.com>`.
  * Asynchronous Promise-based API requiring structured code design.

#### 2. CryptoJS (`crypto-js`)
* **Advantages:** Simple synchronous syntax and legacy project familiarity.
* **Disadvantages:**
  * Inactive maintenance with serious timing side-channel vulnerabilities.
  * Abysmal performance in pure JS: calculating 600,000 PBKDF2 iterations in CryptoJS freezes the browser tab for over 15 seconds.
  * Adds ~50 KB to the bundle without providing formal cryptographic guarantees.

### Decision
Mandate **exclusive usage of native Web Crypto API** for all cryptographic primitives (`subtle.deriveKey`, `subtle.encrypt`, `subtle.decrypt`, `subtle.sign`, `getRandomValues`). Third-party dependencies for encryption are strictly forbidden.

---

## ADR-004: Client-Side Zero-Knowledge Cryptographic Architecture with AES-256-GCM and PBKDF2

### Status
**Accepted**

### Context and Problem Statement
The architecture must ensure total privacy of 2FA secrets and recovery codes under any Cloudflare infrastructure compromise scenario, network interception, or third-party audits.

### Key Decision Drivers
1. **Principle of Least Privilege and Zero Trust:** Treat backend as an untrusted channel.
2. **Authenticated Integrity:** Ensure data cannot be tampered with in storage without immediate detection.
3. **Privacy Compliance:** Satisfy the strictest data protection regulations (GDPR / LGPD) by design, since the server lacks the technical capacity to decrypt user data.

### Decision
Implement a **strict Zero-Knowledge model**:
1. All sensitive user data (accounts, Base32 secrets, recovery codes, notes, tags) is bundled into a single in-memory data structure on client.
2. This structure is encrypted using **AES-256-GCM** with a key derived from the Master Password (PBKDF2-SHA256 with 600,000 rounds).
3. Every save produces a fresh, unique 12-byte initialization vector (IV).
4. Cloudflare server stores and synchronizes solely `{ user_id, encrypted_blob, iv, version, updated_at }`.

### Consequences
* **Positive:**
  * If Cloudflare's database is completely dumped, stolen data is useless to an attacker.
  * System requires no complex database masking schemas.
* **Negative / Risks:**
  * If the user forgets their Master Password and lacks local biometrics or plaintext backups, data is unrecoverable by design. No server-side "password reset" exists.

---

## ADR-005: Local Quick Unlock via WebAuthn / Platform Authenticator (Windows Hello with PIN / Mobile Biometrics)

### Status
**Accepted**

### Context and Problem Statement
Typing a 20+ character Master Password dozens of times a day causes user friction and prompts weak password habits. On Windows desktop workstations without biometric hardware, users unlock their OS via a **Windows Hello PIN**. Providing secure fast unlock via this native mechanism matching Touch ID / Face ID is essential.

### Decision
Adopt **WebAuthn Level 3** specifying `authenticatorAttachment: "platform"` and `userVerification: "required"`.
* On Windows 10/11, the browser triggers native Windows security asking for **Windows Hello PIN**.
* A locally derived symmetric wrapping key encrypts the master key in IndexedDB.
* Successful WebAuthn assertion releases the wrapping key to decrypt the master key in volatile RAM.
* This operates as a local convenience shortcut: WebAuthn credentials do not sync across devices. Each device authenticates initially with the Master Password.

---

## ADR-006: Structured Local Persistence with IndexedDB (`idb`) vs. `localStorage` / `sessionStorage`

### Status
**Accepted**

### Context and Problem Statement
The application must store the encrypted vault blob, WebAuthn wrapping key, and KDF parameters on the client device to guarantee offline operation.

### Evaluated Alternatives
1. **`localStorage`:** Synchronous, blocks main thread during read/write, limited to ~5 MB UTF-16 strings, directly accessible by any synchronous script.
2. **`IndexedDB` (via `idb` wrapper):** Asynchronous, transactional, supports direct binary types (`ArrayBuffer`, `Uint8Array`), virtually unlimited storage capacity (up to 60% of available browser profile disk space).

### Decision
Adopt **IndexedDB via the minimalist, typed wrapper `idb`**. Provides secure transactional operations without blocking the React UI thread, facilitating structured offline sync queues.

---

## ADR-007: Zero-Knowledge Client-Side Bilingual Internationalization (i18n ES/EN) with Strict Typing

### Status
**Accepted**

### Context and Problem Statement
Revolt Pass must operate natively in Spanish and English without jeopardizing 2FA secret privacy, incurring runtime bundle bloat, or relying on external cloud translation APIs that breach the Zero-Knowledge paradigm.

### Decision
1. **Client-Side Compiled Synchronous Dictionaries:** Implement static TypeScript translation dictionaries in `src/i18n/locales/es.ts` and `en.ts`, packaged directly into the client bundle with zero network latency.
2. **Strict Build-Time Typing:** Using `TranslationSchema` and typed dot-notation keys (`TranslationKey`), any missing translation key in either language or interpolation parameter mismatch (`{{count}}`, `{{issuer}}`) triggers a build error during `tsc -b`.
3. **Secure Local Persistence:** Language preferences persist in `localStorage.revolt_lang` with automatic browser language detection fallback and zero external telemetry.

---

## ADR-008: Multi-Device Lifecycle, Granular Session Revocation, and Remote FIDO2 Passkey Deletion

### Status
**Accepted**

### Context and Problem Statement
When a user logs out remotely from a shared or external workstation, if the platform authenticator (Windows Hello or biometric sensor) retains a registered Passkey, a local user could attempt re-authentication. Furthermore, users require clear, custom naming to identify each device and credential.

### Decision
1. **Decoupled Sessions and Passkeys in D1:** Model independent `sessions` and `passkeys` tables in Cloudflare D1.
2. **Granular Remote Revocation:** Dedicated endpoints `DELETE /api/auth/sessions/:id` and `DELETE /api/passkeys/:id` permit remote session termination and biometric credential deletion, neutralizing unauthorized re-entry on remote machines.
3. **Permanent Dual-Layer Name Persistence:** User-assigned names persist concurrently in D1 and IndexedDB `LocalUserConfig`, with backend upsert/touch SQL queries conditionally preserving existing custom names.

---

## ADR-009: Adoption of GNU AGPLv3 License with Strict Trademark & Brand Assets Policy

### Status
**Accepted**

### Context and Problem Statement
The project owner seeks to release Revolt Pass to the open-source community for cryptographic auditability and sovereign self-hosting, while strictly ensuring:
1. Third parties cannot take the codebase proprietary, commercialize closed-source derivatives, or sell SaaS services without contributing changes back.
2. Third parties cannot pass off the application as their own (preventing unauthorized white-labeling or brand dilution).

### Decision
1. **GNU Affero General Public License v3.0 (AGPLv3):** Strong copyleft license requiring anyone operating a network service or distributing modified versions of Revolt Pass to make the complete corresponding source code available under AGPLv3.
2. **Trademark & Brand Assets Policy (Section 7(e)):** Expressly declines to grant trademark rights for "Revolt", "Revolt Group", "Revolt Pass", logos, and domain names. Any fork or derivative work is legally required to rebrand with distinct names and replace all official visual branding.

---

## ADR-010: Decoupled Private Instance Mode and Community Self-Hosting (`VITE_PRIVATE_INSTANCE`)

### Status
**Accepted**

### Context and Problem Statement
Revolt Pass is distributed as free, open-source software under the GNU AGPLv3 license to empower any individual or organization to self-host their own sovereign 2FA vault on Cloudflare Workers and D1.
However, in the official production deployment operated by the project owner, the service is reserved exclusively for personal use. The application must:
1. Strictly restrict public self-registration on the owner's hosted instance without exposing private metadata or backend internal errors.
2. Avoid hardcoding proprietary barriers or schema restrictions into the open-source repository that would degrade or break the experience for community self-hosters.
3. Provide an unobtrusive, client-side unlock mechanism allowing the legitimate vault owner to access registration or login forms on new devices or incognito sessions.

### Evaluated Alternatives
1. **Hardcoding single-user restrictions into `schema.sql` or frontend source code:** Impairs community adoption by requiring third-party users to manually edit core source files just to make self-hosting work.
2. **Server-side whitelisting via Cloudflare Access / Zero Trust:** Introduces external paid dependencies, vendor lock-in, and configuration overhead incompatible with lightweight Zero-Knowledge client architecture.
3. **Decoupling via build-time environment variable (`VITE_PRIVATE_INSTANCE`) + remote D1 database trigger:** Keeps the public repository 100% open by default (`VITE_PRIVATE_INSTANCE=false`), while allowing private instances to enforce UI restrictions via `.env.local` and database-level invariants via a remote `BEFORE INSERT` trigger.

### Decision
Adopt **Private Instance Decoupling via `VITE_PRIVATE_INSTANCE` and Remote D1 Trigger**:
1. **Open-Source Default Configuration:** In `.env.example` and tracked repository code, `VITE_PRIVATE_INSTANCE=false`. Community users who clone the repository immediately obtain a fully functional, open multi-user instance for their family or personal infrastructure.
2. **Restricted Access Visual Overlay:** When `VITE_PRIVATE_INSTANCE=true` is supplied, unauthenticated visitors without a local vault profile encounter a full-screen blurred `Restricted Access Overlay` with all background registration inputs disabled and dimmed.
3. **Discrete Owner Unlock Shortcuts:** The owner can dismiss the restricted overlay at any time via capture-phase keyboard shortcuts (`Ctrl + Shift + U` or `Ctrl + Alt + U`) or by performing a triple-click on the central security shield icon.
4. **Backend Defense-in-Depth:** On the owner's remote production database, an SQLite trigger rejects unauthorized new account insertions directly at the storage engine level, providing zero-trust enforcement even if client-side code is tampered with.

---

## ADR-011: Preventive Hygiene Diagnostics and Breach Detection via k-Anonymity

### Status
**Accepted**

### Context and Problem Statement
Users store TOTP secrets and passwords that may have been compromised in public data breaches or configured with weak entropy. The system needs to proactively alert users to compromised credentials and hygiene risks without ever transmitting full passwords, secrets, or complete hashes to the server or third-party APIs.

### Decision
1. **k-Anonymity with HaveIBeenPwned (HIBP):** Calculate the SHA-1 hash of the credential client-side. Only the first 5 hexadecimal characters (*hash prefix*) are transmitted via a Cloudflare Worker edge proxy. The external service returns candidate suffixes with breach frequencies. The final suffix matching occurs 100% locally in client memory.
2. **Local Hygiene Diagnostics:** Bit-entropy calculations on Base32 secrets, duplicate detection, and backup obsolescence alerts (>30 days) execute purely client-side without sending telemetry.

---

## ADR-012: Perimeter Hardening (CSP, Rate Limiting, CORS) and Sliding Session Rotation

### Status
**Accepted**

### Context and Problem Statement
To mitigate XSS injection vectors, credential stuffing or user enumeration attacks on authentication endpoints, and persistent session hijacking over untrusted networks, the perimeter boundary on Cloudflare Workers requires robust hardening.

### Decision
1. **Strict Content-Security-Policy (CSP):** Immutable CSP headers emitted by the Worker preventing unauthorized script execution, external domain connections, and iframe embedding (`frame-ancestors 'none'`).
2. **Perimeter Rate Limiting:** Enforce 10 requests/minute on `/api/auth/salt` and `/api/auth/register`, returning `HTTP 429 Too Many Requests` with a `Retry-After` header.
3. **Restrictive CORS:** `Access-Control-Allow-Origin` headers bound to `env.APP_DOMAIN` in production.
4. **Sliding Session Token Rotation with Grace Window (`prev_token_hash`):** The session token is rotated on vault sync requests. To tolerate network concurrency across parallel requests or multiple browser tabs, Cloudflare D1 retains the preceding token hash in `prev_token_hash` during a sliding grace window.

---

## ADR-013: Native Protobuf Mass Ingestion, Differential Reconciliation, and Open Exporters

### Status
**Accepted**

### Context and Problem Statement
Migration from existing 2FA providers (Google Authenticator, Bitwarden, Aegis, 2FAS, etc.) often suffers from friction, uncontrolled duplicate generation, and critical recovery code data loss.

### Decision
1. **Native Pure TypeScript Protobuf Decoder:** Implemented a standalone parser for Google Authenticator's binary payload `otpauth-migration://offline?data=...` without heavy external dependencies.
2. **Three-Way Reconciliation Dialog:** Differential preview (`new`, `duplicate`, `conflict`) with user-selectable strategies (`keep existing`, `overwrite`, `keep both`) and automated recovery code merging.
3. **Open Universal Exporters:** Full vault backups exportable in Aegis JSON, Bitwarden CSV, `otpauth://` URI lists, and Google Authenticator Protobuf QR carousel for maximum interoperability.

---

## ADR-014: Adoption of ECDH P-384 for Item Key Sharing

### Status
**Accepted**

### Context and Problem Statement
Revolt Pass is fundamentally a single-user personal vault. However, team and organizational workflows inevitably require sharing specific secrets (e.g. organizational GitHub TOTP seeds, production access keys). Sharing these credentials via external channels (chat, email, documents) breaches the Zero-Knowledge security model. Revolt Pass requires a mechanism to securely share individual vault items between accounts such that Cloudflare D1 never gains access to plaintext secrets or decryption keys.

### Evaluated Alternatives
1. **Re-encrypting item secrets with the recipient's master key:**
   - Requires sender to know the recipient's master key. Violates Zero-Knowledge completely. **Rejected.**
2. **Pre-Shared Symmetric Key (PSK):**
   - Relies on out-of-band key distribution. Lacks lifecycle management and scalable revocation. **Rejected.**
3. **RSA-OAEP for key encapsulation:**
   - RSA-2048 is legacy; RSA-4096 incurs substantial payload bloat and Web Crypto API context limitations. **Rejected.**
4. **ECDH P-384 with HKDF-SHA256 and AES-256-GCM wrapping (Selected Option):**
   - Each user generates an asymmetric ECDH key pair on the NIST P-384 curve natively supported in Web Crypto API.
   - The user's private key remains encrypted inside their personal vault.
   - The public key is published to D1 and queryable by authenticated users.
   - The sender derives an ECDH shared secret using their private key and the recipient's public key. HKDF-SHA256 derives an AES-256-GCM `wrapping_key` to encapsulate the item's unique symmetric `item_key`.
   - Cloudflare D1 stores only the encrypted item ciphertext and the wrapped item key.

### Decision
Adopt **ECDH P-384 with HKDF-SHA256 key derivation and AES-256-GCM key encapsulation** (standard native Web Crypto ECIES scheme).
- The architecture is 100% Zero-Knowledge regarding item contents: D1 only observes relational metadata and ciphertext blobs.
- Establishes a mandatory architectural dependency on Milestone v2.0 to implement the per-item symmetric key model (`encrypted_key`).

---

## ADR-015: Adoption of Argon2id KDF (WASM) and Proactive Alerts (Web Push / BYOK Email)

### Status
**Accepted**

### Context and Problem Statement
PBKDF2-HMAC-SHA256 (even at 600,000 iterations) is vulnerable to mass GPU/ASIC parallelization attacks due to its lack of memory-hardness. Modern cryptographic guidelines (OWASP 2024, NIST) strongly recommend **Argon2id** as the premier Key Derivation Function. However, web browsers have not yet implemented Argon2id inside the native Web Crypto API standard.

Furthermore, critical security events (logins from unrecognized countries or devices, passkey enrollments, remote session revocations) required instantaneous alerting. Commercial notification systems introduce recurring subscription fees or centralize personal user data, violating Revolt Pass's zero operational cost principle ($0/mo) and Zero-Knowledge security posture.

### Evaluated Alternatives
1. **Increase PBKDF2 iterations to 1,000,000+:**
   - Substantially penalizes single-core browser performance without resolving the fundamental architectural weakness against high-memory ASIC/GPU clusters. **Rejected.**
2. **Scrypt:**
   - Provides memory hardness but exhibits lower theoretical resilience to cache-timing side-channel attacks than Argon2id, accompanied by higher library bundle overhead. **Rejected.**
3. **Argon2id compiled to WebAssembly (`hash-wasm`) in dedicated Web Worker (Selected Option):**
   - Implements OWASP 2024 specifications: 64 MB RAM, 3 iterations, and 1 lane.
   - Offloads cryptographic computation to a background Web Worker, maintaining a responsive UI and 60fps DOM rendering.
   - Includes seamless silent auto-upgrade: legacy PBKDF2 accounts are re-derived and upgraded atomically to Argon2id upon login or unlock via `POST /api/auth/upgrade-kdf`, including transparent re-wrapping of biometric FIDO2/WebAuthn credentials without user friction.
4. **Native Direct Web Push (RFC 8291 / RFC 8292) + BYOK Email (Selected Option):**
   - Direct Web Push between the client and OS push servers (Google FCM, Apple Push Services, Mozilla) powered by pure Web Crypto VAPID and RFC 8291 AES-128-GCM encryption in Cloudflare Workers, bypassing third-party middleware (OneSignal, Pusher).
   - **BYOK (Bring Your Own Key) Email Notifications**: Users can optionally supply their personal free-tier Resend API key (3,000 free emails/month) or leverage Cloudflare Email Workers (`send_email`), sustaining permanent $0 infrastructure operating costs and protecting user privacy.

### Decision
1. Adopt **Argon2id (64 MB, 3 iterations, 1 lane) via WebAssembly (`hash-wasm`) in Web Worker** as the default KDF for all new vault registrations.
2. Implement **silent background KDF auto-upgrade** migrating PBKDF2 vaults to Argon2id on unlock with biometric passkey re-wrapping.
3. Deploy **native Cloudflare Worker Web Push RFC 8291/8292** and **BYOK Email** proactive security alerts at $0 operational cost.

---

## ADR-016: Polymorphic Secrets Suite & Per-Item Envelope Key Wrapping (`item_key`)

### Status
**Accepted**

### Context and Problem Statement
Revolt Pass originated primarily as a 2FA/TOTP authenticator. To deliver Milestone v2.0 (Secrets Suite), the architecture required expansion into a full credential manager capable of hosting 6 canonical secret types: logins with password generator and history, TOTP factors, payment cards, secure notes, server/SSH keys, and personal identities.

In the v1.x architecture, the entire vault was encrypted into a single monolithic block with the user's master key. While secure for standalone personal vaults, this imposed severe architectural limitations:
1. Impossibility of sharing an individual secret without disclosing the entire master key or restructuring the database (blocking Milestone v2.5 / ADR-014).
2. Lack of granular cryptographic isolation between secrets with differing sensitivity levels.
3. Risk of accidental overwrite or complex merge collisions when handling polymorphic data types.

### Evaluated Alternatives
1. **Separate tables in Cloudflare D1 for each secret type:**
   - Leaks metadata regarding the distribution and volume of secrets held by a user, directly compromising Zero-Knowledge guarantees.
   - Substantially multiplies D1 read and write operations, endangering the Cloudflare free tier ceiling. **Rejected.**
2. **Monolithic encryption retained with generic JSON variant fields without item keys:**
   - Fails to establish the architectural prerequisite for individual asymmetric secret sharing in Milestone v2.5 (ADR-014). **Rejected.**
3. **Client-Side Polymorphic Schema with Symmetric Envelope Encryption (`item_key`) (Selected Option):**
   - Each `VaultItem` record generates a unique, independent 256-bit symmetric key (`crypto.getRandomValues(32)`).
   - This item key is wrapped under the `MasterKey` using AES-256-GCM and stored in the attribute `encrypted_key: "${ivBase64}:${ciphertextBase64}"`.
   - Existing legacy v1.x accounts are normalized automatically to `type = 'totp'` upon load (`ensureVaultItemKeys`) without requiring user re-entry or disruptive database migrations.
   - Native support for 6 canonical types (`totp`, `login`, `card`, `note`, `server_key`, `identity`), immutable password history (`password_history`), and 30-day soft deletion (`deleted_at`).

### Decision
1. Implement the **6-Type Polymorphic Suite** in `src/types/vault.ts` with specialized UI components (`PolymorphicItemCard`, `EditAccountModal`).
2. Adopt **Envelope Encryption** per item using 256-bit symmetric keys (`item_key`) wrapped under the vault master key, establishing the foundational primitives for ECDH P-384 asymmetric key sharing in v2.5.
3. Integrate a **30-Day Trash Bin with Cryptographic Auto-Purge** in `encryptVault` to guarantee permanent data shredding leaving zero residual ciphertext traces.

---

## ADR-017: Cloudflare D1 Rolling Historical Snapshots with OCC Rollback and Physical Emergency Kit

### Status
**Accepted**

### Context and Problem Statement
In Zero-Knowledge systems, disaster recovery presents a fundamental dilemma: the server cannot inspect, repair, or regenerate corrupted or accidentally deleted data because it does not possess decryption keys. If a user deletes critical credentials in error, encounters an unresolvable cross-device sync collision, or forgets their Master Password without an active biometric passkey, the risk of permanent data loss is absolute.

Furthermore, any recovery mechanism had to strictly adhere to two foundational requirements:
1. Strict **$0 USD/month** operational budget constraint (within Cloudflare D1 Free Tier).
2. Absolute ban on transmitting master passwords or unencrypted payloads to cloud document conversion or print services.

### Evaluated Alternatives
1. **External storage of snapshots in S3 / Cloudflare R2:**
   - Introduces additional bindings, configuration overhead, and eventual billing risk outside the free tier. **Rejected.**
2. **Periodic downloadable plaintext JSON backups:**
   - Severely hazardous: unencrypted JSON files in local download directories expose all credentials to local disk malware. **Rejected.**
3. **D1 Rolling Snapshots (Max 5 versions) with OCC Rollback + Offline Physical Emergency Kit (Selected Option):**
   - **D1 Snapshots:** Every `PUT /api/vault` call atomically archives the preceding state in `vault_snapshots` and automatically prunes entries exceeding 5 versions per user. Atomic rollback (`POST /api/vault/restore/:vault_version`) assigns `version = current.version + 1`, maintaining optimistic concurrency control monotonicity.
   - **Printable Physical Emergency Kit:** Offline client-side in-memory generator assembling an HTML document optimized for `window.print()` (updated in `v2.6.1` with zero inline `<script>` tags for strict CSP compliance and ES/EN bilingual support), containing a vector SVG QR code (updated in `v2.5.1` to encode exclusively `instanceUrl`, keeping vault ciphertext off printed paper) and step-by-step instructions, reserving a physical box for handwritten Master Password storage (*air-gapped storage*).

### Decision
1. Create the `vault_snapshots` table in Cloudflare D1 and implement `GET /api/vault/snapshots` and `POST /api/vault/restore/:vault_version` with monotonic OCC versioning (`version = current.version + 1`).
2. Enforce a strict rolling window of **5 versions per user** to comfortably operate within Cloudflare D1 Free Tier limits.
3. Provide a **100% Offline Client-Side Emergency Kit** with vector SVG QR rendering and handwritten air-gapped Master Password storage.

---

## ADR-018: Browser Extension Manifest V3 with Cross-Origin Isolation (eTLD+1), 2-Minute Ephemeral Auto-Lock, and Non-Silent Service Worker Termination Recovery

### Status
**Accepted**

### Context and Problem Statement
Under Manifest V3 (MV3), browsers forcibly terminate idle background Service Workers after ~5 minutes, wiping all volatile RAM state. Additionally, browser credential managers face severe risks of credential exfiltration via cross-origin iframes, homograph phishing domains, or deceptive subdomain prefixes (`github.com.attacker.org`).

### Decision
1. **Strict Registrable Domain (`eTLD+1`), Multi-Tenant PaaS & Cross-Origin Isolation:** `src/lib/extension/domainMatcher.ts` enforces HTTPS/localhost origins, extracts `eTLD+1` across multi-part ccSLDs (`.gob.ar`, `.co.uk`, etc.) while isolating multi-tenant PaaS suffixes (`workers.dev`, `pages.dev`, `github.io`, `vercel.app`, `netlify.app` as of `v2.6.1`), and rejects any request where the sender frame origin diverges from the top-level tab origin (`all_frames: false`) while recognizing legitimate popup senders via `isExtensionUiSender(sender)`.
2. **Deterministic 2-Minute Auto-Lock (`chrome.alarms`) & PIN Lockout:** `Mv3SessionManager` schedules `revolt_pass_mv3_autolock` with `delayInMinutes: 2`, purging `MasterKey` from RAM prior to browser SW suspension, and enforces PIN lockout after 5 failed attempts (`PIN_LOCKED_OUT`, `v2.6.1`). As of `v2.6.1`, `src/lib/crypto/kdfCore.ts` runs Worker-free Argon2id (3 iterations) inside MV3.
3. **Non-Silent SW Termination Recovery:** Upon unlocking in RAM, a non-sensitive boolean marker is set in `chrome.storage.session`. If the browser terminates the Service Worker while unlocked, the next access detects `masterKey === null` paired with the active session marker and explicitly returns `LOCKED_REAUTH_REQUIRED` (`SW_TERMINATED_REAUTH_REQUIRED`), prompting clean reauthentication rather than failing silently.
4. **Standalone Popup Unlock & Post-Submit 2FA Continuation:** The extension popup provides an independent unlock workflow decoupled from open PWA tabs, and automatically injects or copies the 6-digit TOTP code upon login form submission (`autofillEngine.ts`).

---

## ADR-019: Duress Password & Plausible Deniability Decoy Vault with Constant-Size (16 KiB) Chaff Indistinguishability

### Status
**Accepted**

### Context and Problem Statement
Under physical coercion or forced device inspection, refusing to unlock a vault can endanger the user's personal safety. However, naive hidden-vault designs that only allocate a secondary storage record when enabled immediately betray the existence of a hidden vault under forensic inspection.

### Decision
1. **Constant-Size Padded Envelope (16 KiB + 16B GCM Tag = 16,400 bytes):** Both active decoy vaults (`createDuressVaultEnvelope`) and unconfigured slots (`generateChaffDuressEnvelope`) pad plaintext to exactly `16,384 bytes` with CSPRNG noise prior to AES-256-GCM encryption.
2. **Default Cryptographic Chaff (IND-CCA2):** Every installation initializes a 16,400-byte chaff envelope encrypted with a discarded ephemeral key. Because AES-256-GCM output is computationally indistinguishable from uniform random noise (~7.98 bits/byte Shannon entropy) and shares identical IV (12B), Salt (16B), and Ciphertext (16,400B) dimensions, it is mathematically impossible to determine whether a Duress Password has been configured.
3. **Decoy Session Isolation & Silent Coercion Alert:** Unlocking with the Duress Password loads realistic decoy accounts into volatile memory, prevents destructive overwrites of the primary vault in IndexedDB/D1 (`isDuressSessionRef`), and silently dispatches a background coercion alert (`triggerSilentDuressAuditAlert` with `keepalive: true`) without altering any UI indicator.

---

## ADR-020: Zero-Knowledge Authentication Verifier (HKDF-SHA256) and Mandatory `X-Session-Token` Validation

### Status
**Accepted**

### Context and Problem Statement
In prior releases (`v1.0`–`v2.5.0`), protected endpoints skipped session verification if callers omitted `X-Session-Token` (trusting `X-User-Id` alone), and `POST /api/auth/session` issued or reused active tokens knowing only `user_id` (or matching `User-Agent`), enabling unauthorized ciphertext pulls or metadata access if a user ID leaked.

### Decision
1. **HKDF-SHA256 Authentication Key Derivation:** On the client, `deriveAuthKey` (`src/lib/crypto/kdf.ts`) derives an isolated 256-bit Base64 authentication secret from the vault `MasterKey` (`salt = "revolt-pass-zk-auth-v1"`, `info = "revolt-pass-auth-verifier"`). Neither the Master Password nor the vault AES encryption key ever crosses the wire.
2. **Hashed Verifier in D1 (`auth_verifier_hash`):** Cloudflare D1 persists only the **SHA-256** digest of `auth_key` in `users.auth_verifier_hash` and checks incoming requests in constant time inside `POST /api/auth/session`, blocking unauthenticated `User-Agent` session hijacking.
3. **Mandatory `X-Session-Token` Enforcement:** `checkSessionValidity()` rejects any protected API call missing `X-Session-Token` with HTTP `401 MISSING_SESSION_TOKEN`.
4. **Safe Legacy Account Auto-Enrollment:** Accounts created before `v2.5.1` (`auth_verifier_hash IS NULL`) receive a short-lived 5-minute bootstrap token without displacing active sessions; the client decrypts the vault first and only then transmits `enroll_verifier: true`, preventing accidental lockouts from password typos.

---

## ADR-021: CLI Tool (`rpctl`), Ephemeral OS Keychain Custody, In-Memory Environment Injection, and Zero-Knowledge SSH Agent

### Status
**Accepted**

### Context and Problem Statement
Developers, DevOps engineers, and system administrators need to consume passwords, TOTP tokens, `api_token` secrets, and SSH private keys directly from terminals and automation pipelines without creating plaintext `.env` files or leaving unencrypted private keys in `~/.ssh/`. Simultaneously, Revolt Pass mandates **zero vulnerabilities in `pnpm audit`** (avoiding unnecessary third-party dependencies), strict cryptographic parity with the web client (`ADR-014`, `ADR-016`, `ADR-020`), and zero duplication of the Cloudflare Workers/D1 backend.

### Evaluated Alternatives
1. **Standalone rewrite from scratch in Rust or Go:**
   - Requires reimplementing and maintaining parallel Argon2id/PBKDF2 derivation, `item_key` wrapping, ECDH P-384 sharing, 3-way vault reconciliation, and `ADR-020` auth verification, increasing cryptographic drift risk and delaying delivery ahead of the desktop app (`v2.7.0`). **Rejected for `v2.6.0`.**
2. **Node.js CLI relying on external npm packages (e.g., `commander`, `keytar`, `ssh2`):**
   - Introduces fragile native addons (`node-gyp`) across operating systems and expands supply-chain vulnerability surface. **Rejected.**
3. **Pure TypeScript/WebCrypto Core (`src/lib/cli/`) + Native Node.js 20+ Adapters (`cli/`) with Zero External Runtime Dependencies (Selected Option):**
   - Directly reuses `src/lib/crypto/*` (`ADR-014`, `ADR-016`, `ADR-020`) and the shared reconciliation module `src/lib/sync/reconcileItems.ts`.
   - Relies exclusively on Node.js 20+ built-in modules (`node:net`, `node:crypto`, `node:child_process`, `node:fs`, `node:os`, `node:path`, `node:readline`, `node:module`), adding **0 runtime dependencies** and bundling cleanly into `dist-cli/rpctl.mjs` (`49.20 kB` gzipped).

### Decision
1. **Pure Core + Native Adapter Separation (`src/lib/cli/` and `cli/`):**
   - Pure modules (`args.ts`, `resolver.ts`, `remoteClient.ts`, `sshWire.ts`) remain OS-agnostic and unit-tested under dedicated Vitest coverage thresholds (`lines: 80, functions: 80, branches: 70`).
   - Local cache `~/.revolt-pass/cli-vault.json` is written atomically with `0o700`/`0o600` permissions and stores only AES-256-GCM ciphertexts; `MasterKey`, `auth_key`, `session_token`, and plaintext never touch disk.
2. **Ephemeral OS Keychain Custody Over `stdin` (`cli/keychain.ts`):**
   - Unlocked sessions are stored with strict TTL enforcement (`--ttl`, default 30 min) in **Windows Credential Manager** (`Advapi32.dll` `CredWriteW`/`CredReadW`/`CredDeleteW` via PowerShell), **macOS Keychain** (`/usr/bin/security -i`), and **Linux Secret Service** (`secret-tool`), transferring secrets solely over `stdin` (zero `argv` leakage), auto-purging expired entries, zeroizing buffers (`fill(0)`), and providing headless CI fallback (`REVOLT_PASS_MASTER_PASSWORD`).
3. **Diskless In-Memory Secret Injection (`rpctl run`, `cli/processRunner.ts`):**
   - Resolves `rp://<item>/<field>` references and `.env` templates strictly inside child process memory (`shell: false`), scrubs `REVOLT_PASS_*` variables, supports live `[REDACTED:rpctl]` masking on `stdout`/`stderr` (`--mask`), and clears secret references in `finally`.
4. **Zero-Knowledge SSH Agent (`rpctl ssh-agent`, `sshWire.ts`, `sshKeyCrypto.ts`, `sshAgentServer.ts`):**
   - Implements the OpenSSH Agent wire protocol (`draft-miller-ssh-agent`) over a `0o600` Unix socket (Linux/macOS) or user-scoped Named Pipe `\\.\pipe\revolt-pass-ssh-agent-<user>` (Windows) with a `256 KiB` anti-DoS frame limit (`MAX_SSH_AGENT_FRAME_BYTES`).
   - Serves `server_key` items in native OpenSSH (`BEGIN OPENSSH PRIVATE KEY`, with pure-TS `bcrypt_pbkdf` + AES-CTR/CBC/GCM passphrase decryption as of `v2.6.1`) and PKCS#8/PEM formats for `ssh-ed25519`, `ecdsa-sha2-nistp256`/`384`/`521`, and `ssh-rsa` (`rsa-sha2-256`/`512`), featuring sequential IPC frame queuing, `SSH_AGENTC_LOCK`/`UNLOCK` preserving `--ttl` (`scrypt` + `timingSafeEqual`), interactive `--confirm`, configurable auto-lock (`--ttl`, default 15 min), and RAM key buffer zeroization.

### Consequences
* **Positive:**
  * Exact cryptographic parity across PWA, MV3 Extension, and CLI without duplicating backend or crypto code.
  * Zero added runtime dependencies (`pnpm audit` stays at `0` vulnerabilities) and zero plaintext secret files on disk.
* **Negative / Trade-offs:**
  * Requires Node.js `>= 20.0.0` on operator workstations (already standard across the Revolt Pass toolchain; native compiled Rust binaries remain targeted for the `v2.7.0` Tauri desktop app).
