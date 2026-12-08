# Registro de Cambios (Changelog)

Todos los cambios notables realizados en **Revolt Pass** se documentarán en este archivo.

El formato se basa en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/),
y este proyecto se rige por [Control Semántico de Versiones (SemVer)](https://semver.org/lang/es/).

---

## [2.6.1] - 2026-12-08

### Seguridad y Endurecimiento del Backend
- **CSP Estricta y Open Graph Dinámico (`src/worker/index.ts`):** Agregado `'wasm-unsafe-eval'` en `script-src` y `worker-src 'self'` para garantizar la ejecución de Argon2id WASM en navegadores estrictos; reescritura dinámica de `og:url`, `og:image` y `twitter:image` usando `env.APP_DOMAIN || url.origin`.
- **Cabeceras CORS y Rotación de Token Libre de Carreras (`src/worker/api.ts`, `src/lib/sync/syncEngine.ts`):** Expuesta cabecera `Access-Control-Expose-Headers: X-New-Session-Token, ETag`; rotación de token diferida *después* de validar `400`/`404`/`409` en `PUT /api/vault` y `POST /api/vault/restore/:v` (eliminando condición de carrera `409 Conflict`); verificación de descifrado `decryptVault` antes de sobrescribir la bóveda local en IndexedDB.
- **Aislamiento de Sesiones y Passkeys:** `POST /api/auth/session` filtra por `AND device_name = ?` para que la PWA en Chrome y la Extensión MV3 ya no pisen sus sesiones mutuamente; `GET /api/sessions` filtra `AND expires_at > unixepoch()`; `POST /api/passkeys` rechaza con `403 PASSKEY_REVOKED` la resurrección de passkeys revocadas; `verifyPlatformPasskey` exige `userVerification: 'required'`.
- **Protección SSRF y XSS:** Validación HTTPS estricta anti-SSRF en `POST /api/notifications/push-subscribe` (con verificación de propiedad por usuario) y proxy server-side de `webhook_url` en `POST /api/security/duress-alert`; escape HTML completo en `src/worker/email.ts` y soporte `clear_resend_api_key: true`.
- **Integridad de Upgrade KDF, RFC 6238 `SHA512` y Reconciliación:** Incorporado `rewrapVaultItemKeys`, re-cifrado atómico de carpetas (`folders`) y purga de `vault_snapshots` previos en `POST /api/auth/upgrade-kdf`; soporte RFC 6238 `SHA512` de extremo a extremo; `reconcileItems.ts` respeta desanclado y limpieza de notas/carpetas en ediciones más recientes del mismo ID; `PUT /api/shared-items/:id` permite al propietario alternar permisos `read` ↔ `write`.
- **Portabilidad, Respaldos Cross-Salt y Kit de Emergencia CSP-Safe:** Restauración cross-salt de respaldos cifrados mediante contraseña del respaldo (`BACKUP_PASSWORD_REQUIRED`), preservación de carpetas/campos personalizados/URLs/tarjetas/identidades/claves en exportadores e importadores, y Kit de Emergencia libre de `<script>` inline (compatible con CSP estricta) con paridad bilingüe ES/EN.
- **Overrides de Cadena de Suministro (`package.json`):** Agregados overrides `ws >= 8.23.0` y `terser >= 5.51.3`, manteniendo **0 vulnerabilidades conocidas** en `pnpm audit --audit-level=moderate`.

### Extensión de Navegador MV3 (`extension/` y `src/lib/extension/`)
- **Aislamiento del Popup y Corrección de Cuelgue Argon2id:** Corregido bug crítico `CROSS_ORIGIN_MISMATCH` en el popup mediante `isExtensionUiSender(sender)`, corregido cuelgue de Argon2id en MV3 (iteraciones `3` frente a `600000`), alineado `device_name`, y separado núcleo KDF sin Worker (`src/lib/crypto/kdfCore.ts`) eliminando `kdf.worker.js` muerto.
- **Aislamiento PaaS Multi-Tenant, Bloqueo PIN y Autofill en 2 Pasos:** Aislamiento de sufijos públicos PaaS (`workers.dev`, `pages.dev`, `github.io`, `vercel.app`, `netlify.app`), bloqueo PIN tras 5 intentos fallidos (`PIN_LOCKED_OUT`) y soporte para formularios login en 2 pasos + SPA 2FA con `MutationObserver`.
- **Rediseño Integral del Popup y Empaquetado:** Interfaz monocromática (`#08090a`/`#0f1013`) con conmutador ES/EN, búsqueda global en bóveda, refresco en 1 clic, botones copiar usuario/contraseña/TOTP + autofill, cuenta regresiva auto-lock y cajón PIN; íconos PNG exactos `16/32/48/128` vía `sharp`, `homepage_url` y `gecko.id: "extension@revoltgroup.com.ar"` en `extension/manifest.json`.

### CLI (`rpctl`) y Agente OpenSSH (`cli/` y `src/lib/cli/`)
- **Windows Credential Manager, TTY Oculto y `bcrypt_pbkdf` en TypeScript Puro:** Corregido Windows Credential Manager (`-EncodedCommand` UTF-16LE + lectura segura por `stdin`), prompt oculto de contraseña en raw TTY e implementación pura TS de `bcrypt_pbkdf` + AES-CTR/CBC/GCM para claves `OPENSSH PRIVATE KEY` cifradas con passphrase.
- **Endurecimiento del Agente y Nuevas Capacidades CLI:** Preservación de TTL `--ttl` durante `SSH_AGENTC_LOCK`, cola secuencial de tramas IPC, nuevo comando generador `rpctl gen`, alias `--url`, verificación `--fingerprint` en `rpctl share`, resolución `.cmd`/`.bat` en Windows y buffer deslizante para redacción `--mask`.

### Experiencia de Usuario (PWA), Modales, Accesibilidad e Higiene CI
- **Ciclo de Sesión, Aislamiento Duress y Ediciones Compartidas (`src/App.tsx`):** Eliminado bucle infinito de `refreshFolders`, purga centralizada `purgeSessionAndLock` (RAM, modales y portapapeles), limpieza ordenada de listeners de red, aislamiento total del modo Coacción (Duress), propagación automática de ediciones del propietario a ítems compartidos activos y flujo conectado de migración multi-cuenta QR (`revolt:open-import-migration`).
- **Remediación de UI, Accesibilidad e i18n:** Remediados los 9 modales más `VaultList`, `TotpCard`, `PolymorphicItemCard`, `CommandPalette` y `BrandIcon`: controles de notificaciones/disparadores visibles al desactivar email, timestamps Unix corregidos en Snapshots (sin fechas 1970), confirmaciones inline en 2 pasos (cero `window.confirm`), campos completos en los 6 tipos polimórficos (`api_token`, `custom_fields`, `zip_code`, `passport_number`, `license_number`, `birthdate`, `SHA512`), diseño responsive 375px sin solapamientos, zoom móvil accesible (WCAG 1.4.4) y paridad bilingüe ES/EN completa.
- **Limpieza, Pruebas y Seguridad de Releases:** Eliminados archivos huérfanos (`public/icons.svg`, `src/assets/hero.png`, `functions/api/[[route]].ts`), removidos UTF-8 BOMs, corregidos enlaces en plantillas de Issues, agregado `github-actions` en Dependabot, ampliado CI (`typecheck`, `test:coverage`, `release:dry-run`), separación de entornos Vitest 5 (`node`/`dom`) con `tsconfig.test.json` (cero ruido `ECONNREFUSED`), y guarda en `scripts/sync-github-releases.mjs` para nunca sobrescribir artefactos de releases anteriores.
- **Verificación Integral:** Versión actualizada a **`2.6.1`** en `package.json`, `src/constants/version.ts` y `extension/manifest.json`; verificadas `0` vulnerabilidades (`pnpm audit --audit-level=moderate`), `0` errores/advertencias (`oxlint` 132 archivos, `tsc -b --noEmit` incl. `tsconfig.test.json`), **233/233 pruebas aprobadas en 31 archivos de prueba** (cobertura V8: `67.03%` Stmts / `56.50%` Branch / `75.47%` Funcs / `68.81%` Lines), builds limpios PWA (`36` entradas precache), extensión MV3 (`background.js` `61.58 kB`, `popup.js` `19.67 kB`, `contentScript.js` `3.93 kB`) y CLI (`dist-cli/rpctl.mjs`, `200.30 kB`).

---

## [2.6.0] - 2026-12-01

### Añadido
- **Herramienta CLI de Línea de Comandos (`rpctl`) & Agente SSH Zero-Knowledge (`ADR-021`):**
  - **Cero Dependencias Externas de Runtime:** Construida íntegramente reutilizando el núcleo criptográfico TypeScript/WebCrypto existente (`src/lib/crypto/*`, `ADR-014`, `ADR-016`, `ADR-020`) y módulos nativos de Node.js 20+ (`node:net`, `node:crypto`, `node:child_process`, `node:fs`, `node:os`, `node:path`, `node:readline`, `node:module`), manteniendo `pnpm audit` en **0 vulnerabilidades**.
  - **Núcleo Puro CLI (`src/lib/cli/`):**
    - `args.ts`: parser estricto de subcomandos, flags y ayuda (`--help` / `--version`).
    - `resolver.ts`: resolución/desambiguación de ítems (`resolveVaultItem`), extractor polimórfico (`extractItemField` con TOTP RFC 6238, `password`, `username`, `api_token`, `private_key`, `public_key`, `passphrase`, `notes`, `card_number`, `cvv`, `pin`, `custom:<campo>`), analizador de URIs `rp://<item>/<campo>` y plantillas `.env` (`parseEnvTemplateFile`), resolución en memoria purgando variables `REVOLT_PASS_*` (`resolveEnvironmentSecrets`) y redacción en tiempo real `[REDACTED:rpctl]` (`redactSecrets`).
    - `remoteClient.ts`: cliente HTTP Zero-Knowledge 100% compatible con la API Worker existente (`ADR-020` `deriveAuthKey` + `X-Session-Token` deslizante + `X-New-Session-Token`, `GET /api/time`, `GET/PUT /api/vault` con ETag 304 y reconciliación 3-way compartida vía `src/lib/sync/reconcileItems.ts`, `GET /api/folders` E2EE y compartición ECDH P-384 `ADR-014`).
    - `sshWire.ts`: códec binario puro del protocolo OpenSSH Agent (`draft-miller-ssh-agent`), soporte `mpint`, decodificador incremental con límite anti-DoS (`MAX_SSH_AGENT_FRAME_BYTES = 256 KiB`) y huellas `SHA256:<base64>`.
  - **Adaptadores Nativos Node.js (`cli/`):**
    - `localStore.ts`: caché local estrictamente cifrada en `~/.revolt-pass/cli-vault.json` (`0o700` / `0o600`, escritura atómica; jamás persiste `MasterKey`, `auth_key`, `session_token` ni texto plano).
    - `keychain.ts`: custodia efímera de sesión con TTL estricto (`--ttl`, default 30 min) vía `stdin` (cero fugas en `argv`) en **Windows Credential Manager** (`Advapi32.dll` `CredWriteW`/`CredReadW`/`CredDeleteW`), **macOS Keychain** (`/usr/bin/security -i`) y **Linux Secret Service** (`secret-tool`), con fallback headless CI (`REVOLT_PASS_MASTER_PASSWORD`), auto-purga de sesiones expiradas y zeroización (`fill(0)`).
    - `clipboard.ts`: copiado multiplataforma con limpiador desacoplado (`45s` por defecto) que borra el portapapeles únicamente si el hash SHA-256 actual coincide.
    - `processRunner.ts`: ejecutor `rpctl run -- <comando>` (`shell: false`) inyectando secretos `rp://` solo en memoria del proceso hijo (cero `.env` en disco), eliminando `REVOLT_PASS_*`, con `--mask` para redactar fugas en `stdout`/`stderr` y limpieza en `finally`.
    - `sshKeyCrypto.ts` & `sshAgentServer.ts`: **Agente SSH Zero-Knowledge** (`rpctl ssh-agent start|status|list-keys`) sobre Unix socket `0o600` (Linux/macOS) o Named Pipe de usuario `\\.\pipe\revolt-pass-ssh-agent-<usuario>` (Windows). Soporta claves `server_key` en formato nativo OpenSSH (`BEGIN OPENSSH PRIVATE KEY`) y PKCS#8/PEM (incluso con `passphrase`) para `ssh-ed25519`, `ecdsa-sha2-nistp256`/`384`/`521` y `ssh-rsa` (`rsa-sha2-256`, `rsa-sha2-512`), `SSH_AGENTC_LOCK`/`UNLOCK` (`scrypt` + `timingSafeEqual`), confirmación interactiva `--confirm`, auto-lock configurable (`--ttl`, default 15 min) y zeroización de buffers en RAM.
    - `app.ts` & `rpctl.ts`: suite completa de comandos (`unlock`, `lock [--revoke]`, `status`, `sync`, `list`, `get`, `share`, `run`, `ssh-agent`).
- **Pipeline Automatizado de GitHub Releases en Inglés (`.github/workflows/release.yml`, `scripts/sync-github-releases.mjs`, `src/lib/utils/releaseNotes.ts`):**
  - Parser puro Keep-a-Changelog (`parseChangelogEntries`, `compareSemverAsc`, `resolveReleaseTitle`, `formatGitHubReleaseBody`) y script Node 20+ sin dependencias externas (`pnpm release:dry-run`) que sincroniza de forma idempotente todas las versiones etiquetadas con firma GPG (`git tag -s vX.Y.Z`, 15 releases `v1.0.0`–`v2.6.0`) hacia GitHub Releases en inglés con enlace `Full Changelog` y referencia a `CHANGELOG.es.md`.
  - Adjunta automáticamente artefactos compilados verificables al release objetivo (`revolt-pass-extension-mv3-v2.6.0.zip`, `rpctl-v2.6.0.mjs` y `SHA256SUMS.txt`), marcando únicamente la versión SemVer más alta como `Latest`.

### Modificado
- **Empaquetado, Worker, CI y Cobertura:**
  - Versión actualizada a **`2.6.0`** en `package.json` (con `"bin": { "rpctl": "./dist-cli/rpctl.mjs" }`, `"build:cli": "node scripts/build-cli.mjs"` y `"release:dry-run"`), `src/constants/version.ts` y `extension/manifest.json` (sin cambios en el esquema de Cloudflare D1).
  - Incorporado `tsconfig.cli.json` en `tsconfig.json`; `scripts/build-cli.mjs` genera `dist-cli/rpctl.mjs` (`172.39 kB`, `49.20 kB` gzip, `0` advertencias); `dist-cli/` añadido a `.gitignore`.
  - Extracción del módulo puro compartido `src/lib/sync/reconcileItems.ts` (PWA + CLI) y desacoplamiento de `src/lib/crypto/folders.ts` respecto a tipos Cloudflare Workers.
  - Reconocimiento de clientes `RevoltPass-CLI/` en `parseDeviceName` (`src/worker/api.ts`: `"Windows · rpctl CLI"`, `"Linux · rpctl CLI"`, `"macOS · rpctl CLI"`).
  - Pipeline CI (`.github/workflows/ci.yml`) actualizado con `pnpm build:cli && node dist-cli/rpctl.mjs --version` y nuevo umbral V8 en `vite.config.ts` para `src/lib/cli/**` (`lines: 80, functions: 80, branches: 70`).
  - **Verificación integral:** `0` vulnerabilidades (`pnpm audit --audit-level=moderate`), `0` errores/advertencias (`oxlint`, 131 archivos, 123 reglas), `0` errores (`tsc -b --noEmit`), `0` advertencias en `pnpm build` (38 precache entries, `1642.15 KiB`), `pnpm build:extension`, `pnpm build:cli` y `pnpm release:dry-run` (`15` releases parseados), y **227/227 pruebas aprobadas en 31 suites** (`vitest v5.1.2`, incluyendo `src/lib/utils/releaseNotes.test.ts`; cobertura `src/lib/cli/**`: `87.00%` Stmts / `74.50%` Branch / `93.75%` Funcs / `88.74%` Lines).

---

## [2.5.2] - 2026-12-01

### Seguridad y Dependencias
- **Remediación Total de Vulnerabilidades en Dependencias (`48` → `0`):** `pnpm audit` reducido de 48 vulnerabilidades reportadas (1 crítica, 27 altas, 18 moderadas, 2 bajas) a **0 vulnerabilidades conocidas** (`No known vulnerabilities found`).
- **Actualización del Toolchain y Overrides de Seguridad (`package.json`):**
  - Actualización de `devDependencies`: `vite ^8.4.0`, `vitest ^5.1.2`, `@vitest/coverage-v8 ^5.1.2`, `happy-dom ^21.0.4`, `wrangler ^4.169.1`, `sharp ^0.35.6` y `@cloudflare/workers-types ^5.20261129.1`.
  - Incorporación de `pnpm.overrides` de seguridad para dependencias transitivas (`brace-expansion`, `fast-uri`, `serialize-javascript`, `glob`, `minimatch`, `source-map-js`, `undici`, `sharp`).
- **Gate Automático de Auditoría en CI (`.github/workflows/ci.yml`):** Incorporación del paso obligatorio `Security dependency audit` ejecutando `pnpm audit --audit-level=moderate` en cada push y pull request a `main`.

### Higiene de Compilación y Calidad de Código
- **Cero Advertencias en Build Vite/Rolldown (`pnpm build`):** Conversión de `AccountQrModal` en `src/components/TotpCard.tsx` a `React.lazy` + `<Suspense fallback={null}>` condicional (consistente con `EditAccountModal`), eliminando la advertencia `[INEFFECTIVE_DYNAMIC_IMPORT]` y aislando `AccountQrModal` en su propio chunk (`5.70 kB`; PWA `generateSW` limpia con 38 precache entries, `1642.15 KiB`).
- **Cero Advertencias en Build de Extensión MV3 (`scripts/build-extension.mjs`):** Sustitución de la opción deprecada `rollupOptions.output.inlineDynamicImports: true` por `rollupOptions.output.codeSplitting: false` para formatos no-IIFE, logrando un build limpio en `dist-extension/` (`0` advertencias).
- **Versionado y Verificación Integral:** Actualización de versión a `2.5.2` en `package.json`, `src/constants/version.ts` y `extension/manifest.json` (sin cambios de esquema en Cloudflare D1 respecto a `v2.5.1`). Validación verificada: `0` vulnerabilidades en `pnpm audit`, `0` errores/advertencias en `oxlint` (112 archivos, 123 reglas), `0` errores en `tsc -b --noEmit`, y **212/212 pruebas aprobadas en 28 suites** (`vitest v5.1.2`, cobertura V8: `71.63%` Stmts / `59.09%` Branch / `82.86%` Funcs / `73.35%` Lines).

---

## [2.5.1] - 2026-11-30

### Seguridad y Criptografía
- **Verificador de Autenticación Zero-Knowledge (ADR-020):** Derivación de `auth_key` independiente vía `HKDF-SHA256` (`deriveAuthKey` en `src/lib/crypto/kdf.ts`) separada de la clave de cifrado de la bóveda; almacenamiento del hash SHA-256 `auth_verifier_hash` en Cloudflare D1 (`users`).
- **Endurecimiento de Sesiones (`POST /api/auth/session` & `checkSessionValidity`):**
  - Exigencia estricta del header `X-Session-Token` en todos los endpoints autenticados (`401 MISSING_SESSION_TOKEN`).
  - Rate limiting perimetral (`session:${ip}`), verificación en tiempo constante del `auth_verifier_hash`, bloqueo de reutilización de sesión por `User-Agent` sin prueba criptográfica, y flujo seguro de bootstrap temporal (5 min) + auto-enrolamiento para cuentas legadas (`v1.0`–`v2.5.0`).
- **Verificación de Contraseña en Upgrade KDF Manual (`SecurityModal.tsx`):** Validación obligatoria de la Contraseña Maestra actual y actualización atómica de `auth_key` y `wrapped_ecdh_private_key` en `POST /api/auth/upgrade-kdf`.
- **Resiliencia WebAuthn (`src/lib/crypto/webauthn.ts`):** Paridad de usos de `unwrapMasterKey` (`['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']`) permitiendo compartir y gestionar llaves ECDH tras desbloquear con Passkey.

### Añadido y Corregido
- **Sincronización Multidispositivo de Claves ECDH P-384 (`sharingClient.ts` & `api.ts`):** Persistencia cifrada de `wrapped_ecdh_private_key` en D1 mediante `GET/POST /api/users/me/ecdh-key` y recuperación transparente en segundos dispositivos.
- **Extensión MV3 Empaquetada y Lista para Instalar (`scripts/build-extension.mjs`):** Typechecking aislado (`tsconfig.extension.json`), build Vite programático hacia `dist-extension/`, CSP `'wasm-unsafe-eval'`, `host_permissions`, sincronización remota ZK (`syncRemoteVaultSnapshot`) y desbloqueo local rápido con PIN (`wrapActiveMasterKeyWithPin` / `unlockWithPin`).
- **Persistencia Remota D1 y Alertas Reales para Duress Vault (`duressVault.ts` & `api.ts`):**
  - Nuevo endpoint `POST /api/security/duress-alert` con registro `SESSION_VERIFICATION` en `audit_logs` y alerta `DURESS_ALERT` (reemplazando la llamada previa a ruta inexistente).
  - Endpoints `GET/PUT /api/vault/duress` con validación estricta de `16,400 bytes` + KDF `argon2id` por defecto en sobres Duress y Chaff.
- **Carpetas Cifradas End-to-End (`folders.ts`, `VaultList.tsx`, `EditAccountModal.tsx`, `api.ts`):** Endpoints `GET/POST/DELETE /api/folders`, cifrado AES-GCM cliente del nombre de carpeta e interfaz de creación/asignación/filtrado/borrado.
- **Emergency Kit QR, Optimización de Bundle y Calidad de Código:** Emergency Kit QR codificando exclusivamente `instanceUrl`; code-splitting con `React.lazy` para modales pesados (`QrModal`, `PasswordGeneratorModal`, `BackupModal`, `SecurityModal`, `EmergencyKitModal`, `ShareItemModal`), dejando el chunk inicial en `~118 kB` gzip y extrayendo `@zxing` del bundle principal; limpieza completa de 62 advertencias de Oxlint (`0` errores, `0` advertencias), `0` errores en `tsc -b --noEmit` (incluyendo `tsconfig.extension.json`), y suite de pruebas ampliada a **212/212 pruebas aprobadas en 28 archivos de test** (`vitest run --coverage`).

---

## [2.5.0] - 2026-10-21

### Añadido
- **Compartición Segura de Ítems entre Cuentas (ECDH P-384 + ECIES — Hito v2.5 / ADR-014):**
  - Módulo criptográfico `src/lib/crypto/sharing.ts` basado íntegramente en la Web Crypto API nativa: generación de pares `ECDH P-384` (`generateUserECDHKeyPair`), huellas criptográficas `SHA-256` (`computeECDHPublicKeyFingerprint`), derivación `HKDF-SHA256` (`deriveWrappingKey` con contexto `"revolt-pass-shared-item-v1"`) y encapsulamiento `AES-256-GCM` (`encryptSharedItem` / `decryptSharedItem`).
  - Evolución de esquema en Cloudflare D1 (`schema.sql`): columna `ecdh_public_key` en `users` y tabla `shared_items` con restricción única `uq_shared_owner_recipient_item` e índices de rendimiento.
  - 6 endpoints REST autenticados y auditados en `src/worker/api.ts`: `POST /api/users/me/ecdh-key`, `GET /api/users/:username/public-key` (con limitador de tasa perimetral), `POST /api/shared-items`, `GET /api/shared-items`, `GET /api/shared-items/sent`, `PUT /api/shared-items/:id` y `DELETE /api/shared-items/:id` (revocación por el propietario y `?action=reject` para rechazo por el destinatario).
  - Cliente de sincronización `src/lib/sync/sharingClient.ts` con descifrado de ítems compartidos recibidos estrictamente en memoria RAM volátil (sin persistencia en texto plano en IndexedDB).
  - Interfaz de usuario completa: modal `ShareItemModal.tsx` con verificación visual de fingerprint `SHA-256` (mitigación `VEC-NEW-01`) y selector de permisos (`read` / `write`), pestaña `"Compartidos"` en `SecurityModal.tsx` con revocación/rechazo y aviso de rotación de secreto, y distintivos `@username` en `TotpCard.tsx` y `PolymorphicItemCard.tsx`.
- **Extensión para Navegadores Web Manifest V3 (Hito v2.1 / ADR-018):**
  - Aislamiento estricto por dominio registrable (`eTLD+1`) en `src/lib/extension/domainMatcher.ts` con soporte de ccSLDs compuestos (`.gob.ar`, `.co.uk`, etc.), bloqueo de orígenes no seguros (`HTTP`) y rechazo de dominios de phishing homógrafos o subdominios engañosos.
  - Gestor de sesión efímera `Mv3SessionManager` (`src/lib/extension/mv3SessionManager.ts`) con temporizador de auto-lock determinístico a los **2 minutos** (`chrome.alarms`), bloqueo de peticiones desde iframes de origen cruzado (`CROSS_ORIGIN_MISMATCH`) y recuperación explícita no silenciosa (`LOCKED_REAUTH_REQUIRED`) si el navegador suspende el Service Worker con la bóveda desbloqueada.
  - Motor de detección e inyección DOM (`src/lib/extension/autofillEngine.ts`) con continuación 2FA post-submit de 60 segundos y artefactos listos para Chrome/Edge/Brave/Firefox en `extension/` (`manifest.json`, `background.ts`, `contentScript.ts`, `popup.html`, `popup.ts`).
- **Contraseña bajo Coacción & Bóveda Señuelo con Negación Plausible (Hito v2.4 / ADR-019):**
  - Módulo `src/lib/security/duressVault.ts` con sobres cifrados `AES-256-GCM` de tamaño fijo constante (`16,400 bytes` = `16 KiB` de payload rellenado con CSPRNG + tag GCM de `16 bytes`).
  - Inicialización automática de un sobre *Chaff* indistinguible (>7.95 bits/byte de entropía de Shannon) en toda instalación por defecto, haciendo matemáticamente imposible detectar la existencia de una segunda bóveda.
  - Desbloqueo transparente en `src/App.tsx` con aislamiento de sesión señuelo (`isDuressSessionRef`), alerta de auditoría silente (`triggerSilentDuressAuditAlert` con `keepalive: true`) y panel de configuración opcional en `SecurityModal.tsx`.
- **Auditoría Masiva de Brechas en un Clic (`SecurityModal.tsx`):**
  - Botón de auditoría integral en la pestaña de Higiene que verifica todas las contraseñas de la bóveda contra HaveIBeenPwned mediante k-Anonymity con agrupación por prefijo SHA-1 de 5 caracteres.

### Corregido
- **Estabilización Integral del Motor Polimórfico (v2.0.1):**
  - Validación polimórfica completa para los 6 tipos de ítems en `src/lib/security/backup.ts` (`validateItemsSchema`), corrigiendo el rechazo de backups cifrados con tarjetas, notas, claves SSH, identidades o logins sin semilla TOTP.
  - Preservación de cargas polimórficas (`login_data`, `card_data`, `note_data`, `server_key_data`, `identity_data`, `folder_id`, `encrypted_key`) y claves de deduplicación específicas por tipo en `src/lib/importers/reconcile.ts` y `src/lib/sync/syncEngine.ts`.
  - Soporte de `login_data.totp_seed` en todos los exportadores (`otpauthExport.ts`, `aegisExport.ts`, `bitwardenExport.ts`, `protobufEncoder.ts`) y mapeo de `login_data` en los importadores universales (`bitwarden.ts`, `onePassword.ts`, `protonPass.ts`, `lastPass.ts`).
  - Detección de entropía débil y reutilización de contraseñas (`weak_password` / `reused_password`) en `src/lib/security/vaultHygiene.ts`.
  - Acciones contextuales para los 6 tipos de ítems en `CommandPalette.tsx` y resolución dinámica de `window.location.origin` en `EmergencyKitModal.tsx`.
  - Suite de pruebas expandida a **203/203 pruebas aprobadas en 28 archivos de test**.

---

## [2.0.1] - 2026-09-08

### Añadido
- **Infraestructura de Comunidad y Salud Open Source en GitHub:**
  - Flujo de Integración Continua (CI) automatizado (`.github/workflows/ci.yml`) que ejecuta validación de linter, suite completa de pruebas unitarias y compilación de producción en cada push y pull request a `main`.
  - Configuración automatizada de actualización de dependencias con Dependabot semanal (`.github/dependabot.yml`).
  - Plantillas de incidencias estructuradas en YAML (`.github/ISSUE_TEMPLATE/`) para reportes de error y solicitudes de características con consideraciones de seguridad Zero-Knowledge, deshabilitando incidencias en blanco (`config.yml`).
  - Plantilla de contribución para Pull Requests (`.github/PULL_REQUEST_TEMPLATE.md`) con lista de verificación estricta de calidad, pruebas y seguridad criptográfica.
  - Configuración de patrocinio del proyecto (`.github/FUNDING.yml`) para GitHub Sponsors.
  - Código de Conducta Contributor Covenant v2.1 en español (`CODE_OF_CONDUCT.md`) e inglés (`CODE_OF_CONDUCT.en.md`).
- **Expansión Exhaustiva de la Suite de Pruebas (175/175 pruebas aprobadas):**
  - Adición de 32 pruebas unitarias e integración en 7 módulos críticos:
    - Exportadores: Formato Aegis JSON (`aegisExport.test.ts`), URI otpauth en texto plano (`otpauthExport.test.ts`) y Bitwarden CSV (`bitwardenExport.test.ts`).
    - Importadores: Decodificación de cargas de migración de Google Authenticator (`googleAuth.test.ts`), motor de reconciliación y resolución de conflictos (`reconcile.test.ts`) y detector automático de formatos (`detector.test.ts`).
    - Motor de sincronización: pruebas integradas de flujo pull/push y resolución de concurrencia (`syncEngine.test.ts`).
- **Proveedor de Cobertura de Código y Umbrales de Calidad (`vitest.config.ts`):**
  - Integración de `@vitest/coverage-v8` con umbrales estrictos en módulos críticos:
    - Núcleo criptográfico (`src/lib/crypto/**`): 75% líneas / 80% funciones / 65% ramas.
    - Núcleo de seguridad (`src/lib/security/**`): 80% líneas / 80% funciones.
    - Motor de sincronización (`src/lib/sync/**`): 75% líneas / 75% funciones.
  - Nuevos comandos npm: `pnpm test:coverage` y `pnpm test:watch`.
- **Metadatos Open Graph y Vista Previa Social:**
  - Banner Open Graph de alta resolución de 1200x630px (`public/og-image.png`) con emblema de escudo y distintivos de producto generado vía `scripts/generate-og-image.js`.
  - Etiquetas completas Open Graph y Twitter Card en `index.html` con interpolación dinámica de `%VITE_APP_DOMAIN%` y fallback en `vite.config.ts`.
  - Documentación de variable `VITE_APP_DOMAIN` en `.env.example`.

### Modificado
- **Pulido de Herramientas y Paquete:**
  - Especificación de requisitos en `engines` (`node >=20.0.0`, `pnpm >=9.0.0`) en `package.json`.
  - Incorporación de scripts de conveniencia en `package.json`: `lint:fix`, `typecheck` e `icons`.
  - Fortalecimiento de reglas de seguridad en Oxlint (`.oxlintrc.json`) prohibiendo `eval`, `implied-eval` y `new-func`, habilitando reglas TypeScript y variables globales de Node/Worker.
  - Actualización de insignias dinámicas en `README.md` y `README.en.md` para estado de CI, versión de API y tests aprobados.
- **Limpieza de Andamiaje y Correcciones:**
  - Eliminación de recursos de plantilla sin uso (`src/assets/react.svg` y `src/assets/vite.svg`).
  - Corrección de orden incondicional de React Hooks en `src/components/PolymorphicItemCard.tsx`.

---

## [2.0.0] - 2026-09-08

### Añadido
- **Suite Integral de Secretos (Motor Polimórfico de Secretos):**
  - Transformación integral de Revolt Pass: de un autenticador exclusivo de 2FA a un gestor integral de contraseñas, secretos y credenciales Zero-Knowledge.
  - Soporte nativo para 6 tipos canónicos de secretos:
    - `totp`: Tokens temporales con cuenta regresiva en vivo, compensación de desvío temporal RFC 6238 y gestor de códigos de respaldo.
    - `login`: Cuentas de acceso con usuario, contraseña revelable, temporizador de portapapeles (45s), generador CSPRNG, URL web, semilla 2FA integrada e historial de contraseñas anteriores.
    - `card`: Tarjetas de crédito y débito con titular, número enmascarado, detección automática de marca (Visa, Mastercard, Amex, Discover), fecha de vencimiento, visualización de CVV y PIN de cajero.
    - `note`: Notas seguras cifradas de extremo a extremo con formato enriquecido Markdown para información confidencial y frases semilla.
    - `server_key`: Claves SSH y claves de API para infraestructura con servidor, puerto, usuario, clave pública, clave privada protegida, frase de contraseña (passphrase) y token.
    - `identity`: Fichas de identidad personal con nombre, apellido, correo, teléfono, DNI / pasaporte y domicilio completo.
  - Retrocompatibilidad absoluta: las bóvedas existentes de versiones v1.0 a v1.5 se normalizan y migran automáticamente en cliente sin intervención del usuario.
- **Cifrado de Sobre por Elemento (`encrypted_key`):**
  - Cada elemento de la bóveda cuenta con una clave simétrica única e independiente de 256 bits (`item_key`), envuelta bajo la clave maestra del usuario (`${ivBase64}:${ciphertextBase64}`).
  - Establece la base criptográfica para el intercambio granular asimétrico mediante curvas elípticas ECDH en el hito v2.5.
- **Papelera de Reciclaje de 30 Días y Purga Criptográfica Automática:**
  - Eliminación suave que registra la marca de tiempo `deleted_at: timestamp`.
  - Purga criptográfica automática: los elementos con más de 30 días en la papelera se eliminan irreversiblemente de la memoria y del texto cifrado durante `encryptVault`.
  - Pestaña interactiva de papelera en `VaultList` con contadores, indicador de días restantes para purga, restauración en un clic, eliminación permanente individual y vaciado total de papelera.
- **Snapshots de Bóveda en Cloudflare D1 y Rollback Optimista (`src/worker/api.ts`):**
  - Archivado automático e instantáneo del estado anterior de la bóveda en cada `PUT /api/vault`, manteniendo un historial rotativo de los últimos 5 snapshots con depuración en cascada.
  - Endpoints dedicados: `GET /api/vault/snapshots` y `POST /api/vault/restore/:vault_version`.
  - Rollback consistente con OCC: la restauración asigna `current.version + 1`, garantizando el control de concurrencia optimista y activando la sincronización inmediata en todos los dispositivos vinculados.
  - Pestaña "Historial de Bóveda" en `SecurityModal` con etiquetas de versión, cantidad de elementos, fecha y restauración en 1 clic.
- **Kit de Emergencia Físico e Imprimible en Cliente (`src/lib/utils/emergencyKit.ts`):**
  - Generador HTML 100% offline que genera un documento de recuperación ante desastres de alto contraste para imprimir (`window.print()`).
  - Código QR vectorial SVG con URL de la instancia, ID de usuario y nombre de cuenta para vinculación rápida de nuevos dispositivos.
  - Recuadro demarcado para anotación manuscrita de la Contraseña Maestra e instrucciones claras de seguridad. La contraseña nunca se procesa, almacena ni imprime en texto plano.
  - Integración accesible mediante el componente `EmergencyKitModal.tsx` disponible directamente en el Modal de Seguridad.
- **Suite de Interfaz Polimórfica y Generador:**
  - `PolymorphicItemCard.tsx`: Renderizado adaptado para los 6 tipos de secretos con portapapeles seguro (purga a los 45s), revelación de contraseña y modo papelera.
  - `EditAccountModal.tsx`: Modal integral para crear y editar secretos con selector de tipos, generador seguro CSPRNG, auto-detección y guardado automático de historial de contraseñas (`recordPasswordHistory`).
  - `VaultList.tsx`: Filtros por categoría (`all`, `login`, `totp`, `card`, `note`, `server_key`, `identity`, `trash`), insignias con contadores y conmutador de vista cuadrícula/lista.

### Modificado
- Incremento de versión a `v2.0.0` en `package.json` y `src/constants/version.ts`.
- Migración del esquema Cloudflare D1 con las tablas `vault_snapshots` y `folders`.
- Validación completa de la suite de pruebas: **143 pruebas automáticas aprobadas** en 18 archivos de test.

---

## [1.5.0] - 2026-09-08

### Añadido
- **Núcleo Criptográfico de Derivación Argon2id (`src/lib/crypto/kdf.ts` y `kdf.worker.ts`):**
  - Actualización de la Función de Derivación de Clave Maestra (KDF) de PBKDF2 a **Argon2id** (recomendado por OWASP 2024: 64 MB de memoria, 3 iteraciones, 1 hilo de paralelismo) compilado a WebAssembly nativo mediante `hash-wasm`.
  - Inmunidad criptográfica ante ataques de fuerza bruta paralelos acelerados por clústeres de GPUs o ASICs, manteniendo una velocidad de derivación sub-400ms en dispositivos cliente estándar.
  - **Auto-Actualización Silenciosa en Segundo Plano:** Las cuentas legadas creadas con PBKDF2 se re-encriptan y migran de forma automática e imperceptible a Argon2id en su próximo inicio de sesión o desbloqueo, re-cifrando la bóveda y actualizando la columna `kdf_algorithm` en Cloudflare D1 mediante el endpoint atómico `POST /api/auth/upgrade-kdf`.
  - Re-empaquetado automático de passkeys: las credenciales biométricas locales (Windows Hello / Passkeys FIDO2) se re-cifran de forma transparente con la nueva clave maestra Argon2id sin solicitar confirmaciones al usuario.
  - Interfaz de actualización manual disponible en la pestaña de Notificaciones del Modal de Seguridad para usuarios que deseen verificar o adelantar la migración.
  - Retrocompatibilidad total: las cuentas legadas con PBKDF2 se descifran con normalidad y exhiben sus parámetros correspondientes.
- **Alertas Proactivas con Web Push Nativo Zero-Knowledge (`src/worker/push.ts` y `public/push-sw.js`):**
  - Notificaciones push instantáneas en tiempo real entregadas al dispositivo del usuario a través de la Push API nativa del navegador y el Service Worker dedicado (`push-sw.js`).
  - Costo operacional de $0 y cero creación de cuentas: notificaciones enviadas directamente desde el Worker de Cloudflare hacia los servidores push de los navegadores (Google FCM, Apple APNs, Mozilla Push) implementando RFC 8292 (VAPID) y RFC 8291 (cifrado AES-128-GCM) sin librerías pesadas ni intermediarios externos.
  - Claves VAPID generadas y persistidas de forma segura en la base de datos (`app_settings`), sin claves de servidor estáticas o expuestas.
  - Disparadores de alerta ante eventos críticos de higiene: inicio de sesión desde un país no reconocido (`NEW_COUNTRY`), nueva sesión activa (`NEW_SESSION`), revocación remota de sesión (`SESSION_REVOKED`) y registro de nueva passkey (`PASSKEY_ADDED`).
  - Arquitectura 100% Zero-Knowledge: las alertas contienen exclusivamente metadatos sanitizados de higiene (descripción del evento, nombre del dispositivo, país, timestamp), sin exponer jamás el contenido de la bóveda ni secretos.
- **Alertas por Correo Electrónico BYOK (Bring Your Own Key) (`src/worker/email.ts`):**
  - Configuración de alertas por correo manteniendo un estricto **costo de $0 USD** para el propietario de la instancia autohospedada:
    - **Resend (Recomendado):** El usuario ingresa su propia clave API gratuita de Resend (3,000 correos/mes sin costo).
    - **Cloudflare Email (`send_email`):** Conexión directa mediante Worker con advertencia explícita en la interfaz indicando que Cloudflare exige el plan Workers Paid ($5/mes) en la cuenta del usuario.
  - Plantillas de correo HTML responsive con estética oscura corporativa de Revolt Pass.
  - Selectores individuales de eventos: control granular para activar o silenciar alertas por nuevo país, nueva sesión, revocación de sesión o adición de passkeys.
  - Botones interactivos de prueba inmediata para Web Push y Correo dentro del Modal de Seguridad.
- **Pestaña de Notificaciones en el Modal de Seguridad (`src/components/SecurityModal.tsx`):**
  - Pestaña dedicada "Notificaciones" con estado en vivo del permiso push, controles de suscripción/desuscripción, configuración de credenciales de correo BYOK y diagnóstico del algoritmo KDF activo.
  - Insignias dinámicas de seguridad en la pantalla de bloqueo y pantalla de autenticación reflejando el motor criptográfico activo (`Argon2id 64MB` vs `PBKDF2 600K`).

### Modificado
- Incremento de versión a `v1.5.0` en `package.json` y `src/constants/version.ts`.
- Actualización del esquema de base de datos (`schema.sql`) incorporando la columna `kdf_algorithm` en `users`, así como las tablas `push_subscriptions`, `user_notification_settings` y `app_settings`.
- Ampliación de la suite de pruebas a **134 pruebas automatizadas pasando (100%)** en 17 suites de prueba, certificando la derivación Argon2id WASM, aislamiento criptográfico entre algoritmos, intercambio de claves VAPID, persistencia de preferencias de notificación y suscripción/desuscripción Web Push.

---

## [1.4.1] - 2026-09-07

### Añadido
- **Exportador Masivo de Cuentas en Carrusel de QRs (`src/lib/exporters/protobufEncoder.ts` & `QrCarouselModal.tsx`):**
  - Codificador de Protocol Buffers en TypeScript puro para generar URIs oficiales de migración `otpauth-migration://offline?data=...`.
  - Particionado inteligente de cuentas (lotes de 7 cuentas por QR) para garantizar máxima legibilidad óptica y escaneo ultra-rápido en cámaras móviles.
  - Carrusel interactivo multi-código con barra de progreso segmentada, contador ("Código 1 de 3"), controles con flechas de teclado (Izquierda/Derecha) y copia de la URI del lote.
  - Integración en `BackupModal.tsx` para transferir toda la bóveda directamente hacia Google Authenticator, Aegis, 2FAS u otra instancia de Revolt Pass sin cables ni archivos.
- **Visor de Código QR para Cuentas Individuales (`AccountQrModal.tsx`):**
  - Visor vectorial SVG de alto contraste para códigos QR estándar `otpauth://totp/...`.
  - Accesible mediante el botón "Ver QR" en `EditAccountModal.tsx` y desde el menú contextual (`···`) de cada tarjeta en `TotpCard.tsx`.
  - Muestra identidad del emisor, cuenta, insignias de algoritmo y dígitos, visualizador conmutable de secreto Base32 y botón de copiado directo.
  - 100% universal: escaneable por cualquier app de autenticación del mercado (Google Authenticator, Microsoft Authenticator, Apple Passwords, Aegis, 2FAS, Bitwarden, etc.).
- **Utilidad de Renderizado Vectorial SVG para QR (`src/lib/utils/qrRenderer.ts`):**
  - Renderizado vectorial nítido con `@zxing/library` incorporando zona de silencio (*quiet zone*) y fondo blanco de alto contraste para visibilidad impecable en modo oscuro o pantallas retina.

### Modificado
- Incremento de versión a `v1.4.1` en `package.json` y `src/constants/version.ts`.
- Ampliación de la suite de pruebas automatizadas a **114 pruebas** en 16 suites, validando serialización Protobuf, chunking en lotes, ida y vuelta (round-trip) y generación de URIs `otpauth://`.

---

## [1.4.0] - 2026-09-07

### Añadido
- **Motor de Importadores Universales (`src/lib/importers/`):**
  - Motor de análisis zero-knowledge en TypeScript puro compatible con 10 plataformas y formatos estándar del sector:
    - **Google Authenticator:** Decodificador binario Protobuf nativo para URLs de migración `otpauth-migration://offline?data=...`.
    - **Authy:** Analizador de exportaciones de la comunidad y copias de seguridad JSON de tokens.
    - **Aegis Authenticator:** Analizador de JSON en texto plano con detección inteligente de bóvedas cifradas por contraseña y advertencia explicativa.
    - **2FAS:** Analizador nativo para el formato de exportación JSON `.2fas`.
    - **Bitwarden:** Analizador de copias de seguridad en JSON y CSV RFC 4180 (extracción automática de campos `login_totp`).
    - **1Password:** Analizador para CSV y archivos 1PUX JSON (extracción de secciones `one-time password`).
    - **Proton Pass:** Analizador de copias de seguridad JSON y CSV (`totpUri` / `totp`).
    - **Ente Auth:** Analizador de exportaciones JSON.
    - **LastPass Authenticator:** Analizador de CSV (`extra` / `totp`).
    - **Listas de URIs Planas:** Analizador multilínea de URIs estándar `otpauth://totp/...` y `otpauth://hotp/...`.
  - Detección automática de formato mediante extensión de archivo y análisis heurístico de estructura.
  - Motor interactivo de reconciliación inteligente y cálculo de diferencias (`reconcile.ts`):
    - Clasificación de cuentas entrantes en `nuevas`, `duplicadas` y `conflictos` (mismo emisor/cuenta pero con secretos o parámetros dispares).
    - Estrategias de resolución configurables por el usuario: `conservar_existente` (mantiene secretos actuales de la bóveda), `sobrescribir` (actualiza con los secretos importados) y `conservar_ambos` (importa duplicados asignando identificadores únicos).
    - Tabla interactiva de previsualización con insignias de estado, logos de emisores, algoritmos, dígitos y parámetros antes de aplicar a la bóveda.
    - Soporte para arrastrar y soltar (drag-and-drop), explorador de archivos y modo de pegado directo de texto o URIs de migración.
    - Integración con el escáner QR de la cámara: escanear un QR de migración de Google Authenticator con múltiples cuentas abre directamente el flujo de reconciliación.
- **Exportadores Abiertos de Bóveda (`src/lib/exporters/`):**
  - Formatos abiertos de exportación además de las copias de seguridad nativas cifradas y en texto plano de Revolt:
    - **Aegis Authenticator JSON:** Copia JSON en formato estándar de Aegis para migración directa a autenticadores open source de Android.
    - **Bitwarden CSV:** Exportación en formato CSV compatible con la importación de Bitwarden.
    - **Lista Estándar `otpauth://`:** Lista de texto plano multilínea con URIs OTP estándar.
- **Soporte para Llaves Físicas YubiKey y FIDO2 Roaming (WebAuthn):**
  - Soporte de adjunto `cross-platform` en WebAuthn para llaves de seguridad físicas por hardware (YubiKey 5 Series, Feitian, SoloKeys, Nitrokey).
  - Compatibilidad multitransporte (`usb`, `nfc`, `ble`, `internal`).
  - Selector conmutable entre biometría de plataforma (Windows Hello, Touch ID, Face ID) y llaves de seguridad físicas durante el registro de passkeys en el Panel de Seguridad.
- **Exportación del Historial de Auditoría de Seguridad:**
  - Descarga en un solo clic del historial completo de eventos de seguridad en formato **CSV** o **JSON** desde el Panel de Seguridad.
- **Ventana Deslizante y Resiliencia en Tokens de Sesión:**
  - Migración en Cloudflare D1 agregando la columna `prev_token_hash` e índice asociado en la tabla `sessions`.
  - Ventana de gracia de 1 generación que permite a peticiones firmadas con el token inmediatamente anterior tener éxito ante rotaciones concurrentes en segundo plano.
  - Consulta reactiva y fresca del token en IndexedDB (`getUserConfig()`) para evitar errores en las pestañas de sesiones activas, passkeys e historial de seguridad.

### Modificado
- Incremento de versión a `v1.4.0` en `package.json` y `src/constants/version.ts`.
- Ampliación de la suite de pruebas automatizadas de 94 a **111 pruebas** en 15 suites, validando decodificadores Protobuf, los 10 importadores, estrategias de reconciliación y ventana de gracia deslizante en D1.

---

## [1.3.1] - 2026-09-07

### Seguridad y Endurecimiento (Hardening)
- **Cabecera Content-Security-Policy (CSP) (FIX-01):**
  - Implementación de cabecera CSP estricta en todas las respuestas de activos estáticos del Cloudflare Worker para mitigar Cross-Site Scripting (XSS / VEC-06).
  - Restricción de orígenes de scripts, fuentes, marcos y conexiones permitidas hacia CDNs de confianza (`cdn.simpleicons.org`).
- **Limitación de Tasa Perimetral (Rate Limiting) en Endpoints Sensibles (FIX-02):**
  - Integración del limitador de tasa nativo de Cloudflare Workers en `/api/auth/salt` y `/api/auth/register`.
  - Respuesta `HTTP 429 Too Many Requests` con cabecera `Retry-After: 60` ante excesos de peticiones, mitigando ataques de enumeración de nombres de usuario y registros automatizados.
  - Documentación de vinculación en `wrangler.toml.example`.
- **Restricción de Origen CORS al Dominio Productivo (FIX-03):**
  - Sustitución de CORS comodín permisivo (`*`) por una configuración dinámica que refleja `env.APP_DOMAIN` en entornos productivos.
  - Degeneración controlada a comodín únicamente en entornos de desarrollo local no configurados.
- **Rotación de Tokens de Sesión Deslizante (Sliding Session) en Sincronización (FIX-04):**
  - Rotación automática de credenciales de sesión en sincronizaciones de bóveda (`GET /api/vault` y `PUT /api/vault`).
  - El Worker emite la cabecera `X-New-Session-Token` con un nuevo hash criptográficamente aleatorio tras cada sincronización autenticada.
  - El cliente (`syncEngine.ts`) intercepta la cabecera y actualiza el token en IndexedDB (`user_config`).
  - Invalidación inmediata del hash de sesión anterior en Cloudflare D1, acotando drásticamente la ventana de exposición de tokens interceptados.
  - Ampliación deslizante de la expiración de la sesión en cada petición válida.

### Modificado
- Incremento de versión a `v1.3.1` en `package.json` y `src/constants/version.ts`.
- Ampliación de la suite de pruebas a **94 pruebas automatizadas** en 14 suites, validando cabeceras CSP, limitadores de tasa, CORS restringido y rotación de tokens de sesión.

---

## [1.3.0] - 2026-09-07

### Añadido
- **Motor de Diagnóstico de Higiene y Salud de la Bóveda (`vaultHygiene.ts`):**
  - Análisis en tiempo real en el cliente sobre las credenciales de la bóveda, evaluando entropía criptográfica, duplicación de secretos y redundancia de recuperación.
  - Detección de claves secretas TOTP duplicadas o reutilizadas en múltiples servicios.
  - Identificación de secretos Base32 débiles (<16 caracteres / <80 bits) vulnerables a ataques por fuerza bruta.
  - Verificación de cuentas sin códigos de respaldo o con todos los códigos consumidos.
  - Monitorización de obsolescencia de copias de seguridad con alerta si no se ha exportado un respaldo en más de 30 días.
  - Algoritmo de puntuación ponderada (0–100%) con escala cualitativa (*Excelente*, *Buena*, *Mejorable*, *Crítica*).
- **Detección de Filtraciones Zero-Knowledge vía k-Anonymity (`pwnedCheck.ts`):**
  - Verificación contra la base de datos de HaveIBeenPwned con más de 800 millones de contraseñas expuestas.
  - Cálculo local del hash SHA-1 utilizando la Web Crypto API nativa.
  - Modelo estricto de k-Anonymity: únicamente los primeros 5 caracteres hexadecimales del hash se envían al proxy perimetral.
  - La coincidencia exacta del sufijo (los 35 caracteres restantes) se resuelve 100% en el navegador del usuario.
  - Proxy perimetral en Cloudflare Worker (`GET /api/pwned-check`) con caché edge de 24 horas (`Cache-Control: public, max-age=86400`) y cabecera `Add-Padding: true` para mitigar ataques por análisis de longitud de respuesta.
- **Scorecard Visual de Salud y Pestaña de Diagnósticos (`SecurityModal.tsx`):**
  - Pestaña dedicada "Salud y Diagnóstico" en el Panel de Seguridad con medidor radial porcentual, etiquetas de severidad y tarjetas métricas.
  - Lista de recomendaciones accionables con accesos directos para respaldar o inspeccionar cuentas específicas.
  - Verificador interactivo de contraseñas filtradas con explicación transparente de la garantía Zero-Knowledge.
- **Rastreo Automático de Marcas de Tiempo de Respaldo:**
  - Registro de fecha y hora al exportar respaldos cifrados o en texto plano (`revolt_last_backup`).
  - Actualización reactiva instantánea ante eventos del navegador (`revolt:backup-updated`).

### Modificado
- Incremento de versión a `v1.3.0` en `package.json` y `version.ts`.
- Ampliación de la suite de pruebas automatizadas a 88 pruebas en 14 suites, cubriendo proxies k-Anonymity, parsing de rangos SHA-1 y algoritmos de higiene.
- Actualización de los roadmaps técnicos (`docs/es/05-ROADMAP.md` y `docs/en/05-ROADMAP.md`) marcando el Hito v1.3 como completado y en producción.

---

## [1.2.1] - 2026-09-06

### Añadido
- **Desacoplamiento de Repositorio Open-Source y Modo Instancia Privada:**
  - Variable de entorno `VITE_PRIVATE_INSTANCE` que permite el despliegue autónomo comunitario sin bloqueos de acceso privado.
  - Pantalla protectora de acceso restringido para la instancia oficial del autor con atajos discretos (`Ctrl + Alt + U`, `Ctrl + Shift + U` y triple clic en el escudo).
  - Trigger SQLite `BEFORE INSERT` en Cloudflare D1 como defensa en profundidad ante registros no autorizados.
- **Licenciamiento Integral y Protección de Marca:**
  - Adopción formal de la licencia **GNU Affero General Public License v3 (AGPL-3.0-only)** con la **Política de Marca Registrada (Sección 7(e))**.
  - Políticas de seguridad bilingües ([`SECURITY.md`](./SECURITY.md) y [`SECURITY.es.md`](./SECURITY.es.md)) enlazadas con los Reportes Privados de Vulnerabilidades de GitHub.
- **Reestructuración de Documentación:**
  - PRD, Arquitectura, Modelo de Amenazas, ADRs y Roadmap Técnico bilingües en `docs/en/` y `docs/es/`.

---

## [1.2.0] - 2026-09-05

### Añadido
- **Internacionalización Bilingüe Integral (i18n):**
  - Motor de traducción en cliente 100% Zero-Knowledge en Español (`es`) e Inglés (`en`).
  - Seguridad de tipos en tiempo de compilación mediante `TranslationSchema` y `TranslationPath`.
  - Detección automática del idioma del navegador con persistencia en `localStorage`.
  - Selector de idioma dinámico en la cabecera de navegación y pantallas de autenticación.

### Modificado
- Refactorización de todos los componentes visuales, modales, toasts y mensajes de error para consumir claves de traducción semánticas.

---

## [1.1.0] - 2026-09-04

### Añadido
- **Gestión Multidispositivo y Control de Sesiones (`SecurityModal.tsx`):**
  - Auditoría de sesiones remotas con identificación de tipo de dispositivo, país de origen y última hora de actividad persistidos en Cloudflare D1.
  - Revocación granular por dispositivo y botón de cierre masivo de sesiones ajenas.
  - Renombrado personalizado de dispositivos con sincronización en el cliente.
- **Administración de Passkeys FIDO2 y Biometría Local:**
  - Vinculación, renombrado y revocación remota de credenciales biométricas físicas y Windows Hello.
  - Encriptación de clave maestra envuelta (*wrapped key*) para desbloqueo local instantáneo sin contraseña maestra.
- **Registro Inmutable de Eventos Críticos:**
  - Historial de seguridad con registro inmutable de inicios de sesión, revocaciones y cambios en credenciales.

---

## [1.0.0] - 2026-09-03

### Añadido
- **Arquitectura Criptográfica Zero-Knowledge:**
  - Derivación de clave maestra en el cliente mediante PBKDF2 (600.000 iteraciones, SHA-256) en un Web Worker aislado.
  - Cifrado simétrico autenticado con AES-256-GCM para todos los secretos, cuentas y códigos de respaldo.
  - Backend en Cloudflare Workers y base de datos relacional Cloudflare D1: el servidor almacena únicamente blobs cifrados y verificadores de autenticación.
- **Persistencia Local y Sincronización Offline-First:**
  - Almacenamiento local mediante IndexedDB con compensación de desfase de reloj (`/api/time`).
  - Sincronización asíncrona automática en segundo plano al recuperar conectividad.
- **Mecanismos de Endurecimiento y Seguridad:**
  - Auto-bloqueo configurable por inactividad con purga total de claves en memoria RAM.
  - Guardián del portapapeles con borrado automático tras 45 segundos de copiado un código o secreto.
- **Experiencia de Usuario Moderna:**
  - Interfaz Dark-Mode First inspirada en Linear y Raycast.
  - Paleta de comandos universal (`Ctrl + K`).
  - Escáner de códigos QR por cámara web, arrastrar imagen o pegar desde portapapeles (`Ctrl + V`).
  - Exportación e importación de copias de seguridad cifradas en JSON.
  - Soporte integral como Progressive Web App (PWA) instalable en el sistema operativo.
