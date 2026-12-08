<p align="right">
  <strong>Español</strong> | <a href="./README.en.md">English</a>
</p>

# Revolt Pass — Zero-Knowledge Password, 2FA & Secrets Vault

[![License: AGPLv3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](./LICENSE)
[![Version: v2.6.1](https://img.shields.io/badge/Version-v2.6.1-0ea5e9.svg)](./CHANGELOG.es.md)
[![GitHub Releases](https://img.shields.io/badge/GitHub-Releases-181717.svg?logo=github)](https://github.com/Revolt-Group/revolt-pass/releases)
[![CI](https://github.com/Revolt-Group/revolt-pass/actions/workflows/ci.yml/badge.svg)](https://github.com/Revolt-Group/revolt-pass/actions/workflows/ci.yml)
[![TypeScript: Strict](https://img.shields.io/badge/TypeScript-Strict_6.0-3178C6.svg)](./tsconfig.app.json)
[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers_%2B_D1-F38020.svg)](./docs/es/02-ARCHITECTURE.md)
[![Tests: 233/233 Passing](https://img.shields.io/badge/Tests-233%2F233_Passing-brightgreen.svg)](./CHANGELOG.es.md)
[![Security Audit: 0 Vulns](https://img.shields.io/badge/pnpm_audit-0_Vulnerabilities-brightgreen.svg)](./SECURITY.es.md)

> Progressive Web App (PWA), extensión Manifest V3 y herramienta CLI (`rpctl`) con Agente SSH de grado de ciberseguridad bajo arquitectura criptográfica **Zero-Knowledge (Conocimiento Cero)** para la gestión soberana de contraseñas, factores de autenticación (TOTP - RFC 6238), tarjetas de pago, notas seguras, claves SSH/servidor e identidades personales. Cuenta con herramienta de terminal **`rpctl` & Agente SSH Zero-Knowledge (`ADR-021`)**, verificador de autenticación Zero-Knowledge (`ADR-020` HKDF-SHA256), compartición asimétrica **ECDH P-384** multidispositivo, bóveda señuelo bajo coacción (`16,400B` Chaff en D1), extensión de navegador **Manifest V3** empaquetable con PIN y sync remoto, carpetas cifradas extremo a extremo, cifrado de sobre por elemento (`item_key`), snapshots automáticos en Cloudflare D1 con rollback optimista, papelera con purga automática a los 30 días, Emergency Kit físico imprimible, derivación de clave con **Argon2id WASM (64 MB)**, alertas proactivas **Web Push RFC 8291/8292** y correo **BYOK (Resend / Cloudflare)**, importadores/exportadores universales, soporte YubiKey/FIDO2 y desbloqueo biométrico nativo (Windows Hello / Passkeys).

---

## 🌟 Características Principales

* **Herramienta CLI (`rpctl`) & Agente SSH Zero-Knowledge (v2.6.0 / v2.6.1 — `ADR-021`):**
  - **Cero Dependencias Externas de Runtime:** Reutiliza el núcleo criptográfico TypeScript/WebCrypto (`ADR-014`, `ADR-016`, `ADR-020`) y APIs nativas de Node.js 20+ manteniendo `0` vulnerabilidades en `pnpm audit`. Compila en un ejecutable único (`dist-cli/rpctl.mjs`, `200.30 kB`) compatible 100% con el Worker existente sin duplicar infraestructura backend.
  - **Custodia Efímera en Keychain del SO y Caché Cifrada:** Sesiones con TTL estricto integradas vía `stdin` (sin fugas en `argv`) con **Windows Credential Manager** (`-EncodedCommand` UTF-16LE), **macOS Keychain** y **Linux Secret Service**, además de prompt oculto en raw TTY y modo headless CI (`REVOLT_PASS_MASTER_PASSWORD`). Caché local cifrada en `~/.revolt-pass/cli-vault.json` (`0o700`/`0o600`); jamás persiste claves ni texto plano en disco.
  - **Inyección de Secretos en Memoria (`rpctl run`), Generador (`rpctl gen`) y Copiado Seguro:** `rpctl run -- <comando>` resuelve referencias `rp://<item>/<campo>` directamente en memoria del proceso hijo (`shell: false`, cero archivos `.env` en disco, resolución `.cmd`/`.bat` en Windows), purga variables internas `REVOLT_PASS_*` y soporta `--mask` con buffer deslizante para redactar fugas en `stdout`/`stderr` (`[REDACTED:rpctl]`). Incluye `rpctl gen`, verificación `--fingerprint` en `rpctl share` y limpiador de portapapeles de 45s condicional por hash SHA-256.
  - **Agente SSH Zero-Knowledge (`rpctl ssh-agent`):** Expone claves `server_key` en formato OpenSSH (`BEGIN OPENSSH PRIVATE KEY`, con soporte puro TS `bcrypt_pbkdf` + AES-CTR/CBC/GCM para claves cifradas con passphrase) y PKCS#8/PEM para `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521` y `ssh-rsa` (`rsa-sha2-256/512`) sobre Unix socket `0o600` (Linux/macOS) o Named Pipe de usuario (Windows), con cola secuencial IPC, `SSH_AGENTC_LOCK`/`UNLOCK` preservando `--ttl`, confirmación interactiva `--confirm`, auto-lock configurable y zeroización de buffers en RAM.
* **Endurecimiento Zero-Knowledge (`ADR-020`), Carpetas Cifradas y Cadena de Suministro (v2.5.1 / v2.5.2):**
  - **Verificador de Autenticación HKDF-SHA256 (`ADR-020`):** Derivación independiente de `auth_key` en cliente (`deriveAuthKey`) separada de la clave AES-GCM de la bóveda; Cloudflare D1 valida en tiempo constante únicamente su digest SHA-256 (`auth_verifier_hash`), exige `X-Session-Token` obligatorio en todos los endpoints protegidos (`401 MISSING_SESSION_TOKEN`), aplica rate limiting perimetral (`session:${ip}`) y elimina la reutilización de sesión por `User-Agent`, con bootstrap seguro de 5 minutos y auto-enrolamiento post-descifrado para cuentas legadas (`v1.0`–`v2.5.0`).
  - **Carpetas Cifradas End-to-End, Cero Vulnerabilidades y Cero Advertencias (`v2.5.2`):** Creación, asignación, filtrado y borrado de carpetas organizacionales (`GET/POST/DELETE /api/folders`) cuyos nombres se cifran en cliente con AES-256-GCM (`folders.ts`). Code-splitting con `React.lazy` para modales pesados (incluyendo `AccountQrModal` en su propio chunk), `0` vulnerabilidades en `pnpm audit` con gate automático en CI (`pnpm audit --audit-level=moderate`), `0` advertencias en `pnpm build` / `pnpm build:extension` / `oxlint` y `212/212` pruebas en `28` suites.
* **Compartición Segura de Ítems entre Cuentas (ECDH P-384 + ECIES — v2.5.0 / v2.5.1):**
  - **Intercambio Asimétrico Zero-Knowledge (`ADR-014`):** Generación de pares de claves `NIST P-384` en cliente (`Web Crypto API`), acuerdo de secreto compartido ECDH y derivación `HKDF-SHA256` para encapsular la `item_key` simétrica de cada secreto en `AES-256-GCM`. En `v2.5.1`, la clave privada envuelta (`wrapped_ecdh_private_key`) se sincroniza cifrada en D1 (`GET/POST /api/users/me/ecdh-key`) para recuperación automática multidispositivo y re-envoltura atómica en `upgrade-kdf`.
  - **Verificación de Huella Criptográfica y Permisos Granulares:** Comprobación visual del fingerprint `SHA-256` del destinatario (mitigación `VEC-NEW-01`), permisos `read` / `write`, revocación inmediata por el propietario o rechazo por el destinatario con trazabilidad en `audit_logs`, y descifrado de ítems recibidos exclusivamente en memoria RAM volátil.
* **Contraseña bajo Coacción & Bóveda Señuelo con Negación Plausible (entregado en v2.5.0 / consolidado en v2.5.1):**
  - **Indistinguibilidad Criptográfica de Tamaño Constante (`ADR-019`):** Sobre cifrado `AES-256-GCM` de exactamente `16,400 bytes` (`16 KiB` rellenado con CSPRNG + tag GCM de 16B) con KDF `argon2id` por defecto y persistencia remota en Cloudflare D1 (`GET/PUT /api/vault/duress`). Toda instalación mantiene un sobre *Chaff* con entropía uniforme (>7.95 bits/byte), haciendo matemáticamente imposible detectar si existe una bóveda oculta.
  - **Desbloqueo Señuelo y Auditoría Silente Real:** Al ingresar la contraseña bajo coacción, se abre una bóveda creíble de baja criticidad en RAM (protegiendo la bóveda real contra sobreescrituras) y se emite opcionalmente una alerta silente hacia `POST /api/security/duress-alert` registrando `SESSION_VERIFICATION` en `audit_logs` y disparando notificación `DURESS_ALERT`.
* **Extensión de Navegador Manifest V3 Empaquetable (entregado en v2.5.0 / consolidado en v2.5.1):**
  - **Aislamiento Estricto por Dominio Registrable (`eTLD+1` — `ADR-018`):** Detección inteligente de formularios de login y 2FA en el DOM (`autofillEngine.ts`), validación de origen seguro (`HTTPS` / `localhost`), soporte de ccSLDs compuestos (`.gob.ar`, `.co.uk`) y bloqueo de iframes de origen cruzado.
  - **Build Instalable, Sync Remoto ZK y Desbloqueo con PIN:** Compilación dedicada vía `pnpm build:extension` hacia `dist-extension/` (con `tsconfig.extension.json` y CSP `'wasm-unsafe-eval'`), sincronización remota Zero-Knowledge (`syncRemoteVaultSnapshot`), desbloqueo rápido local con PIN (`wrapActiveMasterKeyWithPin` / `unlockWithPin`), auto-lock efímero a los 2 minutos (`chrome.alarms`) y recuperación explícita (`LOCKED_REAUTH_REQUIRED`).
* **Suite Integral de Secretos Polimórficos (v2.0.0):**
  - **6 Tipos Canónicos de Secretos:** Gestión completa de Contraseñas/Logins (con generador CSPRNG, URLs web, token 2FA integrado e historial de contraseñas), Factores 2FA/TOTP, Tarjetas de Crédito/Débito (con detección automática de marca y revelación de CVV/PIN), Notas Seguras en Markdown cifradas, Claves de Servidor/SSH (host, puerto, usuario, clave pública, privada y passphrase) y Fichas de Identidad Personal.
  - **Cifrado de Sobre por Elemento (`item_key`):** Cada elemento cuenta con una clave simétrica única e independiente envuelta bajo la clave maestra, sentando las bases para el intercambio asimétrico ECDH (v2.5).
  - **Papelera de 30 Días con Purga Criptográfica:** Eliminación suave con restauración en 1 clic y destrucción definitiva automática tras 30 días sin fugas residuales en el texto cifrado.
  - **Snapshots en Cloudflare D1 y Rollback Optimista:** Historial automático de los últimos 5 estados de la bóveda en D1 con rollback en un clic e incremento optimista de versión (`current.version + 1`).
  - **Emergency Kit Físico Imprimible:** Generador offline en cliente de hoja de recuperación de alta resolución con QR vectorial de acceso rápido (`instanceUrl`) y recuadro manuscrito de contraseña maestra.
* **Argon2id KDF y Alertas Proactivas Zero-Knowledge (v1.5.0):**
  - **Argon2id WASM:** Derivación de clave maestra resistente a memoria (64 MB, 3 rondas) compilada a WebAssembly via `hash-wasm`, inmune a ataques con clústeres GPU/ASIC. Incluye auto-upgrade silencioso e imperceptible de cuentas legadas PBKDF2 en su próximo inicio de sesión o desbloqueo, con recifrado de bóveda y re-empaquetado biométrico de passkeys.
  - **Web Push Nativo ($0 Costo):** Alertas push en tiempo real directas desde Cloudflare Worker mediante la Push API del navegador, Service Worker y RFC 8291/8292 (VAPID + AES-128-GCM). Alerta ante inicios de sesión desde nuevos países, nuevas sesiones activas, revocaciones remotas y passkeys añadidas.
  - **Alertas por Correo BYOK (Bring Your Own Key):** Notificaciones de seguridad por correo configurables a $0 de costo operacional mediante clave personal gratuita de Resend (3,000 emails/mes) o Cloudflare Email (`send_email`). Pestaña de Notificaciones dedicada en el Modal de Seguridad con botones de prueba inmediata.
* **Exportador Masivo por Carrusel de QRs y Visor QR Individual (v1.4.1):** Codificador binario nativo de Protocol Buffers en TypeScript puro para generar URIs de migración `otpauth-migration://offline?data=...` divididas en lotes de 7 cuentas con carrusel interactivo para absorber toda la bóveda con la cámara de Google Authenticator, Aegis o 2FAS. Visor vectorial SVG de alta definición para transferir cuentas individuales con cualquier app móvil (`otpauth://`).
* **Importadores Universales y Exportadores Abiertos (v1.4.0):** Migración instantánea y sin fricción desde Google Authenticator (decodificador Protobuf en TypeScript puro), Authy, Aegis, 2FAS, Bitwarden, 1Password, Proton Pass, Ente Auth, LastPass y listas de URIs `otpauth://`. Motor de reconciliación inteligente con previsualización interactiva de diferencias (*nuevas, duplicadas, conflictos*) y resolución seleccionable (*conservar existentes, sobrescribir o conservar ambos*). Exportación abierta hacia formatos Aegis JSON, Bitwarden CSV y lista `otpauth://`. Soporte WebAuthn para llaves de seguridad físicas por hardware (**YubiKey / FIDO2 Roaming**) y exportación del historial de auditoría de seguridad en CSV/JSON.
* **Cifrado Zero-Knowledge en Cliente:** Cifrado simétrico autenticado **AES-GCM de 256 bits** con vector de inicialización (`IV`) fresco por guardado y derivación de clave maestra mediante **Argon2id / PBKDF2 (600,000 rondas)** en un Web Worker dedicado.
* **Endurecimiento Perimetral y Seguridad en Capas (v1.3.1):** Cabeceras Content-Security-Policy (CSP) estrictas para mitigar XSS (VEC-06), limitador de tasa nativo en Cloudflare Workers para prevenir enumeración de usuarios y spam de registros, CORS restringido dinámicamente al dominio productivo (`APP_DOMAIN`) y rotación automática de tokens de sesión deslizantes (*sliding sessions*) en cada sincronización.
* **Diagnóstico de Salud, Higiene y Brechas k-Anonymity (v1.3):** Auditoría local y preventiva de seguridad con Scorecard interactivo (0-100%), detección de secretos Base32 débiles (<80 bits), duplicados reutilizados entre cuentas, control de obsolescencia de backups (>30 días) y comprobador de filtraciones de HaveIBeenPwned con privacidad matemática absoluta (sólo 5 caracteres hexadecimales de SHA-1 viajan al proxy perimetral con padding anti-análisis).
* **Infraestructura Serverless Edge (\$0 Costo Operativo):** Sincronización bidireccional ultrarrápida impulsada por **Cloudflare Workers** y la base de datos distribuida **Cloudflare D1 (SQLite Serverless)**, operando 100% dentro de la capa gratuita de Cloudflare.
* **Internacionalización Bilingüe (i18n ES / EN):** Soporte integral de Español e Inglés sin llamadas a traductores en la nube ni fugas de privacidad, con diccionarios tipados compilados en el cliente y selector dinámico instantáneo.
* **Panel de Seguridad y Gestión Granular de Sesiones:** Monitoreo en tiempo real de dispositivos y sesiones activas, nombrado personalizado persistente de dispositivos, y cierre remoto individual de sesiones.
* **Desbloqueo Rápido y Administración de Passkeys (WebAuthn Level 3):** Soporte para **Windows Hello (PIN o biometría)**, Touch ID y Face ID. Panel de visualización, nombrado y revocación remota de credenciales Passkey para neutralizar accesos no autorizados en PCs compartidas.
* **100% Offline-First:** Toda la bóveda se almacena localmente cifrada en **IndexedDB** (`idb`). Podés ver, generar códigos TOTP y gestionar respaldos completamente sin internet. Al recuperar conectividad, el motor de sincronización concilia automáticamente cambios diferidos (*Last-Write-Wins* a nivel de ítem).
* **Compensación de Deriva Temporal Atómica (Time Drift):** Sincronización continua de reloj contra la hora atómica UTC de Cloudflare, eliminando rechazos de tokens por desajustes en el reloj del dispositivo.
* **Gestión de Códigos de Recuperación:** Soporte para pegado masivo de códigos de respaldo (ej. 8 o 10 códigos a la vez), control de estado (usado / disponible), copiado seguro y borrado automático del portapapeles a los 45 segundos.
* **Personalización de Logos y Fotos de Cuenta:** Subida de imagen local, enlace directo HTTPS o pegado desde portapapeles (`Ctrl + V`), con compresión automática en cliente vía Canvas a WebP de 96x96 px (~2 KB) cifrado en la bóveda.
* **PWA Instalable:** Service Worker con Workbox para caché agresivo de activos estáticos, compatible como app nativa de escritorio en Windows/macOS y app móvil en Android/iOS.

---

## 🚀 Despliegue Rápido y Auto-Alojamiento (Self-Hosting)

Desplegar tu propia instancia privada y soberana de Revolt Pass en Cloudflare toma menos de 3 minutos:

### 1. Clonar el repositorio e instalar dependencias
```bash
git clone https://github.com/Revolt-Group/revolt-pass.git
cd revolt-pass
pnpm install
```

### 2. Iniciar sesión en Cloudflare CLI
```bash
pnpm wrangler login
```

### 3. Crear la base de datos Cloudflare D1
```bash
pnpm wrangler d1 create revolt-pass-db
```
El comando devolverá un `database_id` único (UUID).

### 4. Configurar `wrangler.toml`
Copia la plantilla de configuración:
```bash
cp wrangler.toml.example wrangler.toml
```
Edita `wrangler.toml` y pega tu `database_id` en la sección correspondiente:
```toml
[[d1_databases]]
binding = "DB"
database_name = "revolt-pass-db"
database_id = "<PEGA_AQUI_TU_DATABASE_ID>"
```

### 5. Configurar Variables de Entorno Frontend (`.env.local`)
Copia la plantilla de variables de entorno:
```bash
cp .env.example .env.local
```
Por defecto, `VITE_PRIVATE_INSTANCE=false` (modo abierto, ideal para auto-alojamiento personal o familiar donde cualquiera en tu servidor puede crear su bóveda aislada). Si deseas restringir el registro público y bloquear la instancia exclusivamente para tu uso personal, establece `VITE_PRIVATE_INSTANCE=true`.

### 6. Aplicar las migraciones de base de datos
```bash
pnpm wrangler d1 execute revolt-pass-db --file=schema.sql --remote
```

### 7. Compilar y Desplegar
```bash
pnpm build
pnpm wrangler deploy
```
¡Listo! Cloudflare te otorgará una URL activa (ej. `https://revolt-pass.<tu-subdominio-cloudflare>.workers.dev`) o podrás vincular tu propio dominio personalizado en la configuración del Worker.

---

## 🏛️ Suite de Documentación de Ingeniería

La especificación técnica exhaustiva y canónica se encuentra disponible en Español e Inglés:

| Documento (Español) | Document (English) | Descripción / Description |
| :--- | :--- | :--- |
| **[01-PRD.md](./docs/es/01-PRD.md)** | **[01-PRD.md](./docs/en/01-PRD.md)** | Requerimientos de producto, alcance y KPIs de ingeniería |
| **[02-ARCHITECTURE.md](./docs/es/02-ARCHITECTURE.md)** | **[02-ARCHITECTURE.md](./docs/en/02-ARCHITECTURE.md)** | Arquitectura C4, flujos integrales de datos y esquema D1 |
| **[03-SECURITY-AND-THREAT-MODEL.md](./docs/es/03-SECURITY-AND-THREAT-MODEL.md)** | **[03-SECURITY-AND-THREAT-MODEL.md](./docs/en/03-SECURITY-AND-THREAT-MODEL.md)** | Criptografía, modelo STRIDE e higiene de memoria/portapapeles |
| **[04-ADRS.md](./docs/es/04-ADRS.md)** | **[04-ADRS.md](./docs/en/04-ADRS.md)** | Registros de decisiones arquitectónicas (ADR-001 a ADR-021) |
| **[05-ROADMAP.md](./docs/es/05-ROADMAP.md)** | **[05-ROADMAP.md](./docs/en/05-ROADMAP.md)** | Plan de fases secuenciales y criterios Definition of Done |

---

## 💻 Uso Rápido de `rpctl` CLI & Agente SSH (`v2.6.0` / `v2.6.1`)

Revolt Pass incluye la herramienta de terminal Zero-Knowledge **`rpctl`** (`dist-cli/rpctl.mjs`), compilable sin dependencias externas de runtime:

```bash
# Compilar la herramienta CLI y verificar versión
pnpm build:cli
node dist-cli/rpctl.mjs --version

# Desbloquear sesión contra tu instancia (custodia efímera en keychain del SO con TTL)
rpctl unlock --url https://tu-instancia.workers.dev --username tu_usuario --ttl 30

# Sincronizar bóveda, listar ítems, generar contraseñas CSPRNG y obtener/copiar códigos TOTP o secretos
rpctl sync
rpctl list --type login
rpctl gen --length 24
rpctl get github --totp              # Copia al portapapeles (auto-limpieza 45s por SHA-256)
rpctl get aws --field api_token --raw

# Compartir un ítem cifrado ECDH P-384 con verificación de huella SHA-256
rpctl share prod-db --to @companero --permissions read --fingerprint <SHA256>

# Inyectar secretos rp:// únicamente en memoria del proceso hijo (cero archivos .env en disco)
rpctl run --env DB_PASS=rp://prod-db/password --mask -- ./deploy.sh

# Iniciar el Agente SSH Zero-Knowledge (Unix socket 0o600 / Windows Named Pipe)
rpctl ssh-agent start --ttl 15 --confirm
rpctl ssh-agent list-keys
```

> 📦 **Artefactos Oficiales y Notas de Versión:** Descargá los paquetes precompilados (`revolt-pass-extension-mv3-v2.6.1.zip`, `rpctl-v2.6.1.mjs` y checksums `SHA256SUMS.txt`) junto con el historial completo de lanzamientos en inglés en **[GitHub Releases](https://github.com/Revolt-Group/revolt-pass/releases)** (*con enlace directo a [CHANGELOG.es.md](./CHANGELOG.es.md)*).

---

## 🗺️ Próximos Hitos del Roadmap (SemVer Creciente)

Tras consolidar **`v2.6.1`** (endurecimiento integral de seguridad, PWA, extensión MV3 y CLI `rpctl`), la evolución continúa en orden lógico y SemVer estrictamente creciente (ver detalle completo en **[05-ROADMAP.md](./docs/es/05-ROADMAP.md)**):

1. **`v2.7.0` — Aplicación de Escritorio Nativa (`Tauri v2 + Rust`):** Binario ultraliviano (`<10 MB`) con bandeja del sistema, paleta de búsqueda global flotante, auto-type, integración nativa con Windows Hello / Touch ID y auto-updater firmado criptográficamente.
2. **`v3.0.0` — Backend Self-Hosted Desacoplado (`Docker Compose / VPS`):** Alternativa autohospedada fuera de Cloudflare Workers/D1 respaldada por SQLite/PostgreSQL manteniendo compatibilidad total con la PWA, extensión MV3 y CLI `rpctl`.

---

## 🛠️ Comandos de Desarrollo

```bash
# Iniciar servidor de desarrollo frontend (Vite)
pnpm dev

# Auditar vulnerabilidades de dependencias (gate obligatorio de CI — 0 vulns)
pnpm audit --audit-level=moderate

# Ejecutar la suite completa de pruebas unitarias y de integración (233/233 en Vitest 5)
pnpm test

# Verificar tipos estrictos (app, node, extension, cli, test) y linter Oxlint
pnpm typecheck && pnpm lint

# Compilación de producción PWA (Vite + Workbox — 0 advertencias)
pnpm build

# Compilar y empaquetar la extensión de navegador Manifest V3 (dist-extension/ — 0 advertencias)
pnpm build:extension

# Compilar la herramienta CLI rpctl (dist-cli/rpctl.mjs — 0 advertencias)
pnpm build:cli

# Validar el parser de CHANGELOG.md y simular sincronización de GitHub Releases (16 versiones)
pnpm release:dry-run

# Ejecutar el Worker y la base de datos D1 en entorno local
pnpm wrangler dev
```

---

## 🤝 Contribuciones y Seguridad

Agradecemos las contribuciones de la comunidad. Por favor, consulta nuestra **[Guía de Contribución](./CONTRIBUTING.es.md)** (*or [English Contributing Guide](./CONTRIBUTING.md)*) antes de enviar un Pull Request.

### 🔒 Política de Seguridad y Divulgación Responsable
Para reportar vulnerabilidades de seguridad, por favor **NO abras un issue público**. Utiliza la herramienta confidencial de **Reportes Privados de Vulnerabilidades de GitHub** o consulta nuestra política completa en **[SECURITY.es.md](./SECURITY.es.md)** (*or [English Security Policy](./SECURITY.md)*).

---

## 📄 Licencia y Política de Marca Registrada

Este proyecto es software libre distribuido bajo los términos de la **[GNU Affero General Public License v3.0 (AGPLv3)](./LICENSE)**. Consulta el archivo [`LICENSE`](./LICENSE) para el texto legal completo.

### 🛡️ Política de Marca y Activos (Trademark & Brand Policy)
El código fuente es abierto, pero los nombres **"Revolt"**, **"Revolt Group"**, **"Revolt Pass"**, los logotipos, iconos, gráficos y dominios asociados son marcas y activos protegidos de **Revolt Group**:
* **Uso no permitido:** No se concede licencia de marca para el uso de estos nombres o logos en bifurcaciones (forks), versiones modificadas o servicios comerciales derivados sin autorización previa expresa por escrito.
* **Derivados y Forks:** Si creas o distribuyes una versión modificada o servicio derivado basado en este código, estás obligado por la Sección 7(e) de la licencia a renombrar el software con un nombre claramente diferenciado y reemplazar todos los logotipos y elementos gráficos oficiales.
* **Atribución:** Debes preservar todos los avisos de copyright originales y la atribución a Revolt Group conforme a las Secciones 7(b) y 7(c) de la AGPLv3.
