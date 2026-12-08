# Roadmap & Plan de Evolución Técnica
## Proyecto: Revolt Pass — Zero-Knowledge 2FA & Security Vault

| Metadato | Detalle |
| :--- | :--- |
| **Identificador de Documento** | `RP-RDM-005` |
| **Versión Actual** | `2.6.1-PROD` (En Producción / Live) |
| **Estado** | Aprobado / Plan de Evolución Basado en Hitos de Calidad |
| **Repositorio Remoto** | `https://github.com/Revolt-Group/revolt-pass.git` |
| **Rama Principal** | `main` |
| **Filosofía de Tiempos** | Calidad y Seguridad ante todo (Quality-Driven, sin plazos rígidos de calendario) |
| **Licencia** | GNU AGPLv3 + Política de Marca Registrada (Revolt Group) |

---

## 1. Filosofía de Ingeniería y Puertas de Calidad (Quality Gates)

En **Revolt Pass**, el desarrollo y la evolución arquitectónica se rigen por un principio inquebrantable de **seguridad, robustez criptográfica y excelencia en la experiencia de usuario**, priorizando la calidad y la verificación exhaustiva por sobre cronogramas arbitrarios o fechas de calendario rígidas.

Cada hito o versión del proyecto se estructura en torno a una **Definición de Terminado (Definition of Done - DoD)** formal. Ninguna funcionalidad se promueve a producción o se considera completada sin superar el 100% de sus pruebas unitarias, análisis estático de tipos (`tsc -b`), auditorías de higiene de memoria y revisión de seguridad Zero-Knowledge.

```mermaid
flowchart TD
    subgraph COMPLETADAS ["✅ Cimientos Fundacionales y Capacidades en Producción (v1.0 — v2.6.1)"]
        v10["Fases 1 a 8: Núcleo Criptográfico & PWA (v1.0.0)\nAES-256-GCM, PBKDF2 600k en Web Worker, Cloudflare D1 Edge, WebAuthn, AutoLock"]
        v11["Fase 9: Multidispositivo & Auditoría (v1.1.0)\nSesiones D1, Revocación remota granular, Passkeys FIDO2, Audit Logs"]
        v12["Fases 10 y 11: i18n, Backups & Apertura Open Source (v1.2.1)\nInternacionalización ES/EN, Backups cifrados, Modo Instancia Privada, AGPLv3"]
        v13["Fase 12: Higiene & HaveIBeenPwned (v1.3.0)\nk-Anonymity SHA-1, Alertas de entropía Base32, Scorecard visual"]
        v131["Fase 13: Endurecimiento & Rotación (v1.3.1)\nCSP estricta, Rate Limiter perimetral, CORS restringido, Sliding Token Rotation"]
        v14["Hito v1.4.0: Ingesta Masiva, Exportadores & YubiKey\nGoogle Auth, Aegis, 2FAS, Bitwarden + Export otpauth:// y FIDO2 roaming"]
        v141["Hito v1.4.1: Exportador QR Masivo & Visor Individual\nCarrusel Protobuf compatible con Google Authenticator"]
        v142["Hito v1.4.2: Mobile Overhaul\nDiseño contenido, viewport anti-zoom, dropdown táctil"]
        v143["Hito v1.4.3: Sync Cloud Fix & Preservación de Claves\nPreservación total de recovery codes y sincronización reactiva"]
        v144["Hito v1.4.4: Eliminación Bucle de Sesión & Auto-Deduplicación\nFin de bucle de revocación y auto-limpieza sin pérdida de datos"]
        v15["Hito v1.5.0: Argon2id KDF & Alertas Proactivas (Web Push + BYOK Email)\nArgon2id WASM 64MB, auto-upgrade silencioso, Web Push RFC 8291/8292, BYOK Resend/Cloudflare"]
        v20["Hito v2.0.0: Suite Integral de Secretos & Bóveda Completa\n6 tipos canónicos, envelope encryption (item_key), snapshots D1, papelera 30d, Emergency Kit"]
        v25["Hito v2.5.0: Compartición ECDH P-384 (ADR-014), Extensión MV3 (ADR-018) & Duress Vault (ADR-019)\nEntrega consolidada de capacidades planeadas originalmente como v2.1, v2.4 y v2.5 (203/203 tests)"]
        v251["Hito v2.5.1: Hardening ZK (ADR-020), Sync ECDH/Duress, MV3 Build & Carpetas E2EE\nauth_verifier_hash, X-Session-Token estricto, MV3 sync+PIN, carpetas E2EE (212/212 tests)"]
        v252["Hito v2.5.2: Seguridad de Dependencias (0 Vulns) & Higiene de Build (0 Warnings)\npnpm audit CI gate, Vite 8.4 / Vitest 5.1, AccountQrModal lazy, MV3 codeSplitting: false"]
        v26["Hito v2.6.0: Herramienta CLI (rpctl), Agente SSH (ADR-021) & GitHub Releases\n0 deps externas, Keychain SO, rpctl run, OpenSSH Agent, 15 releases auto (227/227 tests)"]
        v261["Hito v2.6.1: Hardening Integral UX, Seguridad, Extensión MV3 & CLI\nAnti-SSRF/XSS, PaaS MV3 + PIN lockout, bcrypt_pbkdf + rpctl gen, WCAG 1.4.4 (233/233 tests)"]
        v10 --> v11 --> v12 --> v13 --> v131 --> v14 --> v141 --> v142 --> v143 --> v144 --> v15 --> v20 --> v25 --> v251 --> v252 --> v26 --> v261
    end

    subgraph PROXIMAS ["🔵 Horizontes de Evolución Técnica (SemVer Creciente)"]
        v27["Hito v2.7.0: Aplicación de Escritorio Nativa (Tauri v2 + Rust)\nBinario liviano <10MB, bandeja del sistema, Windows Hello / Touch ID OS, auto-updater firmado"]
        v30["Hito v3.0.0: Backend Self-Hosted Desacoplado (Docker Compose / VPS)\nSalto MAJOR fuera de Cloudflare Workers/D1, SQLite/PostgreSQL"]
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

## 2. Bloque I: Cimientos Fundacionales Desplegados (v1.0 — v1.5.0)

Las siguientes fases iniciales representan la base estructural que se encuentra **100% implementada, auditada y en producción**:

### FASE 1: Configuración del Entorno y Scaffolding Base
* **Objetivo:** Inicializar la estructura del proyecto con herramientas oficiales, TypeScript estricto, Tailwind CSS y soporte de Wrangler para Cloudflare D1.
* **Definition of Done (DoD) - Fase 1:**
  - [x] El comando `pnpm build` compila limpiamente con 0 errores y 0 advertencias de TypeScript.
  - [x] Servidor de desarrollo local (`pnpm dev`) responde en `<100ms`.
  - [x] `wrangler.toml` contiene la configuración estructural correcta para D1 y Workers.
  - [x] Repositorio Git limpio con rama activa `main` y `.gitignore` exhaustivo.

---

### FASE 2: Motor Criptográfico Core en Cliente
* **Objetivo:** Implementar la suite criptográfica nativa en TypeScript bajo los estándares RFC 6238, RFC 4648 y Web Crypto API, sin librerías externas obsoletas.
* **Definition of Done (DoD) - Fase 2:**
  - [x] Pruebas unitarias validadas contra los vectores oficiales del RFC 6238 Apéndice B.
  - [x] Cifrado y descifrado de carga útil JSON genera salida idéntica (*roundtrip test*).
  - [x] La manipulación intencional de 1 bit en el blob cifrado genera rechazo inmediato por `AES-GCM` (`OperationError`).
  - [x] PBKDF2 (600.000 rondas) se ejecuta en segundo plano vía Web Worker dedicado sin bloquear el renderizado visual de React.

---

### FASE 3: Backend Edge & Capa de Persistencia Remota
* **Objetivo:** Crear la API REST en Cloudflare Workers y aprovisionar el esquema relacional en Cloudflare D1.
* **Definition of Done (DoD) - Fase 3:**
  - [x] Base de datos D1 inicializada con tablas relacionales seguras.
  - [x] `GET /api/time` devuelve el timestamp del servidor con latencia inferior a 50ms para compensación de Time Drift.
  - [x] Intentos de actualizar una bóveda con una versión desactualizada devuelven de forma determinista `HTTP 409 Conflict`.
  - [x] Todas las respuestas se empaquetan en el formato canónico `{ success, data, error, timestamp }`.

---

### FASE 4: Capa de Persistencia Local & Sincronización Offline
* **Objetivo:** Garantizar la soberanía de datos y disponibilidad 100% offline mediante IndexedDB y motor de sincronización asíncrono.
* **Definition of Done (DoD) - Fase 4:**
  - [x] La aplicación puede cerrarse y reabrirse sin conexión a Internet, recuperando el último estado local cifrado.
  - [x] Las modificaciones realizadas offline se sincronizan automáticamente con D1 en cuanto se detecta conectividad (`window.addEventListener('online')`).
  - [x] El desfase temporal se compensa correctamente ante discrepancias del reloj del sistema operativo.

---

### FASE 5: Componentes UI & Experiencia de Usuario Dark-Mode First
* **Objetivo:** Construir la interfaz de usuario Dark-Mode First inspirada en los estándares estéticos de Raycast, Linear y Vercel.
* **Definition of Done (DoD) - Fase 5:**
  - [x] Interfaz completamente responsiva en pantallas móviles (375px) y monitores de escritorio 4K.
  - [x] Atajo `Ctrl + K` abre la paleta de comandos en menos de 50ms y permite copiar códigos con `Enter`.
  - [x] Escaneo de QR funciona indistintamente por cámara, arrastrando una imagen o pulsando `Ctrl + V`.
  - [x] Cuenta regresiva del temporizador circular anima fluidamente a 60 FPS sin parpadeos.

---

### FASE 6: Seguridad de Memoria, Clipboard & Respaldo
* **Objetivo:** Blindar la superficie local de la aplicación contra fugas de información y accesos no autorizados.
* **Definition of Done (DoD) - Fase 6:**
  - [x] Tras inactividad de mouse/teclado o cambio de visibilidad, la sesión se bloquea y la `MasterKey` en memoria se destruye.
  - [x] Al copiar un código TOTP o secreto, el portapapeles del sistema operativo se purga de manera inteligente a los 45 segundos.
  - [x] El desbloqueo rápido con PIN de Windows Hello o biometría móvil restaura la sesión de forma instantánea.
  - [x] Exportación e importación de bóveda en JSON cifrado reconstituye íntegramente todas las cuentas y recovery codes.

---

### FASE 7: PWA, Service Worker & Endurecimiento Offline
* **Objetivo:** Convertir el proyecto en una Progressive Web App plenamente instalable y resiliente a nivel de sistema operativo.
* **Definition of Done (DoD) - Fase 7:**
  - [x] PWA puntúa 100/100 en la auditoría PWA de Google Lighthouse.
  - [x] La app se instala como aplicación de escritorio independiente en Windows 10/11 y teléfonos móviles.
  - [x] Desconexión física de red permite continuar navegando y generando códigos TOTP sin interrupciones.

---

### FASE 8: Auditoría de Seguridad, QA & Despliegue en Producción
* **Objetivo:** Someter el sistema a verificación exhaustiva, comprobación de dependencias y despliegue sobre infraestructura global Cloudflare.
* **Definition of Done (DoD) - Fase 8:**
  - [x] Producción operativa y respondiendo globalmente con latencia ultra-baja.
  - [x] Calificación "A+" en pruebas de cabeceras de seguridad SSL Labs / SecurityHeaders.
  - [x] Suite completa de 73 pruebas unitarias y de integración pasando al 100% en Vitest.
  - [x] Consumo contenido de forma sostenible dentro del tier gratuito de Cloudflare.

---

### FASE 9: Panel de Seguridad, Sesiones Multidispositivo y Gestión de Passkeys (v1.1.0)
* **Objetivo:** Dotar a los usuarios de visibilidad y control granular sobre todas las sesiones abiertas y credenciales biométricas asociadas.
* **Definition of Done (DoD) - Fase 9:**
  - [x] Creación de tablas `sessions`, `passkeys` y `audit_logs` en Cloudflare D1.
  - [x] Cierre de sesión individual y remoto funcional en tiempo real con purga instantánea de memoria en equipos desconectados.
  - [x] Revocación remota de Passkeys operativa, previniendo reingreso biométrico en PCs ajenas.
  - [x] Nombres personalizados de dispositivos y Passkeys preservados permanentemente tras recargas con `Ctrl + F5`.

---

### FASE 10: Internacionalización Bilingüe Integral (i18n ES/EN) Zero-Knowledge (v1.2.0)
* **Objetivo:** Implementar soporte idiomático completo en Español e Inglés sin poner en riesgo la privacidad ni depender de APIs externas.
* **Definition of Done (DoD) - Fase 10:**
  - [x] Diccionarios síncronos compilados en `src/i18n/locales/es.ts` y `en.ts` con tipado estricto `TranslationSchema`.
  - [x] 100% de paridad y cero cadenas faltantes verificado en tiempo de compilación y en suite de tests.
  - [x] Conmutador de idioma dinámico con autodetección de idioma del navegador y persistencia local sin telemetría.

---

### FASE 11: Desacoplamiento de Instancia Privada, Licencia AGPLv3 y Políticas de Seguridad (v1.2.1)
* **Objetivo:** Abrir el repositorio a la comunidad garantizando la privacidad de la instancia del autor, protección legal de marca y canal de divulgación responsable.
* **Definition of Done (DoD) - Fase 11:**
  - [x] Variable `VITE_PRIVATE_INSTANCE` desacoplada: por defecto abierta (`false`) en repo público y activa (`true`) en producción del autor.
  - [x] Pantalla superpuesta de acceso restringido con atajos de desbloqueo discretos (`Ctrl + Alt + U`, `Ctrl + Shift + U` y triple clic en escudo).
  - [x] Trigger de base de datos SQLite en D1 remoto como defensa en profundidad ante registros no autorizados.
  - [x] Licencia **GNU AGPLv3** adoptada con **Política de Marca Registrada (Sección 7(e))**.
  - [x] Políticas de seguridad bilingües [`SECURITY.md`](../../SECURITY.md) y [`SECURITY.es.md`](../../SECURITY.es.md) integradas con los Reportes Privados de Vulnerabilidades de GitHub.

---

### FASE 12: Diagnóstico de Higiene, Scorecard & HaveIBeenPwned k-Anonymity (v1.3.0)
* **Objetivo:** Dotar a la aplicación de capacidades de auditoría preventiva y telemetría de salud de contraseñas bajo un estricto modelo Zero-Knowledge con k-Anonymity.
* **Definition of Done (DoD) - Fase 12:**
  - [x] Ningún secreto, contraseña completa ni hash SHA-1 de más de 5 caracteres sale jamás del navegador del usuario (blindaje k-Anonymity con padding anti-análisis y proxy Cloudflare).
  - [x] Motor de diagnóstico de higiene en cliente detecta duplicados, secretos con baja entropía (<80b), ausencia de códigos de respaldo y obsolescencia de backups (>30d).
  - [x] Scorecard visual e interactivo de salud con acciones directas de remediación y medidor porcentual en tiempo real.
  - [x] Comprobador interactivo de filtraciones de datos (HaveIBeenPwned) con explicación transparente de la garantía Zero-Knowledge.
  - [x] Suite de 88 pruebas unitarias pasando al 100% en Vitest con 0 errores de compilación estricta en TypeScript (`tsc -b`).

---

### FASE 13: Endurecimiento Perimetral y Sesiones Deslizantes con Rotación (v1.3.1)
* **Objetivo:** Sincronizar las defensas del código con el modelo de amenazas documentado, mitigar enumeración de usuarios vía limitación de tasa perimetral, restringir orígenes CORS y blindar las credenciales activas con rotación continua de tokens.
* **Definition of Done (DoD) - Fase 13:**
  - [x] Implementación estricta de Content-Security-Policy (CSP) en respuestas de activos estáticos del Worker (mitigación VEC-06).
  - [x] Limitador de tasa perimetral nativo de Cloudflare Workers en `/api/auth/salt` y `/api/auth/register` con cabecera `Retry-After: 60`.
  - [x] Restricción de orígenes CORS basada en `env.APP_DOMAIN` en producción, con fallback a comodín solo en desarrollo desconfigurado.
  - [x] Rotación automática de tokens de sesión deslizantes (*sliding sessions*) en sincronizaciones (`GET` y `PUT /api/vault`) con invalidación inmediata del token previo en Cloudflare D1.
  - [x] El cliente PWA (`syncEngine.ts`) intercepta `X-New-Session-Token` y actualiza la sesión en IndexedDB (`user_config`).
  - [x] Suite de pruebas expandida a 94 pruebas pasando al 100% en Vitest y 0 errores de compilación estricta en TypeScript (`tsc -b`).

---

### FASE 14: Ingesta Masiva, Importadores Universales, Exportadores Abiertos y Llaves Físicas (v1.4.0)
* **Objetivo:** Eliminar la fricción de migración desde 10 plataformas estándar de la industria, habilitar exportaciones abiertas en formatos estándar, incorporar soporte para llaves físicas de seguridad (YubiKey / FIDO2 Roaming) y exportar registros de auditoría.
* **Definition of Done (DoD) - Fase 14:**
  - [x] Decodificador Protobuf en TypeScript puro para URIs de migración `otpauth-migration://offline?data=...` de Google Authenticator.
  - [x] Analizadores de importación validados con pruebas unitarias para Authy JSON, Aegis JSON, 2FAS JSON, Bitwarden JSON/CSV, 1Password CSV/1PUX, Proton Pass JSON/CSV, Ente Auth JSON, LastPass CSV y listas de URIs `otpauth://`.
  - [x] Diálogo de conciliación inteligente interactivo con análisis de diferencias (`nuevas`, `duplicadas`, `conflictos`) y selección de estrategia (`conservar existentes`, `sobrescribir`, `conservar ambos`).
  - [x] Exportadores abiertos de bóveda en Aegis JSON, Bitwarden CSV y listas `otpauth://`.
  - [x] Soporte para llaves físicas de seguridad por hardware (YubiKey 5, Feitian, SoloKeys, Nitrokey) vía WebAuthn `cross-platform` con transportes USB, NFC y BLE.
  - [x] Descarga del historial de auditoría de seguridad en formato CSV y JSON desde el panel de seguridad.
  - [x] Resiliencia de concurrencia y ventana deslizante con `prev_token_hash` en Cloudflare D1 y refresco activo en el cliente IndexedDB.
  - [x] Suite de pruebas unitarias expandida a 111 pruebas pasando al 100% en Vitest y 0 errores de compilación (`tsc -b`).

---

### FASE 15: Argon2id Memory-Hard KDF & Alertas Proactivas Zero-Knowledge (v1.5.0)
* **Objetivo:** Migrar la derivación de clave maestra a Argon2id (OWASP 2024: 64 MB RAM, 3 rondas) con auto-upgrade transparente en segundo plano e incorporar alertas proactivas nativas vía Web Push (RFC 8291/8292) y correo BYOK (Resend / Cloudflare) sin costos operacionales.
* **Definition of Done (DoD) - Fase 15:**
  - [x] WebAssembly nativo compilado vía `hash-wasm` ejecutándose en Web Worker para derivación Argon2id (64 MB, 3 iteraciones, 1 hilo).
  - [x] Auto-upgrade silencioso y transparente: las cuentas legadas PBKDF2 se re-derivan, recifran y actualizan atómicamente a Argon2id vía `POST /api/auth/upgrade-kdf` al iniciar sesión o desbloquear.
  - [x] Re-empaquetado transparente de passkeys biométricas (Windows Hello / FIDO2) con la nueva clave maestra Argon2id sin intervención del usuario.
  - [x] Alertas Web Push nativas sin intermediarios implementadas con Web Crypto puro (VAPID RFC 8292 y cifrado RFC 8291 AES-128-GCM).
  - [x] Notificaciones por correo BYOK configurables por el usuario con API key gratuita personal de Resend (3,000 emails/mes) o Cloudflare Email (`send_email`).
  - [x] Pestaña de Notificaciones dedicada en el Modal de Seguridad con botones interactivos de prueba inmediata.
  - [x] Disparadores automáticos de alerta ante nuevo país de inicio de sesión, nueva sesión activa, revocación remota y passkey añadida.
  - [x] Suite de pruebas automatizadas expandida a 134 pruebas pasando al 100% en Vitest y 0 errores de compilación (`tsc -b`).

---

## 3. Bloque II: Evolución v2.x Desplegada en Producción (`v2.0.0` — `v2.6.1`)

Los siguientes hitos consolidaron la transformación de Revolt Pass en una suite integral Zero-Knowledge y se encuentran **100% implementados, verificados y en producción**:

---

### 📍 Hito v2.0: Suite Integral de Secretos (Password Manager Evolution) — [COMPLETADO / LIVE]
* **Objetivo:** Expandir Revolt Pass desde un autenticador 2FA especializado hacia un gestor integral de contraseñas y secretos Zero-Knowledge.
* **Entregables Clave Implementados:**
  1. **Polimorfismo de Ítems en Bóveda:**
     - **Inicios de Sesión (Logins):** Nombre de usuario, contraseña enmascarada, URLs web, semillas TOTP integradas, generador CSPRNG e historial inmutable de contraseñas previas.
     - **Tarjetas de Pago:** Titular, número con formateo, fecha de vencimiento, detección de marca y revelación segura de CVV/PIN.
     - **Notas Seguras:** Editor estructurado en Markdown seguro sin inyección HTML.
     - **Claves de Servidor & SSH:** Host, puerto, usuario, par de claves pública/privada y frase de paso.
     - **Identidades:** Nombres, números de documento, pasaporte, licencia, correos, teléfonos y direcciones.
  2. **Evolución del Esquema Relacional en D1:**
     - Tabla `vault_snapshots` con rotación atómica de las últimas 5 versiones y tabla `folders` para organización jerárquica.
  3. **Historial de Contraseñas & Papelera de Reciclaje:**
     - Historial de contraseñas anteriores preservado dentro del payload cifrado (`password_history`).
     - Papelera de reciclaje (*Trash Bin*) con soft-delete de 30 días, cuenta regresiva y purga criptográfica automática durante `encryptVault`.
  4. **Clave Simétrica por Ítem (Base Arquitectónica para Compartición v2.5):**
     - Cada elemento `VaultItem` incorpora su propia clave simétrica `item_key` (AES-256-GCM) encapsulada en `encrypted_key` mediante la clave maestra de la bóveda, habilitando la re-envoltura asimétrica futura.
  5. **Snapshots en D1 & Emergency Kit Físico:**
     - Snapshots históricos automáticos en Cloudflare D1 con reversión optimista OCC (`POST /api/vault/restore/:vault_version`).
     - Emergency Kit físico imprimible 100% offline en memoria de cliente con código QR vectorial de la bóveda y recuadro manuscrito para la contraseña maestra.
* **Definition of Done (DoD) - v2.0:**
  - [x] Compatibilidad retroactiva garantizada: las bóvedas 2FA existentes de la v1.x se migran automáticamente sin pérdida de datos.
  - [x] Rendimiento de descifrado en memoria inferior a 100ms para bóvedas con más de 1.000 elementos.
  - [x] El esquema de base de datos preserva el modelo Zero-Knowledge sin revelar tipos de secretos ni metadatos al servidor.
  - [x] Cada elemento de la bóveda cuenta con su propia `item_key` encapsulada en `encrypted_key` con la clave maestra, garantizando el aislamiento criptográfico por ítem requerido por el Hito v2.5.
  - [x] Snapshots históricos en D1 (5 versiones) con rollback optimista OCC y Emergency Kit físico offline imprimible.
  - [x] 143/143 pruebas unitarias y de integración pasando al 100% en Vitest y 0 errores de compilación estricta (`tsc -b`).

---

### 📍 Hito v2.5.0: Compartición Segura ECDH P-384 (`ADR-014`), Extensión MV3 (`ADR-018`) & Bóveda Señuelo bajo Coacción (`ADR-019`) — [COMPLETADO / LIVE]

> [!NOTE]
> **Cronología Transparente:** El lanzamiento `v2.5.0` entregó de forma unificada tres capacidades planificadas inicialmente en borradores tempranos como `v2.1` (Extensión MV3), `v2.4` (Duress Vault) y `v2.5` (Compartición ECDH), posteriormente endurecidas y consolidadas en `v2.5.1`. Por estricto respeto al versionado semántico creciente (SemVer), los hitos futuros se numeran a partir de `v2.6.0`.

#### 1. Compartición Segura de Ítems entre Cuentas (ECDH P-384 + ECIES — `ADR-014`)
* **Objetivo:** Habilitar la compartición criptográficamente segura de ítems individuales (TOTPs de organización, credenciales compartidas) entre usuarios de Revolt Pass bajo estricto modelo Zero-Knowledge, posicionando a Revolt Pass como el único gestor ZK open-source gratuito con esta capacidad.
* **Arquitectura Criptográfica:**
  - **ECDH P-384:** Generación de par de claves en cliente (`src/lib/crypto/sharing.ts`); clave pública en D1 (`users.ecdh_public_key`), clave privada cifrada en el vault personal (y sincronizada envuelta en D1 desde `v2.5.1`).
  - **HKDF-SHA256 & AES-256-GCM Wrapping:** Derivación de `wrapping_key` AES-256-GCM desde el secreto compartido ECDH para encapsular la `item_key` del ítem compartido. Los ítems recibidos residen **estrictamente en memoria RAM volátil**.
* **Endpoints y Defensa:** `GET /api/users/:username/public-key`, `POST /api/users/me/ecdh-key`, `POST/GET /api/shared-items`, `GET /api/shared-items/sent`, `PUT/DELETE /api/shared-items/:id`; mitigación de `VEC-NEW-01` (verificación visual de fingerprint SHA-256), `VEC-NEW-02` (restricción única en D1) y `VEC-NEW-03` (autenticación y rate limiting).
* **Definition of Done (DoD) — Compartición ECDH:**
  - [x] Pruebas unitarias *round-trip* (`encryptSharedItem` → `decryptSharedItem`) y rechazo inmediato (`OperationError`) ante alteración de 1 bit.
  - [x] Menú contextual "Compartir con..." (`ShareItemModal.tsx`), permisos `read` / `write`, pestaña "Compartidos" en `SecurityModal.tsx` con revocación/rechazo y distintivos visuales `@username`.
  - [x] Todos los endpoints protegidos con validación estricta de sesión y trazabilidad en `audit_logs`.

#### 2. Extensión de Navegador Manifest V3 (`ADR-018` — *planificada originalmente como `v2.1`, entregada en `v2.5.0` y consolidada en `v2.5.1`*)
* **Objetivo:** Brindar integración nativa y contextual en la navegación diaria en Chrome, Edge, Brave y Firefox.
* **Entregables Clave:**
  - Service Worker MV3 compartiendo el núcleo criptográfico de `src/lib/`, aislamiento estricto por dominio registrable (`eTLD+1`) con soporte de ccSLDs compuestos (`.gob.ar`, `.co.uk`), bloqueo de iframes de origen cruzado (`CROSS_ORIGIN_MISMATCH`), detección DOM e inyección/copiado 2FA post-submit (`autofillEngine.ts`).
  - Auto-lock determinístico a los **2 minutos** (`chrome.alarms`) y recuperación no silenciosa (`LOCKED_REAUTH_REQUIRED`) ante suspensión del Service Worker.
* **Definition of Done (DoD) — Extensión MV3:**
  - [x] Compatibilidad con pautas de Chrome Web Store y Firefox Add-ons (`extension/manifest.json` + build dedicado en `v2.5.1`).
  - [x] Cero fugas entre pestañas o dominios cruzados (`eTLD+1`), auto-lock máximo a 2 minutos (`MAX_MV3_IDLE_LOCK_MINUTES = 2`) y flujo de desbloqueo independiente en popup.
  - [x] `ADR-018` formalizado en `docs/es/04-ADRS.md` y `docs/en/04-ADRS.md`.

#### 3. Contraseña bajo Coacción & Bóveda Señuelo (`ADR-019` — *planificada originalmente como `v2.4`, entregada en `v2.5.0` y consolidada en `v2.5.1`*)
* **Objetivo:** Proveer negación plausible (*Plausible Deniability*) en situaciones extremas de amenaza física o inspección forzada.
* **Entregables Clave:**
  - Sobre cifrado `AES-256-GCM` de tamaño fijo constante (`16,400 bytes` = `16 KiB` rellenados con CSPRNG + 16B tag) indistinguible de un sobre *Chaff* por defecto (>7.95 bits/byte de entropía de Shannon).
  - Desbloqueo de bóveda señuelo en RAM protegiendo la bóveda real contra sobreescrituras (`isDuressSessionRef`) y auditoría silente en segundo plano (`keepalive: true`).
* **Definition of Done (DoD) — Duress Vault:**
  - [x] `ADR-019` aprobado con especificación criptográfica de indistinguibilidad IND-CCA2 y configuración voluntaria en `SecurityModal.tsx`.
  - [x] Suite de pruebas expandida en `v2.5.0` a **203/203 pruebas aprobadas en 28 archivos de test**.

---

### 📍 Hito v2.5.1: Endurecimiento Zero-Knowledge (`ADR-020`), Sync ECDH/Duress, Extensión MV3 Instalable y Carpetas Cifradas — [COMPLETADO / LIVE]
* **Objetivo:** Cerrar todas las brechas de endurecimiento, persistencia multidispositivo, empaquetado MV3 y optimización de bundle antes de avanzar hacia **`v2.6.0` (`rpctl` CLI & Agente SSH)** y **`v2.7.0` (`Tauri v2` Desktop)**.
* **Entregables Clave y Definition of Done (DoD) - v2.5.1:**
  - [x] Verificador de autenticación ZK por `HKDF-SHA256` (`deriveAuthKey` -> `users.auth_verifier_hash`), obligatoriedad estricta de `X-Session-Token` en todos los endpoints protegidos (`401 MISSING_SESSION_TOKEN`), rate limiting (`session:${ip}`), bloqueo de secuestro por `User-Agent` y bootstrap seguro de 5 minutos + auto-enrolamiento post-descifrado para cuentas legadas (`ADR-020`).
  - [x] Verificación obligatoria de Contraseña Maestra en upgrade KDF manual (`SecurityModal.tsx`), actualización atómica de `auth_key` y `wrapped_ecdh_private_key`, y paridad de usos `wrapKey`/`unwrapKey` en `unwrapMasterKey` (`webauthn.ts`).
  - [x] Recuperación multidispositivo de clave privada ECDH P-384 envuelta mediante `GET/POST /api/users/me/ecdh-key` (`sharingClient.ts`).
  - [x] Build Vite programático de extensión MV3 (`pnpm build:extension` -> `dist-extension/`), typechecking aislado (`tsconfig.extension.json`), CSP `'wasm-unsafe-eval'` + `host_permissions`, sincronización remota ZK (`syncRemoteVaultSnapshot`) y desbloqueo rápido local con PIN (`wrapActiveMasterKeyWithPin` / `unlockWithPin`).
  - [x] Persistencia en D1 de sobres Duress/Chaff (`GET/PUT /api/vault/duress`, `16,400 bytes` exactos), endpoint real de alertas silentes (`POST /api/security/duress-alert` -> `SESSION_VERIFICATION` + `DURESS_ALERT`) y KDF `argon2id` (`3` iteraciones) por defecto.
  - [x] Carpetas cifradas E2EE (`src/lib/crypto/folders.ts`, `GET/POST/DELETE /api/folders`, UI en `VaultList.tsx` y `EditAccountModal.tsx`), Emergency Kit QR codificando exclusivamente `instanceUrl`, lazy-loading (`React.lazy`) para modales pesados (`~118 kB` gzip inicial, `@zxing` separado).
  - [x] Verificación integral: **212/212 pruebas aprobadas en 28 archivos de test** (`vitest run --coverage`), `0` errores y `0` advertencias en `oxlint`, y `0` errores en `tsc -b --noEmit` (incluyendo `tsconfig.extension.json`).

---

### 📍 Hito v2.5.2: Seguridad de Dependencias (`0` Vulnerabilidades) & Higiene de Compilación (`0` Advertencias) — [COMPLETADO / LIVE]
* **Objetivo:** Cerrar todas las vulnerabilidades reportadas en dependencias transitivas y del toolchain, automatizar un gate de seguridad en CI y eliminar las advertencias residuales de Vite/Rolldown y del build MV3 (sin cambios en el esquema de Cloudflare D1).
* **Entregables Clave y Definition of Done (DoD) - v2.5.2:**
  - [x] **Remediación total (`48` → `0` vulnerabilidades en `pnpm audit`):** Actualización de `devDependencies` (`vite ^8.4.0`, `vitest ^5.1.2`, `@vitest/coverage-v8 ^5.1.2`, `happy-dom ^21.0.4`, `wrangler ^4.169.1`, `sharp ^0.35.6`, `@cloudflare/workers-types ^5.20261129.1`) y `pnpm.overrides` de seguridad para transitivas (`brace-expansion`, `fast-uri`, `serialize-javascript`, `glob`, `minimatch`, `source-map-js`, `undici`, `sharp`).
  - [x] **Gate automático en CI (`.github/workflows/ci.yml`):** Paso obligatorio `Security dependency audit` ejecutando `pnpm audit --audit-level=moderate`.
  - [x] **Cero advertencias en `pnpm build`:** `AccountQrModal` convertido a `React.lazy` + `<Suspense fallback={null}>` condicional en `TotpCard.tsx`, eliminando `[INEFFECTIVE_DYNAMIC_IMPORT]` y aislándolo en chunk propio (`5.70 kB`; PWA `generateSW` limpia con 38 precache entries, `1642.15 KiB`).
  - [x] **Cero advertencias en `pnpm build:extension`:** Reemplazo de `rollupOptions.output.inlineDynamicImports: true` por `rollupOptions.output.codeSplitting: false` para formatos no-IIFE en `scripts/build-extension.mjs`.
  - [x] **Verificación integral:** `0` vulnerabilidades (`pnpm audit`), `0` errores/advertencias (`oxlint`, 112 archivos, 123 reglas), `0` errores (`tsc -b --noEmit`), y **212/212 pruebas aprobadas en 28 suites** (`vitest v5.1.2`, cobertura V8: `71.63%` Stmts / `59.09%` Branch / `82.86%` Funcs / `73.35%` Lines).

---

### 📍 Hito v2.6.0: Herramienta de Línea de Comandos CLI (`rpctl`) & Agente SSH Zero-Knowledge (`ADR-021`) — [COMPLETADO / LIVE]
> *(Renumerado desde el borrador inicial `v2.3` — entregado con 0 dependencias externas de runtime reutilizando el núcleo TypeScript/WebCrypto y `ADR-020`.)*

* **Objetivo:** Permitir a desarrolladores, equipos DevOps y administradores de sistemas consultar secretos, generar códigos TOTP, compartir ítems ECDH P-384, inyectar variables de entorno efímeras en procesos y servir claves SSH directamente desde la terminal bajo estricto modelo Zero-Knowledge.
* **Entregables Clave Implementados:**
  1. **Núcleo Puro CLI (`src/lib/cli/`) & Adaptadores Node.js 20+ (`cli/`):** `args.ts`, `resolver.ts` (extracción polimórfica, TOTP RFC 6238, `rp://<item>/<campo>`, plantillas `.env`, redacción `[REDACTED:rpctl]`), `remoteClient.ts` (`ADR-020`, `X-Session-Token` deslizante, ETag 304, reconciliación compartida `src/lib/sync/reconcileItems.ts`, carpetas E2EE, compartición ECDH `ADR-014`), `sshWire.ts` (códec binario OpenSSH Agent con límite anti-DoS `256 KiB`), `localStore.ts` (`~/.revolt-pass/cli-vault.json`, `0o700`/`0o600`, solo ciphertext), `clipboard.ts` (limpiador desacoplado 45s por SHA-256) y `app.ts`/`rpctl.ts` (`unlock`, `lock [--revoke]`, `status`, `sync`, `list`, `get`, `share`, `run`, `ssh-agent`).
  2. **Custodia Efímera en Keychain del SO (`cli/keychain.ts`):** Integración vía `stdin` (cero fugas en `argv`) con Windows Credential Manager (`Advapi32.dll`), macOS Keychain (`/usr/bin/security -i`) y Linux Secret Service (`secret-tool`), con TTL estricto (30 min default), auto-purga, `fill(0)` y fallback headless CI (`REVOLT_PASS_MASTER_PASSWORD`).
  3. **Inyección Segura en Variables de Entorno (`rpctl run`, `cli/processRunner.ts`):** Ejecución `shell: false` inyectando secretos `rp://` únicamente en memoria del proceso hijo (cero `.env` en disco), eliminando `REVOLT_PASS_*` y soportando `--mask`.
  4. **Agente SSH Zero-Knowledge (`rpctl ssh-agent`, `sshKeyCrypto.ts`, `sshAgentServer.ts`):** Unix socket `0o600` (Linux/macOS) o Named Pipe de usuario (Windows) sirviendo `server_key` en OpenSSH (`BEGIN OPENSSH PRIVATE KEY`) y PKCS#8/PEM (con passphrase) para `ssh-ed25519`, `ecdsa-sha2-nistp256`/`384`/`521` y `ssh-rsa` (`rsa-sha2-256`/`512`), con `SSH_AGENTC_LOCK`/`UNLOCK` (`scrypt` + `timingSafeEqual`), `--confirm`, `--ttl` (15 min default) y zeroización de buffers en RAM.
  5. **Empaquetado, Worker, CI & GitHub Releases Automatizados:** `tsconfig.cli.json`, `scripts/build-cli.mjs` (`dist-cli/rpctl.mjs`, `172.39 kB` / `49.20 kB` gzip, `0` advertencias), reconocimiento `RevoltPass-CLI/` en `parseDeviceName` (`src/worker/api.ts`), gate CI `pnpm build:cli && node dist-cli/rpctl.mjs --version`, umbrales V8 `src/lib/cli/**` en `vite.config.ts`, y pipeline automatizado de **GitHub Releases en inglés** (`.github/workflows/release.yml`, `scripts/sync-github-releases.mjs`, `src/lib/utils/releaseNotes.ts`, `pnpm release:dry-run`) sincronizando las 15 versiones firmadas con GPG (`v1.0.0`–`v2.6.0`) con enlace a `CHANGELOG.es.md` y artefactos adjuntos (`revolt-pass-extension-mv3-v2.6.0.zip`, `rpctl-v2.6.0.mjs`, `SHA256SUMS.txt`).
* **Definition of Done (DoD) - v2.6.0:**
  - [x] Compatibilidad total con el protocolo `ADR-020` (`auth_verifier_hash` + `X-Session-Token` deslizante) y la API Worker existente sin duplicar infraestructura backend ni alterar el esquema D1.
  - [x] Integración nativa con keychains del sistema operativo (Windows Credential Manager, macOS Keychain, Linux Secret Service) vía `stdin` para custodia local efímera con TTL.
  - [x] `rpctl run -- <command>` inyecta secretos exclusivamente en memoria de proceso hijo (`shell: false`), purga `REVOLT_PASS_*`, soporta `--mask` y limpia referencias al terminar.
  - [x] Agente SSH operativo para claves `server_key` (`OpenSSH` / `PKCS#8`) con `SSH_AGENTC_LOCK`/`UNLOCK`, `--confirm`, auto-lock configurable y zeroización de RAM.
  - [x] Publicación automatizada en GitHub Releases (en inglés, 15 versiones `v1.0.0`–`v2.6.0`) verificada con `pnpm release:dry-run` y adjuntado automático de MV3 ZIP, `rpctl` y `SHA256SUMS.txt`.
  - [x] `ADR-021` formalizado; `0` vulnerabilidades (`pnpm audit --audit-level=moderate`), `0` errores/advertencias (`oxlint` 131 archivos, `tsc -b --noEmit`, `pnpm build`, `pnpm build:extension`, `pnpm build:cli`), y **227/227 pruebas aprobadas en 31 suites** (`src/lib/cli/**`: `87.00%` Stmts / `74.50%` Branch / `93.75%` Funcs / `88.74%` Lines).

---

### 📍 Hito v2.6.1: Hardening Integral de Seguridad, UX/PWA, Extensión MV3 & CLI (`rpctl`) — [COMPLETADO / LIVE]
* **Objetivo:** Consolidar la estabilidad, seguridad perimetral, accesibilidad y calidad en todo el ecosistema (Worker/D1, PWA, Extensión MV3, CLI `rpctl` y CI) antes de iniciar el cliente de escritorio nativo (`v2.7.0`).
* **Entregables Clave y Definition of Done (DoD) - v2.6.1:**
  - [x] **Seguridad Backend & Sync:** CSP `'wasm-unsafe-eval'` + `worker-src 'self'`, Open Graph dinámico (`APP_DOMAIN || url.origin`), `Access-Control-Expose-Headers: X-New-Session-Token, ETag`, rotación de token diferida tras validar `400`/`404`/`409`, aislamiento de sesiones por `device_name`, rechazo `403 PASSKEY_REVOKED`, anti-SSRF en `push-subscribe` y proxy `webhook_url` en `duress-alert`, escape HTML en `email.ts`, `rewrapVaultItemKeys` + recifrado atómico de carpetas en `upgrade-kdf`, RFC 6238 `SHA512`, respaldos cross-salt (`BACKUP_PASSWORD_REQUIRED`), Kit de Emergencia CSP-safe bilingüe y overrides `ws >= 8.23.0` / `terser >= 5.51.3`.
  - [x] **Extensión MV3 Rediseñada & Blindada:** Corrección `CROSS_ORIGIN_MISMATCH` vía `isExtensionUiSender`, Argon2id sin Worker (`kdfCore.ts`, `3` iteraciones), aislamiento PaaS (`workers.dev`, `pages.dev`, `github.io`, `vercel.app`, `netlify.app`), bloqueo PIN tras 5 intentos (`PIN_LOCKED_OUT`), autofill 2 pasos + SPA 2FA `MutationObserver`, rediseño popup monocromático ES/EN y PNGs `16/32/48/128` + `gecko.id`.
  - [x] **CLI `rpctl` & Agente SSH:** Windows Credential Manager (`-EncodedCommand` UTF-16LE), raw TTY oculto, `bcrypt_pbkdf` puro TS para claves OpenSSH cifradas, preservación `--ttl` en `SSH_AGENTC_LOCK`, cola secuencial IPC, nuevo comando `rpctl gen`, `--fingerprint` en `rpctl share`, resolución `.cmd`/`.bat` y buffer deslizante `--mask`.
  - [x] **UX, Accesibilidad, Higiene y Pruebas:** Corrección integral de `App.tsx`, 9 modales y tarjetas (sin `window.confirm`, zoom WCAG 1.4.4, timestamps Unix en Snapshots, 6 tipos polimórficos completos), `tsconfig.test.json` + split Vitest 5 (`node`/`dom`, 0 ruido `ECONNREFUSED`), guarda anti-sobrescritura de artefactos en `sync-github-releases.mjs`, `0` vulnerabilidades (`pnpm audit`), `0` warnings/errors (`oxlint` 132 archivos, `tsc -b --noEmit`) y **233/233 pruebas aprobadas en 31 archivos** (`67.03%` Stmts / `56.50%` Branch / `75.47%` Funcs / `68.81%` Lines).

---

## 4. Bloque III: Próximos Hitos en Orden Lógico y SemVer Creciente (`v2.7.0` → `v3.0.0`)

Los siguientes hitos siguen una secuencia SemVer estrictamente creciente y un orden de ingeniería lógico que maximiza la reutilización del núcleo criptográfico consolidado en `v2.6.1`:

---

### 📍 Hito v2.7.0: Aplicación de Escritorio Nativa (`Tauri v2 + Rust`)
> *(Renumerado desde el borrador inicial `v2.2` — empaqueta la suite madura en binario nativo `<10 MB` con bandeja del sistema, atajos globales, biometría de sistema operativo y actualizaciones firmadas.)*

* **Objetivo:** Proporcionar una experiencia de escritorio ultraliviana con integración directa a las APIs de seguridad del sistema operativo.
* **Entregables Clave:**
  1. **Núcleo Nativo con Tauri v2:**
     - Binario compilado en Rust con huella de memoria ínfima (~25 MB de RAM frente a los >150 MB típicos de Electron) y tamaño de instalador inferior a 10 MB.
     - Bandeja del sistema (*System Tray*) con bloqueo automático al suspender el equipo.
  2. **Integración con Hardware de Seguridad del SO:**
     - Comunicación directa con APIs nativas: **Windows Hello** (`windows-rs`), **macOS Touch ID** (`LocalAuthentication`) y **Linux Secret Service**.
  3. **Paleta de Búsqueda Global Flotante & Auto-Type:**
     - Atajo de teclado global a nivel de sistema operativo (`Ctrl + Shift + Espacio` o `Cmd + Shift + Espacio`) que invoca un buscador flotante sobre cualquier programa en ejecución.
     - Emulación de tecleo directo (*auto-type*) para ingresar contraseñas en terminales SSH y aplicaciones legacy.
  4. **Sistema de Actualización Automática Firmada (`tauri-plugin-updater`):**
     - Verificación obligatoria de firma criptográfica del paquete antes de aplicar cualquier actualización desde GitHub Releases / Cloudflare R2.
* **Definition of Done (DoD) - v2.7.0:**
  - [ ] Paquetes de instalación oficiales generados y firmados para Windows (MSIX/EXE), macOS (DMG universal) y Linux (AppImage/Deb), con Linux incluido en la matriz CI/CD.
  - [ ] Tiempo de inicio en frío (*cold start*) inferior a 250ms.
  - [ ] Verificación de firma criptográfica obligatoria antes de aplicar actualizaciones automáticas.
  - [ ] Bóveda offline protegida mediante base de datos SQLite local cifrada con SQLCipher.

---

### 📍 Hito v3.0.0: Backend Self-Hosted Desacoplado (`Docker Compose / VPS`)
> *(Salto mayor `MAJOR` fuera de la plataforma Cloudflare Workers/D1.)*

* **Objetivo:** Habilitar el despliegue soberano del backend de sincronización en infraestructura propia fuera de Cloudflare (Docker Compose / VPS), con base de datos SQLite o PostgreSQL y paridad 100% compatible con la PWA, la extensión MV3, la CLI `rpctl` y la app de escritorio Tauri.
* **Definition of Done (DoD) - v3.0.0:**
  - [ ] ADR formal de paridad de contratos REST/ZK aprobado e implementado.
  - [ ] Imagen oficial de contenedor (`revolt-group/revolt-pass-server`) publicada en GHCR / Docker Hub junto con `docker-compose.yml` de referencia con TLS automático (Caddy).
  - [ ] Utilidad guiada de migración sin pérdida de datos desde Cloudflare D1 hacia SQLite/PostgreSQL local.
  - [ ] El cliente compila y apunta indistintamente a Cloudflare Workers o al backend self-hosted mediante `VITE_API_URL`.
