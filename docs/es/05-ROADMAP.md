# Roadmap & Plan de Evolución Técnica
## Proyecto: Revolt Pass — Zero-Knowledge 2FA & Security Vault

| Metadato | Detalle |
| :--- | :--- |
| **Identificador de Documento** | `RP-RDM-005` |
| **Versión Actual** | `2.5.0-PROD` (En Producción / Live) |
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
    subgraph COMPLETADAS ["✅ Cimientos Fundacionales en Producción (v1.0 — v2.0.0)"]
        v10["Fases 1 a 8: Núcleo Criptográfico & PWA<br/>AES-256-GCM, PBKDF2 600k en Web Worker, Cloudflare D1 Edge, WebAuthn, AutoLock"]
        v11["Fase 9: Multidispositivo & Auditoría (v1.1)<br/>Sesiones D1, Revocación remota granular, Passkeys FIDO2, Audit Logs"]
        v12["Fases 10 y 11: i18n, Backups & Apertura Open Source (v1.2.1)<br/>Internacionalización ES/EN, Backups cifrados, Modo Instancia Privada, AGPLv3"]
        v13["Fase 12: Higiene & HaveIBeenPwned (v1.3.0)<br/>k-Anonymity SHA-1, Alertas de entropía Base32, Scorecard visual"]
        v131["Fase 13: Endurecimiento & Rotación (v1.3.1)<br/>CSP estricta, Rate Limiter perimetral, CORS restringido, Sliding Token Rotation"]
        v14["Hito v1.4.0: Ingesta Masiva, Exportadores & YubiKey<br/>Google Auth, Aegis, 2FAS, Bitwarden + Export otpauth:// y FIDO2 roaming"]
        v141["Hito v1.4.1: Exportador QR Masivo & Visor Individual<br/>Carrusel Protobuf compatible con Google Authenticator"]
        v142["Hito v1.4.2: Mobile Overhaul<br/>Diseño contenido, viewport anti-zoom, dropdown táctil"]
        v143["Hito v1.4.3: Sync Cloud Fix & Preservación de Claves<br/>Preservación total de recovery codes y sincronización reactiva"]
        v144["Hito v1.4.4: Eliminación Bucle de Sesión & Auto-Deduplicación<br/>Fin de bucle de revocación y auto-limpieza sin pérdida de datos"]
        v15["Hito v1.5.0: Argon2id KDF & Alertas Proactivas (Web Push + BYOK Email)<br/>Argon2id WASM 64MB, auto-upgrade silencioso, Web Push RFC 8291/8292, BYOK Resend/Cloudflare"]
        v20["Hito v2.0.0: Suite Integral de Secretos & Bóveda Completa<br/>6 tipos canónicos, envelope encryption (item_key), snapshots D1, papelera 30d, Emergency Kit"]
        v10 --> v11 --> v12 --> v13 --> v131 --> v14 --> v141 --> v142 --> v143 --> v144 --> v15 --> v20
    end

    subgraph PROXIMAS ["🔵 Horizontes de Evolución Técnica (Próximas Versiones)"]
        v21["Hito v2.1: Extensión para Navegadores (Manifest V3)<br/>Autofill contextual eTLD+1, inyección inline 2FA, auto-lock 2m"]
        v22["Hito v2.2: Aplicación de Escritorio Nativa (Tauri v2 + Rust)<br/>Binario liviano <10MB, Windows Hello / Touch ID OS, auto-update firmado"]
        v23["Hito v2.3: Herramienta de Línea de Comandos CLI (rpctl)<br/>Acceso a secretos desde terminal, inyección a variables de entorno"]
        v24["Hito v2.4: Contraseña bajo Coacción & Bóveda Oculta<br/>Duress password, bóveda decoy plausible, auditoría silente"]
        v25["Hito v2.5: Compartición Segura ECDH P-384 (ADR-014)<br/>Compartición de secretos entre usuarios Zero-Knowledge vía ECIES nativo"]
        v30["Hito v3.0: Backend Self-Hosted Desacoplado<br/>Docker Compose, VPS independiente, alternativa a Cloudflare D1"]
        v20 -.-> v21 --> v22 --> v23 --> v24 --> v25 --> v30
    end

    style COMPLETADAS fill:#0f172a,stroke:#22c55e,stroke-width:2px,color:#f8fafc
    style PROXIMAS fill:#090d16,stroke:#6366f1,stroke-width:2px,stroke-dasharray: 5 5,color:#f8fafc
    style v10 fill:#1e293b,stroke:#3b82f6,color:#fff
    style v11 fill:#1e293b,stroke:#3b82f6,color:#fff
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
    style v144 fill:#166534,stroke:#22c55e,color:#fff
    style v15 fill:#166534,stroke:#22c55e,color:#fff
    style v20 fill:#1e1b4b,stroke:#818cf8,color:#fff
    style v21 fill:#1e1b4b,stroke:#818cf8,color:#fff
    style v22 fill:#1e1b4b,stroke:#818cf8,color:#fff
    style v23 fill:#1e1b4b,stroke:#818cf8,color:#fff
    style v24 fill:#1e1b4b,stroke:#818cf8,color:#fff
    style v25 fill:#1e1b4b,stroke:#22c55e,color:#fff
    style v30 fill:#1e1b4b,stroke:#818cf8,color:#fff
```

---

## 2. Bloque I: Cimientos Fundacionales Desplegados (v1.0 — v1.4.4)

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

## 3. Bloque II: Horizontes de Evolución Técnica y Producto

Los siguientes hitos marcan el camino de desarrollo futuro. Cada hito se abordará de forma secuencial y se promoverá a producción únicamente tras alcanzar el 100% de sus criterios de calidad y seguridad:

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

### 📍 Hito v2.1: Extensión de Navegador (Manifest V3) — [COMPLETADO / LIVE]
* **Objetivo:** Brindar integración nativa y contextual en la navegación diaria en Chrome, Edge, Brave y Firefox.
* **Entregables Clave:**
  1. **Arquitectura Manifest V3:**
     - Service Worker en segundo plano compartiendo el 100% de la lógica criptográfica y de sincronización de `src/lib/`.
     - Manejo de llaves en memoria volátil de sesión con temporizadores de auto-bloqueo a los 2 minutos mediante `chrome.alarms` y recuperación limpia ante terminación del Service Worker (`LOCKED_REAUTH_REQUIRED`).
  2. **Autocompletado Contextual Inteligente:**
     - Detección de campos de login en el DOM y presentación de credenciales filtradas por el dominio actual (`window.location.origin` y `eTLD+1`).
     - Inyección o copiado automático del código 2FA de 6 dígitos inmediatamente después de enviar el formulario de autenticación.
* **Definition of Done (DoD) - v2.1:**
  - [x] Compatibilidad aprobada bajo las pautas de publicación de Chrome Web Store y Firefox Add-ons.
  - [x] Cero fugas de credenciales entre pestañas o dominios cruzados (*cross-origin isolation*).
  - [x] Auto-lock activado como máximo a los 2 minutos de inactividad (`MAX_MV3_IDLE_LOCK_MINUTES = 2`).
  - [x] Terminación del Service Worker con bóveda abierta solicita reautenticación limpia (`LOCKED_REAUTH_REQUIRED`) — nunca falla silenciosamente.
  - [x] Flujo de desbloqueo independiente dentro del popup de la extensión, desacoplado de pestañas abiertas de la PWA.
  - [x] ADR-018 formalizado y documentado en `docs/es/04-ADRS.md` y `docs/en/04-ADRS.md`.

---

### 📍 Hito v2.2: Aplicación de Escritorio Nativa (Tauri v2 + Rust)
* **Objetivo:** Proporcionar una experiencia de escritorio ultraliviana con integración directa a las APIs de seguridad del sistema operativo.
* **Entregables Clave:**
  1. **Núcleo Nativo con Tauri v2:**
     - Binario compilado en Rust con huella de memoria ínfima (~25 MB de RAM frente a los >150 MB típicos de Electron) y tamaño inferior a 10 MB.
  2. **Integración con Hardware de Seguridad:**
     - Comunicación directa con APIs nativas del SO: **Windows Hello** (`windows-rs`) y **macOS Touch ID** (`LocalAuthentication`).
  3. **Paleta de Búsqueda Global Flotante:**
     - Atajo de teclado global a nivel de sistema operativo (`Ctrl + Shift + Espacio` o `Cmd + Shift + Espacio`) que invoca un buscador flotante sobre cualquier programa en ejecución.
     - Emulación de tecleo directo (*auto-type*) para ingresar contraseñas en terminales SSH y aplicaciones legacy.
* **Definition of Done (DoD) - v2.2:**
  - [ ] Paquetes de instalación oficiales generados para Windows (MSIX/EXE), macOS (DMG universal) y Linux (AppImage/Deb).
  - [ ] Tiempo de inicio en frío inferior a 250ms.
  - [ ] Bóveda offline protegida mediante base de datos SQLite local cifrada con SQLCipher.

---

### 📍 Hito v2.3: Herramienta de Línea de Comandos CLI (`rpctl`)
* **Objetivo:** Permitir a desarrolladores y administradores de sistemas consultar secretos y emitir tokens TOTP directamente desde la terminal.
* **Entregables Clave:**
  1. **Binario CLI en Rust / Go:** Interacción con el API Worker autenticado mediante tokens de sesión efímeros o llaves API locales cifradas.
  2. **Inyección en Variables de Entorno:** Comando `rpctl run -- <command>` que inyecta secretos directamente en memoria de procesos sin tocar el disco.

---

### 📍 Hito v2.4: Contraseña bajo Coacción & Bóveda Oculta (Duress Password) — [COMPLETADO / LIVE]
* **Objetivo:** Proveer negación plausible (*Plausible Deniability*) en situaciones extremas de amenaza física o inspección forzada.
* **Entregables Clave:**
  1. **Bóveda Decoy / Trampa:** Desbloqueo mediante contraseña alternativa que abre una bóveda legítima de señuelo con cuentas genéricas sobre un sobre cifrado de tamaño constante (16 KiB + 16B tag = 16,400 bytes) indistinguible de ruido Chaff (`ADR-019`).
  2. **Auditoría Silente:** Registro de auditoría discreto y alerta proactiva configurable hacia contactos/webhooks de emergencia sin alterar la interfaz visual.
* **Definition of Done (DoD) - v2.4:**
  - [x] ADR-019 aprobado con especificación criptográfica detallada de negación plausible e indistinguibilidad IND-CCA2.
  - [x] Configuración opcional y voluntaria desde el panel de seguridad (`SecurityModal.tsx`).
  - [x] Imposibilidad matemática de detectar la presencia del vault señuelo frente a un sobre Chaff no configurado (16,400 bytes constantes, >7.95 bits/byte de entropía de Shannon).

---

### 📍 Hito v2.5: Compartición Segura de Ítems entre Cuentas (ECDH P-384 + ECIES - ADR-014) — [COMPLETADO / LIVE]
* **Objetivo:** Habilitar la compartición criptográficamente segura de ítems individuales (TOTPs de organización, credenciales compartidas) entre usuarios de Revolt Pass bajo estricto modelo Zero-Knowledge, posicionando a Revolt Pass como el único gestor ZK open-source gratuito con esta capacidad.
* **Pre-requisitos Bloqueantes:**
  - `v2.0` completado con modelo de clave simétrica por ítem (`item_key` en `encrypted_key`).
  - `ADR-014` aprobado formalmente.
* **Arquitectura Criptográfica:**
  - **ECDH P-384:** Generación de par de claves en cliente; clave pública pública en D1, clave privada cifrada en el vault personal.
  - **HKDF-SHA256:** Derivación de `wrapping_key` AES-256-GCM a partir del secreto compartido ECDH.
  - **AES-256-GCM Wrapping:** Encapsulamiento de la `item_key` del ítem compartido. D1 solo almacena ciphertext y clave encapsulada.
* **Schema de Base de Datos Cloudflare D1:**
  - `ALTER TABLE users ADD COLUMN ecdh_public_key TEXT DEFAULT NULL;`
  - Tabla `shared_items` (`id`, `owner_user_id`, `recipient_user_id`, `source_item_id`, `encrypted_item`, `item_iv`, `encrypted_item_key`, `key_iv`, `permissions`, `version`, `created_at`, `updated_at`, `revoked_at`).
* **Catálogo de Endpoints API:**
  - `GET /api/users/:username/public-key`: Obtiene clave pública ECDH (requiere sesión activa).
  - `POST /api/users/me/ecdh-key`: Registra o actualiza clave pública propia.
  - `POST /api/shared-items`: Comparte ítem encapsulado con destinatario.
  - `GET /api/shared-items`: Lista ítems recibidos para descifrado en cliente.
  - `GET /api/shared-items/sent`: Lista ítems compartidos por el usuario actual.
  - `PUT /api/shared-items/:id`: Actualiza contenido compartido (si `permissions='write'`).
  - `DELETE /api/shared-items/:id`: Revoca acceso del destinatario (propietario) o rechaza ítem (destinatario).
* **Módulos Cliente:**
  - `src/lib/crypto/sharing.ts`: Funciones `generateUserECDHKeyPair`, `deriveWrappingKey`, `encryptSharedItem`, `decryptSharedItem`.
  - Los ítems compartidos descifrados residen **estrictamente en memoria RAM volátil**; nunca se persisten en texto plano en IndexedDB.
* **Modelo de Revocación y Limitación ZK:**
  - La revocación previene actualizaciones futuras y excluye el ítem del sync del destinatario, registrando el evento en `audit_logs`.
  - La UI instruye la recomendación estándar de seguridad: rotar el secreto original en el servicio de destino si la credencial era crítica.
* **Defensa ante Nuevos Vectores de Amenaza:**
  - `VEC-NEW-01` (Sustitución de clave pública) → Mitigado con verificación de fingerprint visual en la UI.
  - `VEC-NEW-02` (Replay de paquete compartido) → Mitigado con validación de sesión y constraint único en D1 (`owner + recipient + source_item_id`).
  - `VEC-NEW-03` (Enumeración de usuarios) → Mitigado con limitador de tasa perimetral y autenticación obligatoria.
* **Definition of Done (DoD) - v2.5:**
  - [x] Pruebas unitarias de ida y vuelta (*round-trip*) validando que `encryptSharedItem` → `decryptSharedItem` reproduce fielmente el ítem original.
  - [x] Manipulación de 1 bit en `encrypted_item` o `encrypted_item_key` arroja `OperationError` inmediato por autenticación AES-GCM.
  - [x] La clave privada ECDH jamás se expone fuera del cliente ni se almacena en D1.
  - [x] Menú contextual en `TotpCard` y `EditAccountModal` con diálogo "Compartir con..." y selección de permisos (`read` / `write`).
  - [x] Pestaña "Compartidos" en `SecurityModal` con gestión de revocación para propietarios y rechazo para destinatarios.
  - [x] Badges visuales distinguiendo ítems propios de compartidos recibidos.
  - [x] Todos los endpoints protegidos con validación estricta de sesión y registro en `audit_logs`.
  - [x] 0 errores en `tsc -b`, 100% de tests unitarios y de integración pasando.

---

### 📍 Hito v3.0: Backend Self-Hosted Desacoplado (Docker / VPS)
* **Objetivo:** Habilitar el despliegue del backend de sincronización en infraestructura propia fuera de Cloudflare (Docker Compose / VPS), con base de datos SQLite/PostgreSQL y compatibilidad con el cliente PWA.
