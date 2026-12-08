## Descripción

<!-- Explicá brevemente qué cambia este PR y por qué -->

## Tipo de cambio

- [ ] Bug fix
- [ ] Nueva funcionalidad
- [ ] Refactor
- [ ] Documentación
- [ ] Tests
- [ ] Configuración / Infraestructura

## Checklist

- [ ] `pnpm audit --audit-level=moderate` pasa con 0 vulnerabilidades
- [ ] `pnpm test` pasa (todos los tests en verde)
- [ ] `pnpm build`, `pnpm build:extension` y `pnpm build:cli` compilan sin errores ni advertencias
- [ ] `pnpm lint` y `pnpm typecheck` no reportan errores ni advertencias
- [ ] Si agrega funcionalidad nueva → incluye tests correspondientes
- [ ] Si toca la API o el schema D1 → actualiza `schema.sql` y la documentación relevante
- [ ] Si afecta el modelo Zero-Knowledge → describe cómo se preserva la invariante

## Notas adicionales

<!-- Contexto extra, screenshots, decisiones de diseño, etc. -->
