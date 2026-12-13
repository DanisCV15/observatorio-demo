# ADR-0001: Node puro y JavaScript del navegador, sin dependencias npm ni frameworks

## Status
Accepted

## Date
2026-11-26

Fecha del commit de partida (a9c1b8b), que ya no tenía dependencias. La decisión no quedó escrita entonces; este ADR la recoge.

## Context
Observatorio guarda el inventario de paquetes de todos los servidores, lanza consultas SSH con la cuenta de inventario y conecta con un chat de Codex. Un paquete de terceros comprometido tendría acceso a todo eso. Es una app de un solo usuario que escucha en `127.0.0.1:8765` y se arranca con un `.cmd`, sin paso de compilación ni despliegue.

## Decision
Solo módulos de Node (`node:http`, `node:https`, `node:tls`, `node:zlib`, `node:crypto`, `node:child_process`…) en el servidor y JavaScript plano en el navegador. No hay `package.json` ni `node_modules`. Lo que normalmente sería una dependencia se implementa en la app:

- `versions.cjs`: comparación de versiones dpkg y rpm según sus algoritmos de referencia.
- `zip.cjs`: lector ZIP/ZIP64 para los volcados de OSV.
- `smtp.cjs`: cliente SMTP mínimo (TLS implícito o STARTTLS, verificación de certificado).
- `preview.cjs`: servidor HTTP con lista fija de archivos y cabeceras de seguridad.

Prettier se usó una vez para formatear el código (commit 9fddb5d); no forma parte de la app.

## Alternatives Considered

### Express y paquetes npm (nodemailer, un lector ZIP, semver de distribuciones)
- Pros: menos código propio; bibliotecas probadas por mucha gente.
- Cons: cada paquete y sus dependencias transitivas entran en el proceso que tiene el inventario y lanza SSH; hay que actualizarlas y auditarlas.
- Rejected: el riesgo de cadena de suministro pesa más que el ahorro de código en una app local de un usuario.

### Framework de interfaz (React, Vue) con paso de compilación
- Pros: componentes y estado más ordenados.
- Cons: necesita herramientas de compilación y dependencias, y rompe «abrir y funcionar».
- Rejected: por lo mismo; la revisión del 27-11-2026 lo descartó también.

## Consequences
- Arranque sin instalar nada aparte de Node.js; la CSP de `preview.cjs` no necesita permitir scripts externos.
- El código propio (comparadores, ZIP, SMTP) hay que mantenerlo y probarlo: `check-versions.cjs`, `check-osv.cjs` y `check.cjs`.
- Los archivos de interfaz crecen sin estructura de componentes (`workflow.js` pasa de 95 KB), deuda señalada en la revisión del 27-11-2026.
- No se instalan herramientas que exijan descargar paquetes, como axe o pa11y, sin permiso expreso.

## Nota del 2026-11-30
`e2e/` usa `playwright-core` como dependencia solo de pruebas, fuera de la app: el código que se ejecuta (`*.cjs`, interfaz) sigue sin dependencias npm, y esa carpeta no se instala en el servidor ni entra en el servicio.
