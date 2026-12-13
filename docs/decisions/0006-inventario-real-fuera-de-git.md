# ADR-0006: El inventario real fuera de Git, en data/

## Status
Accepted

## Date
2026-11-27

Commit 5cf432c.

## Context
`inventory.js`, en la raíz de la app y versionado, tenía las IP y los alias de todos los servidores de clientes. El repositorio se va a subir a una rama de GitHub, y un `git add .` publicaría cualquier dato real que quede en archivos versionados.

## Decision
- El inventario real vive en `data/inventory.js`; `data/` ya estaba en `.gitignore`, y además se ignora `/inventory.js` en la raíz.
- `inventory-file.cjs` devuelve `data/inventory.js` si existe y, si no, `inventory.example.js`, con servidores ficticios e IP de documentación. `preview.cjs` sirve `/inventory.js` desde ese archivo y `triage.cjs` lo lee igual.
- Las pruebas usan siempre el ejemplo.
- `check.cjs` (`checkTrackedIps`) falla si un archivo versionado o publicable contiene una IPv4 fuera de los rangos privados, reservados o de documentación.

## Alternatives Considered

### Dejar el inventario versionado en un repositorio privado
- Pros: copia y trazabilidad del inventario con Git.
- Cons: cualquier error de visibilidad o un fork lo expone; el inventario mezcla código con datos de clientes.
- Rejected.

### Cifrar el inventario dentro del repositorio
- Pros: el repositorio sigue siendo autosuficiente.
- Cons: gestión de claves, y la app tendría que descifrarlo al arrancar.
- Rejected: complejidad sin necesidad en una app local.

## Consequences
- El código y las pruebas se pueden publicar sin datos de clientes.
- Sin `data/inventory.js` la app arranca con el ejemplo: un equipo nuevo muestra servidores ficticios hasta copiar el inventario real.
- **El inventario sigue en el historial de Git anterior**: está en los commits a9c1b8b a 1138d8a. Antes de subir a GitHub hay que comprimir el historial en un commit nuevo o reescribirlo para quitar `inventory.js`. Subir la rama tal cual publicaría las IP y los alias reales.
- `checkTrackedIps` tiene excepciones por números de versión de cuatro segmentos (cPanel 11.x, Plesk 18.0.x); un servidor real dentro de esos rangos no se detectaría.
