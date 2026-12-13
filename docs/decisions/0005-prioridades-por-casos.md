# ADR-0005: Prioridades organizada en casos por problema

## Status
Accepted

## Date
2026-11-27

Commit 47eb194.

## Context
Hasta la versión 3, el mismo fallo podía aparecer tres veces: como hallazgo OSV en Prioridades, como noticia en «Noticias contrastadas» y en «Noticias y seguimiento». Además, cada variante de paquete (por ejemplo `mariadb`, `mariadb-errmsg`, `mariadb-10.5`) salía como un hallazgo aparte, y no había registro de cuándo apareció o cambió un problema.

## Decision
Un **caso** es un problema de seguridad con los servidores afectados dentro (`casos.cjs`, contrato en `docs/Contrato-casos.md`, servido en `GET /api/casos`):

- Los hallazgos OSV se agrupan por producto (`osvCaseOf` y la tabla `PRODUCTS`), con casos fijos para núcleo, sistemas sin soporte y bibliotecas obsoletas.
- Una noticia cuyo CVE coincide con un caso OSV se une a ese caso como fuente; las noticias del mismo fallo forman un solo caso.
- Estados del caso: `confirmed`, `unconfirmed`, `pending`, `dismissed` (el más grave de sus servidores) e `informational` (noticia sin servidores relacionados). Las noticias nunca suben a `confirmed` (ADR-0003).
- `casos-historial.cjs` guarda en `data/osv/case-history.json` la primera vez que se vio cada caso y servidor, el último estado y una línea de tiempo, con escritura atómica. Si el archivo está dañado se empieza vacío y se conserva una copia `.danado`.

## Alternatives Considered

### Mantener tres vistas separadas (OSV, noticias contrastadas, seguimiento)
- Pros: sin cambios; cada vista es simple.
- Cons: el mismo problema se revisa varias veces y no se ve qué fuentes lo respaldan juntas.
- Rejected; las vistas antiguas siguen en «Vistas anteriores» hasta que el usuario valide la nueva.

### Un caso por CVE
- Pros: clave natural y estable.
- Cons: un núcleo antiguo acumula más de mil CVE y una actualización de paquete corrige muchos a la vez; la acción del administrador es por paquete, no por CVE.
- Rejected: se agrupa por producto y se usa el CVE solo para unir noticias.

## Consequences
- La vista muestra un caso por problema con sus fuentes, servidores, acción propuesta y seguimiento; filtros por texto, servidor, prioridad y fuente, y vista por día.
- `buildCases` es pura (no lee ni escribe archivos), probada en `check-casos.cjs`.
- La identidad de los casos (`osv:<familia>`, `news:<id>`) es parte del contrato: cambiar la agrupación de productos rompe el historial de los casos afectados.
- El historial crece con el tiempo; está acotado a 3.000 casos y 200 eventos.
- Hasta validar Prioridades conviven las vistas nuevas y las antiguas.
