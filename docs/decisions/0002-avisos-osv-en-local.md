# ADR-0002: Descargar los avisos de OSV y compararlos en local

## Status
Accepted

## Date
2026-11-26

Commit 589bb1d.

## Context
Para saber qué paquetes de cada servidor tienen avisos de seguridad hay que cruzar nombre y versión de cada paquete con una base de avisos. La lista de paquetes y versiones de cada servidor dice qué está sin parchear: es información sensible del inventario de clientes.

## Decision
Descargar los volcados públicos de OSV por sistema (Debian 11, Ubuntu 24.04, AlmaLinux) y comparar las versiones en este equipo (`osv.cjs`, `versions.cjs`). Completa semanal (`all.zip`) e incremental diaria (`modified_id.csv` y los avisos cambiados). Se guardan solo los avisos de paquetes instalados, en `data/osv/`. CISA KEV y EPSS se descargan igual (`intel.cjs`).

`download.cjs` solo acepta HTTPS a tres hosts (`ALLOWED_HOSTS`):

- `osv-vulnerabilities.storage.googleapis.com`
- `www.cisa.gov`
- `epss.empiricalsecurity.com`

Sin usuario, contraseña ni puerto en la URL; DNS fijado a direcciones públicas; redirecciones revalidadas (máximo 3) y límite de tamaño.

## Alternatives Considered

### API de OSV (`/v1/query`, `/v1/querybatch`)
- Pros: sin descargas grandes; siempre al día; menos código.
- Cons: hay que enviar a un tercero cada paquete y versión de cada servidor, es decir, la lista de lo que está sin parchear.
- Rejected: el inventario no debe salir del equipo.

### Escáner de terceros (Trivy, Grype, OpenSCAP) en cada servidor
- Pros: herramientas maduras.
- Cons: exige instalar software en los servidores, algo que `AGENTS.md` prohíbe, o una dependencia en este equipo (ADR-0001).
- Rejected.

## Consequences
- Ningún dato del inventario sale del equipo. Los hosts externos solo ven qué ecosistemas se descargan.
- Primera descarga de unos 190 MB y unos 11 MB guardados en `data/osv/` (medidas del 26-11-2026).
- La comparación local exige mantener reglas propias contra falsos positivos: flujos de módulo de AlmaLinux, paquetes de terceros, metapaquetes, binario frente a paquete fuente deb y época rpm (estos dos campos los recoge el inventario desde c1b194c).
- Solo cubre los ecosistemas que reconoce `targetOf`; CentOS 7 se marca como sistema sin soporte.
