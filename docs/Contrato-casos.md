# Contrato de la API de casos (Prioridades fusionada)

Un **caso** es un problema de seguridad (un paquete o familia vulnerable, o una noticia) con los
servidores afectados dentro. Reúne los hallazgos de OSV (`data/osv/result.json`, ya con
`confirmation`) y las noticias del cruce con el inventario (`triage.listing()`).

## GET /api/casos

```js
{
  generatedAt: ISO,
  // Metadatos de /api/vulns sin `findings`: generatedAt, inventoryAt, sync, intel, coverage,
  // confirmations, running, confirming, confirmProgress.
  vulns: { ... },
  // Casos en estado confirmed por prioridad (lo que hay que hacer).
  counts: { 'crítica': n, alta: n, media: n, baja: n },
  // Número de casos por estado.
  stateCounts: { confirmed, unconfirmed, pending, dismissed, dormant, informational },
  cases: [Case], // ordenados: estado (confirmed, unconfirmed, pending, dismissed, dormant, informational), prioridad, puntuación
}
```

### Case

```js
{
  id: 'osv:kernel' | 'osv:openssl' | 'osv:eol' | 'osv:obsolete' | 'news:<newsId>', // estable
  title: string,               // «Núcleo Linux (kernel)», «openssl», título de la noticia…
  family: string | null,       // familia de paquetes (OSV) o producto (noticia)
  state: 'confirmed' | 'unconfirmed' | 'pending' | 'dismissed' | 'dormant' | 'informational',
  priority: 'crítica' | 'alta' | 'media' | 'baja' | null, // la mayor de los servidores en ese estado
  priorityEstimated: boolean,  // true si solo hay datos de noticia (sin confirmar en servidor)
  score: number,               // la mayor de los servidores en ese estado
  cves: string[],              // máx. 40, KEV primero
  cveCount: number,
  kev: [{ cve, added, ransomware }],
  epss: number | null,         // la mayor
  sources: [
    { type: 'osv', advisories: [{ id, label, urgency, summary, fixed, published }], advisoryCount },
    { type: 'news', newsId, title, url, source, published, firstSeen, status, association, analysisCount },
  ],
  servers: [Server],           // ordenados por estado y prioridad
  firstSeen: ISO,              // primera vez que Observatorio vio el caso
  lastChange: ISO,
  timeline: [{ at: ISO, type, alias?: string, text: string }], // máx. 30, más reciente primero
}
```

`state` del caso: confirmed si algún servidor está confirmed; si no, unconfirmed si alguno lo está;
si no, pending; si no, dismissed. `informational` = noticia sin servidores relacionados.
Los servidores dormidos (`server.sleep`, ver `dormidos.cjs`) no cuentan para el estado mientras quede
alguno despierto sin descartar. Si todos los no descartados duermen, el caso es `dormant`: no cuenta en
`counts` ni en «Lo más urgente ahora». En `/api/casos`, `dormidos: Entry[]` lista el registro completo.

Tipos de `timeline`: detected, confirmed, unconfirmed, dismissed, reopened, notified, news,
consulted.

### Server

```js
{
  alias, os,
  origin: 'osv' | 'news',
  state: 'confirmed' | 'unconfirmed' | 'pending' | 'dismissed',
  reason: string,              // motivo del estado (confirmación en servidor o cruce de la noticia)
  checkedAt: ISO | null,       // comprobación en el servidor
  priority, score, reasons: string[], exposure, criticality,
  kernel: { running, newest, kernelcare, rebootFixes } | null,
  fixAvailable: boolean,
  packages: [{ name, installed, fixed, now: string | null, verdict: 'lt'|'ge'|'nofix'|'missing'|'conflict'|null }],
  command: string | null,      // acción propuesta para el administrador (texto)
  findingKey: string | null,   // clave del hallazgo OSV
  newsIds: string[],
  sleep?: { reason, until: ISO, mitigation: string, noMigration: boolean },  // solo si duerme
  mitigation?: {               // solo si fixAvailable === false (no en obsolete)
    source: { text, url, id } | null,  // párrafo «workaround/mitigat…» del aviso, máx. 600
    guidance: string[],                // pautas generales (no un hecho comprobado)
    applied: string | null,            // mitigación anotada al dormirlo
  },
}
```

Noticias: estado por servidor a partir de `comparison.matches[].status`:
- `affected`: unconfirmed («afectado según la versión del inventario y la fuente; falta confirmarlo en el servidor»).
- `patch_installed` / `resolved`: dismissed.
- El resto: unconfirmed, con el primer `missing` como motivo.

Una noticia cuyo CVE coincide con un caso OSV se añade a ese caso como fuente y no crea otro.
Las noticias nunca suben a confirmed: eso solo lo hace la confirmación en el servidor.
