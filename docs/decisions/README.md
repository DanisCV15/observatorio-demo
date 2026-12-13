# Decisiones de arquitectura (ADR)

Cada archivo recoge una decisión: contexto, alternativas descartadas y consecuencias. No se borran: si una decisión cambia, se escribe una nueva que sustituye a la anterior y se marca la antigua como `Superseded by ADR-XXXX`.

Nombre: `NNNN-titulo.md`, numeración correlativa. Secciones: Status, Date, Context, Decision, Alternatives Considered, Consequences.

| ADR | Decisión | Estado | Fecha |
| --- | --- | --- | --- |
| [0001](0001-sin-dependencias-npm.md) | Node puro y JavaScript del navegador, sin dependencias npm ni frameworks | Accepted | 2026-11-26 |
| [0002](0002-avisos-osv-en-local.md) | Descargar los avisos de OSV y compararlos en local | Accepted | 2026-11-26 |
| [0003](0003-confirmar-en-servidor-antes-de-avisar.md) | Confirmar cada hallazgo en el propio servidor antes de avisar | Accepted | 2026-11-26 |
| [0004](0004-consultas-fijas-solo-lectura-con-huella.md) | Solo consultas SSH fijas, de solo lectura, con huella y datos validados | Accepted | 2026-11-26 |
| [0005](0005-prioridades-por-casos.md) | Prioridades organizada en casos por problema | Accepted | 2026-11-27 |
| [0006](0006-inventario-real-fuera-de-git.md) | El inventario real fuera de Git, en data/ | Accepted | 2026-11-27 |
| [0007](0007-servidor-plesk-red-local.md) | Observatorio como servicio en el servidor Plesk de la red local | Accepted | 2026-11-30 |
| [0008](0008-ia-seudonimizada-y-api-claude.md) | Todo lo que sale hacia una IA va seudonimizado; API de Claude preparada | Accepted | 2026-12-02 |
